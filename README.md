# packet-inspector

[![CI](https://github.com/Srijankarak/Packet-Inscpector/actions/workflows/ci.yml/badge.svg)](https://github.com/Srijankarak/Packet-Inscpector/actions/workflows/ci.yml)

A multi-threaded deep packet inspection engine in C++17. It reads a pcap capture, classifies every flow by application from the TLS SNI or HTTP Host header, applies blocking rules (IP, application, domain), and writes the forwarded packets to a new pcap in their original order.

- **2.3–2.6 M packets/s** on a laptop across thread configurations, using lock-free per-worker flow tables, batched queue handoffs, and an O(1) ring-buffer reorderer ([Performance](#performance))
- Reassembles TLS ClientHellos split across TCP segments, with sequence wraparound and bounded memory per flow
- Flow tracking with TCP close detection and idle expiry in capture time
- 123 GoogleTest tests. CI runs GCC and Clang, AddressSanitizer + UBSan, and ThreadSanitizer

## Quick start

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/dpi_engine test_dpi.pcap filtered.pcap --block-app YouTube --block-domain facebook.com
```

Requires CMake 3.16+ and a C++17 compiler (GCC, Clang, or MinGW-w64). No external dependencies. Tests fetch GoogleTest at configure time.

On Windows, the same commands work with MinGW-w64 (for example `winget install BrechtSanders.WinLibs.POSIX.UCRT` and `winget install Kitware.CMake`); the executable is `build/dpi_engine.exe`.

```
Usage: dpi_engine <input.pcap> <output.pcap> [options]

  --block-ip <ip>        Block all flows to or from this IP
  --block-app <app>      Block application (YouTube, TikTok, Facebook, ...)
  --block-domain <dom>   Block domain and its subdomains
  --lbs <n>              Load balancer threads (default 2)
  --fps <n>              Fast path threads per load balancer (default 2)
  --idle-timeout <sec>   Expire flows idle this long, in capture time (default 120, 0 = off)
  --json                 Print the report as JSON instead of text
```

`test_dpi.pcap` is a synthetic 172-packet capture (regenerate with `python generate_test_pcap.py`). Any Ethernet/IPv4 pcap works.

## Architecture

```
                    hash(5-tuple) % L         hash(5-tuple) >> 32 % F
 ┌────────┐  batches  ┌──────┐  batches  ┌──────┐  batches   ┌────────┐
 │ Reader ├──────────►│ LB 0 ├──────────►│ FP 0 ├───────────►│        │
 │        │           │      ├──────────►│ FP 1 ├───────────►│ Writer │──► output.pcap
 │ parse  ├──────────►│ LB 1 ├──────────►│ FP 2 ├───────────►│ reorder│
 └────────┘           └──────┘    ...    └──────┘            └────────┘
                                     flow table, SNI,
                                     rules, stats (per FP)
```

- **Reader** parses each packet once and assigns a sequence id. **Load balancers** pick a fast path; **fast paths** own a private flow table, extract the SNI or Host, apply rules, and keep their own statistics. The **writer** restores capture order and writes forwarded packets.
- **Flow affinity without locks.** The hash is symmetric (`hash(A→B) == hash(B→A)`, by canonicalising the 5-tuple), so both directions of a connection always reach the same fast path. Flow state is never shared between threads, so the hot path takes no locks. Statistics are merged once at the end.
- **Batched handoffs.** Stages exchange batches of up to 256 packets through bounded queues (64 batches each), so a lock and a wakeup are paid per batch, not per packet. Each stage flushes partial batches whenever its input queue is empty, which avoids a deadlock where a partial batch is held while the writer waits for a packet inside it.
- **Ordered output.** Ids are dense and in-flight packets are bounded by queue capacity, so the writer reorders through a ring indexed by id: O(1) per packet. Dropped packets still pass their id to the writer so the sequence has no gaps.
- **Clean shutdown.** Each queue is closed only after all of its producers have exited, so every packet is drained before the writer finishes.

## How classification works

| Step | Detail |
|---|---|
| TLS SNI | Parses the ClientHello (record → handshake → extensions → `server_name`) with bounds checks at every length field |
| Split ClientHello | When the record is longer than the first segment, segments are buffered by sequence number (wraparound-safe, overlaps merged, at most 32 segments and one maximum-size record per flow) until the record is complete |
| HTTP | `Host:` header from the request on port 80 |
| Domain → app | Longest suffix on label boundaries: `cdn.youtube.com` matches YouTube, `notyoutube.com` does not |
| Rules | Read-only after start-up. A blocked flow drops all its later packets |
| Flow expiry | FIN from both sides or RST closes a flow; idle flows expire using capture timestamps, so results do not depend on how fast the file is processed |

## Performance

![Throughput by thread configuration](docs/throughput.svg)

Measured with `bench/run_bench.py`: 1,066,400 packets (6,200 copies of the sample capture with distinct flows), 131 MB, median of 5 runs, engine-internal timing. Intel Core Ultra 5 135U (12 cores / 14 threads), Windows 11, GCC 16.2 `-O3`.

| LBs x FPs per LB | Per-packet | Batched | Speed-up |
|---|---|---|---|
| 1x1 | 1.033 s (1.03 Mpps) | 0.450 s (2.37 Mpps) | 2.3x |
| 1x2 | 1.840 s | 0.417 s | 4.4x |
| 2x1 | 1.645 s | 0.435 s | 3.8x |
| 2x2 | 5.298 s | 0.421 s (2.53 Mpps) | 12.6x |
| 1x4 | 5.358 s | 0.416 s (2.56 Mpps) | 12.9x |
| 4x1 | 5.386 s | 0.436 s | 12.4x |
| 2x4 | 10.375 s | 0.430 s | 24.1x |
| 4x2 | 11.492 s | 0.455 s | 25.3x |
| 4x4 | 11.817 s (0.09 Mpps) | 0.469 s (2.27 Mpps) | 25.2x |
| 8x8 | 12.190 s (0.09 Mpps) | 0.584 s (1.83 Mpps) | 20.9x |

**Bottleneck analysis.** An initial per-packet queue design passed each packet across three queues one at a time, paying a mutex lock and condition-variable wakeup per packet. Adding worker threads increased contention instead of throughput: 4x4 ran 11x slower than 1x1.

**Optimization.** Moving to 256-packet batch handoffs eliminated queue contention. Profiling each pipeline stage in isolation then showed that inspection itself took ~2% of run time while the `std::map` used for output reordering took ~40%. Replacing `std::map` with a dense sequence-id ring buffer brought throughput to 2.3–2.6 Mpps.

**Current limit.** Throughput is now flat rather than rising with threads: a single reader (read + parse ≈ 0.23 s of the 0.45 s) and a single in-order writer bound the pipeline. 8x8 runs 74 threads on 14 logical CPUs. Peak memory at 4x4 is 117 MB.

Reproduce:

```bash
python bench/run_bench.py --engine build/dpi_engine --csv results.csv
python bench/plot_throughput.py before.csv results.csv chart.svg
```

Raw results: [bench/results/](bench/results/).

## Testing

```bash
cmake -S . -B build-tests -G Ninja -DDPI_BUILD_TESTS=ON
cmake --build build-tests
ctest --test-dir build-tests -j
```

| Area | Covered |
|---|---|
| Parsers | Ethernet/IPv4/TCP/UDP frames, bad header lengths, every truncation point |
| SNI / Host / DNS | Valid input, every truncation point, missing extension, lengths past the buffer, random corruption |
| Reassembly | Out-of-order, overlapping and duplicate segments, sequence wraparound, segment limit, randomised segmentations |
| Engine (run at 1x1, 2x2, 4x1, 3x5) | No loss and input order kept, blocking in both directions, flow close and expiry, split ClientHello, known counts on the sample capture |
| Queue, pcap reader, hashing | Close wakes blocked threads, many producers and consumers, both pcap byte orders, symmetric hash |

Sanitizer builds: `-DDPI_SANITIZE=ON` (AddressSanitizer + UBSan) and `-DDPI_TSAN=ON` (ThreadSanitizer, Linux/macOS). On MinGW, `DPI_SANITIZE` falls back to UBSan in trap mode. UBSan found unaligned `uint32_t` reads in the TCP parser, which are now byte-wise loads.

To verify that the test suite catches real regressions, fault-injection checks were run against key invariants: breaking symmetric flow hashing fails 19 tests, switching domain matching to naive substring search fails 5, and disabling output reordering fails 8.

## Design decisions

Key correctness and performance choices built into the engine, each covered by unit and integration tests:

| Area | Design choice | Rationale |
|---|---|---|
| Bidirectional flows | Canonical 5-tuple, symmetric hash | Ensures client→server and server→client packets reach the same fast path so blocked flows drop server replies too |
| Domain matching | Label-boundary suffix match | Avoids false positives from substring matching (e.g. `www.microsoft.com` matching `t.co`) |
| Output ordering | Dense sequence ids + ring-buffer reorderer | Preserves exact capture order regardless of worker thread scheduling |
| Address representation | 32-bit integers end to end | Avoids per-packet IP-to-string conversions on the hot path |
| Shutdown | Close each queue after joining its producers | Drains all in-flight packets cleanly without arbitrary sleep timers |
| Concurrency | Per-thread flow tables & stats; read-only rules | Eliminates per-packet mutexes on the fast path; stats merge once at shutdown |
| Memory bounds | TCP close tracking + capture-time idle timeout | Prevents unbounded flow table growth on long captures |
| Split TLS ClientHello | Bounded per-flow TCP segment reassembly | Extracts SNI even when the ClientHello spans multiple TCP segments |
| Portable header parsing | Byte-wise big-endian loads | Avoids unaligned memory access (UBSan-clean across architectures) |

## Limitations

- **Offline only.** It reads pcap files; there is no live capture.
- **IPv4 over Ethernet only.** There is no IPv6 and no VLAN tags.
- **No QUIC.** HTTP/3 hides the SNI inside an encrypted QUIC Initial packet, and that is not decrypted.
- **Packets before the verdict.** When a ClientHello is split, the earlier segments are forwarded before the domain is known. A blocked connection still fails, because the server never receives a complete ClientHello, but an inline device would hold those segments instead.

## Layout

```
include/, src/     engine (pipeline), packet_parser, sni_extractor, tcp_reassembly, pcap_reader, types
src/main.cpp       command-line interface
tests/             GoogleTest suite
bench/             benchmark runner, chart script, recorded results
docs/              throughput chart
```
