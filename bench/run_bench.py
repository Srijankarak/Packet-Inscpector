#!/usr/bin/env python3
"""Throughput benchmark for dpi_engine.

Builds a large capture by replicating test_dpi.pcap (each copy gets distinct
client ports, so copies are distinct flows), runs the engine across thread
configurations, and reports the median of several runs. Timing comes from
the engine's own --json output (process() only, excluding process startup).

Usage:
  python bench/run_bench.py --engine build/dpi_engine.exe
  python bench/run_bench.py --engine build/dpi_engine.exe --configs 1x1,2x2,4x4 --runs 5 --csv out.csv
"""

import argparse
import csv
import json
import os
import platform
import statistics
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, '..', 'test_dpi.pcap')

DEFAULT_CONFIGS = '1x1,1x2,2x1,2x2,1x4,4x1,2x4,4x2,4x4,8x8'


def build_capture(src, dst, copies):
    data = open(src, 'rb').read()
    header, body = data[:24], data[24:]
    packets, i = [], 0
    while i < len(body):
        length = struct.unpack('<I', body[i + 8:i + 12])[0]
        packets.append(body[i + 16:i + 16 + length])
        i += 16 + length

    n = 0
    with open(dst, 'wb') as out:
        out.write(header)
        for r in range(copies):
            for p in packets:
                q = bytearray(p)
                l4 = 14 + (q[14] & 0x0F) * 4
                for off in (l4, l4 + 2):
                    port = struct.unpack('>H', q[off:off + 2])[0]
                    if port >= 49152:  # Client port: shift per copy
                        q[off:off + 2] = struct.pack('>H', (port - 49152 + r) % 16384 + 49152)
                # Capture time advances 1 us per packet
                out.write(struct.pack('<IIII', 1700000000 + n // 1000000, n % 1000000, len(q), len(q)))
                out.write(q)
                n += 1
    return n


def run_once(engine, capture, lbs, fps, extra):
    out = capture + '.out'
    cmd = [engine, capture, out, '--lbs', str(lbs), '--fps', str(fps), '--json'] + extra
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    os.remove(out)
    return json.loads(res.stdout)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--engine', required=True)
    ap.add_argument('--copies', type=int, default=6200, help='replications of test_dpi.pcap (6200 = ~1.07M packets)')
    ap.add_argument('--configs', default=DEFAULT_CONFIGS, help='comma-separated LBxFP list')
    ap.add_argument('--runs', type=int, default=5)
    ap.add_argument('--csv', help='write results to this CSV file')
    ap.add_argument('--capture', help='reuse this capture instead of generating one')
    ap.add_argument('--rules', default='--block-app YouTube', help='extra engine arguments')
    args = ap.parse_args()
    args.engine = os.path.abspath(args.engine)

    tmpdir = None
    capture = args.capture
    if not capture:
        tmpdir = tempfile.mkdtemp(prefix='dpi_bench_')
        capture = os.path.join(tmpdir, 'bench.pcap')
        n = build_capture(SAMPLE, capture, args.copies)
        print(f'capture: {n} packets, {os.path.getsize(capture) / 1e6:.1f} MB', file=sys.stderr)

    print(f'host: {platform.processor() or platform.machine()}, {os.cpu_count()} logical CPUs, '
          f'{platform.system()} {platform.release()}', file=sys.stderr)

    extra = args.rules.split() if args.rules else []
    rows = []
    for cfg in args.configs.split(','):
        lbs, fps = (int(x) for x in cfg.split('x'))
        times, last = [], None
        for _ in range(args.runs):
            last = run_once(args.engine, capture, lbs, fps, extra)
            p = last['packets']
            if p['forwarded'] + p['dropped'] != p['total']:
                sys.exit(f'{cfg}: packet count mismatch {p}')
            times.append(last['elapsed_sec'])
        med = statistics.median(times)
        total = last['packets']['total']
        row = {
            'config': cfg, 'lbs': lbs, 'fps_per_lb': fps, 'workers': lbs * fps,
            'packets': total, 'median_sec': round(med, 4),
            'min_sec': round(min(times), 4), 'max_sec': round(max(times), 4),
            'mpps': round(total / med / 1e6, 3),
            'gbps': round(last['packets']['bytes'] * 8 / med / 1e9, 3),
        }
        rows.append(row)
        print(f"{cfg:>5}  median {row['median_sec']:7.3f}s  "
              f"[{row['min_sec']:.3f}-{row['max_sec']:.3f}]  {row['mpps']:6.3f} Mpps  {row['gbps']:6.3f} Gbps")

    if args.csv:
        with open(args.csv, 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    if tmpdir:
        os.remove(capture)
        os.rmdir(tmpdir)


if __name__ == '__main__':
    main()
