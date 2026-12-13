// Multi-threaded DPI engine: Reader -> LB threads -> FP threads -> writer.

#include "engine.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <thread>
#include <unordered_set>

#include "packet_parser.h"
#include "pcap_reader.h"
#include "sni_extractor.h"
#include "tcp_reassembly.h"
#include "ts_queue.h"

namespace DPI {

using namespace PacketAnalyzer;

namespace {

// =============================================================================
// Packet Job - Contains all packet data (self-contained, no pointers)
// =============================================================================
struct Packet {
    uint32_t id = 0;
    uint32_t ts_sec = 0;
    uint32_t ts_usec = 0;
    FiveTuple tuple{};
    std::vector<uint8_t> data;
    uint8_t tcp_flags = 0;
    uint32_t tcp_seq = 0;
    size_t payload_offset = 0;
    size_t payload_length = 0;
    bool dropped = false;  // Set by FP; dropped packets still reach the writer for ordering
    bool tick = false;     // Clock-only message: advances capture time for idle expiry
};

using PacketBatch = std::vector<Packet>;

// Packets per queue push at every stage. One lock and one wakeup per batch
// instead of per packet.
constexpr size_t kBatch = 256;

// Bounded in batches. 64 batches x 256 packets caps each queue at ~16k packets.
constexpr size_t kQueueBatches = 64;

// Releases packets in id order. Ids are dense and in-flight count is bounded
// by queue capacity, so slots are indexed by id. Grows if a packet lands past
// the current window.
class ReorderWindow {
public:
    explicit ReorderWindow(size_t capacity = 1 << 16) : slots_(capacity) {}
    
    void insert(Packet&& pkt) {
        const uint32_t ahead = pkt.id - next_id_;
        if (ahead >= slots_.size()) grow(ahead + 1);
        Slot& s = slots_[pkt.id & (slots_.size() - 1)];
        s.pkt = std::move(pkt);
        s.full = true;
        pending_++;
    }
    
    // Calls emit(pkt) for each packet that is next in order.
    template <typename Emit>
    void release(Emit&& emit) {
        for (;;) {
            Slot& s = slots_[next_id_ & (slots_.size() - 1)];
            if (!s.full) return;
            emit(s.pkt);
            s.pkt = Packet{};
            s.full = false;
            pending_--;
            next_id_++;
        }
    }
    
    size_t pending() const { return pending_; }
    uint32_t nextId() const { return next_id_; }

private:
    struct Slot {
        Packet pkt;
        bool full = false;
    };
    std::vector<Slot> slots_;  // Size is a power of two
    uint32_t next_id_ = 0;
    size_t pending_ = 0;
    
    void grow(size_t needed) {
        size_t cap = slots_.size();
        while (cap < needed) cap *= 2;
        std::vector<Slot> bigger(cap);
        for (auto& s : slots_) {
            if (s.full) bigger[s.pkt.id & (cap - 1)] = std::move(s);
        }
        slots_ = std::move(bigger);
    }
};

// =============================================================================
// Flow Entry
// =============================================================================
struct FlowEntry {
    FiveTuple tuple;
    AppType app_type = AppType::UNKNOWN;
    std::string sni;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint32_t last_seen = 0;  // pcap ts_sec of the latest packet
    bool blocked = false;
    bool classified = false;
    bool fin_a = false;      // FIN seen from flow.tuple's source
    bool fin_b = false;      // FIN seen from the other side
    // Pending ClientHello that spans several segments. Freed once resolved.
    std::unique_ptr<StreamPrefix> hello;
    uint32_t client_isn = 0;
    bool client_isn_known = false;
    bool hello_size_known = false;
};

// =============================================================================
// Blocking Rules
// Configured before processing starts and read-only afterwards, so lookups
// from FP threads need no lock.
// =============================================================================
class Rules {
public:
    bool quiet = false;
    
    bool blockIP(const std::string& ip) {
        auto addr = parseIP(ip);
        if (!addr) {
            std::cerr << "[Rules] Invalid IP: " << ip << "\n";
            return false;
        }
        blocked_ips_.insert(*addr);
        if (!quiet) std::cout << "[Rules] Blocked IP: " << ip << "\n";
        return true;
    }
    
    bool blockApp(const std::string& app) {
        for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
            if (appTypeToString(static_cast<AppType>(i)) == app) {
                blocked_apps_.insert(static_cast<AppType>(i));
                if (!quiet) std::cout << "[Rules] Blocked app: " << app << "\n";
                return true;
            }
        }
        std::cerr << "[Rules] Unknown app: " << app << "\n";
        return false;
    }
    
    // Blocks the domain and all of its subdomains.
    bool blockDomain(const std::string& domain) {
        std::string d = normalizeHost(domain);
        if (d.empty()) return false;
        blocked_domains_.push_back(d);
        if (!quiet) std::cout << "[Rules] Blocked domain: " << d << "\n";
        return true;
    }
    
    // host must be normalized.
    bool isBlocked(const FiveTuple& t, AppType app, const std::string& host) const {
        if (blocked_ips_.count(t.src_ip) || blocked_ips_.count(t.dst_ip)) return true;
        if (blocked_apps_.count(app)) return true;
        if (!host.empty()) {
            for (const auto& d : blocked_domains_) {
                if (domainMatches(host, d)) return true;
            }
        }
        return false;
    }

private:
    // Dotted quad to the wire-order uint32_t used in FiveTuple.
    static std::optional<uint32_t> parseIP(const std::string& ip) {
        uint32_t result = 0;
        int octets = 0;
        size_t i = 0;
        while (octets < 4) {
            size_t start = i;
            uint32_t v = 0;
            while (i < ip.size() && std::isdigit(static_cast<unsigned char>(ip[i])) && i - start < 3) {
                v = v * 10 + (ip[i++] - '0');
            }
            if (i == start || v > 255) return std::nullopt;
            result |= v << (8 * octets++);
            if (octets < 4) {
                if (i >= ip.size() || ip[i] != '.') return std::nullopt;
                ++i;
            }
        }
        if (i != ip.size()) return std::nullopt;
        return result;
    }
    
    std::unordered_set<uint32_t> blocked_ips_;
    std::unordered_set<AppType> blocked_apps_;
    std::vector<std::string> blocked_domains_;
};

// =============================================================================
// Fast Path Processor (one per FP thread)
// =============================================================================
class FastPath {
public:
    FastPath(int id, const Rules* rules, uint32_t idle_timeout_sec, TSQueue<PacketBatch>* output_queue)
        : id_(id), rules_(rules), idle_timeout_(idle_timeout_sec), output_queue_(output_queue) {}
    
    void start() { thread_ = std::thread(&FastPath::run, this); }
    
    // Call after all producers have finished. Returns once the queue is drained.
    void finish() {
        input_queue_.close();
        if (thread_.joinable()) thread_.join();
    }
    
    TSQueue<PacketBatch>& queue() { return input_queue_; }
    
    uint64_t processed() const { return processed_; }
    
    // Only valid after finish().
    const FlowStats& stats() const { return stats_; }

private:
    using FlowTable = std::unordered_map<FiveTuple, FlowEntry, FiveTupleHash>;
    
    int id_;
    const Rules* rules_;
    uint32_t idle_timeout_;
    TSQueue<PacketBatch>* output_queue_;
    TSQueue<PacketBatch> input_queue_{kQueueBatches};
    FlowTable flows_;
    PacketBatch out_;
    FlowStats stats_;
    uint32_t last_sweep_ = 0;
    
    std::thread thread_;
    std::atomic<uint64_t> processed_{0};
    
    // Flushes the pending output batch whenever input runs dry, so the writer
    // never waits on a packet that is sitting in a partly filled batch.
    void run() {
        for (;;) {
            auto batch = input_queue_.try_pop();
            if (!batch) {
                flushOutput();
                batch = input_queue_.pop();
                if (!batch) break;
            }
            for (Packet& pkt : *batch) process(pkt);
        }
        
        flushOutput();
        stats_.flows_at_end = flows_.size();
        for (auto it = flows_.begin(); it != flows_.end();) it = retire(it);
    }
    
    void process(Packet& pkt) {
        sweepIdle(pkt.ts_sec);
        if (pkt.tick) return;
        processed_++;
        
        // Keyed by canonical tuple: both directions share one entry,
        // so a block decision covers the whole flow.
        auto [it, inserted] = flows_.try_emplace(pkt.tuple.canonical());
        FlowEntry& flow = it->second;
        if (inserted) {
            flow.tuple = pkt.tuple;  // Direction of first packet seen
            stats_.flows_created++;
            stats_.peak_flows = std::max<uint64_t>(stats_.peak_flows, flows_.size());
        }
        flow.packets++;
        flow.bytes += pkt.data.size();
        flow.last_seen = pkt.ts_sec;
        
        if (pkt.tuple.protocol == 6 && (pkt.tcp_flags & TCPFlags::SYN) &&
            !(pkt.tcp_flags & TCPFlags::ACK) && !flow.client_isn_known) {
            flow.client_isn = pkt.tcp_seq;
            flow.client_isn_known = true;
        }
        if (!flow.classified) {
            classifyFlow(pkt, flow);
        }
        if (!flow.blocked) {
            flow.blocked = rules_->isBlocked(pkt.tuple, flow.app_type, flow.sni);
        }
        
        if (flow.blocked) {
            stats_.dropped++;
            pkt.dropped = true;
        } else {
            stats_.forwarded++;
        }
        
        const bool closed = trackTcpClose(pkt, flow);
        if (pkt.dropped) pkt.data = {};  // Writer only needs the id
        out_.push_back(std::move(pkt));
        if (out_.size() >= kBatch) flushOutput();
        
        if (closed) {
            stats_.flows_closed++;
            retire(it);
        }
    }
    
    void flushOutput() {
        if (out_.empty()) return;
        output_queue_->push(std::move(out_));
        out_ = {};
        out_.reserve(kBatch);
    }
    
    // True once the connection is fully closed (FIN both ways, or RST).
    static bool trackTcpClose(const Packet& pkt, FlowEntry& flow) {
        if (pkt.tuple.protocol != 6) return false;
        if (pkt.tcp_flags & TCPFlags::RST) return true;
        if (pkt.tcp_flags & TCPFlags::FIN) {
            (pkt.tuple == flow.tuple ? flow.fin_a : flow.fin_b) = true;
        }
        return flow.fin_a && flow.fin_b;
    }
    
    // Expire flows idle longer than the timeout. Uses capture time, so results
    // are the same regardless of processing speed. Runs at most once per
    // capture-second; each sweep is O(active flows).
    void sweepIdle(uint32_t now) {
        if (idle_timeout_ == 0 || now == last_sweep_) return;
        last_sweep_ = now;
        for (auto it = flows_.begin(); it != flows_.end();) {
            if (now - it->second.last_seen > idle_timeout_) {
                stats_.flows_timed_out++;
                it = retire(it);
            } else {
                ++it;
            }
        }
    }
    
    // Records final per-flow stats and removes the entry.
    FlowTable::iterator retire(FlowTable::iterator it) {
        const FlowEntry& flow = it->second;
        const auto app = static_cast<size_t>(flow.app_type);
        stats_.app_packets[app] += flow.packets;
        stats_.app_flows[app]++;
        if (!flow.sni.empty()) stats_.hosts.emplace(flow.sni, flow.app_type);
        return flows_.erase(it);
    }
    
    void classifyFlow(const Packet& pkt, FlowEntry& flow) {
        const uint8_t* payload = pkt.data.data() + pkt.payload_offset;
        
        if (pkt.tuple.dst_port == 443 && pkt.payload_length > 0 && pkt.tuple.protocol == 6) {
            if (classifyTls(pkt, payload, flow)) return;
        }
        
        if (pkt.tuple.dst_port == 80 && pkt.payload_length > 10) {
            if (auto host = HTTPHostExtractor::extract(payload, pkt.payload_length)) {
                setHost(flow, *host, AppType::HTTP);
                return;
            }
        }
        
        if (pkt.tuple.dst_port == 53 || pkt.tuple.src_port == 53) {
            flow.app_type = AppType::DNS;
            flow.classified = true;
            return;
        }
        
        // Port-based guess; stays unclassified so a later packet can refine it.
        if (pkt.tuple.dst_port == 443 || pkt.tuple.src_port == 443) {
            flow.app_type = AppType::HTTPS;
        } else if (pkt.tuple.dst_port == 80 || pkt.tuple.src_port == 80) {
            flow.app_type = AppType::HTTP;
        }
    }
    
    // Returns true once the flow is classified from its ClientHello.
    // A ClientHello larger than one segment is reassembled. The record starts
    // at the segment carrying its header; if a later piece arrives first, the
    // start is taken from the SYN (client ISN + 1).
    bool classifyTls(const Packet& pkt, const uint8_t* payload, FlowEntry& flow) {
        if (!flow.hello) {
            auto size = SNIExtractor::clientHelloRecordSize(payload, pkt.payload_length);
            if (size && *size <= pkt.payload_length) {
                auto sni = SNIExtractor::extract(payload, pkt.payload_length);
                if (!sni) return giveUp(flow);
                setHost(flow, *sni, AppType::HTTPS);
                return true;
            }
            if (size) {
                flow.hello = std::make_unique<StreamPrefix>(pkt.tcp_seq, *size);
                flow.hello_size_known = true;
            } else if (flow.client_isn_known && pkt.payload_length > 0 &&
                       (pkt.tcp_seq != flow.client_isn + 1 ||           // Later piece first
                        (pkt.payload_length < 6 && payload[0] == 0x16))) {  // Start too short to judge
                flow.hello = std::make_unique<StreamPrefix>(flow.client_isn + 1,
                                                            SNIExtractor::MAX_RECORD_SIZE);
                flow.hello_size_known = false;
            } else {
                return giveUp(flow);  // Not a ClientHello
            }
            stats_.hellos_split++;
        }
        
        auto status = flow.hello->add(pkt.tcp_seq, payload, pkt.payload_length);
        
        if (!flow.hello_size_known && status == StreamPrefix::Status::InProgress &&
            flow.hello->contiguous() >= 6) {
            const auto& buf = flow.hello->data();
            auto size = SNIExtractor::clientHelloRecordSize(buf.data(), flow.hello->contiguous());
            if (!size) return giveUp(flow);
            flow.hello_size_known = true;
            status = flow.hello->shrink(*size);
        }
        if (status == StreamPrefix::Status::InProgress) return false;
        if (status == StreamPrefix::Status::Failed) return giveUp(flow);
        
        const auto& rec = flow.hello->data();
        auto sni = SNIExtractor::extract(rec.data(), rec.size());
        if (!sni) return giveUp(flow);
        flow.hello.reset();
        stats_.hellos_reassembled++;
        setHost(flow, *sni, AppType::HTTPS);
        return true;
    }
    
    // Stops TLS inspection for this flow; it keeps its port-based label.
    bool giveUp(FlowEntry& flow) {
        if (flow.hello) stats_.hellos_failed++;
        flow.hello.reset();
        flow.classified = true;
        return false;
    }
    
    static void setHost(FlowEntry& flow, const std::string& host, AppType fallback) {
        flow.sni = normalizeHost(host);
        AppType app = sniToAppType(flow.sni);
        flow.app_type = (app == AppType::UNKNOWN) ? fallback : app;
        flow.classified = true;
    }
};

// =============================================================================
// Load Balancer (one per LB thread)
// =============================================================================
class LoadBalancer {
public:
    LoadBalancer(int id, std::vector<FastPath*> fps)
        : id_(id), fps_(std::move(fps)), num_fps_(fps_.size()), out_(num_fps_) {}
    
    void start() { thread_ = std::thread(&LoadBalancer::run, this); }
    
    // Call after the reader has finished. Returns once the queue is drained.
    void finish() {
        input_queue_.close();
        if (thread_.joinable()) thread_.join();
    }
    
    TSQueue<PacketBatch>& queue() { return input_queue_; }
    
    uint64_t dispatched() const { return dispatched_; }

private:
    int id_;
    std::vector<FastPath*> fps_;
    size_t num_fps_;
    TSQueue<PacketBatch> input_queue_{kQueueBatches};
    std::vector<PacketBatch> out_;  // Pending batch per FP
    
    std::thread thread_;
    std::atomic<uint64_t> dispatched_{0};
    
    void flush(size_t i) {
        if (out_[i].empty()) return;
        fps_[i]->queue().push(std::move(out_[i]));
        out_[i] = {};
        out_[i].reserve(kBatch);
    }
    
    void flushAll() {
        for (size_t i = 0; i < num_fps_; i++) flush(i);
    }
    
    // Same flush-when-idle rule as FastPath, so no packet waits in a partly
    // filled batch while this thread is blocked.
    void run() {
        for (;;) {
            auto batch = input_queue_.try_pop();
            if (!batch) {
                flushAll();
                batch = input_queue_.pop();
                if (!batch) break;
            }
            for (Packet& pkt : *batch) {
                if (pkt.tick) {
                    // Every FP must see the tick after all earlier packets.
                    for (size_t i = 0; i < num_fps_; i++) out_[i].push_back(pkt);
                    flushAll();
                    continue;
                }
                // Low bits already chose the LB; use high bits for the FP so the
                // two choices are independent.
                FiveTupleHash hasher;
                size_t fp_idx = (static_cast<uint64_t>(hasher(pkt.tuple)) >> 32) % num_fps_;
                out_[fp_idx].push_back(std::move(pkt));
                if (out_[fp_idx].size() >= kBatch) flush(fp_idx);
                dispatched_++;
            }
        }
        flushAll();
    }
};

} // namespace

void FlowStats::merge(const FlowStats& o) {
    forwarded += o.forwarded;
    dropped += o.dropped;
    flows_created += o.flows_created;
    flows_closed += o.flows_closed;
    flows_timed_out += o.flows_timed_out;
    flows_at_end += o.flows_at_end;
    peak_flows += o.peak_flows;  // Upper bound on the global peak
    hellos_split += o.hellos_split;
    hellos_reassembled += o.hellos_reassembled;
    hellos_failed += o.hellos_failed;
    for (size_t i = 0; i < app_packets.size(); i++) {
        app_packets[i] += o.app_packets[i];
        app_flows[i] += o.app_flows[i];
    }
    hosts.insert(o.hosts.begin(), o.hosts.end());
}

// =============================================================================
// DPI Engine
// =============================================================================
struct DPIEngine::Impl {
    Config cfg;
    Rules rules;
    ReaderStats reader_stats;
    FlowStats flow_stats;
    TSQueue<PacketBatch> output_queue{kQueueBatches};
    std::vector<std::unique_ptr<FastPath>> fps;
    std::vector<std::unique_ptr<LoadBalancer>> lbs;
    bool ran = false;
    double elapsed_sec = 0;
    
    bool process(const std::string& input_file, const std::string& output_file);
};

DPIEngine::DPIEngine(const Config& cfg) : impl_(std::make_unique<Impl>()) {
    impl_->cfg = cfg;
    impl_->rules.quiet = cfg.quiet;
    int total_fps = cfg.num_lbs * cfg.fps_per_lb;
    
    if (!cfg.quiet) {
        std::cout << "\n";
        std::cout << "╔══════════════════════════════════════════════════════════════╗\n";
        std::cout << "║              DPI ENGINE v2.0 (Multi-threaded)                 ║\n";
        std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
        std::cout << "║ Load Balancers: " << std::setw(2) << cfg.num_lbs 
                  << "    FPs per LB: " << std::setw(2) << cfg.fps_per_lb
                  << "    Total FPs: " << std::setw(2) << total_fps << "     ║\n";
        std::cout << "╚══════════════════════════════════════════════════════════════╝\n\n";
    }
    
    // Create FP threads
    for (int i = 0; i < total_fps; i++) {
        impl_->fps.push_back(std::make_unique<FastPath>(i, &impl_->rules, cfg.idle_timeout_sec, &impl_->output_queue));
    }
    
    // Create LB threads, each managing a subset of FPs
    for (int lb = 0; lb < cfg.num_lbs; lb++) {
        std::vector<FastPath*> lb_fps;
        int start = lb * cfg.fps_per_lb;
        for (int i = 0; i < cfg.fps_per_lb; i++) {
            lb_fps.push_back(impl_->fps[start + i].get());
        }
        impl_->lbs.push_back(std::make_unique<LoadBalancer>(lb, std::move(lb_fps)));
    }
}

DPIEngine::~DPIEngine() = default;

bool DPIEngine::blockIP(const std::string& ip) { return impl_->rules.blockIP(ip); }
bool DPIEngine::blockApp(const std::string& app) { return impl_->rules.blockApp(app); }
bool DPIEngine::blockDomain(const std::string& dom) { return impl_->rules.blockDomain(dom); }

bool DPIEngine::process(const std::string& input_file, const std::string& output_file) {
    if (impl_->ran) return false;
    impl_->ran = true;
    const auto t0 = std::chrono::steady_clock::now();
    const bool ok = impl_->process(input_file, output_file);
    impl_->elapsed_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    if (!ok) return false;
    if (!impl_->cfg.quiet) printReport();
    return true;
}

const ReaderStats& DPIEngine::readerStats() const { return impl_->reader_stats; }
const FlowStats& DPIEngine::flowStats() const { return impl_->flow_stats; }

std::vector<uint64_t> DPIEngine::lbDispatched() const {
    std::vector<uint64_t> v;
    for (const auto& lb : impl_->lbs) v.push_back(lb->dispatched());
    return v;
}

double DPIEngine::elapsedSeconds() const { return impl_->elapsed_sec; }

std::vector<uint64_t> DPIEngine::fpProcessed() const {
    std::vector<uint64_t> v;
    for (const auto& fp : impl_->fps) v.push_back(fp->processed());
    return v;
}

bool DPIEngine::Impl::process(const std::string& input_file, const std::string& output_file) {
    // Open input
    PcapReader reader;
    reader.setQuiet(cfg.quiet);
    if (!reader.open(input_file)) return false;
    
    // Open output
    std::ofstream output(output_file, std::ios::binary);
    if (!output.is_open()) {
        std::cerr << "Cannot open output file\n";
        return false;
    }
    
    // Write PCAP header
    const auto& hdr = reader.getGlobalHeader();
    output.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    
    // Start all threads
    for (auto& fp : fps) fp->start();
    for (auto& lb : lbs) lb->start();
    
    // Writer: FPs finish packets out of order, so buffer by id and emit
    // strictly in input order. Every id arrives (dropped ones included),
    // so the buffer never stalls. Its size is bounded by in-flight packets.
    std::thread output_thread([&]() {
        ReorderWindow window;
        auto emit = [&](const Packet& pkt) {
            if (pkt.dropped) return;
            PcapPacketHeader phdr;
            phdr.ts_sec = pkt.ts_sec;
            phdr.ts_usec = pkt.ts_usec;
            phdr.incl_len = static_cast<uint32_t>(pkt.data.size());
            phdr.orig_len = static_cast<uint32_t>(pkt.data.size());
            output.write(reinterpret_cast<const char*>(&phdr), sizeof(phdr));
            output.write(reinterpret_cast<const char*>(pkt.data.data()), pkt.data.size());
        };
        while (auto batch = output_queue.pop()) {
            for (Packet& pkt : *batch) window.insert(std::move(pkt));
            window.release(emit);
        }
        if (window.pending()) {
            std::cerr << "[Writer] " << window.pending() << " packets never released (missing id "
                      << window.nextId() << ")\n";
        }
    });
    
    // Read and dispatch packets
    if (!cfg.quiet) std::cout << "[Reader] Processing packets...\n";
    RawPacket raw;
    ParsedPacket parsed;
    uint32_t pkt_id = 0;
    uint32_t clock = 0;
    std::vector<PacketBatch> to_lb(lbs.size());
    auto flushLb = [&](size_t i) {
        if (to_lb[i].empty()) return;
        lbs[i]->queue().push(std::move(to_lb[i]));
        to_lb[i] = {};
        to_lb[i].reserve(kBatch);
    };
    
    while (reader.readNextPacket(raw)) {
        if (!PacketParser::parse(raw, parsed)) continue;
        if (!parsed.has_ip || (!parsed.has_tcp && !parsed.has_udp)) continue;
        
        // Create packet
        Packet pkt;
        pkt.id = pkt_id++;
        pkt.ts_sec = raw.header.ts_sec;
        pkt.ts_usec = raw.header.ts_usec;
        pkt.tcp_flags = parsed.tcp_flags;
        pkt.tcp_seq = parsed.seq_number;
        pkt.data = std::move(raw.data);
        
        pkt.tuple.src_ip = parsed.src_ip;
        pkt.tuple.dst_ip = parsed.dest_ip;
        pkt.tuple.src_port = parsed.src_port;
        pkt.tuple.dst_port = parsed.dest_port;
        pkt.tuple.protocol = parsed.protocol;
        pkt.payload_offset = parsed.payload_offset;
        pkt.payload_length = parsed.payload_length;
        
        // Update stats
        reader_stats.total_packets++;
        reader_stats.total_bytes += pkt.data.size();
        if (parsed.has_tcp) reader_stats.tcp_packets++;
        else if (parsed.has_udp) reader_stats.udp_packets++;
        
        // Broadcast capture time once per second so FPs with no traffic
        // still expire idle flows.
        if (pkt.ts_sec != clock) {
            clock = pkt.ts_sec;
            Packet tick;
            tick.tick = true;
            tick.ts_sec = clock;
            for (size_t i = 0; i < lbs.size(); i++) {
                to_lb[i].push_back(tick);
                flushLb(i);
            }
        }
        
        // Dispatch to LB (hash-based)
        FiveTupleHash hasher;
        size_t lb_idx = hasher(pkt.tuple) % lbs.size();
        to_lb[lb_idx].push_back(std::move(pkt));
        if (to_lb[lb_idx].size() >= kBatch) flushLb(lb_idx);
    }
    for (size_t i = 0; i < lbs.size(); i++) flushLb(i);
    
    if (!cfg.quiet) std::cout << "[Reader] Done reading " << pkt_id << " packets\n";
    reader.close();
    
    // Shut down in pipeline order. Each stage is closed only after every
    // producer feeding it has exited, so nothing is left in any queue.
    for (auto& lb : lbs) lb->finish();
    for (auto& fp : fps) fp->finish();
    output_queue.close();
    output_thread.join();
    
    for (const auto& fp : fps) flow_stats.merge(fp->stats());
    
    output.close();
    
    return true;
}

void DPIEngine::printReport() const {
    const FlowStats& fs = impl_->flow_stats;
    auto row = [](const char* label, uint64_t v) {
        std::cout << "║ " << std::left << std::setw(20) << label << std::right << std::setw(12) << v
                  << "                            ║\n";
    };
    const char* sep = "╠══════════════════════════════════════════════════════════════╣\n";
    
    std::cout << "\n╔══════════════════════════════════════════════════════════════╗\n";
    std::cout << "║                      PROCESSING REPORT                       ║\n";
    std::cout << sep;
    row("Total Packets:", impl_->reader_stats.total_packets);
    row("Total Bytes:", impl_->reader_stats.total_bytes);
    row("TCP Packets:", impl_->reader_stats.tcp_packets);
    row("UDP Packets:", impl_->reader_stats.udp_packets);
    std::cout << sep;
    row("Forwarded:", fs.forwarded);
    row("Dropped:", fs.dropped);
    std::cout << sep;
    row("Flows:", fs.flows_created);
    row("  Closed (FIN/RST):", fs.flows_closed);
    row("  Idle timeout:", fs.flows_timed_out);
    row("  Active at end:", fs.flows_at_end);
    row("Peak flows (sum/FP):", fs.peak_flows);
    row("Split ClientHellos:", fs.hellos_split);
    row("  Reassembled:", fs.hellos_reassembled);
    row("  Failed:", fs.hellos_failed);
    
    std::cout << sep;
    std::cout << "║ THREAD STATISTICS                                            ║\n";
    for (size_t i = 0; i < impl_->lbs.size(); i++) {
        std::string label = "  LB" + std::to_string(i) + " dispatched:";
        row(label.c_str(), impl_->lbs[i]->dispatched());
    }
    for (size_t i = 0; i < impl_->fps.size(); i++) {
        std::string label = "  FP" + std::to_string(i) + " processed:";
        row(label.c_str(), impl_->fps[i]->processed());
    }
    
    std::cout << sep;
    std::cout << "║                   APPLICATION BREAKDOWN                      ║\n";
    std::cout << "║ App               Flows  Packets      %                      ║\n";
    std::cout << sep;
    
    std::vector<size_t> apps;
    for (size_t i = 0; i < fs.app_flows.size(); i++) {
        if (fs.app_flows[i]) apps.push_back(i);
    }
    std::sort(apps.begin(), apps.end(), [&](size_t a, size_t b) {
        return fs.app_packets[a] != fs.app_packets[b] ? fs.app_packets[a] > fs.app_packets[b] : a < b;
    });
    
    const uint64_t total = impl_->reader_stats.total_packets;
    for (size_t i : apps) {
        double pct = total > 0 ? (100.0 * fs.app_packets[i] / total) : 0;
        std::string bar(static_cast<size_t>(pct / 5), '#');
        std::cout << "║ " << std::setw(15) << std::left << appTypeToString(static_cast<AppType>(i))
                  << std::setw(7) << std::right << fs.app_flows[i]
                  << std::setw(9) << fs.app_packets[i]
                  << " " << std::setw(5) << std::fixed << std::setprecision(1) << pct << "% "
                  << std::setw(21) << std::left << bar << "║\n";
    }
    std::cout << "╚══════════════════════════════════════════════════════════════╝\n";
    
    if (!fs.hosts.empty()) {
        std::map<std::string, AppType> sorted(fs.hosts.begin(), fs.hosts.end());
        std::cout << "\n[Detected Domains/SNIs]\n";
        for (const auto& [host, app] : sorted) {
            std::cout << "  - " << host << " -> " << appTypeToString(app) << "\n";
        }
    }
}

} // namespace DPI
