// Multi-threaded DPI Engine - Fixed Version
// Architecture: Reader -> LB threads -> FP threads -> Output

#include <array>
#include <cctype>
#include <iostream>
#include <fstream>
#include <thread>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <vector>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <chrono>
#include <iomanip>
#include <algorithm>
#include <optional>

#include "pcap_reader.h"
#include "packet_parser.h"
#include "sni_extractor.h"
#include "tcp_reassembly.h"
#include "types.h"

using namespace PacketAnalyzer;
using namespace DPI;

// =============================================================================
// Thread-Safe Queue
// =============================================================================
// Bounded MPMC queue. close() signals end of input: consumers drain the
// remaining items, then pop() returns nullopt.
template<typename T>
class TSQueue {
public:
    explicit TSQueue(size_t max_size = 10000) : max_size_(max_size) {}
    
    // Blocks while full. Returns false if the queue is closed.
    bool push(T item) {
        std::unique_lock<std::mutex> lock(mutex_);
        not_full_.wait(lock, [this] { return queue_.size() < max_size_ || closed_; });
        if (closed_) return false;
        queue_.push(std::move(item));
        not_empty_.notify_one();
        return true;
    }
    
    // Blocks until an item is available. nullopt only when closed and empty.
    std::optional<T> pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [this] { return !queue_.empty() || closed_; });
        if (queue_.empty()) return std::nullopt;
        T item = std::move(queue_.front());
        queue_.pop();
        not_full_.notify_one();
        return item;
    }
    
    void close() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        not_empty_.notify_all();
        not_full_.notify_all();
    }

private:
    std::queue<T> queue_;
    std::mutex mutex_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    size_t max_size_;
    bool closed_ = false;
};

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
    bool blockIP(const std::string& ip) {
        auto addr = parseIP(ip);
        if (!addr) {
            std::cerr << "[Rules] Invalid IP: " << ip << "\n";
            return false;
        }
        blocked_ips_.insert(*addr);
        std::cout << "[Rules] Blocked IP: " << ip << "\n";
        return true;
    }
    
    bool blockApp(const std::string& app) {
        for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
            if (appTypeToString(static_cast<AppType>(i)) == app) {
                blocked_apps_.insert(static_cast<AppType>(i));
                std::cout << "[Rules] Blocked app: " << app << "\n";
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
        std::cout << "[Rules] Blocked domain: " << d << "\n";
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

// Counters written only by the reader thread.
struct ReaderStats {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
};

// =============================================================================
// Per-thread statistics. Each FP owns one; merged after the FPs are joined.
// =============================================================================
struct FlowStats {
    uint64_t forwarded = 0;
    uint64_t dropped = 0;
    uint64_t flows_created = 0;
    uint64_t flows_closed = 0;    // FIN from both sides, or RST
    uint64_t flows_timed_out = 0;
    uint64_t flows_at_end = 0;    // Still active when input ended
    uint64_t peak_flows = 0;
    uint64_t hellos_split = 0;        // ClientHello spanned several segments
    uint64_t hellos_reassembled = 0;
    uint64_t hellos_failed = 0;       // Gave up (gap, too many segments, bad record)
    std::array<uint64_t, static_cast<size_t>(AppType::APP_COUNT)> app_packets{};
    std::array<uint64_t, static_cast<size_t>(AppType::APP_COUNT)> app_flows{};
    std::unordered_map<std::string, AppType> hosts;
    
    void merge(const FlowStats& o) {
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
};

// =============================================================================
// Fast Path Processor (one per FP thread)
// =============================================================================
class FastPath {
public:
    FastPath(int id, const Rules* rules, uint32_t idle_timeout_sec, TSQueue<Packet>* output_queue)
        : id_(id), rules_(rules), idle_timeout_(idle_timeout_sec), output_queue_(output_queue) {}
    
    void start() { thread_ = std::thread(&FastPath::run, this); }
    
    // Call after all producers have finished. Returns once the queue is drained.
    void finish() {
        input_queue_.close();
        if (thread_.joinable()) thread_.join();
    }
    
    TSQueue<Packet>& queue() { return input_queue_; }
    
    uint64_t processed() const { return processed_; }
    
    // Only valid after finish().
    const FlowStats& stats() const { return stats_; }

private:
    using FlowTable = std::unordered_map<FiveTuple, FlowEntry, FiveTupleHash>;
    
    int id_;
    const Rules* rules_;
    uint32_t idle_timeout_;
    TSQueue<Packet>* output_queue_;
    TSQueue<Packet> input_queue_;
    FlowTable flows_;
    FlowStats stats_;
    uint32_t last_sweep_ = 0;
    
    std::thread thread_;
    std::atomic<uint64_t> processed_{0};
    
    void run() {
        while (auto pkt_opt = input_queue_.pop()) {
            Packet& pkt = *pkt_opt;
            sweepIdle(pkt.ts_sec);
            if (pkt.tick) continue;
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
            output_queue_->push(std::move(pkt));
            
            if (closed) {
                stats_.flows_closed++;
                retire(it);
            }
        }
        
        stats_.flows_at_end = flows_.size();
        for (auto it = flows_.begin(); it != flows_.end();) it = retire(it);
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
            } else if (flow.client_isn_known && pkt.tcp_seq != flow.client_isn + 1 &&
                       pkt.payload_length > 0) {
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
        : id_(id), fps_(std::move(fps)), num_fps_(fps_.size()) {}
    
    void start() { thread_ = std::thread(&LoadBalancer::run, this); }
    
    // Call after the reader has finished. Returns once the queue is drained.
    void finish() {
        input_queue_.close();
        if (thread_.joinable()) thread_.join();
    }
    
    TSQueue<Packet>& queue() { return input_queue_; }
    
    uint64_t dispatched() const { return dispatched_; }

private:
    int id_;
    std::vector<FastPath*> fps_;
    size_t num_fps_;
    TSQueue<Packet> input_queue_;
    
    std::thread thread_;
    std::atomic<uint64_t> dispatched_{0};
    
    void run() {
        while (auto pkt_opt = input_queue_.pop()) {
            if (pkt_opt->tick) {
                for (auto* fp : fps_) fp->queue().push(*pkt_opt);
                continue;
            }
            // Low bits already chose the LB; use high bits for the FP so the
            // two choices are independent.
            FiveTupleHash hasher;
            size_t fp_idx = (static_cast<uint64_t>(hasher(pkt_opt->tuple)) >> 32) % num_fps_;
            
            fps_[fp_idx]->queue().push(std::move(*pkt_opt));
            dispatched_++;
        }
    }
};

// =============================================================================
// DPI Engine
// =============================================================================
class DPIEngine {
public:
    struct Config {
        int num_lbs = 2;
        int fps_per_lb = 2;
        uint32_t idle_timeout_sec = 120;  // 0 disables idle expiry
    };
    
    DPIEngine(const Config& cfg) : config_(cfg) {
        int total_fps = cfg.num_lbs * cfg.fps_per_lb;
        
        std::cout << "\n";
        std::cout << "╔══════════════════════════════════════════════════════════════╗\n";
        std::cout << "║              DPI ENGINE v2.0 (Multi-threaded)                 ║\n";
        std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
        std::cout << "║ Load Balancers: " << std::setw(2) << cfg.num_lbs 
                  << "    FPs per LB: " << std::setw(2) << cfg.fps_per_lb
                  << "    Total FPs: " << std::setw(2) << total_fps << "     ║\n";
        std::cout << "╚══════════════════════════════════════════════════════════════╝\n\n";
        
        // Create FP threads
        for (int i = 0; i < total_fps; i++) {
            fps_.push_back(std::make_unique<FastPath>(i, &rules_, cfg.idle_timeout_sec, &output_queue_));
        }
        
        // Create LB threads, each managing a subset of FPs
        for (int lb = 0; lb < cfg.num_lbs; lb++) {
            std::vector<FastPath*> lb_fps;
            int start = lb * cfg.fps_per_lb;
            for (int i = 0; i < cfg.fps_per_lb; i++) {
                lb_fps.push_back(fps_[start + i].get());
            }
            lbs_.push_back(std::make_unique<LoadBalancer>(lb, std::move(lb_fps)));
        }
    }
    
    // Rules must be added before process() starts the worker threads.
    bool blockIP(const std::string& ip) { return rules_.blockIP(ip); }
    bool blockApp(const std::string& app) { return rules_.blockApp(app); }
    bool blockDomain(const std::string& dom) { return rules_.blockDomain(dom); }
    
    bool process(const std::string& input_file, const std::string& output_file) {
        // Open input
        PcapReader reader;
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
        for (auto& fp : fps_) fp->start();
        for (auto& lb : lbs_) lb->start();
        
        // Writer: FPs finish packets out of order, so buffer by id and emit
        // strictly in input order. Every id arrives (dropped ones included),
        // so the buffer never stalls. Its size is bounded by in-flight packets.
        std::thread output_thread([&]() {
            std::map<uint32_t, Packet> pending;
            uint32_t next_id = 0;
            while (auto pkt_opt = output_queue_.pop()) {
                pending.emplace(pkt_opt->id, std::move(*pkt_opt));
                for (auto it = pending.begin();
                     it != pending.end() && it->first == next_id;
                     it = pending.erase(it), ++next_id) {
                    const Packet& pkt = it->second;
                    if (pkt.dropped) continue;
                    
                    PcapPacketHeader phdr;
                    phdr.ts_sec = pkt.ts_sec;
                    phdr.ts_usec = pkt.ts_usec;
                    phdr.incl_len = static_cast<uint32_t>(pkt.data.size());
                    phdr.orig_len = static_cast<uint32_t>(pkt.data.size());
                    output.write(reinterpret_cast<const char*>(&phdr), sizeof(phdr));
                    output.write(reinterpret_cast<const char*>(pkt.data.data()), pkt.data.size());
                }
            }
            if (!pending.empty()) {
                std::cerr << "[Writer] " << pending.size() << " packets never released (missing id "
                          << next_id << ")\n";
            }
        });
        
        // Read and dispatch packets
        std::cout << "[Reader] Processing packets...\n";
        RawPacket raw;
        ParsedPacket parsed;
        uint32_t pkt_id = 0;
        uint32_t clock = 0;
        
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
            stats_.total_packets++;
            stats_.total_bytes += pkt.data.size();
            if (parsed.has_tcp) stats_.tcp_packets++;
            else if (parsed.has_udp) stats_.udp_packets++;
            
            // Broadcast capture time once per second so FPs with no traffic
            // still expire idle flows.
            if (pkt.ts_sec != clock) {
                clock = pkt.ts_sec;
                Packet tick;
                tick.tick = true;
                tick.ts_sec = clock;
                for (auto& lb : lbs_) lb->queue().push(tick);
            }
            
            // Dispatch to LB (hash-based)
            FiveTupleHash hasher;
            size_t lb_idx = hasher(pkt.tuple) % lbs_.size();
            lbs_[lb_idx]->queue().push(std::move(pkt));
        }
        
        std::cout << "[Reader] Done reading " << pkt_id << " packets\n";
        reader.close();
        
        // Shut down in pipeline order. Each stage is closed only after every
        // producer feeding it has exited, so nothing is left in any queue.
        for (auto& lb : lbs_) lb->finish();
        for (auto& fp : fps_) fp->finish();
        output_queue_.close();
        output_thread.join();
        
        for (const auto& fp : fps_) flow_stats_.merge(fp->stats());
        
        output.close();
        
        // Print report
        printReport();
        
        return true;
    }

private:
    Config config_;
    Rules rules_;
    ReaderStats stats_;
    FlowStats flow_stats_;
    TSQueue<Packet> output_queue_;
    std::vector<std::unique_ptr<FastPath>> fps_;
    std::vector<std::unique_ptr<LoadBalancer>> lbs_;
    
    void printReport() {
        const FlowStats& fs = flow_stats_;
        auto row = [](const char* label, uint64_t v) {
            std::cout << "║ " << std::left << std::setw(20) << label << std::right << std::setw(12) << v
                      << "                            ║\n";
        };
        const char* sep = "╠══════════════════════════════════════════════════════════════╣\n";
        
        std::cout << "\n╔══════════════════════════════════════════════════════════════╗\n";
        std::cout << "║                      PROCESSING REPORT                       ║\n";
        std::cout << sep;
        row("Total Packets:", stats_.total_packets);
        row("Total Bytes:", stats_.total_bytes);
        row("TCP Packets:", stats_.tcp_packets);
        row("UDP Packets:", stats_.udp_packets);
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
        for (size_t i = 0; i < lbs_.size(); i++) {
            std::string label = "  LB" + std::to_string(i) + " dispatched:";
            row(label.c_str(), lbs_[i]->dispatched());
        }
        for (size_t i = 0; i < fps_.size(); i++) {
            std::string label = "  FP" + std::to_string(i) + " processed:";
            row(label.c_str(), fps_[i]->processed());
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
        
        const uint64_t total = stats_.total_packets;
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
};

// =============================================================================
// Main
// =============================================================================
void printUsage(const char* prog) {
    std::cout << R"(
DPI Engine v2.0 - Multi-threaded Deep Packet Inspection
========================================================

Usage: )" << prog << R"( <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block all flows to or from this IP
  --block-app <app>      Block application (Facebook, TikTok, etc.)
  --block-domain <dom>   Block domain and its subdomains
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)
  --idle-timeout <sec>   Expire flows idle this long, in capture time (default: 120, 0 = off)

Example:
  )" << prog << R"( capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
)";
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printUsage(argv[0]);
        return 1;
    }
    
    std::string input = argv[1];
    std::string output = argv[2];
    
    DPIEngine::Config cfg;
    std::vector<std::string> block_ips, block_apps, block_domains;
    
    for (int i = 3; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--block-ip" && i + 1 < argc) block_ips.push_back(argv[++i]);
        else if (arg == "--block-app" && i + 1 < argc) block_apps.push_back(argv[++i]);
        else if (arg == "--block-domain" && i + 1 < argc) block_domains.push_back(argv[++i]);
        else if (arg == "--lbs" && i + 1 < argc) cfg.num_lbs = std::stoi(argv[++i]);
        else if (arg == "--fps" && i + 1 < argc) cfg.fps_per_lb = std::stoi(argv[++i]);
        else if (arg == "--idle-timeout" && i + 1 < argc) cfg.idle_timeout_sec = std::stoul(argv[++i]);
        else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            return 1;
        }
    }
    if (cfg.num_lbs < 1 || cfg.fps_per_lb < 1) {
        std::cerr << "--lbs and --fps must be at least 1\n";
        return 1;
    }
    
    DPIEngine engine(cfg);
    
    bool rules_ok = true;
    for (const auto& ip : block_ips) rules_ok &= engine.blockIP(ip);
    for (const auto& app : block_apps) rules_ok &= engine.blockApp(app);
    for (const auto& dom : block_domains) rules_ok &= engine.blockDomain(dom);
    if (!rules_ok) return 1;
    
    if (!engine.process(input, output)) {
        return 1;
    }
    
    std::cout << "\nOutput written to: " << output << "\n";
    return 0;
}
