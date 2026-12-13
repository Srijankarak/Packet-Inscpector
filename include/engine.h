#ifndef DPI_ENGINE_H
#define DPI_ENGINE_H

#include <array>
#include <cstdint>
#include <iosfwd>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "types.h"

namespace DPI {

// Counters written only by the reader thread.
struct ReaderStats {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
};

// Per-thread statistics. Each FP owns one; merged after the FPs are joined.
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

    void merge(const FlowStats& o);
};

// Reader -> LB threads -> FP threads -> writer. One process() call per engine.
class DPIEngine {
public:
    struct Config {
        int num_lbs = 2;
        int fps_per_lb = 2;
        uint32_t idle_timeout_sec = 120;  // 0 disables idle expiry
        bool quiet = false;               // No banner, progress or report on stdout
    };

    explicit DPIEngine(const Config& cfg);
    ~DPIEngine();
    DPIEngine(const DPIEngine&) = delete;
    DPIEngine& operator=(const DPIEngine&) = delete;

    // Rules must be added before process(). Return false on invalid input.
    bool blockIP(const std::string& ip);
    bool blockApp(const std::string& app);
    bool blockDomain(const std::string& domain);

    // Returns false if a file cannot be opened or process() already ran.
    bool process(const std::string& input_file, const std::string& output_file);

    // Valid after process().
    const ReaderStats& readerStats() const;
    const FlowStats& flowStats() const;
    std::vector<uint64_t> lbDispatched() const;
    std::vector<uint64_t> fpProcessed() const;
    double elapsedSeconds() const;  // Wall time of process(), file open to last write

    void printReport() const;
    void printJson(std::ostream& os) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace DPI

#endif // DPI_ENGINE_H
