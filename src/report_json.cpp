// Machine-readable report, for benchmark scripts and CI.

#include <cstdio>
#include <iomanip>
#include <map>
#include <ostream>

#include "engine.h"

namespace DPI {

namespace {

std::string escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (static_cast<unsigned char>(c) < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
            out += buf;
        } else {
            out += c;
        }
    }
    return out;
}

void array(std::ostream& os, const std::vector<uint64_t>& v) {
    os << '[';
    for (size_t i = 0; i < v.size(); i++) os << (i ? ", " : "") << v[i];
    os << ']';
}

} // namespace

void DPIEngine::printJson(std::ostream& os) const {
    const ReaderStats& r = readerStats();
    const FlowStats& f = flowStats();
    const auto lbs = lbDispatched();
    const auto fps = fpProcessed();
    const double secs = elapsedSeconds();

    os << "{\n";
    os << "  \"config\": {\"lbs\": " << lbs.size() << ", \"fps_total\": " << fps.size() << "},\n";
    os << "  \"elapsed_sec\": " << std::fixed << std::setprecision(6) << secs << ",\n";
    os << "  \"packets_per_sec\": " << std::setprecision(0)
       << (secs > 0 ? static_cast<double>(r.total_packets) / secs : 0.0) << ",\n";
    os << "  \"gbps\": " << std::setprecision(4)
       << (secs > 0 ? static_cast<double>(r.total_bytes) * 8 / secs / 1e9 : 0.0) << ",\n";
    os.unsetf(std::ios::floatfield);
    os << "  \"packets\": {\"total\": " << r.total_packets << ", \"bytes\": " << r.total_bytes
       << ", \"tcp\": " << r.tcp_packets << ", \"udp\": " << r.udp_packets
       << ", \"forwarded\": " << f.forwarded << ", \"dropped\": " << f.dropped << "},\n";
    os << "  \"flows\": {\"created\": " << f.flows_created << ", \"closed\": " << f.flows_closed
       << ", \"timed_out\": " << f.flows_timed_out << ", \"active_at_end\": " << f.flows_at_end
       << ", \"peak_sum_per_fp\": " << f.peak_flows << "},\n";
    os << "  \"client_hello\": {\"split\": " << f.hellos_split
       << ", \"reassembled\": " << f.hellos_reassembled << ", \"failed\": " << f.hellos_failed << "},\n";
    os << "  \"threads\": {\"lb_dispatched\": ";
    array(os, lbs);
    os << ", \"fp_processed\": ";
    array(os, fps);
    os << "},\n";

    os << "  \"apps\": {";
    bool first = true;
    for (size_t i = 0; i < f.app_flows.size(); i++) {
        if (!f.app_flows[i]) continue;
        os << (first ? "" : ", ") << '"' << appTypeToString(static_cast<AppType>(i))
           << "\": {\"flows\": " << f.app_flows[i] << ", \"packets\": " << f.app_packets[i] << '}';
        first = false;
    }
    os << "},\n";

    const std::map<std::string, AppType> hosts(f.hosts.begin(), f.hosts.end());
    os << "  \"hosts\": {";
    first = true;
    for (const auto& [host, app] : hosts) {
        os << (first ? "" : ", ") << '"' << escape(host) << "\": \"" << appTypeToString(app) << '"';
        first = false;
    }
    os << "}\n}\n";
}

} // namespace DPI
