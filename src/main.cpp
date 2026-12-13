// Command-line front end for the DPI engine.

#include <iostream>
#include <string>
#include <vector>

#include "engine.h"

using DPI::DPIEngine;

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
  --json                 Print the report as JSON instead of text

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
    bool json = false;
    
    for (int i = 3; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--block-ip" && i + 1 < argc) block_ips.push_back(argv[++i]);
        else if (arg == "--block-app" && i + 1 < argc) block_apps.push_back(argv[++i]);
        else if (arg == "--block-domain" && i + 1 < argc) block_domains.push_back(argv[++i]);
        else if (arg == "--lbs" && i + 1 < argc) cfg.num_lbs = std::stoi(argv[++i]);
        else if (arg == "--fps" && i + 1 < argc) cfg.fps_per_lb = std::stoi(argv[++i]);
        else if (arg == "--idle-timeout" && i + 1 < argc) cfg.idle_timeout_sec = std::stoul(argv[++i]);
        else if (arg == "--json") json = true;
        else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            return 1;
        }
    }
    if (cfg.num_lbs < 1 || cfg.fps_per_lb < 1) {
        std::cerr << "--lbs and --fps must be at least 1\n";
        return 1;
    }
    
    cfg.quiet = json;
    DPIEngine engine(cfg);
    
    bool rules_ok = true;
    for (const auto& ip : block_ips) rules_ok &= engine.blockIP(ip);
    for (const auto& app : block_apps) rules_ok &= engine.blockApp(app);
    for (const auto& dom : block_domains) rules_ok &= engine.blockDomain(dom);
    if (!rules_ok) return 1;
    
    if (!engine.process(input, output)) {
        return 1;
    }
    
    if (json) {
        engine.printJson(std::cout);
    } else {
        std::cout << "\nOutput written to: " << output << "\n";
    }
    return 0;
}
