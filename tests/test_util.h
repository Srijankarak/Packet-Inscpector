// Builders for hand-crafted packets and TLS records used across tests.
#ifndef DPI_TEST_UTIL_H
#define DPI_TEST_UTIL_H

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "pcap_reader.h"

namespace testutil {

using Bytes = std::vector<uint8_t>;

inline void put16(Bytes& b, uint16_t v) { b.push_back(uint8_t(v >> 8)); b.push_back(uint8_t(v)); }
inline void put24(Bytes& b, uint32_t v) { b.push_back(uint8_t(v >> 16)); put16(b, uint16_t(v)); }
inline void put32(Bytes& b, uint32_t v) { put16(b, uint16_t(v >> 16)); put16(b, uint16_t(v)); }
inline void append(Bytes& b, const Bytes& x) { b.insert(b.end(), x.begin(), x.end()); }

// Temp file path unique to the running test, so tests can run in parallel
// processes (ctest -j) without overwriting each other's files.
inline std::string tempPath(const std::string& suffix) {
    const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
    std::string name = std::string(info->test_suite_name()) + "." + info->name();
    for (char& c : name) {
        if (c == '/' || c == '\\' || c == ':') c = '_';
    }
    return std::string(::testing::TempDir()) + name + "." + suffix;
}

// Wire-order IPv4 address, as stored in FiveTuple.
inline uint32_t ip(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return uint32_t(a) | uint32_t(b) << 8 | uint32_t(c) << 16 | uint32_t(d) << 24;
}

// TLS ClientHello record. extra_ext_len adds an opaque extension before SNI.
inline Bytes clientHello(const std::string& sni, size_t extra_ext_len = 0) {
    Bytes ext;
    if (extra_ext_len) {
        put16(ext, 0x0015);  // padding
        put16(ext, uint16_t(extra_ext_len));
        ext.insert(ext.end(), extra_ext_len, 0);
    }
    if (!sni.empty()) {
        put16(ext, 0x0000);
        put16(ext, uint16_t(sni.size() + 5));
        put16(ext, uint16_t(sni.size() + 3));
        ext.push_back(0x00);
        put16(ext, uint16_t(sni.size()));
        ext.insert(ext.end(), sni.begin(), sni.end());
    }
    Bytes body;
    put16(body, 0x0303);
    body.insert(body.end(), 32, 0xAB);  // random
    body.push_back(0);                  // session id
    put16(body, 2); put16(body, 0x1301);
    body.push_back(1); body.push_back(0);
    put16(body, uint16_t(ext.size()));
    append(body, ext);

    Bytes hs;
    hs.push_back(0x01);
    put24(hs, uint32_t(body.size()));
    append(hs, body);

    Bytes rec;
    rec.push_back(0x16);
    put16(rec, 0x0301);
    put16(rec, uint16_t(hs.size()));
    append(rec, hs);
    return rec;
}

struct TcpSpec {
    uint32_t src_ip = 0, dst_ip = 0;
    uint16_t src_port = 0, dst_port = 0;
    uint32_t seq = 0;
    uint8_t flags = 0x18;
    Bytes payload = {};
};

// Ethernet + IPv4 + TCP frame.
inline Bytes tcpFrame(const TcpSpec& t) {
    Bytes f(12, 0);
    put16(f, 0x0800);
    // IPv4
    f.push_back(0x45); f.push_back(0);
    put16(f, uint16_t(20 + 20 + t.payload.size()));
    put32(f, 0); f.push_back(64); f.push_back(6); put16(f, 0);
    for (int i = 0; i < 4; i++) f.push_back(uint8_t(t.src_ip >> (8 * i)));
    for (int i = 0; i < 4; i++) f.push_back(uint8_t(t.dst_ip >> (8 * i)));
    // TCP
    put16(f, t.src_port); put16(f, t.dst_port);
    put32(f, t.seq); put32(f, 0);
    f.push_back(0x50); f.push_back(t.flags);
    put16(f, 65535); put16(f, 0); put16(f, 0);
    append(f, t.payload);
    return f;
}

// Ethernet + IPv4 + UDP frame.
inline Bytes udpFrame(uint32_t src_ip, uint32_t dst_ip, uint16_t sp, uint16_t dp, const Bytes& payload) {
    Bytes f(12, 0);
    put16(f, 0x0800);
    f.push_back(0x45); f.push_back(0);
    put16(f, uint16_t(20 + 8 + payload.size()));
    put32(f, 0); f.push_back(64); f.push_back(17); put16(f, 0);
    for (int i = 0; i < 4; i++) f.push_back(uint8_t(src_ip >> (8 * i)));
    for (int i = 0; i < 4; i++) f.push_back(uint8_t(dst_ip >> (8 * i)));
    put16(f, sp); put16(f, dp); put16(f, uint16_t(8 + payload.size())); put16(f, 0);
    append(f, payload);
    return f;
}

inline PacketAnalyzer::RawPacket raw(const Bytes& frame, uint32_t ts = 1700000000) {
    PacketAnalyzer::RawPacket r{};
    r.header.ts_sec = ts;
    r.header.ts_usec = 0;
    r.header.incl_len = uint32_t(frame.size());
    r.header.orig_len = uint32_t(frame.size());
    r.data = frame;
    return r;
}

// Writes a little-endian pcap file.
inline void writePcap(const std::string& path, const std::vector<std::pair<uint32_t, Bytes>>& pkts) {
    FILE* f = std::fopen(path.c_str(), "wb");
    PacketAnalyzer::PcapGlobalHeader gh{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
    std::fwrite(&gh, sizeof(gh), 1, f);
    for (const auto& [ts, data] : pkts) {
        PacketAnalyzer::PcapPacketHeader ph{ts, 0, uint32_t(data.size()), uint32_t(data.size())};
        std::fwrite(&ph, sizeof(ph), 1, f);
        std::fwrite(data.data(), 1, data.size(), f);
    }
    std::fclose(f);
}

// Reads back the frames of a pcap file (little-endian only).
inline std::vector<Bytes> readPcap(const std::string& path) {
    std::vector<Bytes> out;
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return out;
    PacketAnalyzer::PcapGlobalHeader gh;
    if (std::fread(&gh, sizeof(gh), 1, f) != 1) { std::fclose(f); return out; }
    PacketAnalyzer::PcapPacketHeader ph;
    while (std::fread(&ph, sizeof(ph), 1, f) == 1) {
        Bytes b(ph.incl_len);
        if (std::fread(b.data(), 1, b.size(), f) != b.size()) break;
        out.push_back(std::move(b));
    }
    std::fclose(f);
    return out;
}

} // namespace testutil

#endif // DPI_TEST_UTIL_H
