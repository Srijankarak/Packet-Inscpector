#include <gtest/gtest.h>

#include <cstdio>
#include <fstream>

#include "pcap_reader.h"
#include "test_util.h"

using namespace PacketAnalyzer;
using namespace testutil;

namespace {

uint32_t bswap32(uint32_t v) {
    return (v >> 24) | ((v >> 8) & 0xFF00) | ((v << 8) & 0xFF0000) | (v << 24);
}
uint16_t bswap16(uint16_t v) { return uint16_t((v >> 8) | (v << 8)); }

void writeRaw(const std::string& path, const Bytes& b) {
    std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(b.data()),
                                                static_cast<std::streamsize>(b.size()));
}

} // namespace

TEST(PcapReader, ReadsLittleEndianFile) {
    auto path = tempPath("le.pcap");
    writePcap(path, {{100, Bytes(60, 0xAA)}, {101, Bytes(70, 0xBB)}});
    PcapReader r;
    ASSERT_TRUE(r.open(path));
    EXPECT_FALSE(r.needsByteSwap());
    RawPacket p;
    ASSERT_TRUE(r.readNextPacket(p));
    EXPECT_EQ(p.header.ts_sec, 100u);
    EXPECT_EQ(p.data.size(), 60u);
    ASSERT_TRUE(r.readNextPacket(p));
    EXPECT_EQ(p.data, Bytes(70, 0xBB));
    EXPECT_FALSE(r.readNextPacket(p));
    std::remove(path.c_str());
}

TEST(PcapReader, ReadsBigEndianFile) {
    PcapGlobalHeader gh{bswap32(0xa1b2c3d4), bswap16(2), bswap16(4), 0, 0, bswap32(65535), bswap32(1)};
    PcapPacketHeader ph{bswap32(7), bswap32(8), bswap32(4), bswap32(4)};
    Bytes b(reinterpret_cast<uint8_t*>(&gh), reinterpret_cast<uint8_t*>(&gh) + sizeof(gh));
    b.insert(b.end(), reinterpret_cast<uint8_t*>(&ph), reinterpret_cast<uint8_t*>(&ph) + sizeof(ph));
    b.insert(b.end(), {1, 2, 3, 4});
    auto path = tempPath("be.pcap");
    writeRaw(path, b);

    PcapReader r;
    ASSERT_TRUE(r.open(path));
    EXPECT_TRUE(r.needsByteSwap());
    RawPacket p;
    ASSERT_TRUE(r.readNextPacket(p));
    EXPECT_EQ(p.header.ts_sec, 7u);
    EXPECT_EQ(p.header.incl_len, 4u);
    EXPECT_EQ(p.data, (Bytes{1, 2, 3, 4}));
    std::remove(path.c_str());
}

TEST(PcapReader, RejectsBadMagic) {
    auto path = tempPath("bad.pcap");
    writeRaw(path, Bytes(24, 0x00));
    PcapReader r;
    EXPECT_FALSE(r.open(path));
    std::remove(path.c_str());
}

TEST(PcapReader, RejectsMissingFile) {
    PcapReader r;
    EXPECT_FALSE(r.open(tempPath("does_not_exist.pcap")));
}

TEST(PcapReader, StopsOnTruncatedPacket) {
    auto path = tempPath("trunc.pcap");
    writePcap(path, {{1, Bytes(100, 1)}});
    // Cut the file in the middle of the packet data.
    std::ifstream in(path, std::ios::binary);
    Bytes all((std::istreambuf_iterator<char>(in)), {});
    in.close();
    all.resize(all.size() - 30);
    writeRaw(path, all);

    PcapReader r;
    ASSERT_TRUE(r.open(path));
    RawPacket p;
    EXPECT_FALSE(r.readNextPacket(p));
    std::remove(path.c_str());
}

TEST(PcapReader, RejectsLengthAboveSnaplen) {
    PcapGlobalHeader gh{0xa1b2c3d4, 2, 4, 0, 0, 100, 1};
    PcapPacketHeader ph{1, 0, 5000, 5000};
    Bytes b(reinterpret_cast<uint8_t*>(&gh), reinterpret_cast<uint8_t*>(&gh) + sizeof(gh));
    b.insert(b.end(), reinterpret_cast<uint8_t*>(&ph), reinterpret_cast<uint8_t*>(&ph) + sizeof(ph));
    b.resize(b.size() + 5000, 0);
    auto path = tempPath("snap.pcap");
    writeRaw(path, b);

    PcapReader r;
    ASSERT_TRUE(r.open(path));
    RawPacket p;
    EXPECT_FALSE(r.readNextPacket(p));
    std::remove(path.c_str());
}
