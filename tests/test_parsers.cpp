#include <gtest/gtest.h>

#include <random>

#include "packet_parser.h"
#include "sni_extractor.h"
#include "test_util.h"

using namespace DPI;
using namespace PacketAnalyzer;
using namespace testutil;

namespace {

Bytes str(const std::string& s) { return Bytes(s.begin(), s.end()); }

Bytes dnsQuery(const std::string& name) {
    Bytes q;
    put16(q, 0x1234); put16(q, 0x0100); put16(q, 1); put16(q, 0); put16(q, 0); put16(q, 0);
    size_t start = 0;
    while (start <= name.size()) {
        size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        q.push_back(uint8_t(dot - start));
        q.insert(q.end(), name.begin() + static_cast<std::ptrdiff_t>(start),
                 name.begin() + static_cast<std::ptrdiff_t>(dot));
        start = dot + 1;
    }
    q.push_back(0);
    put16(q, 1); put16(q, 1);
    return q;
}

} // namespace

// --- PacketParser -------------------------------------------------------------

TEST(PacketParser, ParsesTcpFrame) {
    Bytes payload = str("hello");
    auto frame = tcpFrame({ip(10, 0, 0, 1), ip(10, 0, 0, 2), 1234, 443, 0xDEADBEEF, 0x18, payload});
    ParsedPacket p;
    ASSERT_TRUE(PacketParser::parse(raw(frame), p));
    EXPECT_TRUE(p.has_ip);
    EXPECT_TRUE(p.has_tcp);
    EXPECT_EQ(p.src_ip, ip(10, 0, 0, 1));
    EXPECT_EQ(p.dest_ip, ip(10, 0, 0, 2));
    EXPECT_EQ(p.src_port, 1234);
    EXPECT_EQ(p.dest_port, 443);
    EXPECT_EQ(p.seq_number, 0xDEADBEEFu);
    EXPECT_EQ(p.tcp_flags, 0x18);
    EXPECT_EQ(p.payload_offset, 54u);
    EXPECT_EQ(p.payload_length, 5u);
}

TEST(PacketParser, ParsesUdpFrame) {
    auto frame = udpFrame(ip(192, 168, 1, 1), ip(8, 8, 8, 8), 5353, 53, str("abc"));
    ParsedPacket p;
    ASSERT_TRUE(PacketParser::parse(raw(frame), p));
    EXPECT_TRUE(p.has_udp);
    EXPECT_FALSE(p.has_tcp);
    EXPECT_EQ(p.dest_port, 53);
    EXPECT_EQ(p.payload_offset, 42u);
    EXPECT_EQ(p.payload_length, 3u);
}

TEST(PacketParser, IgnoresNonIpv4EtherType) {
    auto frame = tcpFrame({ip(1, 1, 1, 1), ip(2, 2, 2, 2), 1, 2});
    frame[12] = 0x86; frame[13] = 0xDD;  // IPv6
    ParsedPacket p;
    ASSERT_TRUE(PacketParser::parse(raw(frame), p));
    EXPECT_FALSE(p.has_ip);
}

TEST(PacketParser, RejectsBadIhl) {
    auto frame = tcpFrame({ip(1, 1, 1, 1), ip(2, 2, 2, 2), 1, 2});
    frame[14] = 0x44;  // IHL = 4 words = 16 bytes, below the minimum
    ParsedPacket p;
    EXPECT_FALSE(PacketParser::parse(raw(frame), p));
}

TEST(PacketParser, RejectsIhlPastEnd) {
    auto frame = tcpFrame({ip(1, 1, 1, 1), ip(2, 2, 2, 2), 1, 2});
    frame[14] = 0x4F;  // 60-byte header in a frame that has 40 bytes of IP+TCP
    frame.resize(14 + 40);
    ParsedPacket p;
    EXPECT_FALSE(PacketParser::parse(raw(frame), p));
}

TEST(PacketParser, RejectsTcpDataOffsetPastEnd) {
    auto frame = tcpFrame({ip(1, 1, 1, 1), ip(2, 2, 2, 2), 1, 2});
    frame[14 + 20 + 12] = 0xF0;  // 60-byte TCP header, only 20 present
    ParsedPacket p;
    EXPECT_FALSE(PacketParser::parse(raw(frame), p));
}

TEST(PacketParser, RejectsIpVersion6InIpv4Frame) {
    auto frame = tcpFrame({ip(1, 1, 1, 1), ip(2, 2, 2, 2), 1, 2});
    frame[14] = 0x65;
    ParsedPacket p;
    EXPECT_FALSE(PacketParser::parse(raw(frame), p));
}

// Every prefix of a valid frame must be handled without reading past the end.
// Run under the sanitizer build, an out-of-bounds read aborts the test.
TEST(PacketParser, EveryTruncationIsSafe) {
    std::vector<Bytes> frames = {
        tcpFrame({ip(10, 0, 0, 1), ip(10, 0, 0, 2), 1234, 443, 1, 0x18, clientHello("example.com")}),
        udpFrame(ip(10, 0, 0, 1), ip(8, 8, 8, 8), 5000, 53, dnsQuery("example.com")),
    };
    for (const auto& full : frames) {
        for (size_t n = 0; n <= full.size(); n++) {
            Bytes cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
            ParsedPacket p;
            bool ok = PacketParser::parse(raw(cut), p);
            if (ok && p.payload_data) {
                EXPECT_LE(p.payload_offset + p.payload_length, n);
            }
        }
    }
}

// --- SNIExtractor -------------------------------------------------------------

TEST(SNIExtractor, ExtractsHostname) {
    auto rec = clientHello("www.example.com");
    auto sni = SNIExtractor::extract(rec.data(), rec.size());
    ASSERT_TRUE(sni.has_value());
    EXPECT_EQ(*sni, "www.example.com");
}

TEST(SNIExtractor, ExtractsHostnameAfterLargeExtension) {
    auto rec = clientHello("graph.facebook.com", 1500);
    auto sni = SNIExtractor::extract(rec.data(), rec.size());
    ASSERT_TRUE(sni.has_value());
    EXPECT_EQ(*sni, "graph.facebook.com");
}

TEST(SNIExtractor, NoSniExtension) {
    auto rec = clientHello("");
    EXPECT_FALSE(SNIExtractor::extract(rec.data(), rec.size()).has_value());
}

TEST(SNIExtractor, RejectsNonHandshakeRecord) {
    auto rec = clientHello("example.com");
    rec[0] = 0x17;  // application data
    EXPECT_FALSE(SNIExtractor::extract(rec.data(), rec.size()).has_value());
}

TEST(SNIExtractor, RejectsServerHello) {
    auto rec = clientHello("example.com");
    rec[5] = 0x02;
    EXPECT_FALSE(SNIExtractor::extract(rec.data(), rec.size()).has_value());
}

TEST(SNIExtractor, RejectsSniLengthPastExtension) {
    auto rec = clientHello("example.com");
    // SNI hostname length field sits 2 bytes before the hostname itself.
    size_t name_at = rec.size() - std::string("example.com").size();
    rec[name_at - 2] = 0x00;
    rec[name_at - 1] = 0xFF;
    EXPECT_FALSE(SNIExtractor::extract(rec.data(), rec.size()).has_value());
}

TEST(SNIExtractor, RecordSizeForCompleteAndPartial) {
    auto rec = clientHello("example.com", 1500);
    auto size = SNIExtractor::clientHelloRecordSize(rec.data(), 6);
    ASSERT_TRUE(size.has_value());
    EXPECT_EQ(*size, rec.size());
    EXPECT_FALSE(SNIExtractor::clientHelloRecordSize(rec.data(), 5).has_value());
}

TEST(SNIExtractor, RecordSizeRejectsOversizedRecord) {
    uint8_t hdr[6] = {0x16, 0x03, 0x01, 0xFF, 0xFF, 0x01};
    EXPECT_FALSE(SNIExtractor::clientHelloRecordSize(hdr, sizeof(hdr)).has_value());
}

TEST(SNIExtractor, RecordSizeRejectsBadVersion) {
    uint8_t hdr[6] = {0x16, 0x02, 0x00, 0x00, 0x10, 0x01};
    EXPECT_FALSE(SNIExtractor::clientHelloRecordSize(hdr, sizeof(hdr)).has_value());
}

TEST(SNIExtractor, TruncatedRecordNeverReturnsWrongName) {
    auto rec = clientHello("www.example.com", 300);
    for (size_t n = 0; n < rec.size(); n++) {
        auto sni = SNIExtractor::extract(rec.data(), n);
        if (sni) {
            EXPECT_EQ(*sni, "www.example.com") << "length " << n;
        }
    }
}

// Random corruption: must never crash or read out of bounds.
TEST(SNIExtractor, RandomCorruptionIsSafe) {
    std::mt19937 rng(11);
    auto base = clientHello("fuzz.example.com", 200);
    for (int i = 0; i < 20000; i++) {
        Bytes b = base;
        int flips = 1 + int(rng() % 8);
        for (int f = 0; f < flips; f++) b[rng() % b.size()] = uint8_t(rng());
        b.resize(rng() % (b.size() + 1));
        (void)SNIExtractor::extract(b.data(), b.size());
        (void)SNIExtractor::clientHelloRecordSize(b.data(), b.size());
    }
    SUCCEED();
}

// --- HTTPHostExtractor --------------------------------------------------------

TEST(HTTPHostExtractor, ExtractsHost) {
    auto req = str("GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n");
    auto host = HTTPHostExtractor::extract(req.data(), req.size());
    ASSERT_TRUE(host.has_value());
    EXPECT_EQ(*host, "example.com");
}

TEST(HTTPHostExtractor, StripsPortAndIsCaseInsensitive) {
    auto req = str("POST /x HTTP/1.1\r\nhOsT:   api.example.com:8080\r\n\r\n");
    auto host = HTTPHostExtractor::extract(req.data(), req.size());
    ASSERT_TRUE(host.has_value());
    EXPECT_EQ(*host, "api.example.com");
}

TEST(HTTPHostExtractor, RejectsNonHttp) {
    auto data = str("\x16\x03\x01 not http Host: evil.com\r\n");
    EXPECT_FALSE(HTTPHostExtractor::extract(data.data(), data.size()).has_value());
}

TEST(HTTPHostExtractor, MissingHostHeader) {
    auto req = str("GET / HTTP/1.1\r\nAccept: */*\r\n\r\n");
    EXPECT_FALSE(HTTPHostExtractor::extract(req.data(), req.size()).has_value());
}

TEST(HTTPHostExtractor, EveryTruncationIsSafe) {
    auto req = str("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    for (size_t n = 0; n <= req.size(); n++) {
        auto host = HTTPHostExtractor::extract(req.data(), n);
        if (host) {
            EXPECT_EQ(std::string("example.com").find(*host), 0u) << "length " << n;
        }
    }
}

// --- DNSExtractor -------------------------------------------------------------

TEST(DNSExtractor, ExtractsQueryName) {
    auto q = dnsQuery("www.example.com");
    auto name = DNSExtractor::extractQuery(q.data(), q.size());
    ASSERT_TRUE(name.has_value());
    EXPECT_EQ(*name, "www.example.com");
}

TEST(DNSExtractor, RejectsResponse) {
    auto q = dnsQuery("www.example.com");
    q[2] |= 0x80;  // QR bit set
    EXPECT_FALSE(DNSExtractor::extractQuery(q.data(), q.size()).has_value());
}

TEST(DNSExtractor, EveryTruncationIsSafe) {
    auto q = dnsQuery("a.very.long.subdomain.example.com");
    for (size_t n = 0; n <= q.size(); n++) {
        (void)DNSExtractor::extractQuery(q.data(), n);
    }
    SUCCEED();
}

TEST(DNSExtractor, LabelLengthPastEndIsSafe) {
    auto q = dnsQuery("example.com");
    q[12] = 0x3F;  // First label claims 63 bytes
    (void)DNSExtractor::extractQuery(q.data(), q.size());
    SUCCEED();
}
