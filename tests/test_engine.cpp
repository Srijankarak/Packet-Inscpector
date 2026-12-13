#include <gtest/gtest.h>

#include <cstdio>
#include <set>

#include "engine.h"
#include "test_util.h"

using namespace DPI;
using namespace testutil;

namespace {

constexpr uint8_t SYN = 0x02, SYNACK = 0x12, ACK = 0x10, PSHACK = 0x18, FINACK = 0x11, RSTACK = 0x14;

const uint32_t kClient = ip(192, 168, 1, 100);

struct Capture {
    std::vector<std::pair<uint32_t, Bytes>> pkts;
    uint32_t ts = 1700000000;

    void add(Bytes frame) { pkts.emplace_back(ts++, std::move(frame)); }

    // Client -> server and server -> client on one TCP connection.
    void c2s(uint32_t server, uint16_t cport, uint32_t seq, uint8_t flags, Bytes payload = {}) {
        add(tcpFrame({kClient, server, cport, 443, seq, flags, std::move(payload)}));
    }
    void s2c(uint32_t server, uint16_t cport, uint8_t flags, Bytes payload = {}) {
        add(tcpFrame({server, kClient, 443, cport, 1, flags, std::move(payload)}));
    }

    // Handshake, ClientHello, two server replies.
    void tlsFlow(uint32_t server, uint16_t cport, const std::string& sni) {
        c2s(server, cport, 1000, SYN);
        s2c(server, cport, SYNACK);
        c2s(server, cport, 1001, ACK);
        c2s(server, cport, 1001, PSHACK, clientHello(sni));
        s2c(server, cport, PSHACK, Bytes(37, 0x16));
        s2c(server, cport, PSHACK, Bytes(37, 0x16));
    }
};

struct Result {
    bool ok = false;
    ReaderStats reader;
    FlowStats flows;
    std::vector<Bytes> out;
};

class EngineTest : public ::testing::TestWithParam<std::pair<int, int>> {
protected:
    std::string in_ = tempPath("in.pcap");
    std::string out_ = tempPath("out.pcap");

    void TearDown() override {
        std::remove(in_.c_str());
        std::remove(out_.c_str());
    }

    template <typename Setup>
    Result run(const Capture& cap, Setup&& setup, uint32_t idle_timeout = 120) {
        writePcap(in_, cap.pkts);
        DPIEngine::Config cfg;
        cfg.num_lbs = GetParam().first;
        cfg.fps_per_lb = GetParam().second;
        cfg.idle_timeout_sec = idle_timeout;
        cfg.quiet = true;
        DPIEngine engine(cfg);
        setup(engine);
        Result r;
        r.ok = engine.process(in_, out_);
        r.reader = engine.readerStats();
        r.flows = engine.flowStats();
        r.out = readPcap(out_);
        return r;
    }
    Result run(const Capture& cap) {
        return run(cap, [](DPIEngine&) {});
    }

    // Frames of `cap` that are absent from the output, by input index.
    static std::set<size_t> droppedIndexes(const Capture& cap, const Result& r) {
        std::set<size_t> dropped;
        size_t j = 0;
        for (size_t i = 0; i < cap.pkts.size(); i++) {
            if (j < r.out.size() && r.out[j] == cap.pkts[i].second) j++;
            else dropped.insert(i);
        }
        return dropped;
    }
};

const uint32_t kYouTube = ip(142, 250, 185, 110);
const uint32_t kGitHub = ip(140, 82, 114, 4);
const uint32_t kMicrosoft = ip(13, 107, 42, 14);

} // namespace

TEST_P(EngineTest, ForwardsEverythingWithoutRules) {
    Capture cap;
    cap.tlsFlow(kYouTube, 50000, "www.youtube.com");
    cap.tlsFlow(kGitHub, 50001, "github.com");
    auto r = run(cap);
    ASSERT_TRUE(r.ok);
    EXPECT_EQ(r.reader.total_packets, 12u);
    EXPECT_EQ(r.flows.forwarded, 12u);
    EXPECT_EQ(r.flows.dropped, 0u);
    ASSERT_EQ(r.out.size(), cap.pkts.size());
    for (size_t i = 0; i < r.out.size(); i++) EXPECT_EQ(r.out[i], cap.pkts[i].second) << i;
}

// Day 2 bug: server replies of a blocked flow leaked through.
TEST_P(EngineTest, BlockingCoversBothDirections) {
    Capture cap;
    cap.tlsFlow(kYouTube, 50000, "www.youtube.com");
    cap.tlsFlow(kGitHub, 50001, "github.com");
    auto r = run(cap, [](DPIEngine& e) { ASSERT_TRUE(e.blockApp("YouTube")); });
    ASSERT_TRUE(r.ok);
    // ClientHello (index 3) and both server replies (4, 5).
    EXPECT_EQ(droppedIndexes(cap, r), (std::set<size_t>{3, 4, 5}));
    EXPECT_EQ(r.flows.dropped, 3u);
}

TEST_P(EngineTest, BlockIpMatchesEitherEndpoint) {
    Capture cap;
    cap.tlsFlow(kYouTube, 50000, "www.youtube.com");
    cap.tlsFlow(kGitHub, 50001, "github.com");
    auto r = run(cap, [](DPIEngine& e) { ASSERT_TRUE(e.blockIP("140.82.114.4")); });
    EXPECT_EQ(droppedIndexes(cap, r), (std::set<size_t>{6, 7, 8, 9, 10, 11}));
}

TEST_P(EngineTest, BlockDomainUsesSuffixMatch) {
    Capture cap;
    cap.tlsFlow(kMicrosoft, 50000, "www.microsoft.com");
    cap.tlsFlow(kGitHub, 50001, "api.github.com");
    auto r = run(cap, [](DPIEngine& e) {
        ASSERT_TRUE(e.blockDomain("t.co"));        // Must not match microsoft.com
        ASSERT_TRUE(e.blockDomain("GitHub.com."));  // Normalized
    });
    EXPECT_EQ(droppedIndexes(cap, r), (std::set<size_t>{9, 10, 11}));
}

TEST_P(EngineTest, ClassifiesByFinalLabel) {
    Capture cap;
    cap.tlsFlow(kMicrosoft, 50000, "www.microsoft.com");
    auto r = run(cap);
    const auto ms = static_cast<size_t>(AppType::MICROSOFT);
    EXPECT_EQ(r.flows.app_flows[ms], 1u);
    EXPECT_EQ(r.flows.app_packets[ms], 6u);  // Handshake packets included
    EXPECT_EQ(r.flows.hosts.at("www.microsoft.com"), AppType::MICROSOFT);
}

TEST_P(EngineTest, RejectsInvalidRules) {
    Capture cap;
    cap.tlsFlow(kYouTube, 50000, "www.youtube.com");
    run(cap, [](DPIEngine& e) {
        EXPECT_FALSE(e.blockIP("1.2.3"));
        EXPECT_FALSE(e.blockIP("1.2.3.256"));
        EXPECT_FALSE(e.blockIP("1.2.3.4x"));
        EXPECT_FALSE(e.blockApp("Youtube"));
        EXPECT_FALSE(e.blockDomain(""));
        EXPECT_TRUE(e.blockIP("10.0.0.1"));
    });
}

// Day 3 bugs: packets lost at shutdown and written out of order.
TEST_P(EngineTest, NoLossAndInputOrderOnLargeCapture) {
    Capture cap;
    for (uint16_t f = 0; f < 2000; f++) {
        uint32_t server = ip(10, 1, uint8_t(f >> 8), uint8_t(f));
        cap.tlsFlow(server, uint16_t(40000 + f), f % 10 == 0 ? "www.youtube.com" : "example.org");
    }
    auto r = run(cap, [](DPIEngine& e) { ASSERT_TRUE(e.blockApp("YouTube")); });
    ASSERT_TRUE(r.ok);
    EXPECT_EQ(r.flows.forwarded + r.flows.dropped, r.reader.total_packets);
    EXPECT_EQ(r.flows.dropped, 200u * 3);
    // Output is the input minus dropped frames, in the same order.
    std::vector<Bytes> expected;
    for (size_t i = 0; i < cap.pkts.size(); i++) {
        size_t flow = i / 6, pos = i % 6;
        if (!(flow % 10 == 0 && pos >= 3)) expected.push_back(cap.pkts[i].second);
    }
    EXPECT_EQ(r.out, expected);
}

TEST_P(EngineTest, FlowsCloseOnFinAndRst) {
    Capture cap;
    const uint32_t s1 = ip(151, 101, 1, 69), s2 = ip(203, 0, 113, 9);
    cap.c2s(s1, 50000, 1000, SYN);
    cap.s2c(s1, 50000, SYNACK);
    cap.c2s(s1, 50000, 1001, PSHACK, clientHello("stackoverflow.com"));
    cap.c2s(s1, 50000, 1100, FINACK);
    cap.s2c(s1, 50000, FINACK);
    cap.c2s(s2, 50001, 1000, SYN);
    cap.s2c(s2, 50001, RSTACK);
    auto r = run(cap);
    EXPECT_EQ(r.flows.flows_created, 2u);
    EXPECT_EQ(r.flows.flows_closed, 2u);
    EXPECT_EQ(r.flows.flows_at_end, 0u);
}

// Day 4 bug: FPs that received no packets never expired idle flows.
TEST_P(EngineTest, IdleFlowsExpireOnEveryWorker) {
    Capture cap;
    for (uint16_t f = 0; f < 40; f++) {
        cap.c2s(ip(10, 2, 0, uint8_t(f)), uint16_t(50000 + f), 1000, SYN);
    }
    cap.ts += 500;
    cap.add(udpFrame(kClient, ip(8, 8, 8, 8), 5353, 53, Bytes(20, 0)));

    auto r = run(cap, [](DPIEngine&) {}, 120);
    EXPECT_EQ(r.flows.flows_created, 41u);
    EXPECT_EQ(r.flows.flows_timed_out, 40u);
    EXPECT_EQ(r.flows.flows_at_end, 1u);

    auto off = run(cap, [](DPIEngine&) {}, 0);
    EXPECT_EQ(off.flows.flows_timed_out, 0u);
    EXPECT_EQ(off.flows.flows_at_end, 41u);
}

// Day 5: ClientHello split across segments, including out of order.
TEST_P(EngineTest, ReassemblesSplitClientHello) {
    Capture cap;
    const uint32_t server = ip(35, 186, 224, 53);
    auto hello = clientHello("api.spotify.com", 1600);
    ASSERT_GT(hello.size(), 1400u);
    const uint32_t isn = 0xFFFFFF00u;  // Wraps inside the record
    cap.c2s(server, 50000, isn, SYN);
    cap.s2c(server, 50000, SYNACK);
    cap.c2s(server, 50000, isn + 1, ACK);
    Bytes second(hello.begin() + 1000, hello.end());
    Bytes first(hello.begin(), hello.begin() + 1000);
    cap.c2s(server, 50000, isn + 1 + 1000, PSHACK, second);  // Second half first
    cap.c2s(server, 50000, isn + 1, PSHACK, first);
    cap.s2c(server, 50000, PSHACK, Bytes(37, 0x16));

    auto r = run(cap, [](DPIEngine& e) { ASSERT_TRUE(e.blockDomain("spotify.com")); });
    EXPECT_EQ(r.flows.hellos_split, 1u);
    EXPECT_EQ(r.flows.hellos_reassembled, 1u);
    EXPECT_EQ(r.flows.hellos_failed, 0u);
    EXPECT_EQ(r.flows.hosts.at("api.spotify.com"), AppType::SPOTIFY);
    // Dropped from the completing segment on.
    EXPECT_EQ(droppedIndexes(cap, r), (std::set<size_t>{4, 5}));
}

TEST_P(EngineTest, ReassemblyGivesUpOnTooManySegments) {
    Capture cap;
    const uint32_t server = ip(198, 51, 100, 1);
    auto hello = clientHello("slow.example.com", 3000);
    cap.c2s(server, 50000, 1000, SYN);
    for (size_t off = 0; off < hello.size(); off += 5) {
        Bytes piece(hello.begin() + static_cast<std::ptrdiff_t>(off),
                    hello.begin() + static_cast<std::ptrdiff_t>(std::min(off + 5, hello.size())));
        cap.c2s(server, 50000, uint32_t(1001 + off), PSHACK, piece);
    }
    auto r = run(cap);
    EXPECT_EQ(r.flows.hellos_split, 1u);
    EXPECT_EQ(r.flows.hellos_failed, 1u);
    EXPECT_EQ(r.flows.hellos_reassembled, 0u);
    EXPECT_EQ(r.flows.forwarded, r.reader.total_packets);
}

TEST_P(EngineTest, MissingInputFails) {
    DPIEngine::Config cfg;
    cfg.quiet = true;
    DPIEngine engine(cfg);
    EXPECT_FALSE(engine.process(in_ + ".missing", out_));
}

TEST_P(EngineTest, ProcessRunsOnce) {
    Capture cap;
    cap.tlsFlow(kYouTube, 50000, "www.youtube.com");
    writePcap(in_, cap.pkts);
    DPIEngine::Config cfg;
    cfg.quiet = true;
    DPIEngine engine(cfg);
    EXPECT_TRUE(engine.process(in_, out_));
    EXPECT_FALSE(engine.process(in_, out_));
}

INSTANTIATE_TEST_SUITE_P(ThreadConfigs, EngineTest,
                         ::testing::Values(std::make_pair(1, 1), std::make_pair(2, 2),
                                           std::make_pair(4, 1), std::make_pair(3, 5)),
                         [](const auto& info) {
                             return std::to_string(info.param.first) + "x" +
                                    std::to_string(info.param.second);
                         });

// Known counts on the committed sample capture. Path comes from CMake.
TEST(SampleCapture, KnownCounts) {
    DPIEngine::Config cfg;
    cfg.quiet = true;
    DPIEngine engine(cfg);
    ASSERT_TRUE(engine.blockApp("YouTube"));
    const std::string out = tempPath("out.pcap");
    ASSERT_TRUE(engine.process(DPI_SAMPLE_PCAP, out));
    const auto& f = engine.flowStats();
    EXPECT_EQ(engine.readerStats().total_packets, 172u);
    EXPECT_EQ(f.dropped, 3u);
    EXPECT_EQ(f.flows_created, 40u);
    EXPECT_EQ(f.flows_closed, 4u);
    EXPECT_EQ(f.flows_timed_out, 35u);
    EXPECT_EQ(f.flows_at_end, 1u);
    EXPECT_EQ(f.hellos_split, 5u);
    EXPECT_EQ(f.hellos_reassembled, 5u);
    EXPECT_EQ(f.hosts.at("www.netflix.com"), AppType::NETFLIX);
    EXPECT_EQ(f.hosts.at("www.microsoft.com"), AppType::MICROSOFT);
    std::remove(out.c_str());
}
