#include <gtest/gtest.h>

#include <random>
#include <set>

#include "types.h"
#include "test_util.h"

using namespace DPI;
using testutil::ip;

namespace {

FiveTuple tuple(uint32_t s, uint32_t d, uint16_t sp, uint16_t dp, uint8_t proto = 6) {
    return {s, d, sp, dp, proto};
}

} // namespace

// --- FiveTuple / hashing ------------------------------------------------------

TEST(FiveTuple, ReverseSwapsEndpoints) {
    auto t = tuple(ip(10, 0, 0, 1), ip(10, 0, 0, 2), 1234, 443);
    auto r = t.reverse();
    EXPECT_EQ(r.src_ip, t.dst_ip);
    EXPECT_EQ(r.dst_ip, t.src_ip);
    EXPECT_EQ(r.src_port, t.dst_port);
    EXPECT_EQ(r.dst_port, t.src_port);
    EXPECT_EQ(r.reverse(), t);
}

TEST(FiveTuple, CanonicalIsDirectionIndependent) {
    auto t = tuple(ip(192, 168, 1, 100), ip(142, 250, 185, 110), 61002, 443);
    EXPECT_EQ(t.canonical(), t.reverse().canonical());
    EXPECT_EQ(t.canonical().canonical(), t.canonical());
}

TEST(FiveTuple, CanonicalSameIpOrdersByPort) {
    auto t = tuple(ip(127, 0, 0, 1), ip(127, 0, 0, 1), 5000, 80);
    EXPECT_EQ(t.canonical(), t.reverse().canonical());
    EXPECT_EQ(t.canonical().src_port, 80);
}

TEST(FiveTuple, ProtocolDistinguishesFlows) {
    auto t = tuple(ip(1, 1, 1, 1), ip(2, 2, 2, 2), 53, 5353, 6);
    auto u = tuple(ip(1, 1, 1, 1), ip(2, 2, 2, 2), 53, 5353, 17);
    EXPECT_FALSE(t == u);
    EXPECT_FALSE(t.canonical() == u.canonical());
}

TEST(FiveTupleHash, SymmetricOnRandomTuples) {
    std::mt19937 rng(1);
    FiveTupleHash h;
    for (int i = 0; i < 200000; i++) {
        auto t = tuple(rng(), rng(), uint16_t(rng()), uint16_t(rng()), rng() % 2 ? 6 : 17);
        if (i % 100 == 0) t.dst_ip = t.src_ip;
        ASSERT_EQ(h(t), h(t.reverse())) << t.toString();
    }
}

// The LB uses hash % num_lbs and the FP uses (hash >> 32) % num_fps. Both
// must be close to uniform and independent of each other (Day 2 bug).
TEST(FiveTupleHash, LowAndHighBitsShardIndependently) {
    std::mt19937 rng(2);
    FiveTupleHash h;
    constexpr int kLbs = 4, kFps = 4, kN = 400000;
    std::vector<int> cell(kLbs * kFps, 0);
    for (int i = 0; i < kN; i++) {
        auto t = tuple(rng(), rng(), uint16_t(rng()), uint16_t(rng()));
        uint64_t x = h(t);
        cell[(x % kLbs) * kFps + (x >> 32) % kFps]++;
    }
    const double expected = double(kN) / cell.size();
    for (int c : cell) EXPECT_NEAR(c, expected, expected * 0.05);
}

TEST(FiveTupleHash, DistinctFlowsRarelyCollide) {
    std::mt19937 rng(3);
    FiveTupleHash h;
    std::set<size_t> seen;
    const int n = 100000;
    for (int i = 0; i < n; i++) {
        seen.insert(h(tuple(ip(10, 0, uint8_t(i >> 8), uint8_t(i)), ip(8, 8, 8, 8),
                            uint16_t(40000 + i % 20000), 443)));
    }
    EXPECT_GT(seen.size(), size_t(n * 0.999));
}

TEST(FiveTuple, ToStringFormatsWireOrderIp) {
    auto t = tuple(ip(192, 168, 1, 100), ip(8, 8, 8, 8), 5000, 53, 17);
    EXPECT_EQ(t.toString(), "192.168.1.100:5000 -> 8.8.8.8:53 (UDP)");
}

// --- Domain matching ----------------------------------------------------------

TEST(NormalizeHost, LowercasesAndStripsTrailingDot) {
    EXPECT_EQ(normalizeHost("WWW.Example.COM."), "www.example.com");
    EXPECT_EQ(normalizeHost(""), "");
    EXPECT_EQ(normalizeHost("."), "");
}

TEST(DomainMatches, LabelBoundariesOnly) {
    EXPECT_TRUE(domainMatches("facebook.com", "facebook.com"));
    EXPECT_TRUE(domainMatches("www.facebook.com", "facebook.com"));
    EXPECT_TRUE(domainMatches("a.b.facebook.com", "facebook.com"));
    EXPECT_FALSE(domainMatches("notfacebook.com", "facebook.com"));
    EXPECT_FALSE(domainMatches("facebook.com.evil.net", "facebook.com"));
    EXPECT_FALSE(domainMatches("com", "facebook.com"));
    EXPECT_FALSE(domainMatches("", "facebook.com"));
}

// Day 4 bug: substring matching put these under Twitter/X.
TEST(SniToAppType, SubstringFalsePositivesFixed) {
    EXPECT_EQ(sniToAppType("www.microsoft.com"), AppType::MICROSOFT);
    EXPECT_EQ(sniToAppType("www.netflix.com"), AppType::NETFLIX);
}

TEST(SniToAppType, KnownDomains) {
    EXPECT_EQ(sniToAppType("t.co"), AppType::TWITTER);
    EXPECT_EQ(sniToAppType("x.com"), AppType::TWITTER);
    EXPECT_EQ(sniToAppType("abs.twimg.com"), AppType::TWITTER);
    EXPECT_EQ(sniToAppType("zoom.us"), AppType::ZOOM);
    EXPECT_EQ(sniToAppType("aws.amazon.com"), AppType::AMAZON);
    EXPECT_EQ(sniToAppType("i.ytimg.com"), AppType::YOUTUBE);
    EXPECT_EQ(sniToAppType("WWW.YOUTUBE.COM."), AppType::YOUTUBE);
}

TEST(SniToAppType, LongestSuffixWins) {
    EXPECT_EQ(sniToAppType("yt3.ggpht.com"), AppType::YOUTUBE);
    EXPECT_EQ(sniToAppType("lh3.ggpht.com"), AppType::GOOGLE);
}

TEST(SniToAppType, LookalikesAreUnknown) {
    for (const char* h : {"notgoogle.com", "googlevideo.com.evil.net", "bazoom.us", "box.com",
                          "lawson.com", "officedepot.com", "", "com", "."}) {
        EXPECT_EQ(sniToAppType(h), AppType::UNKNOWN) << h;
    }
}

TEST(AppTypeToString, EveryAppHasAName) {
    for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
        auto name = appTypeToString(static_cast<AppType>(i));
        EXPECT_FALSE(name.empty());
        if (i != 0) {
            EXPECT_NE(name, "Unknown") << i;
        }
    }
}
