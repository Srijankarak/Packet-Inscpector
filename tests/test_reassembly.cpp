#include <gtest/gtest.h>

#include <algorithm>
#include <random>

#include "tcp_reassembly.h"

using DPI::StreamPrefix;
using Status = StreamPrefix::Status;

namespace {

std::vector<uint8_t> pattern(size_t n) {
    std::vector<uint8_t> v(n);
    for (size_t i = 0; i < n; i++) v[i] = uint8_t(i * 7 + 3);
    return v;
}

std::vector<uint8_t> prefix(const std::vector<uint8_t>& v, size_t n) {
    return {v.begin(), v.begin() + static_cast<std::ptrdiff_t>(n)};
}

class StreamPrefixTest : public ::testing::Test {
protected:
    std::vector<uint8_t> d = pattern(4000);
};

} // namespace

TEST_F(StreamPrefixTest, InOrderTwoSegments) {
    StreamPrefix r(1000, 2000);
    EXPECT_EQ(r.add(1000, d.data(), 1400), Status::InProgress);
    EXPECT_EQ(r.contiguous(), 1400u);
    EXPECT_EQ(r.add(2400, d.data() + 1400, 600), Status::Complete);
    EXPECT_EQ(r.data(), prefix(d, 2000));
}

TEST_F(StreamPrefixTest, BytesPastTargetIgnored) {
    StreamPrefix r(0, 100);
    EXPECT_EQ(r.add(0, d.data(), 500), Status::Complete);
    EXPECT_EQ(r.data(), prefix(d, 100));
}

TEST_F(StreamPrefixTest, OutOfOrder) {
    StreamPrefix r(5, 2000);
    EXPECT_EQ(r.add(1005, d.data() + 1000, 1000), Status::InProgress);
    EXPECT_EQ(r.contiguous(), 0u);
    EXPECT_EQ(r.add(5, d.data(), 1000), Status::Complete);
    EXPECT_EQ(r.data(), prefix(d, 2000));
}

TEST_F(StreamPrefixTest, DuplicateIsNotProgress) {
    StreamPrefix r(0, 2000);
    r.add(0, d.data(), 1000);
    EXPECT_EQ(r.add(0, d.data(), 1000), Status::InProgress);
    EXPECT_EQ(r.contiguous(), 1000u);
    EXPECT_EQ(r.add(1000, d.data() + 1000, 1000), Status::Complete);
}

TEST_F(StreamPrefixTest, OverlappingSegments) {
    StreamPrefix r(0, 2000);
    r.add(0, d.data(), 1200);
    r.add(800, d.data() + 800, 700);
    EXPECT_EQ(r.add(1400, d.data() + 1400, 600), Status::Complete);
    EXPECT_EQ(r.data(), prefix(d, 2000));
}

TEST_F(StreamPrefixTest, GapStaysInProgress) {
    StreamPrefix r(0, 2000);
    r.add(0, d.data(), 900);
    EXPECT_EQ(r.add(1000, d.data() + 1000, 1000), Status::InProgress);
    EXPECT_EQ(r.contiguous(), 900u);
}

TEST_F(StreamPrefixTest, SequenceWraparound) {
    const uint32_t base = 0xFFFFFC00u;  // 1024 bytes before wrap
    StreamPrefix r(base, 2000);
    EXPECT_EQ(r.add(base, d.data(), 1024), Status::InProgress);
    EXPECT_EQ(r.add(0u, d.data() + 1024, 976), Status::Complete);
    EXPECT_EQ(r.data(), prefix(d, 2000));
}

TEST_F(StreamPrefixTest, SegmentStartingBeforeBaseIsClipped) {
    StreamPrefix r(100, 500);
    EXPECT_EQ(r.add(50, d.data(), 300), Status::InProgress);  // covers [0, 250)
    EXPECT_EQ(r.contiguous(), 250u);
    EXPECT_EQ(r.add(350, d.data() + 300, 250), Status::Complete);
    EXPECT_EQ(r.data(), std::vector<uint8_t>(d.begin() + 50, d.begin() + 550));
}

TEST_F(StreamPrefixTest, SegmentOutsideWindowIgnored) {
    StreamPrefix r(100, 500);
    EXPECT_EQ(r.add(10, d.data(), 50), Status::InProgress);
    EXPECT_EQ(r.add(700, d.data(), 50), Status::InProgress);
    EXPECT_EQ(r.contiguous(), 0u);
}

TEST_F(StreamPrefixTest, TooManySegmentsFails) {
    StreamPrefix r(0, 2000);
    Status s = Status::InProgress;
    size_t calls = 0;
    while (s == Status::InProgress && calls < 100) {
        s = r.add(0, d.data(), 10);
        calls++;
    }
    EXPECT_EQ(s, Status::Failed);
    EXPECT_EQ(calls, StreamPrefix::MAX_SEGMENTS + 1);
    EXPECT_EQ(r.add(0, d.data(), 2000), Status::Failed);  // Stays failed
}

TEST_F(StreamPrefixTest, ZeroLengthAddIsNoop) {
    StreamPrefix r(0, 10);
    for (int i = 0; i < 100; i++) EXPECT_EQ(r.add(0, d.data(), 0), Status::InProgress);
    EXPECT_EQ(r.add(0, d.data(), 10), Status::Complete);
}

TEST_F(StreamPrefixTest, ShrinkCompletesWhenAlreadyCovered) {
    StreamPrefix r(0, 20000);
    r.add(0, d.data(), 1500);
    EXPECT_EQ(r.shrink(1200), Status::Complete);
    EXPECT_EQ(r.data(), prefix(d, 1200));
}

TEST_F(StreamPrefixTest, ShrinkThenContinue) {
    StreamPrefix r(0, 20000);
    r.add(1000, d.data() + 1000, 500);  // Out-of-order piece first
    r.add(0, d.data(), 10);
    EXPECT_EQ(r.shrink(1800), Status::InProgress);
    r.add(10, d.data() + 10, 990);
    EXPECT_EQ(r.add(1500, d.data() + 1500, 300), Status::Complete);
    EXPECT_EQ(r.data(), prefix(d, 1800));
}

TEST_F(StreamPrefixTest, ShrinkIgnoresLargerOrZeroTarget) {
    StreamPrefix r(0, 100);
    EXPECT_EQ(r.shrink(200), Status::InProgress);
    EXPECT_EQ(r.shrink(0), Status::InProgress);
    EXPECT_EQ(r.add(0, d.data(), 100), Status::Complete);
}

// Random segmentations of a stream, shuffled, with overlaps and retransmits.
TEST_F(StreamPrefixTest, RandomSegmentationsReassembleExactly) {
    std::mt19937 rng(7);
    int checked = 0;
    for (int trial = 0; trial < 5000; trial++) {
        const size_t target = 1 + rng() % 2500;
        const uint32_t base = rng();
        std::vector<std::pair<size_t, size_t>> segs;
        size_t pos = 0;
        while (pos < target) {
            size_t len = 1 + rng() % 400;
            size_t start = (pos > 50 && rng() % 3 == 0) ? pos - rng() % 50 : pos;
            segs.emplace_back(start, len);
            pos = start + len;
        }
        if (segs.size() > StreamPrefix::MAX_SEGMENTS) continue;
        std::shuffle(segs.begin(), segs.end(), rng);

        StreamPrefix r(base, target);
        Status s = Status::InProgress;
        for (auto [start, len] : segs) {
            s = r.add(base + uint32_t(start), d.data() + start, std::min(len, d.size() - start));
        }
        ASSERT_EQ(s, Status::Complete) << "trial " << trial;
        ASSERT_EQ(r.data(), prefix(d, target)) << "trial " << trial;
        checked++;
    }
    EXPECT_GT(checked, 1000);
}
