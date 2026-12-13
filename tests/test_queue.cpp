#include <gtest/gtest.h>

#include <atomic>
#include <numeric>
#include <thread>
#include <vector>

#include "ts_queue.h"

using DPI::TSQueue;

TEST(TSQueue, FifoOrder) {
    TSQueue<int> q(10);
    for (int i = 0; i < 5; i++) ASSERT_TRUE(q.push(i));
    for (int i = 0; i < 5; i++) EXPECT_EQ(q.pop(), i);
}

TEST(TSQueue, CloseDrainsRemainingItems) {
    TSQueue<int> q(10);
    q.push(1);
    q.push(2);
    q.close();
    EXPECT_EQ(q.pop(), 1);
    EXPECT_EQ(q.pop(), 2);
    EXPECT_EQ(q.pop(), std::nullopt);
}

TEST(TSQueue, PushAfterCloseFails) {
    TSQueue<int> q(10);
    q.close();
    EXPECT_FALSE(q.push(1));
    EXPECT_EQ(q.pop(), std::nullopt);
}

TEST(TSQueue, CloseWakesBlockedConsumer) {
    TSQueue<int> q(10);
    std::optional<int> got = 42;
    std::thread consumer([&] { got = q.pop(); });
    q.close();
    consumer.join();
    EXPECT_EQ(got, std::nullopt);
}

TEST(TSQueue, CloseWakesBlockedProducer) {
    TSQueue<int> q(1);
    q.push(1);
    std::atomic<int> result{-1};
    std::thread producer([&] { result = q.push(2) ? 1 : 0; });  // Blocks: queue full
    q.close();
    producer.join();
    EXPECT_EQ(result, 0);
}

// Many producers and consumers through a small queue: every item arrives
// exactly once, and closing after producers finish loses nothing.
TEST(TSQueue, ManyProducersManyConsumersLoseNothing) {
    constexpr int kProducers = 4, kConsumers = 4, kPerProducer = 50000;
    TSQueue<int> q(64);
    std::vector<std::vector<int>> received(kConsumers);

    std::vector<std::thread> consumers;
    for (int c = 0; c < kConsumers; c++) {
        consumers.emplace_back([&, c] {
            while (auto v = q.pop()) received[c].push_back(*v);
        });
    }
    std::vector<std::thread> producers;
    for (int p = 0; p < kProducers; p++) {
        producers.emplace_back([&, p] {
            for (int i = 0; i < kPerProducer; i++) q.push(p * kPerProducer + i);
        });
    }
    for (auto& t : producers) t.join();
    q.close();
    for (auto& t : consumers) t.join();

    std::vector<int> seen(kProducers * kPerProducer, 0);
    size_t total = 0;
    for (const auto& r : received) {
        total += r.size();
        for (int v : r) seen[v]++;
    }
    EXPECT_EQ(total, seen.size());
    for (size_t i = 0; i < seen.size(); i++) ASSERT_EQ(seen[i], 1) << "item " << i;
}
