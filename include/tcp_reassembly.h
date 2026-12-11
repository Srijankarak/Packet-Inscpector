#ifndef DPI_TCP_REASSEMBLY_H
#define DPI_TCP_REASSEMBLY_H

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace DPI {

// Reassembles the first `target` bytes of one direction of a TCP stream,
// starting at sequence number `base`. Handles out-of-order, duplicate and
// overlapping segments, and sequence number wraparound. Used to recover a
// TLS ClientHello that spans several segments.
class StreamPrefix {
public:
    enum class Status { InProgress, Complete, Failed };

    static constexpr size_t MAX_SEGMENTS = 32;

    StreamPrefix(uint32_t base, size_t target);

    // Adds a segment. Bytes outside [base, base + target) are ignored.
    Status add(uint32_t seq, const uint8_t* data, size_t len);
    
    // Number of bytes available contiguously from base.
    size_t contiguous() const;
    
    // Lowers the target once the real length is known. Must be > 0.
    Status shrink(size_t target);

    Status status() const { return status_; }

    // Valid once status() == Complete. Size is exactly `target`.
    const std::vector<uint8_t>& data() const { return buf_; }

private:
    uint32_t base_;
    size_t target_;
    std::vector<uint8_t> buf_;
    std::vector<std::pair<size_t, size_t>> ranges_;  // Received [start, end), sorted, disjoint
    size_t segments_ = 0;
    Status status_ = Status::InProgress;

    void insertRange(size_t start, size_t end);
    void checkComplete();
};

} // namespace DPI

#endif // DPI_TCP_REASSEMBLY_H
