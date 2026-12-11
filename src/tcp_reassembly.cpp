#include "tcp_reassembly.h"

#include <algorithm>
#include <cstring>

namespace DPI {

StreamPrefix::StreamPrefix(uint32_t base, size_t target)
    : base_(base), target_(target), buf_(target) {
    if (target_ == 0) status_ = Status::Complete;
}

StreamPrefix::Status StreamPrefix::add(uint32_t seq, const uint8_t* data, size_t len) {
    if (status_ != Status::InProgress || len == 0) return status_;

    if (++segments_ > MAX_SEGMENTS) {
        status_ = Status::Failed;
        buf_ = {};
        ranges_ = {};
        return status_;
    }

    // Unsigned subtraction handles wraparound. A segment that starts before
    // base appears as a huge offset; treat offsets above 2^31 as negative.
    const uint32_t rel = seq - base_;
    int64_t start = (rel > 0x80000000u) ? -static_cast<int64_t>(0x100000000ull - rel)
                                        : static_cast<int64_t>(rel);
    int64_t end = start + static_cast<int64_t>(len);

    const int64_t clip_start = std::max<int64_t>(start, 0);
    const int64_t clip_end = std::min<int64_t>(end, static_cast<int64_t>(target_));
    if (clip_start >= clip_end) return status_;  // Entirely outside the window

    std::memcpy(buf_.data() + clip_start, data + (clip_start - start),
                static_cast<size_t>(clip_end - clip_start));
    insertRange(static_cast<size_t>(clip_start), static_cast<size_t>(clip_end));
    checkComplete();
    return status_;
}

size_t StreamPrefix::contiguous() const {
    if (status_ == Status::Complete) return target_;
    return (!ranges_.empty() && ranges_[0].first == 0) ? ranges_[0].second : 0;
}

StreamPrefix::Status StreamPrefix::shrink(size_t target) {
    if (status_ != Status::InProgress || target == 0 || target >= target_) return status_;
    target_ = target;
    buf_.resize(target_);
    buf_.shrink_to_fit();
    for (auto& r : ranges_) r.second = std::min(r.second, target_);
    ranges_.erase(std::remove_if(ranges_.begin(), ranges_.end(),
                                 [](const auto& r) { return r.first >= r.second; }),
                  ranges_.end());
    checkComplete();
    return status_;
}

void StreamPrefix::checkComplete() {
    if (ranges_.size() == 1 && ranges_[0].first == 0 && ranges_[0].second == target_) {
        status_ = Status::Complete;
        ranges_ = {};
    }
}

// At most MAX_SEGMENTS ranges, so a linear merge is fine.
void StreamPrefix::insertRange(size_t start, size_t end) {
    ranges_.insert(std::lower_bound(ranges_.begin(), ranges_.end(), std::make_pair(start, end)),
                   {start, end});
    size_t out = 0;
    for (size_t i = 1; i < ranges_.size(); i++) {
        if (ranges_[i].first <= ranges_[out].second) {
            ranges_[out].second = std::max(ranges_[out].second, ranges_[i].second);
        } else {
            ranges_[++out] = ranges_[i];
        }
    }
    ranges_.resize(out + 1);
}

} // namespace DPI
