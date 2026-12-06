#pragma once

#include <cstddef>
#include <cstdint>
#include <unordered_map>

namespace molessh {

// Per-tunnel receive reservations. A reservation remains charged while the peer
// can still send previously granted bytes, including after local cancellation.
class MuxReceiveWindow {
public:
    explicit MuxReceiveWindow(uint32_t capacity = 2 * 1024 * 1024) : m_capacity(capacity) {}

    [[nodiscard]] bool open(uint32_t id, uint32_t grant);
    [[nodiscard]] bool received(uint32_t id, uint32_t bytes);
    [[nodiscard]] bool drained(uint32_t id, uint32_t bytes);
    [[nodiscard]] uint32_t pending(uint32_t id) const;
    [[nodiscard]] uint32_t threshold(uint32_t id) const;
    [[nodiscard]] bool returned(uint32_t id, uint32_t bytes);
    [[nodiscard]] bool closeLocally(uint32_t id);
    // Call only after ordered transport proves no more DATA can arrive and all
    // buffered bytes for this channel have been drained or discarded.
    [[nodiscard]] bool peerClosed(uint32_t id);
    [[nodiscard]] uint32_t reserved() const noexcept { return m_reserved; }

private:
    struct Entry {
        uint32_t grant;
        uint32_t remaining;
        uint32_t queued{0};
        uint32_t consumed{0};
        bool closing{false};
    };
    uint32_t m_capacity;
    uint32_t m_reserved{0};
    std::unordered_map<uint32_t, Entry> m_entries;
};

}  // namespace molessh
