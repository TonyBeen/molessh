#pragma once

#include <cstdint>

namespace molessh {

// Sending state for one channel. Receive-side reservations are tracked by
// MuxReceiveWindow until ordered close makes their reclamation safe.
class MuxChannel {
public:
    enum class State { kOpening, kOpen, kClosing, kClosed };

    [[nodiscard]] bool opened(uint32_t peerWindow, uint32_t maxWindow = 128 * 1024) noexcept;
    [[nodiscard]] bool sent(uint32_t size) noexcept;
    [[nodiscard]] bool addCredit(uint32_t size) noexcept;
    [[nodiscard]] bool sentEof() noexcept;
    [[nodiscard]] bool receivedEof() noexcept;
    void close() noexcept { if (m_state != State::kClosed) m_state = State::kClosing; }
    void closed() noexcept { m_state = State::kClosed; }

    [[nodiscard]] State state() const noexcept { return m_state; }
    [[nodiscard]] uint32_t sendCredit() const noexcept { return m_sendCredit; }
    [[nodiscard]] bool localEof() const noexcept { return m_localEof; }
    [[nodiscard]] bool remoteEof() const noexcept { return m_remoteEof; }

private:
    State m_state{State::kOpening};
    uint32_t m_maxCredit{0};
    uint32_t m_sendCredit{0};
    bool m_localEof{false};
    bool m_remoteEof{false};
};

}  // namespace molessh
