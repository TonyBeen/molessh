#include "molessh/mux_channel.hpp"

namespace molessh {

bool MuxChannel::opened(uint32_t peerWindow, uint32_t maxWindow) noexcept {
    if (m_state != State::kOpening || peerWindow == 0 || peerWindow > maxWindow) return false;
    m_maxCredit = maxWindow;
    m_sendCredit = peerWindow;
    m_state = State::kOpen;
    return true;
}

bool MuxChannel::sent(uint32_t size) noexcept {
    if (m_state != State::kOpen || m_localEof || size == 0 || size > m_sendCredit) return false;
    m_sendCredit -= size;
    return true;
}

bool MuxChannel::addCredit(uint32_t size) noexcept {
    if (m_state != State::kOpen || size == 0 || size > m_maxCredit - m_sendCredit) return false;
    m_sendCredit += size;
    return true;
}

bool MuxChannel::sentEof() noexcept {
    if (m_state != State::kOpen || m_localEof) return false;
    m_localEof = true;
    return true;
}

bool MuxChannel::receivedEof() noexcept {
    if (m_state != State::kOpen || m_remoteEof) return false;
    m_remoteEof = true;
    return true;
}

}  // namespace molessh
