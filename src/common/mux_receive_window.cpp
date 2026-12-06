#include "molessh/mux_receive_window.hpp"

#include <algorithm>

namespace molessh {

bool MuxReceiveWindow::open(uint32_t id, uint32_t grant) {
    if (id == 0 || (id & 1u) == 0 || grant == 0 || grant > m_capacity - m_reserved ||
        m_entries.find(id) != m_entries.end()) return false;
    m_entries.emplace(id, Entry{grant, grant});
    m_reserved += grant;
    return true;
}

bool MuxReceiveWindow::received(uint32_t id, uint32_t bytes) {
    auto it = m_entries.find(id);
    if (it == m_entries.end() || bytes == 0 || bytes > it->second.remaining) return false;
    it->second.remaining -= bytes;
    it->second.queued += bytes;
    return true;
}

bool MuxReceiveWindow::drained(uint32_t id, uint32_t bytes) {
    auto it = m_entries.find(id);
    if (it == m_entries.end() || bytes > it->second.queued) return false;
    it->second.queued -= bytes;
    it->second.consumed += bytes;
    return true;
}

uint32_t MuxReceiveWindow::pending(uint32_t id) const {
    auto it = m_entries.find(id);
    return it == m_entries.end() || it->second.closing ? 0 : it->second.consumed;
}

uint32_t MuxReceiveWindow::threshold(uint32_t id) const {
    auto it = m_entries.find(id);
    if (it == m_entries.end()) return 0;
    return (std::min)(uint32_t{32768}, (std::max)(uint32_t{1}, it->second.grant / 2));
}

bool MuxReceiveWindow::returned(uint32_t id, uint32_t bytes) {
    auto it = m_entries.find(id);
    if (it == m_entries.end() || it->second.closing || bytes == 0 || bytes > it->second.consumed) return false;
    it->second.consumed -= bytes;
    it->second.remaining += bytes;
    return true;
}

bool MuxReceiveWindow::closeLocally(uint32_t id) {
    auto it = m_entries.find(id);
    if (it == m_entries.end()) return false;
    it->second.closing = true;
    return true;
}

bool MuxReceiveWindow::peerClosed(uint32_t id) {
    auto it = m_entries.find(id);
    if (it == m_entries.end() || it->second.queued != 0) return false;
    m_reserved -= it->second.grant;
    m_entries.erase(it);
    return true;
}

}  // namespace molessh
