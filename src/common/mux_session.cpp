#include "molessh/mux_session.hpp"

#include <algorithm>
#include <limits>
#include <utility>
#include "molessh/logger.hpp"

namespace molessh {
namespace {
constexpr uint32_t kWindow = 16 * 1024;
constexpr size_t kMaxChannels = 64;
constexpr size_t kControlLimit = 128 * 1024;
constexpr size_t kDataLimit = 512 * 1024;
// Reserve FIFO space for at most one EOF and one CLOSE per channel.
constexpr size_t kDataEndReserve = kMaxChannels * (2 * kMuxHeaderSize + 1);

uint32_t Read32(const uint8_t* p) {
    return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | p[3];
}
std::vector<uint8_t> U32(uint32_t n) {
    return {static_cast<uint8_t>(n >> 24), static_cast<uint8_t>(n >> 16),
            static_cast<uint8_t>(n >> 8), static_cast<uint8_t>(n)};
}
std::vector<uint8_t> Hello() {
    return {0, 1, 0, 0, 0, 0, 0, 64, 0, 32, 0, 0};
}
}  // namespace

MuxSession::MuxSession(Role role, Handler handler) : m_role(role), m_handler(std::move(handler)) {}

size_t MuxSession::sendCapacity(uint32_t id) const noexcept {
    auto it = m_channels.find(id);
    if (!ready() || it == m_channels.end() || !it->second.established || it->second.localClose ||
        it->second.state.state() != MuxChannel::State::kOpen || it->second.state.localEof()) return 0;
    auto pending = m_pendingDataByChannel.find(id);
    const size_t channelPending = pending == m_pendingDataByChannel.end() ? 0 : pending->second;
    const size_t dataSpace = m_dataBytes >= kDataLimit ? 0 : kDataLimit - m_dataBytes;
    if (dataSpace <= kMuxHeaderSize) return 0;
    return (std::min)({size_t{it->second.state.sendCredit()}, size_t{64 * 1024} - channelPending,
                       dataSpace - kMuxHeaderSize, kMuxMaxPayloadSize});
}

bool MuxSession::enqueue(MuxFrame frame, bool control) {
    auto bytes = frame.serialize();
    if (bytes.empty()) return fail();
    auto& queue = control ? m_control : m_data;
    auto& count = control ? m_controlBytes : m_dataBytes;
    const bool endFrame = frame.type == MuxFrameType::kEof || frame.type == MuxFrameType::kClose;
    const size_t limit = control ? kControlLimit : kDataLimit + (endFrame ? kDataEndReserve : 0);
    if (count > limit) return false;
    if (bytes.size() > limit - count || (control && queue.size() >= 256)) return false;
    count += bytes.size();
    queue.push_back(std::move(bytes));
    if (!control && endFrame) ++m_queuedEnds;
    return true;
}

bool MuxSession::start() {
    if (m_started || m_failed) return false;
    m_started = true;
    return m_role == Role::kServer || enqueue({MuxFrameType::kHello, 0, Hello()}, true);
}

bool MuxSession::notify(const MuxFrame& frame) {
    return !m_handler || m_handler(frame);
}

bool MuxSession::receive(const uint8_t* bytes, size_t length) {
    if (!m_started || m_failed || (length && bytes == nullptr)) return false;
    // Bound buffered data to one maximum frame plus one normal transport read.
    if (length > 2 * (kMuxHeaderSize + kMuxMaxPayloadSize) - m_input.size()) return fail();
    if (length) m_input.insert(m_input.end(), bytes, bytes + length);
    size_t offset = 0;
    while (offset < m_input.size()) {
        if (!readAllowed()) break;
        MuxFrame frame;
        size_t used = 0;
        auto status = MuxFrame::Parse(m_input.data() + offset, m_input.size() - offset, frame, used);
        if (status == ProtocolParseStatus::kNeedMoreData) break;
        if (status != ProtocolParseStatus::kOk || !process(frame)) {
            MOLE_LOG_WARN("MUX", "Invalid frame or channel state: role=", static_cast<int>(m_role),
                          ", type=", static_cast<int>(frame.type), ", channel=", frame.channelId,
                          ", parse=", static_cast<int>(status));
            return fail();
        }
        offset += used;
    }
    if (offset) m_input.erase(m_input.begin(), m_input.begin() + offset);
    return true;
}

bool MuxSession::open(uint32_t id, const std::vector<uint8_t>& payload) {
    if (!ready() || m_role != Role::kClient || id <= m_lastId || !(id & 1u) ||
        id > 0xfffffffd || m_channels.size() + m_queuedEnds >= kMaxChannels) return false;
    size_t pending = 0;
    for (const auto& entry : m_channels) if (!entry.second.established) ++pending;
    if (pending >= 16) return false;
    MuxFrame frame{MuxFrameType::kOpenForward, id, payload};
    if (!frame.validPayload() || Read32(payload.data() + 2) != kWindow || !m_receive.open(id, kWindow)) return false;
    if (!enqueue(std::move(frame), true)) { (void)m_receive.peerClosed(id); return false; }
    m_channels.emplace(id, Channel{});
    m_lastId = id;
    return true;
}

bool MuxSession::accept(uint32_t id) {
    auto it = m_channels.find(id);
    if (!ready() || m_role != Role::kServer || it == m_channels.end() ||
        it->second.state.state() != MuxChannel::State::kOpen) return false;
    if (it->second.established || !enqueue({MuxFrameType::kOpenOk, id, U32(kWindow)}, true)) return false;
    it->second.established = true;
    return true;
}

bool MuxSession::reject(uint32_t id, uint8_t status, const std::string& message) {
    auto it = m_channels.find(id);
    if (!ready() || m_role != Role::kServer || it == m_channels.end() || it->second.established ||
        message.size() > 255) return false;
    std::vector<uint8_t> payload{status, 0, static_cast<uint8_t>(message.size())};
    payload.insert(payload.end(), message.begin(), message.end());
    if (!enqueue({MuxFrameType::kOpenError, id, std::move(payload)}, true)) return false;
    if (!m_receive.peerClosed(id)) return fail();
    rememberClosed(id);
    m_channels.erase(it);
    return true;
}

bool MuxSession::sendData(uint32_t id, const uint8_t* bytes, size_t length) {
    auto it = m_channels.find(id);
    if (!ready() || it == m_channels.end() || !it->second.established ||
        it->second.state.state() != MuxChannel::State::kOpen || it->second.state.localEof() ||
        !bytes || length == 0 || length > kMuxMaxPayloadSize ||
        length > it->second.state.sendCredit()) return false;
    auto& pending = m_pendingDataByChannel[id];
    if (length > 64 * 1024 - pending) return false;
    MuxFrame frame{MuxFrameType::kData, id, {bytes, bytes + length}};
    if (!enqueue(std::move(frame), false)) return false;
    pending += length;
    return it->second.state.sent(static_cast<uint32_t>(length)) || fail();
}

bool MuxSession::drain(uint32_t id, uint32_t size, bool flush) {
    if (!m_receive.drained(id, size)) return false;
    const auto pending = m_receive.pending(id);
    if (pending && (flush || pending >= m_receive.threshold(id))) {
        if (enqueue({MuxFrameType::kWindowUpdate, id, U32(pending)}, true)) {
            if (!m_receive.returned(id, pending)) return fail();
        } else if (m_failed) {
            return false;
        } else {
            // Keep unreturned credit in m_receive and retry once control space opens.
            queuePendingWindowUpdate(id);
        }
    }
    return releaseIfClosed(id);
}

bool MuxSession::eof(uint32_t id) {
    auto it = m_channels.find(id);
    if (!ready() || it == m_channels.end() || !it->second.established || it->second.state.state() != MuxChannel::State::kOpen ||
        it->second.state.localEof()) return false;
    if (!enqueue({MuxFrameType::kEof, id, {}}, false)) return false;
    return it->second.state.sentEof() || fail();
}

bool MuxSession::close(uint32_t id, uint8_t reason) {
    auto it = m_channels.find(id);
    if (!ready() || it == m_channels.end()) return false;
    if (it->second.localClose) return true;
    if (!enqueue({MuxFrameType::kClose, id, {reason}}, false)) return false;
    it->second.localClose = true;
    it->second.state.close();
    if (!m_receive.closeLocally(id)) return fail();
    return releaseIfClosed(id);
}

bool MuxSession::releaseIfClosed(uint32_t id) {
    auto it = m_channels.find(id);
    if (it != m_channels.end() && it->second.localClose && it->second.peerClose && m_receive.peerClosed(id)) {
        rememberClosed(id);
        m_channels.erase(it);
    }
    return true;
}

void MuxSession::rememberClosed(uint32_t id) {
    if (m_closedIds.insert(id).second) m_closedOrder.push_back(id);
    if (m_closedOrder.size() > 256) {
        m_closedIds.erase(m_closedOrder.front());
        m_closedOrder.pop_front();
    }
}

void MuxSession::queuePendingWindowUpdate(uint32_t id) {
    if (m_pendingWindowIds.insert(id).second) m_pendingWindowOrder.push_back(id);
}

void MuxSession::flushPendingWindowUpdates() {
    while (!m_pendingWindowOrder.empty() && !m_failed) {
        const uint32_t id = m_pendingWindowOrder.front();
        const uint32_t pending = m_receive.pending(id);
        if (pending == 0) {
            m_pendingWindowOrder.pop_front();
            m_pendingWindowIds.erase(id);
            continue;
        }
        if (!enqueue({MuxFrameType::kWindowUpdate, id, U32(pending)}, true)) break;
        if (!m_receive.returned(id, pending)) {
            (void)fail();
            break;
        }
        m_pendingWindowOrder.pop_front();
        m_pendingWindowIds.erase(id);
    }
}

bool MuxSession::nextOutput(std::vector<uint8_t>& bytes) {
    if (!m_outputSelected) {
        if (!m_pendingWindowOrder.empty()) flushPendingWindowUpdates();
        if (m_control.empty() && m_data.empty()) return false;
        m_outputControl = !m_control.empty();
        m_outputSelected = true;
    }
    bytes = m_outputControl ? m_control.front() : m_data.front();
    return true;
}

void MuxSession::outputSent() {
    if (!m_outputSelected) return;
    if (m_outputControl) {
        m_controlBytes -= m_control.front().size();
        m_control.pop_front();
        if (!m_pendingWindowOrder.empty()) flushPendingWindowUpdates();
    } else {
        const auto& frame = m_data.front();
        if (frame[0] == static_cast<uint8_t>(MuxFrameType::kData)) {
            const auto id = Read32(frame.data() + 2);
            const auto it = m_pendingDataByChannel.find(id);
            if (it != m_pendingDataByChannel.end()) {
                it->second -= frame.size() - kMuxHeaderSize;
                if (it->second == 0) m_pendingDataByChannel.erase(it);
            }
        } else if (frame[0] == static_cast<uint8_t>(MuxFrameType::kEof) ||
                   frame[0] == static_cast<uint8_t>(MuxFrameType::kClose)) --m_queuedEnds;
        m_dataBytes -= frame.size();
        m_data.pop_front();
    }
    m_outputSelected = false;
}

bool MuxSession::process(const MuxFrame& frame) {
    if (!m_ready) {
        const auto expected = m_role == Role::kServer ? MuxFrameType::kHello : MuxFrameType::kHelloAck;
        if (frame.type != expected) return false;
        if (m_role == Role::kServer && !enqueue({MuxFrameType::kHelloAck, 0, Hello()}, true)) return false;
        m_ready = true;
        return notify(frame);
    }
    if (frame.type == MuxFrameType::kHello || frame.type == MuxFrameType::kHelloAck) return false;
    if (frame.type == MuxFrameType::kOpenForward) {
        if (m_role != Role::kServer || frame.channelId <= m_lastId || frame.channelId > 0xfffffffd) return false;
        size_t pending = 0;
        for (const auto& entry : m_channels) if (!entry.second.established) ++pending;
        if (m_channels.size() + m_queuedEnds >= kMaxChannels || pending >= 16) {
            m_lastId = frame.channelId;
            rememberClosed(frame.channelId);
            return enqueue({MuxFrameType::kOpenError, frame.channelId, {1, 0, 0}}, true);
        }
        if (!m_receive.open(frame.channelId, kWindow)) return false;
        Channel ch;
        if (!ch.state.opened(Read32(frame.payload.data() + 2))) return false;
        m_channels.emplace(frame.channelId, std::move(ch));
        m_lastId = frame.channelId;
        return notify(frame);
    }
    auto it = m_channels.find(frame.channelId);
    if (it == m_channels.end()) {
        return m_closedIds.count(frame.channelId) != 0 &&
               (frame.type == MuxFrameType::kClose || frame.type == MuxFrameType::kEof ||
                frame.type == MuxFrameType::kWindowUpdate || frame.type == MuxFrameType::kData);
    }
    auto& ch = it->second;
    switch (frame.type) {
        case MuxFrameType::kOpenOk:
            // A local socket can disappear while its asynchronous OPEN is in
            // flight. Its CLOSE is already queued; wait for the peer's CLOSE
            // acknowledgement instead of treating the late reply as a failure.
            if (m_role == Role::kClient && ch.localClose && !ch.established) return true;
            if (m_role != Role::kClient || !ch.state.opened(Read32(frame.payload.data()))) return false;
            ch.established = true;
            return notify(frame);
        case MuxFrameType::kOpenError:
            if (m_role == Role::kClient && ch.localClose && !ch.established) {
                ch.peerClose = true;
                return releaseIfClosed(frame.channelId);
            }
            if (m_role != Role::kClient || ch.state.state() != MuxChannel::State::kOpening) return false;
            if (!m_receive.peerClosed(frame.channelId)) return false;
            rememberClosed(frame.channelId);
            m_channels.erase(it);
            return notify(frame);
        case MuxFrameType::kData:
            if (ch.localClose && !ch.peerClose) {
                const auto n = static_cast<uint32_t>(frame.payload.size());
                return m_receive.received(frame.channelId, n) && m_receive.drained(frame.channelId, n);
            }
            if (!ch.established || ch.state.state() != MuxChannel::State::kOpen || ch.state.remoteEof() ||
                !m_receive.received(frame.channelId, static_cast<uint32_t>(frame.payload.size()))) return false;
            return notify(frame);
        case MuxFrameType::kWindowUpdate:
            if (ch.localClose) return true;
            return ch.established && ch.state.addCredit(Read32(frame.payload.data())) && notify(frame);
        case MuxFrameType::kEof:
            if (ch.localClose) return true;
            if (ch.state.remoteEof()) return true;
            return ch.established && ch.state.receivedEof() && notify(frame);
        case MuxFrameType::kClose:
            if (ch.peerClose) return true;
            ch.peerClose = true;
            // The local socket has already been removed after sending CLOSE;
            // its acknowledgement only completes the protocol state.
            if (ch.localClose) return releaseIfClosed(frame.channelId);
            if (!notify(frame)) return false;
            it = m_channels.find(frame.channelId);
            if (it == m_channels.end()) return true;
            if (!it->second.localClose && !close(frame.channelId, frame.payload[0])) return false;
            return releaseIfClosed(frame.channelId);
        default:
            return false;
    }
}
}  // namespace molessh
