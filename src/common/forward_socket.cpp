#include "molessh/forward_socket.hpp"

#include <algorithm>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/util.h>

#include "molessh/common.hpp"
#include "molessh/stream.hpp"

namespace molessh {

ForwardSocket::ForwardSocket(bufferevent* socket, MuxSession& mux, uint32_t id, Callback output, Callback closed)
    : m_socket(socket), m_mux(mux), m_id(id), m_notifyOutput(std::move(output)), m_onClosed(std::move(closed)) {}

std::shared_ptr<ForwardSocket> ForwardSocket::Create(bufferevent* socket, MuxSession& mux, uint32_t id,
                                                      Callback output, Callback closed) {
    if (!socket || !id || !output) return {};
    auto self = std::shared_ptr<ForwardSocket>(new ForwardSocket(socket, mux, id, std::move(output), std::move(closed)));
    bufferevent_setcb(socket, OnRead, OnWrite, OnEvent, self.get());
    bufferevent_setwatermark(socket, EV_READ, 0, 64 * 1024);
    bufferevent_setwatermark(socket, EV_WRITE, 0, 0);
    if (bufferevent_enable(socket, EV_READ | EV_WRITE) != 0) {
        self->stop();
        return {};
    }
    return self;
}

ForwardSocket::~ForwardSocket() { stop(); }

void ForwardSocket::stop() noexcept {
    if (m_stopped) return;
    m_stopped = true;
    if (m_socket) {
        bufferevent_setcb(m_socket, nullptr, nullptr, nullptr, nullptr);
        bufferevent_free(m_socket);
        m_socket = nullptr;
    }
    m_notifyOutput = nullptr;
    m_onClosed = nullptr;
}

bool ForwardSocket::accountDrain() {
    if (!m_socket) return false;
    const size_t current = evbuffer_get_length(bufferevent_get_output(m_socket));
    if (current > m_queuedOutput) return false;
    const size_t consumed = m_queuedOutput - current;
    m_queuedOutput = current;
    if (consumed && !m_mux.drain(m_id, static_cast<uint32_t>(consumed), false)) return false;
    if (consumed && m_notifyOutput) m_notifyOutput();
    return !m_stopped;
}

bool ForwardSocket::onFrame(const MuxFrame& frame) {
    auto pin = shared_from_this();
    if (m_stopped || frame.channelId != m_id) return false;
    if (frame.type == MuxFrameType::kData) {
        if (m_remoteEof || !accountDrain() || m_stopped ||
            bufferevent_write(m_socket, frame.payload.data(), frame.payload.size()) != 0) return false;
        m_queuedOutput += frame.payload.size();
        return true;
    }
    if (frame.type == MuxFrameType::kWindowUpdate) { pumpInput(); return true; }
    if (frame.type == MuxFrameType::kEof) {
        m_remoteEof = true;
        if (!accountDrain()) return false;
        finishWrite();
        return true;
    }
    if (frame.type == MuxFrameType::kClose) {
        if (!accountDrain()) return false;
        if (frame.payload[0] == 0 && m_queuedOutput != 0) {
            m_peerClosePending = true;
            bufferevent_disable(m_socket, EV_READ);
            return true;
        }
        const auto discarded = m_queuedOutput;
        if (discarded && !m_mux.drain(m_id, static_cast<uint32_t>(discarded), false)) return false;
        m_queuedOutput = 0;
        auto closed = m_onClosed;
        stop();
        if (closed) closed();
        return true;
    }
    return false;
}

void ForwardSocket::finishWrite() {
    if (!m_socket || !m_remoteEof || m_writeShutdown || m_queuedOutput) return;
    const auto fd = bufferevent_getfd(m_socket);
    if (fd == EVUTIL_INVALID_SOCKET) { closeChannel(1); return; }
#if defined(MOLESSH_OS_WINDOWS)
    const int result = ::shutdown(fd, SD_SEND);
#else
    const int result = ::shutdown(fd, SHUT_WR);
#endif
    if (result != 0) { closeChannel(1); return; }
    m_writeShutdown = true;
    if (m_sentEof) closeChannel(0);
}

void ForwardSocket::pumpInput() {
    if (m_stopped || !m_socket) return;
    auto* input = bufferevent_get_input(m_socket);
    uint8_t bytes[8192];
    while (evbuffer_get_length(input)) {
        const size_t capacity = m_mux.sendCapacity(m_id);
        if (!capacity) { bufferevent_disable(m_socket, EV_READ); return; }
        const size_t count = (std::min)({capacity, sizeof(bytes), evbuffer_get_length(input)});
        if (evbuffer_copyout(input, bytes, count) != static_cast<int>(count) ||
            !m_mux.sendData(m_id, bytes, count)) { closeChannel(1); return; }
        evbuffer_drain(input, count);
        if (m_notifyOutput) m_notifyOutput();
        if (m_stopped) return;
    }
    if (m_readEof && !m_sentEof) {
        if (!m_mux.eof(m_id)) { closeChannel(1); return; }
        m_sentEof = true;
        if (m_notifyOutput) m_notifyOutput();
        if (!m_stopped && m_writeShutdown) closeChannel(0);
    } else if (!m_readEof) {
        bufferevent_enable(m_socket, EV_READ);
    }
}

void ForwardSocket::resume() { auto pin = shared_from_this(); pumpInput(); }

void ForwardSocket::closeChannel(uint8_t reason) {
    if (m_stopped) return;
    auto pin = shared_from_this();
    if (!accountDrain() || m_stopped) return;
    const auto discarded = m_queuedOutput;
    if (discarded) (void)m_mux.drain(m_id, static_cast<uint32_t>(discarded), false);
    m_queuedOutput = 0;
    const bool queued = m_mux.close(m_id, reason);
    auto output = m_notifyOutput;
    auto closed = m_onClosed;
    stop();
    if (queued && output) output();
    if (closed) closed();
}

void ForwardSocket::OnRead(bufferevent*, void* arg) {
    auto* self = static_cast<ForwardSocket*>(arg);
    auto pin = self->shared_from_this();
    self->pumpInput();
}
void ForwardSocket::OnWrite(bufferevent*, void* arg) {
    auto* self = static_cast<ForwardSocket*>(arg);
    auto pin = self->shared_from_this();
    if (!self->accountDrain()) { self->closeChannel(1); return; }
    if (self->m_peerClosePending && self->m_queuedOutput == 0) {
        auto closed = self->m_onClosed;
        self->stop();
        if (closed) closed();
        return;
    }
    self->finishWrite();
}
void ForwardSocket::OnEvent(bufferevent*, short events, void* arg) {
    auto* self = static_cast<ForwardSocket*>(arg);
    auto pin = self->shared_from_this();
    if (events & BEV_EVENT_EOF) { self->m_readEof = true; self->pumpInput(); }
    else if (events & (BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT)) self->closeChannel(1);
}

}  // namespace molessh
