#include "molessh/forward_client.hpp"

#include <event2/bufferevent.h>
#include <event2/event.h>

#include "molessh/logger.hpp"

namespace molessh {

ForwardClient::Pending::~Pending() {
    if (timer) event_free(timer);
    if (fd != EVUTIL_INVALID_SOCKET) evutil_closesocket(fd);
}

ForwardClient::ForwardClient(event_base* base, std::shared_ptr<IMoleStream> stream, std::vector<ForwardSpec> specs,
                             Ready ready, Done done)
    : m_base(base), m_stream(std::move(stream)), m_specs(std::move(specs)), m_readyCallback(std::move(ready)),
      m_done(std::move(done)), m_mux(MuxSession::Role::kClient, [this](const MuxFrame& f) { return onFrame(f); }),
      m_listeners(base) {}
ForwardClient::~ForwardClient() { stop(); }

bool ForwardClient::start(const std::vector<uint8_t>& prefetched) {
    if (!m_base || !m_stream || m_alive || m_specs.empty() || !m_mux.start()) return false;
    m_pumpEvent = event_new(m_base, -1, 0, OnPump, this);
    m_timer = evtimer_new(m_base, OnTimeout, this);
    timeval timeout{10, 0};
    if (!m_pumpEvent || !m_timer || evtimer_add(m_timer, &timeout) != 0) { stop(); return false; }
    m_alive = true;
    std::weak_ptr<ForwardClient> weak = shared_from_this();
    m_stream->setOnReadable([weak] { if (auto self = weak.lock()) self->onReadable(); });
    m_stream->setOnWritable([weak] { if (auto self = weak.lock()) self->schedulePump(); });
    m_stream->setOnClosed([weak] { if (auto self = weak.lock()) self->fail("forward tunnel closed"); });
    if (!prefetched.empty() && !m_mux.receive(prefetched.data(), prefetched.size())) { stop(); return false; }
    schedulePump();
    onReadable();
    return m_alive;
}
void ForwardClient::stop() {
    m_alive = false;
    if (m_stream) { m_stream->setOnReadable(nullptr); m_stream->setOnWritable(nullptr); m_stream->setOnClosed(nullptr); }
    if (m_pumpEvent) { event_free(m_pumpEvent); m_pumpEvent = nullptr; }
    if (m_timer) { event_free(m_timer); m_timer = nullptr; }
    m_listeners.stop();
    m_pending.clear();
    m_sockets.clear();
}
void ForwardClient::fail(const std::string& why) {
    if (!m_alive) return;
    auto pin = shared_from_this();
    auto cb = m_done;
    stop();
    if (cb) cb(why);
}
void ForwardClient::schedulePump() { if (m_alive && m_pumpEvent) event_active(m_pumpEvent, EV_TIMEOUT, 0); }
void ForwardClient::OnPump(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<ForwardClient*>(arg); auto pin = self->shared_from_this(); self->pump();
}
void ForwardClient::OnTimeout(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<ForwardClient*>(arg); auto pin = self->shared_from_this(); self->fail("mux negotiation timed out");
}
void ForwardClient::OnPendingTimeout(evutil_socket_t, short, void* arg) {
    auto* pending = static_cast<Pending*>(arg);
    auto self = pending->owner->shared_from_this();
    const auto id = pending->id;
    self->m_pending.erase(id);
    if (!self->m_mux.close(id, 1)) { self->fail("forward channel timeout cleanup failed"); return; }
    MOLE_LOG_WARN("FORWARD", "Local forwarding connection timed out for channel ", id);
    self->schedulePump();
}
void ForwardClient::onReadable() {
    auto pin = shared_from_this();
    bool received = false;
    while (m_alive && m_mux.readAllowed()) {
        uint8_t buf[8192]; size_t count = 0;
        const auto status = m_stream->read(buf, sizeof(buf), &count);
        if (!m_alive) return;
        if (status == UTP_STATUS_WOULD_BLOCK || (status == UTP_STATUS_OK && !count)) break;
        if (status != UTP_STATUS_OK || !m_mux.receive(buf, count)) { fail("forward tunnel read failed"); return; }
        received = true;
    }
    if (received) schedulePump();
}
void ForwardClient::pump() {
    if (!m_alive) return;
    std::vector<uint8_t> bytes;
    while (m_mux.nextOutput(bytes)) {
        const auto status = m_stream->write(bytes.data(), bytes.size());
        if (!m_alive) return;
        if (status == UTP_STATUS_WOULD_BLOCK) return;
        if (status != UTP_STATUS_OK) { fail("forward tunnel write failed"); return; }
        m_mux.outputSent();
    }
    if (!m_mux.receive(nullptr, 0)) { fail("invalid forwarding frame"); return; }
    std::vector<std::shared_ptr<ForwardSocket>> sockets;
    for (const auto& item : m_sockets) sockets.push_back(item.second);
    for (const auto& socket : sockets) { if (!m_alive) return; socket->resume(); }
    if (m_mux.nextOutput(bytes)) schedulePump();
    else if (m_mux.readAllowed()) onReadable();
}
void ForwardClient::onAccept(size_t index, evutil_socket_t fd) {
    if (!m_alive || !m_ready || index >= m_specs.size() || m_nextId > 0xfffffffd) { evutil_closesocket(fd); return; }
    const auto& spec = m_specs[index];
    const uint32_t id = m_nextId;
    m_nextId += 2;
    std::vector<uint8_t> payload{static_cast<uint8_t>(spec.targetPort >> 8), static_cast<uint8_t>(spec.targetPort),
                                 0, 0, 64, 0, static_cast<uint8_t>(spec.targetHost.size() >> 8),
                                 static_cast<uint8_t>(spec.targetHost.size())};
    payload.insert(payload.end(), spec.targetHost.begin(), spec.targetHost.end());
    auto pending = std::make_unique<Pending>(this, id, fd);
    pending->timer = evtimer_new(m_base, OnPendingTimeout, pending.get());
    timeval timeout{15, 0};
    if (!pending->timer || evtimer_add(pending->timer, &timeout) != 0 || !m_mux.open(id, payload)) return;
    m_pending.emplace(id, std::move(pending));
    schedulePump();
}
bool ForwardClient::onFrame(const MuxFrame& frame) {
    if (!m_alive) return false;
    if (frame.type == MuxFrameType::kHelloAck) {
        if (m_timer) evtimer_del(m_timer);
        std::weak_ptr<ForwardClient> weak = shared_from_this();
        std::string error;
        if (!m_listeners.start(m_specs, [weak](size_t i, evutil_socket_t fd) {
                if (auto self = weak.lock()) self->onAccept(i, fd); else evutil_closesocket(fd);
            }, [weak](const std::string& why) { if (auto self = weak.lock()) self->fail(why); }, error)) {
            fail(error); return false;
        }
        m_ready = true;
        if (m_readyCallback) m_readyCallback();
        return m_alive;
    }
    auto pending = m_pending.find(frame.channelId);
    if (pending != m_pending.end() && frame.type == MuxFrameType::kOpenError) {
        MOLE_LOG_WARN("FORWARD", "Remote target connection failed for channel ", frame.channelId);
        m_pending.erase(pending); return true;
    }
    if (pending != m_pending.end() && frame.type == MuxFrameType::kOpenOk) {
        const auto fd = pending->second->fd;
        pending->second->fd = EVUTIL_INVALID_SOCKET;
        m_pending.erase(pending);
        auto* bev = bufferevent_socket_new(m_base, fd, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
        if (!bev) { evutil_closesocket(fd); return m_mux.close(frame.channelId, 1); }
        std::weak_ptr<ForwardClient> weak = shared_from_this();
        const auto id = frame.channelId;
        auto socket = ForwardSocket::Create(bev, m_mux, id,
            [weak] { if (auto self = weak.lock()) self->schedulePump(); },
            [weak, id] { if (auto self = weak.lock()) self->m_sockets.erase(id); });
        if (!socket) return false;
        m_sockets[id] = std::move(socket);
        return true;
    }
    auto it = m_sockets.find(frame.channelId);
    if (it != m_sockets.end()) { auto socket = it->second; return socket->onFrame(frame); }
    if (pending != m_pending.end() && frame.type == MuxFrameType::kClose) {
        m_pending.erase(pending); return true;
    }
    return false;
}
}  // namespace molessh
