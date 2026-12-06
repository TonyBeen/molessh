#include "molessh/forward_server.hpp"

#include <event2/bufferevent.h>
#include <event2/event.h>

#include <vector>

#include "molessh/direct_transport.hpp"
#include "molessh/logger.hpp"

namespace molessh {

ForwardServer::ForwardServer(event_base* base, std::shared_ptr<IMoleStream> stream, CloseCallback close, Audit audit,
                             ForwardAcl acl, ResumeInput resumeInput, std::shared_ptr<ForwardDnsResolver> dns)
    : m_base(base), m_stream(std::move(stream)), m_close(std::move(close)), m_audit(std::move(audit)),
      m_resumeInput(std::move(resumeInput)),
      m_acl(std::move(acl)),
      m_mux(MuxSession::Role::kServer, [this](const MuxFrame& frame) { return onFrame(frame); }),
      m_sharedDns(std::move(dns)) {}
ForwardServer::~ForwardServer() { stop(); }

bool ForwardServer::start() {
    if (!m_base || !m_stream || m_alive || !m_mux.start()) return false;
    m_pumpEvent = event_new(m_base, -1, 0, OnPump, this);
    if (!m_pumpEvent) return false;
    m_helloTimer = evtimer_new(m_base, OnHelloTimeout, this);
    timeval timeout{10, 0};
    if (!m_helloTimer || evtimer_add(m_helloTimer, &timeout) != 0) {
        if (m_helloTimer) { event_free(m_helloTimer); m_helloTimer = nullptr; }
        event_free(m_pumpEvent);
        m_pumpEvent = nullptr;
        return false;
    }
    m_alive = true;
    std::weak_ptr<ForwardServer> weak = shared_from_this();
    m_stream->setOnWritable([weak] { if (auto self = weak.lock()) self->schedulePump(); });
    return true;
}
void ForwardServer::stop() {
    if (!m_alive && !m_pumpEvent) return;
    m_alive = false;
    if (m_stream) m_stream->setOnWritable(nullptr);
    if (m_pumpEvent) { event_free(m_pumpEvent); m_pumpEvent = nullptr; }
    if (m_helloTimer) { event_free(m_helloTimer); m_helloTimer = nullptr; }
    m_targets.clear();
    if (m_ownedDns) {
        m_ownedDns->retire();
        m_ownedDns.reset();
    }
    m_sockets.clear();
    m_targetNames.clear();
}
void ForwardServer::fail() {
    if (!m_alive) return;
    auto pin = shared_from_this();
    auto cb = m_close;
    stop();
    if (cb) cb(this);
}
void ForwardServer::handleInputEof() { fail(); }
void ForwardServer::handleUtpData(const uint8_t* data, size_t length) {
    auto pin = shared_from_this();
    if (!m_alive || !m_mux.receive(data, length)) { fail(); return; }
    schedulePump();
}
void ForwardServer::schedulePump() { if (m_alive && m_pumpEvent) event_active(m_pumpEvent, EV_TIMEOUT, 0); }
void ForwardServer::OnPump(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<ForwardServer*>(arg);
    auto pin = self->shared_from_this();
    self->pump();
}
void ForwardServer::OnHelloTimeout(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<ForwardServer*>(arg);
    auto pin = self->shared_from_this();
    self->fail();
}
void ForwardServer::pump() {
    if (!m_alive) return;
    std::vector<uint8_t> bytes;
    while (m_mux.nextOutput(bytes)) {
        const auto status = m_stream->write(bytes.data(), bytes.size());
        if (!m_alive) return;
        if (status == UTP_STATUS_WOULD_BLOCK) return;
        if (status != UTP_STATUS_OK) { fail(); return; }
        m_mux.outputSent();
    }
    if (!m_mux.receive(nullptr, 0)) { fail(); return; }
    if (!m_alive) return;
    // Resume in a snapshot: callbacks can remove channels synchronously.
    std::vector<std::shared_ptr<ForwardSocket>> sockets;
    for (const auto& item : m_sockets) sockets.push_back(item.second);
    for (const auto& socket : sockets) {
        if (!m_alive) return;
        socket->resume();
    }
    if (m_mux.nextOutput(bytes)) schedulePump();
    else if (m_mux.readAllowed() && m_resumeInput) m_resumeInput();
}

bool ForwardServer::onFrame(const MuxFrame& frame) {
    if (!m_alive) return false;
    if (frame.type == MuxFrameType::kHello) {
        if (m_helloTimer) evtimer_del(m_helloTimer);
        return true;
    }
    if (frame.type == MuxFrameType::kOpenForward) {
        const auto id = frame.channelId;
        const uint16_t port = static_cast<uint16_t>((uint16_t{frame.payload[0]} << 8) | frame.payload[1]);
        const std::string host(frame.payload.begin() + 8, frame.payload.end());
        if (!m_acl.permitsPort(port)) {
            MOLE_LOG_WARN("FORWARD", "Target denied by forwarding policy for channel ", id);
            if (!m_mux.reject(id, 1, "target denied by forwarding policy")) return false;
            schedulePump();
            return true;
        }
        m_targetNames[id] = FormatDirectEndpoint(host, port);
        auto resolver = m_sharedDns;
        if (!resolver) {
            if (!m_ownedDns) m_ownedDns = ForwardDnsResolver::Create(m_base);
            resolver = m_ownedDns;
        }
        auto target = std::make_unique<ForwardTarget>(m_base, resolver);
        std::weak_ptr<ForwardServer> weak = shared_from_this();
        std::string error;
        auto* ptr = target.get();
        m_targets.emplace(id, std::move(target));
        if (!ptr->start(host, port, [weak, id](bool ok, const std::string& why) {
                if (auto self = weak.lock()) self->onTarget(id, ok, why);
            }, error, 10000, &m_acl)) {
            m_targets.erase(id);
            m_targetNames.erase(id);
            if (!m_mux.reject(id, 1, "target connection failed")) return false;
            schedulePump();
        }
        return true;
    }
    auto it = m_sockets.find(frame.channelId);
    if (it != m_sockets.end()) {
        auto socket = it->second;
        const bool ok = socket->onFrame(frame);
        schedulePump();
        return ok;
    }
    if (frame.type == MuxFrameType::kClose) {
        m_targets.erase(frame.channelId);
        m_targetNames.erase(frame.channelId);
        return true;
    }
    return false;
}

void ForwardServer::onTarget(uint32_t id, bool success, const std::string& error) {
    auto pin = shared_from_this();
    auto it = m_targets.find(id);
    if (!m_alive || it == m_targets.end()) return;
    bufferevent* bev = success ? it->second->release() : nullptr;
    m_targets.erase(it);
    if (!bev) {
        MOLE_LOG_WARN("FORWARD", "Target connection failed for channel ", id, ": ", error);
        m_targetNames.erase(id);
        if (!m_mux.reject(id, 1, "target connection failed")) { fail(); return; }
        schedulePump();
        return;
    }
    if (!m_mux.accept(id)) { bufferevent_free(bev); fail(); return; }
    std::weak_ptr<ForwardServer> weak = shared_from_this();
    auto socket = ForwardSocket::Create(bev, m_mux, id,
        [weak] { if (auto self = weak.lock()) self->schedulePump(); },
        [weak, id] { if (auto self = weak.lock()) self->m_sockets.erase(id); });
    if (!socket) { fail(); return; }
    m_sockets[id] = std::move(socket);
    auto name = m_targetNames.find(id);
    if (m_audit && name != m_targetNames.end()) m_audit(name->second);
    m_targetNames.erase(id);
    schedulePump();
}
}  // namespace molessh
