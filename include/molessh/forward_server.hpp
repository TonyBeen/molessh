#pragma once

#include <functional>
#include <memory>
#include <string>
#include <unordered_map>

#include "molessh/forward_socket.hpp"
#include "molessh/forward_acl.hpp"
#include "molessh/forward_target.hpp"
#include "molessh/session.hpp"
#include "molessh/stream.hpp"

struct event;
struct event_base;

namespace molessh {

// Server-side forwarding session; callers must authenticate before creation.
class ForwardServer : public Session, public std::enable_shared_from_this<ForwardServer> {
public:
    using Audit = std::function<void(const std::string&)>;
    using ResumeInput = std::function<void()>;
    ForwardServer(event_base* base, std::shared_ptr<IMoleStream> stream, CloseCallback close, Audit audit,
                  ForwardAcl acl, ResumeInput resumeInput = {}, std::shared_ptr<ForwardDnsResolver> dns = nullptr);
    ~ForwardServer() override;
    bool start() override;
    void stop() override;
    void handleUtpData(const uint8_t* data, size_t length) override;
    void handleInputEof() override;
    [[nodiscard]] bool isAlive() const noexcept override { return m_alive; }
    [[nodiscard]] bool canReadInput() const noexcept override { return m_mux.readAllowed(); }
    void setCloseCallback(CloseCallback cb) override { m_close = std::move(cb); }
private:
    bool onFrame(const MuxFrame& frame);
    void onTarget(uint32_t id, bool success, const std::string& error);
    void schedulePump();
    void pump();
    void fail();
    static void OnPump(evutil_socket_t, short, void*);
    static void OnHelloTimeout(evutil_socket_t, short, void*);
    event_base* m_base;
    std::shared_ptr<IMoleStream> m_stream;
    CloseCallback m_close;
    Audit m_audit;
    ResumeInput m_resumeInput;
    ForwardAcl m_acl;
    MuxSession m_mux;
    std::shared_ptr<ForwardDnsResolver> m_sharedDns;
    std::shared_ptr<ForwardDnsResolver> m_ownedDns;
    std::unordered_map<uint32_t, std::unique_ptr<ForwardTarget>> m_targets;
    std::unordered_map<uint32_t, std::shared_ptr<ForwardSocket>> m_sockets;
    std::unordered_map<uint32_t, std::string> m_targetNames;
    event* m_pumpEvent{nullptr};
    event* m_helloTimer{nullptr};
    bool m_alive{false};
};

}  // namespace molessh
