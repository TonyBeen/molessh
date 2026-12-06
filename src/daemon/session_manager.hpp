#pragma once

#include <event2/event.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "molessh/audit_logger.hpp"
#include "molessh/common.hpp"
#include "molessh/config.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/protocol.hpp"
#include "molessh/secure_stream.hpp"
#include "molessh/session.hpp"
#include "molessh/stream.hpp"
#include "molessh/tcp_session.hpp"

namespace molessh {

class ForwardDnsResolver;
class SessionManager;

enum class StreamPhase {
    kDetectPreamble = 0,
    kSecureClientHello = 1,
    kSecureClientAuth = 2,
    kAppHandshake = 3,
    kConnectingTcp = 4,
    kSessionActive = 5,
    kClosing = 6
};

struct StreamContext {
    uint32_t streamId{0};
    std::shared_ptr<IMoleStream> rawStream;
    std::shared_ptr<IMoleStream> activeStream;
    SessionManager* manager{nullptr};
    StreamPhase phase{StreamPhase::kDetectPreamble};
    bool isEncrypted{false};
    bool isDirect{false};
    bool countedAsPendingDirect{false};
    std::string remoteAddr;
    uint16_t remotePort{0};
    std::string transportLabel;
    std::string pendingTargetEndpoint;
    uint32_t authFailures{0};
    std::vector<uint8_t> handshakeBuffer;
    std::unique_ptr<SecureServerHandshake> secureHandshake;
    std::vector<uint8_t> pendingServerHello;
    HandshakeRequest pendingHandshakeReq{};
    std::vector<uint8_t> pendingAppData;
    bool pendingInputEof{false};
    std::shared_ptr<TcpSession> pendingTcpSession;
    struct event* kexTimer{nullptr};
    struct event* closeTimer{nullptr};
    std::shared_ptr<Session> session;
};

class SessionManager {
public:
    SessionManager(struct event_base* base, DaemonConfig config, Ed25519KeyPair identityKeyPair,
                   PeerKeyVerifier peerVerifier = nullptr);
    ~SessionManager();

    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    void handleIncomingStream(std::shared_ptr<IMoleStream> stream);

    void processStreamRead(IMoleStream* streamKey);
    void removeStream(IMoleStream* streamKey);
    void setDirectSecurityLimits(size_t maxPending, uint32_t maxFailuresPerIp, size_t maxPendingPerIp = 4);
    void setDirectKexTimeouts(uint32_t clientHelloTimeoutMs, uint32_t clientAuthTimeoutMs);
    void setAuditLogger(std::shared_ptr<AuthAuditLogger> logger) { m_auditLogger = std::move(logger); }

private:
    struct DirectIpFailureState {
        uint32_t count{0};
        std::chrono::steady_clock::time_point windowStart{};
        std::chrono::steady_clock::time_point blockedUntil{};
    };

    static void OnKexTimeout(evutil_socket_t fd, short what, void* arg);
    static void OnCloseDrainTimeout(evutil_socket_t fd, short what, void* arg);
    void scheduleKexTimer(StreamContext* ctx, uint32_t timeoutMs) noexcept;
    void cancelKexTimer(StreamContext* ctx) noexcept;
    void cancelCloseTimer(StreamContext* ctx) noexcept;
    void decrementPendingDirect(StreamContext* ctx) noexcept;
    [[nodiscard]] bool isDirectIpBlocked(const std::string& ip);
    void recordDirectFailure(const std::string& ip);
    void flushPendingServerHello(IMoleStream* streamKey);
    void sendResponseAndClose(StreamContext* ctx, const std::vector<uint8_t>& frame);
    void emitAuditFailure(const StreamContext* ctx, std::string_view reason) const;
    void emitAuditAccepted(const StreamContext* ctx, std::string_view mode, std::string_view target,
                           std::string_view localBridge = {}) const;
    void handleHandshake(StreamContext* ctx, const HandshakeRequest& req, const std::vector<uint8_t>& extraData);
    void onTcpConnectResult(IMoleStream* streamKey, bool connected, const std::string& reason);
    void startPtyHandshake(StreamContext* ctx, const HandshakeRequest& req, const std::vector<uint8_t>& extraData);

    struct event_base* m_base;
    DaemonConfig m_config;
    Ed25519KeyPair m_identityKeyPair;
    PeerKeyVerifier m_peerVerifier;
    std::shared_ptr<AuthAuditLogger> m_auditLogger;
    std::shared_ptr<ForwardDnsResolver> m_forwardDns;
    size_t m_pendingDirectHandshakes{0};
    size_t m_maxPendingDirectHandshakes{64};
    size_t m_maxPendingDirectPerIp{4};
    uint32_t m_directMaxFailuresPerWindow{10};
    uint32_t m_directClientHelloTimeoutMs{10000};
    uint32_t m_directClientAuthTimeoutMs{120000};
    std::unordered_map<std::string, size_t> m_pendingDirectByIp;
    std::unordered_map<std::string, DirectIpFailureState> m_directIpFailures;
    std::unordered_map<IMoleStream*, std::unique_ptr<StreamContext>> m_streams;
};

}  // namespace molessh
