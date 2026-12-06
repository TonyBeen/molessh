#include "session_manager.hpp"
#include "molessh/obfuscation.hpp"

#include <monocypher.h>

#include "molessh/logger.hpp"
#include "molessh/pty_session.hpp"
#include "molessh/forward_server.hpp"

namespace molessh {

namespace {

constexpr size_t kMaxHandshakeBufferBytes = 16384;
constexpr size_t kMaxPendingAppDataBytes = 65536;
constexpr uint32_t kKexTimeoutMs = 15000;
constexpr uint32_t kAppHandshakeTimeoutMs = 60000;
constexpr int kDirectFailureWindowSec = 60;
constexpr int kDirectBlockDurationSec = 60;

}  // namespace

SessionManager::SessionManager(struct event_base* base, DaemonConfig config, Ed25519KeyPair identityKeyPair,
                               PeerKeyVerifier peerVerifier)
    : m_base(base),
      m_config(std::move(config)),
      m_identityKeyPair(identityKeyPair),
      m_peerVerifier(std::move(peerVerifier)) {
    if (!m_peerVerifier) {
        m_peerVerifier = MakeExpectedPeerKeyVerifier(m_identityKeyPair.publicKey);
    }
}

SessionManager::~SessionManager() {
    while (!m_streams.empty()) {
        removeStream(m_streams.begin()->first);
    }
    if (m_forwardDns) {
        m_forwardDns->retire();
        m_forwardDns.reset();
    }
    crypto_wipe(m_identityKeyPair.seed.data(), m_identityKeyPair.seed.size());
    crypto_wipe(m_identityKeyPair.secretKey.data(), m_identityKeyPair.secretKey.size());
    crypto_wipe(m_identityKeyPair.publicKey.data(), m_identityKeyPair.publicKey.size());
}

void SessionManager::OnKexTimeout(evutil_socket_t, short, void* arg) {
    auto* ctx = static_cast<StreamContext*>(arg);
    if (ctx == nullptr || ctx->manager == nullptr || ctx->rawStream == nullptr) {
        return;
    }
    MOLE_LOG_WARN("DAEMON", "Handshake timed out for stream id=", ctx->streamId,
                  (ctx->isDirect ? ", direct remote=" + ctx->remoteAddr : ""));
    if (ctx->phase == StreamPhase::kDetectPreamble || ctx->phase == StreamPhase::kSecureClientHello) {
        ctx->manager->emitAuditFailure(ctx, "kex_timeout");
        if (ctx->isDirect) {
            ctx->manager->recordDirectFailure(ctx->remoteAddr);
        }
    }
    ctx->manager->removeStream(ctx->rawStream.get());
}

void SessionManager::OnCloseDrainTimeout(evutil_socket_t, short, void* arg) {
    auto* ctx = static_cast<StreamContext*>(arg);
    if (ctx == nullptr || ctx->manager == nullptr || ctx->rawStream == nullptr) {
        return;
    }
    ctx->manager->removeStream(ctx->rawStream.get());
}

void SessionManager::scheduleKexTimer(StreamContext* ctx, uint32_t timeoutMs) noexcept {
    if (ctx != nullptr && ctx->kexTimer != nullptr) {
        struct timeval tv{};
        tv.tv_sec = static_cast<decltype(tv.tv_sec)>(timeoutMs / 1000);
        tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeoutMs % 1000) * 1000);
        evtimer_add(ctx->kexTimer, &tv);
    }
}

void SessionManager::cancelKexTimer(StreamContext* ctx) noexcept {
    if (ctx != nullptr && ctx->kexTimer != nullptr) {
        event_del(ctx->kexTimer);
        event_free(ctx->kexTimer);
        ctx->kexTimer = nullptr;
    }
}

void SessionManager::cancelCloseTimer(StreamContext* ctx) noexcept {
    if (ctx != nullptr && ctx->closeTimer != nullptr) {
        event_del(ctx->closeTimer);
        event_free(ctx->closeTimer);
        ctx->closeTimer = nullptr;
    }
}

void SessionManager::decrementPendingDirect(StreamContext* ctx) noexcept {
    if (ctx != nullptr && ctx->countedAsPendingDirect) {
        ctx->countedAsPendingDirect = false;
        if (m_pendingDirectHandshakes > 0) {
            --m_pendingDirectHandshakes;
        }
        if (!ctx->remoteAddr.empty()) {
            auto it = m_pendingDirectByIp.find(ctx->remoteAddr);
            if (it != m_pendingDirectByIp.end()) {
                if (it->second <= 1) {
                    m_pendingDirectByIp.erase(it);
                } else {
                    --it->second;
                }
            }
        }
    }
}

void SessionManager::setDirectSecurityLimits(size_t maxPending, uint32_t maxFailuresPerIp, size_t maxPendingPerIp) {
    m_maxPendingDirectHandshakes = maxPending;
    m_directMaxFailuresPerWindow = maxFailuresPerIp;
    m_maxPendingDirectPerIp = maxPendingPerIp;
}

void SessionManager::setDirectKexTimeouts(uint32_t clientHelloTimeoutMs, uint32_t clientAuthTimeoutMs) {
    m_directClientHelloTimeoutMs = clientHelloTimeoutMs;
    m_directClientAuthTimeoutMs = clientAuthTimeoutMs;
}

bool SessionManager::isDirectIpBlocked(const std::string& ip) {
    if (ip.empty() || m_directMaxFailuresPerWindow == 0) {
        return false;
    }
    auto it = m_directIpFailures.find(ip);
    if (it == m_directIpFailures.end()) {
        return false;
    }
    const auto now = std::chrono::steady_clock::now();
    if (it->second.blockedUntil != std::chrono::steady_clock::time_point{} && now < it->second.blockedUntil) {
        return true;
    }
    if (it->second.blockedUntil != std::chrono::steady_clock::time_point{} && now >= it->second.blockedUntil) {
        m_directIpFailures.erase(it);
    }
    return false;
}

void SessionManager::recordDirectFailure(const std::string& ip) {
    if (ip.empty() || m_directMaxFailuresPerWindow == 0) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    if (m_directIpFailures.size() > 1024) {
        for (auto it = m_directIpFailures.begin(); it != m_directIpFailures.end();) {
            const bool windowExpired = (now - it->second.windowStart) > std::chrono::seconds(kDirectFailureWindowSec);
            const bool notBlocked = (it->second.blockedUntil == std::chrono::steady_clock::time_point{} ||
                                     now >= it->second.blockedUntil);
            if (windowExpired && notBlocked) {
                it = m_directIpFailures.erase(it);
            } else {
                ++it;
            }
        }
    }

    auto& state = m_directIpFailures[ip];
    if (state.blockedUntil != std::chrono::steady_clock::time_point{} && now < state.blockedUntil) {
        return;
    }
    if (state.count == 0 || (now - state.windowStart) > std::chrono::seconds(kDirectFailureWindowSec)) {
        state.windowStart = now;
        state.count = 0;
        state.blockedUntil = {};
    }
    ++state.count;
    if (state.count >= m_directMaxFailuresPerWindow) {
        state.blockedUntil = now + std::chrono::seconds(kDirectBlockDurationSec);
        MOLE_LOG_WARN("DAEMON", "Blocking direct connections from ", ip, " for ", kDirectBlockDurationSec,
                      "s after ", state.count, " consecutive handshake/auth failures");
    }
}

void SessionManager::emitAuditFailure(const StreamContext* ctx, std::string_view reason) const {
    if (ctx == nullptr) {
        return;
    }
    if (m_auditLogger != nullptr) {
        m_auditLogger->logAuthFailure(ctx->remoteAddr, ctx->remotePort, ctx->transportLabel, reason);
    } else {
        MOLE_LOG_WARN("AUTH", "[AUTH] Failed authentication from ",
                      AuthAuditLogger::SanitizeField(ctx->remoteAddr), " port ", ctx->remotePort,
                      " transport=", AuthAuditLogger::SanitizeField(ctx->transportLabel),
                      " reason=", AuthAuditLogger::SanitizeField(reason));
    }
}

void SessionManager::emitAuditAccepted(const StreamContext* ctx, std::string_view mode, std::string_view target,
                                       std::string_view localBridge) const {
    if (ctx == nullptr) {
        return;
    }
    if (m_auditLogger != nullptr) {
        m_auditLogger->logSessionAccepted(ctx->remoteAddr, ctx->remotePort, ctx->transportLabel, mode, target,
                                          localBridge);
    } else {
        MOLE_LOG_INFO("AUTH", "[AUTH] Accepted session from ",
                      AuthAuditLogger::SanitizeField(ctx->remoteAddr), " port ", ctx->remotePort,
                      " transport=", AuthAuditLogger::SanitizeField(ctx->transportLabel),
                      " mode=", AuthAuditLogger::SanitizeField(mode),
                      " target=", AuthAuditLogger::SanitizeField(target),
                      (localBridge.empty() ? "" : " local_bridge=" + AuthAuditLogger::SanitizeField(localBridge)));
    }
}

void SessionManager::sendResponseAndClose(StreamContext* ctx, const std::vector<uint8_t>& frame) {
    if (ctx == nullptr || ctx->rawStream == nullptr) {
        return;
    }
    IMoleStream* streamKey = ctx->rawStream.get();
    ctx->phase = StreamPhase::kClosing;
    cancelKexTimer(ctx);

    if (ctx->activeStream != nullptr) {
        ctx->activeStream->setOnReadable(nullptr);
        if (!frame.empty()) {
            ctx->activeStream->write(frame.data(), frame.size());
        }
    }

    if (m_base == nullptr) {
        removeStream(streamKey);
        return;
    }

    // Allow libevent a brief window to flush the buffered response frame to the TCP/uTP peer before closing.
    cancelCloseTimer(ctx);
    ctx->closeTimer = evtimer_new(m_base, &SessionManager::OnCloseDrainTimeout, ctx);
    if (ctx->closeTimer != nullptr) {
        const struct timeval tv{0, 50000};
        evtimer_add(ctx->closeTimer, &tv);
    } else {
        removeStream(streamKey);
    }
}

void SessionManager::handleIncomingStream(std::shared_ptr<IMoleStream> stream) {
    if (stream == nullptr) {
        return;
    }

    const bool isDirect = stream->isDirect();
    std::string remoteAddr = stream->remoteAddress();
    const uint16_t remotePort = stream->remotePort();
    const uint32_t streamId = stream->streamId();
    const std::string transportLabel =
        isDirect ? "direct-tcp"
                 : (stream->transportType() == StreamTransportType::kTcp ? "p2p-tcp" : "p2p-utp");

    if (isDirect) {
        if (isDirectIpBlocked(remoteAddr)) {
            MOLE_LOG_WARN("DAEMON", "Rejected direct stream id=", streamId, " from rate-limited IP ", remoteAddr);
            stream->close();
            return;
        }
        if (m_maxPendingDirectPerIp > 0 && !remoteAddr.empty()) {
            const auto pendingIt = m_pendingDirectByIp.find(remoteAddr);
            if (pendingIt != m_pendingDirectByIp.end() && pendingIt->second >= m_maxPendingDirectPerIp) {
                MOLE_LOG_WARN("DAEMON", "Rejected direct stream id=", streamId, " from ", remoteAddr,
                              ": per-IP pending handshake limit reached (", m_maxPendingDirectPerIp, ")");
                stream->close();
                return;
            }
        }
        if (m_pendingDirectHandshakes >= m_maxPendingDirectHandshakes) {
            MOLE_LOG_WARN("DAEMON", "Rejected direct stream id=", streamId, " from ", remoteAddr,
                          ": pending handshake limit reached (", m_maxPendingDirectHandshakes, ")");
            stream->close();
            return;
        }
    }

    IMoleStream* rawPtr = stream.get();
    MOLE_LOG_INFO("DAEMON", "Registering new incoming stream: id=", streamId, ", transport=",
                  stream->transportType() == StreamTransportType::kTcp ? "TCP" : "UTP",
                  (isDirect ? ", direct=true, remote=" + remoteAddr : ""), ", ptr=", rawPtr);

    auto ctx = std::make_unique<StreamContext>();
    ctx->streamId = streamId;
    ctx->rawStream = stream;
    ctx->activeStream = stream;
    ctx->manager = this;
    ctx->phase = StreamPhase::kDetectPreamble;
    ctx->isDirect = isDirect;
    ctx->remoteAddr = std::move(remoteAddr);
    ctx->remotePort = remotePort;
    ctx->transportLabel = transportLabel;
    if (isDirect) {
        ++m_pendingDirectHandshakes;
        if (!ctx->remoteAddr.empty()) {
            ++m_pendingDirectByIp[ctx->remoteAddr];
        }
        ctx->countedAsPendingDirect = true;
    }

    if (m_base != nullptr) {
        ctx->kexTimer = evtimer_new(m_base, &SessionManager::OnKexTimeout, ctx.get());
        scheduleKexTimer(ctx.get(), isDirect ? m_directClientHelloTimeoutMs : kKexTimeoutMs);
    }

    m_streams[rawPtr] = std::move(ctx);

    stream->setOnReadable([this, rawPtr] { this->processStreamRead(rawPtr); });
    stream->setOnClosed([this, rawPtr] { this->removeStream(rawPtr); });
}

void SessionManager::flushPendingServerHello(IMoleStream* streamKey) {
    auto it = m_streams.find(streamKey);
    if (it == m_streams.end()) {
        return;
    }
    StreamContext* ctx = it->second.get();
    if (ctx->pendingServerHello.empty() || ctx->rawStream == nullptr) {
        return;
    }

    const utp_status_t st =
        ctx->rawStream->write(ctx->pendingServerHello.data(), ctx->pendingServerHello.size());
    if (st == UTP_STATUS_OK) {
        ctx->pendingServerHello.clear();
        ctx->rawStream->setOnWritable(nullptr);
    } else if (st != UTP_STATUS_WOULD_BLOCK) {
        MOLE_LOG_WARN("DAEMON", "Failed to flush pending ServerHello on stream id=", ctx->streamId, ": status=", st);
        removeStream(streamKey);
    }
}

void SessionManager::processStreamRead(IMoleStream* streamKey) {
    if (streamKey == nullptr) {
        return;
    }

    uint8_t buffer[8192];
    size_t bytesRead = 0;

    while (true) {
        auto it = m_streams.find(streamKey);
        if (it == m_streams.end()) {
            break;
        }
        StreamContext* ctx = it->second.get();
        if (ctx->activeStream == nullptr) {
            removeStream(streamKey);
            break;
        }

        if (ctx->phase == StreamPhase::kClosing) {
            break;
        }
        if (ctx->phase == StreamPhase::kSessionActive && ctx->session && !ctx->session->canReadInput()) {
            break;
        }

        auto activeStream = ctx->activeStream;
        const utp_status_t status = activeStream->read(buffer, sizeof(buffer), &bytesRead);
        // read() can synchronously invoke the close callback and remove ctx.
        it = m_streams.find(streamKey);
        if (it == m_streams.end() || it->second.get() != ctx) break;
        if (status == UTP_STATUS_IO) {
            MOLE_LOG_WARN("DAEMON", "Stream read I/O or integrity failure on stream id=", ctx->streamId);
            removeStream(streamKey);
            break;
        }
        if (status == UTP_STATUS_CLOSED) {
            if (ctx->phase == StreamPhase::kSessionActive && ctx->session) {
                auto session = ctx->session;
                session->handleInputEof();
            } else if (ctx->phase == StreamPhase::kConnectingTcp) {
                ctx->pendingInputEof = true;
            } else {
                removeStream(streamKey);
            }
            break;
        }
        if (status != UTP_STATUS_OK || bytesRead == 0) {
            break;
        }

        if (ctx->phase == StreamPhase::kSessionActive) {
            if (ctx->session != nullptr) {
                ctx->session->handleUtpData(buffer, bytesRead);
            }
            continue;
        }

        if (ctx->phase == StreamPhase::kConnectingTcp) {
            if (bytesRead > kMaxPendingAppDataBytes - ctx->pendingAppData.size()) {
                MOLE_LOG_WARN("DAEMON", "Pending app data overflow while connecting TCP on stream id=", ctx->streamId);
                removeStream(streamKey);
                break;
            }
            ctx->pendingAppData.insert(ctx->pendingAppData.end(), buffer, buffer + bytesRead);
            continue;
        }

        if (bytesRead > kMaxHandshakeBufferBytes - ctx->handshakeBuffer.size()) {
            MOLE_LOG_WARN("DAEMON", "Handshake buffer exceeded limit on stream id=", ctx->streamId, ", dropping");
            removeStream(streamKey);
            break;
        }
        ctx->handshakeBuffer.insert(ctx->handshakeBuffer.end(), buffer, buffer + bytesRead);

        bool upgradedToEncrypted = false;
        while (true) {
            auto checkIt = m_streams.find(streamKey);
            if (checkIt == m_streams.end()) {
                return;
            }
            ctx = checkIt->second.get();

            if (ctx->phase == StreamPhase::kDetectPreamble) {
                if (ctx->handshakeBuffer.size() < 2) {
                    break;
                }
                const uint8_t b0 = ctx->handshakeBuffer[0];
                const uint8_t b1 = ctx->handshakeBuffer[1];
                if (b0 == kSecureMagic[0] && b1 == kSecureMagic[1]) {
                    // Direct connections allow any client key pair (client proves possession via Ed25519 sig;
                    // authorization relies on PTY/optional SSH token and OS-level SSH authentication).
                    PeerKeyVerifier verifier =
                        ctx->isDirect
                            ? PeerKeyVerifier([](const std::array<uint8_t, 32>&) { return true; })
                            : m_peerVerifier;
                    ctx->secureHandshake =
                        std::make_unique<SecureServerHandshake>(m_identityKeyPair, std::move(verifier));
                    ctx->phase = StreamPhase::kSecureClientHello;
                    continue;
                }
                if (b0 == static_cast<uint8_t>((kProtocolMagic >> 8) & 0xFF) &&
                    b1 == static_cast<uint8_t>(kProtocolMagic & 0xFF)) {
                    MOLE_LOG_WARN("DAEMON", "Rejected plaintext preamble on stream id=", ctx->streamId,
                                  " from ", ctx->remoteAddr);
                    emitAuditFailure(ctx, "plaintext_rejected");
                    if (ctx->isDirect) recordDirectFailure(ctx->remoteAddr);
                    removeStream(streamKey);
                    return;
                }
                MOLE_LOG_WARN("DAEMON", "Unknown protocol preamble on stream id=", ctx->streamId);
                emitAuditFailure(ctx, "unknown_preamble");
                if (ctx->isDirect) {
                    recordDirectFailure(ctx->remoteAddr);
                }
                removeStream(streamKey);
                return;
            }

            if (ctx->phase == StreamPhase::kSecureClientHello) {
                size_t consumed = 0;
                std::vector<uint8_t> serverHello;
                std::string kexErr;
                const HandshakeStepResult res = ctx->secureHandshake->processClientHello(
                    ctx->handshakeBuffer.data(), ctx->handshakeBuffer.size(), consumed, serverHello, &kexErr);
                if (res == HandshakeStepResult::kNeedMoreData) {
                    break;
                }
                if (res == HandshakeStepResult::kFailed) {
                    MOLE_LOG_WARN("DAEMON", "Secure ClientHello failed on stream id=", ctx->streamId, ": ", kexErr);
                    emitAuditFailure(ctx, "menc_auth_failed");
                    if (ctx->isDirect) {
                        recordDirectFailure(ctx->remoteAddr);
                    }
                    removeStream(streamKey);
                    return;
                }
                ctx->handshakeBuffer.erase(ctx->handshakeBuffer.begin(), ctx->handshakeBuffer.begin() + consumed);

                const utp_status_t wr = ctx->rawStream->write(serverHello.data(), serverHello.size());
                if (wr == UTP_STATUS_WOULD_BLOCK) {
                    ctx->pendingServerHello = std::move(serverHello);
                    ctx->rawStream->setOnWritable([this, streamKey] { this->flushPendingServerHello(streamKey); });
                } else if (wr != UTP_STATUS_OK) {
                    MOLE_LOG_WARN("DAEMON", "Failed writing ServerHello on stream id=", ctx->streamId, ": status=", wr);
                    removeStream(streamKey);
                    return;
                }
                ctx->phase = StreamPhase::kSecureClientAuth;
                if (ctx->isDirect) {
                    scheduleKexTimer(ctx, m_directClientAuthTimeoutMs);
                }
                continue;
            }

            if (ctx->phase == StreamPhase::kSecureClientAuth) {
                size_t consumed = 0;
                SecureSessionKeys keys{};
                std::string kexErr;
                const HandshakeStepResult res = ctx->secureHandshake->processClientAuth(
                    ctx->handshakeBuffer.data(), ctx->handshakeBuffer.size(), consumed, keys, &kexErr);
                if (res == HandshakeStepResult::kNeedMoreData) {
                    break;
                }
                if (res == HandshakeStepResult::kFailed) {
                    MOLE_LOG_WARN("DAEMON", "Secure ClientAuth failed on stream id=", ctx->streamId, ": ", kexErr);
                    emitAuditFailure(ctx, "menc_auth_failed");
                    if (ctx->isDirect) {
                        recordDirectFailure(ctx->remoteAddr);
                    }
                    removeStream(streamKey);
                    return;
                }

                std::vector<uint8_t> trailingCipher;
                if (consumed < ctx->handshakeBuffer.size()) {
                    trailingCipher.assign(ctx->handshakeBuffer.begin() + consumed, ctx->handshakeBuffer.end());
                }
                ctx->handshakeBuffer.clear();
                ctx->secureHandshake.reset();
                scheduleKexTimer(ctx, kAppHandshakeTimeoutMs);

                ctx->pendingServerHello.clear();
                auto encStream = EncryptedStreamWrapper::Create(ctx->rawStream, keys, trailingCipher);
                keys.wipe();
                if (encStream == nullptr) {
                    removeStream(streamKey);
                    return;
                }

                ctx->activeStream = encStream;
                ctx->isEncrypted = true;
                ctx->phase = StreamPhase::kAppHandshake;

                encStream->setOnReadable([this, streamKey] { this->processStreamRead(streamKey); });
                encStream->setOnClosed([this, streamKey] { this->removeStream(streamKey); });

                MOLE_LOG_INFO("DAEMON", "Established authenticated encrypted P2P channel on stream id=", ctx->streamId);
                upgradedToEncrypted = true;
                break;
            }

            if (ctx->phase == StreamPhase::kAppHandshake) {
                HandshakeRequest req{};
                size_t consumed = 0;
                const ProtocolParseStatus parseSt = HandshakeRequest::Parse(
                    ctx->handshakeBuffer.data(), ctx->handshakeBuffer.size(), req, consumed);
                if (parseSt == ProtocolParseStatus::kNeedMoreData) {
                    break;
                }
                if (parseSt == ProtocolParseStatus::kInvalid) {
                    MOLE_LOG_WARN("DAEMON", "Malformed HandshakeRequest frame on stream id=", ctx->streamId);
                    emitAuditFailure(ctx, "malformed_handshake");
                    if (ctx->isDirect) {
                        recordDirectFailure(ctx->remoteAddr);
                    }
                    removeStream(streamKey);
                    return;
                }
                std::vector<uint8_t> remainingData;
                if (consumed < ctx->handshakeBuffer.size()) {
                    remainingData.assign(ctx->handshakeBuffer.begin() + consumed, ctx->handshakeBuffer.end());
                }
                ctx->handshakeBuffer.clear();
                handleHandshake(ctx, req, remainingData);
                break;
            }

            break;
        }

        if (upgradedToEncrypted) {
            continue;
        }
    }
}

MOLESSH_PROTECTED void SessionManager::handleHandshake(StreamContext* ctx, const HandshakeRequest& req,
                                     const std::vector<uint8_t>& extraData) {
    MOLE_LOG_INFO("DAEMON", "Processing handshake request: mode=", static_cast<int>(req.mode),
                  ", target=", req.targetHost, ":", req.targetPort, ", encrypted=", ctx->isEncrypted);

    auto stream = ctx->activeStream;
    IMoleStream* streamKey = ctx->rawStream.get();

    // Direct clients use ephemeral identities, so a configured token is mandatory
    // for every direct mode, including future protocol modes.
    if (ctx->isDirect && m_config.authToken.empty()) {
        emitAuditFailure(ctx, "direct_token_not_configured");
        HandshakeResponse resp{HandshakeStatus::kModeNotSupported, req.mode,
                               "Direct mode requires daemon auth_token to be configured"};
        sendResponseAndClose(ctx, resp.serialize());
        return;
    }

    if (ctx->isDirect && !ctx->isEncrypted) {
        MOLE_LOG_WARN("DAEMON", "Rejected unencrypted direct request on stream id=", ctx->streamId);
        emitAuditFailure(ctx, "plaintext_rejected");
        recordDirectFailure(ctx->remoteAddr);
        HandshakeResponse resp{HandshakeStatus::kModeNotSupported, req.mode,
                               "Direct mode requires authenticated encrypted channel"};
        sendResponseAndClose(ctx, resp.serialize());
        return;
    }

    if (!ctx->isEncrypted) {
        MOLE_LOG_WARN("DAEMON", "Rejected unencrypted request (mode=", static_cast<int>(req.mode),
                      ") on stream id=", ctx->streamId);
        emitAuditFailure(ctx, "plaintext_rejected");
        HandshakeResponse resp{HandshakeStatus::kModeNotSupported, req.mode,
                               "MoleSSH requires an authenticated encrypted channel"};
        sendResponseAndClose(ctx, resp.serialize());
        return;
    }

    if (req.mode == ChannelMode::kMux) {
        if (!m_config.allowJumpHost) {
            emitAuditFailure(ctx, "forward_denied");
            HandshakeResponse resp{HandshakeStatus::kModeNotSupported, req.mode, "TCP forwarding is disabled"};
            sendResponseAndClose(ctx, resp.serialize());
            return;
        }
        if (!m_config.authToken.empty() && !ConstantTimeEquals(req.authToken, m_config.authToken)) {
            ++ctx->authFailures;
            emitAuditFailure(ctx, "invalid_token");
            if (ctx->isDirect) recordDirectFailure(ctx->remoteAddr);
            HandshakeResponse resp{HandshakeStatus::kAuthFailed, req.mode, "Authentication failed: invalid token"};
            const auto bytes = resp.serialize();
            if (ctx->authFailures >= 3) sendResponseAndClose(ctx, bytes);
            else if (!stream || stream->write(bytes.data(), bytes.size()) != UTP_STATUS_OK) removeStream(streamKey);
            else scheduleKexTimer(ctx, kAppHandshakeTimeoutMs);
            return;
        }
        ForwardAcl forwardAcl;
        std::string aclError;
        if (!forwardAcl.configure(m_config.forwardAllowNetworks, m_config.forwardAllowPorts, aclError)) {
            MOLE_LOG_ERROR("DAEMON", "Invalid forwarding policy: ", aclError);
            HandshakeResponse resp{HandshakeStatus::kModeNotSupported, req.mode, "Invalid forwarding policy"};
            sendResponseAndClose(ctx, resp.serialize());
            return;
        }
        if (!m_forwardDns && m_base != nullptr) {
            m_forwardDns = ForwardDnsResolver::Create(m_base);
        }
        auto session = std::make_shared<ForwardServer>(m_base, stream,
            [this, streamKey](Session*) { removeStream(streamKey); },
            [this, streamKey](const std::string& target) {
                auto it = m_streams.find(streamKey);
                if (it != m_streams.end()) emitAuditAccepted(it->second.get(), "forward", target);
            }, std::move(forwardAcl), [this, streamKey] { processStreamRead(streamKey); }, m_forwardDns);
        if (!session->start()) {
            HandshakeResponse resp{HandshakeStatus::kInternalError, req.mode, "Failed to initialize forwarding"};
            sendResponseAndClose(ctx, resp.serialize());
            return;
        }
        HandshakeResponse resp{HandshakeStatus::kSuccess, req.mode, "Forwarding ready"};
        const auto bytes = resp.serialize();
        if (!stream || stream->write(bytes.data(), bytes.size()) != UTP_STATUS_OK) {
            session->stop();
            removeStream(streamKey);
            return;
        }
        auto current = m_streams.find(streamKey);
        if (current == m_streams.end() || current->second.get() != ctx) {
            session->stop();
            return;
        }
        cancelKexTimer(ctx);
        decrementPendingDirect(ctx);
        ctx->phase = StreamPhase::kSessionActive;
        ctx->session = session;
        if (!extraData.empty()) session->handleUtpData(extraData.data(), extraData.size());
        return;
    }

    if (req.mode == ChannelMode::kSsh || req.mode == ChannelMode::kAuto) {
        if (!m_config.authToken.empty() &&
            (!ctx->isEncrypted || !ConstantTimeEquals(req.authToken, m_config.authToken))) {
            ctx->authFailures++;
            emitAuditFailure(ctx, "invalid_token");
            if (ctx->isDirect) {
                recordDirectFailure(ctx->remoteAddr);
            }
            MOLE_LOG_WARN("DAEMON", "Token auth failed for SSH/auto stream id=", ctx->streamId,
                          " (remote=", ctx->remoteAddr, "): invalid token (attempt ", ctx->authFailures, "/3)");
            HandshakeResponse resp{HandshakeStatus::kAuthFailed, req.mode,
                                   "Authentication failed: invalid token"};
            auto frame = resp.serialize();
            if (ctx->authFailures >= 3) {
                sendResponseAndClose(ctx, frame);
            } else {
                if (stream != nullptr) {
                    stream->write(frame.data(), frame.size());
                }
                ctx->phase = StreamPhase::kAppHandshake;
                scheduleKexTimer(ctx, kAppHandshakeTimeoutMs);
            }
            return;
        }

        const bool isLocalHost =
            req.targetHost.empty() || req.targetHost == "127.0.0.1" || req.targetHost == "localhost";
        const uint16_t effectivePort = (req.targetPort == 0) ? m_config.localSshPort : req.targetPort;
        if (!isLocalHost) {
            MOLE_LOG_WARN("DAEMON", "Rejected unsupported remote target on stream id=", ctx->streamId);
            emitAuditFailure(ctx, "jump_host_denied");
            HandshakeResponse resp{HandshakeStatus::kModeNotSupported, ChannelMode::kSsh,
                                   "Remote jump-host targets are no longer supported"};
            sendResponseAndClose(ctx, resp.serialize());
            return;
        }
        if (effectivePort != m_config.localSshPort) {
            MOLE_LOG_WARN("DAEMON", "Rejected SSH port outside local_ssh_port on stream id=", ctx->streamId,
                          ", requested=", effectivePort);
            emitAuditFailure(ctx, "ssh_port_denied");
            HandshakeResponse resp{HandshakeStatus::kModeNotSupported, ChannelMode::kSsh,
                                   "Requested port does not match daemon local_ssh_port"};
            sendResponseAndClose(ctx, resp.serialize());
            return;
        }
        const std::string connectHost = "127.0.0.1";

        ctx->phase = StreamPhase::kConnectingTcp;
        ctx->pendingHandshakeReq = req;
        ctx->pendingAppData = extraData;
        ctx->pendingTargetEndpoint = connectHost + ":" + std::to_string(effectivePort);

        auto tcpSession = std::make_shared<TcpSession>(m_base, stream, connectHost, effectivePort,
                                                       [this, streamKey](Session*) { removeStream(streamKey); });
        tcpSession->setConnectCallback([this, streamKey](bool connected, const std::string& reason) {
            onTcpConnectResult(streamKey, connected, reason);
        });
        ctx->pendingTcpSession = std::move(tcpSession);

        if (!ctx->pendingTcpSession->start()) {
            onTcpConnectResult(streamKey, false, "Failed to initiate TCP connect");
        }
        return;
    }

    if (req.mode == ChannelMode::kPty) {
        startPtyHandshake(ctx, req, extraData);
        return;
    }

    HandshakeResponse resp{HandshakeStatus::kModeNotSupported, req.mode, "Unsupported channel mode"};
    sendResponseAndClose(ctx, resp.serialize());
}

void SessionManager::onTcpConnectResult(IMoleStream* streamKey, bool connected, const std::string& reason) {
    auto it = m_streams.find(streamKey);
    if (it == m_streams.end()) {
        return;
    }
    StreamContext* ctx = it->second.get();
    if (ctx->phase != StreamPhase::kConnectingTcp) {
        return;
    }

    if (connected) {
        cancelKexTimer(ctx);
        decrementPendingDirect(ctx);
        const std::string localBridge = ctx->pendingTcpSession ? ctx->pendingTcpSession->localBridgeEndpoint() : "";
        emitAuditAccepted(ctx, "ssh", ctx->pendingTargetEndpoint, localBridge);
        ctx->pendingTargetEndpoint.clear();
        MOLE_LOG_INFO("DAEMON", "Negotiated SSH/TCP bridge mode for stream id=", ctx->streamId);
        const uint16_t targetPort = ctx->pendingHandshakeReq.targetPort == 0
                                        ? m_config.localSshPort : ctx->pendingHandshakeReq.targetPort;
        HandshakeResponse resp{HandshakeStatus::kSuccess, ChannelMode::kSsh,
                               HandshakeResponse::SshPortMessage(targetPort)};
        auto frame = resp.serialize();
        if (ctx->activeStream != nullptr) {
            ctx->activeStream->write(frame.data(), frame.size());
        }

        std::vector<uint8_t> trailing = std::move(ctx->pendingAppData);
        ctx->pendingAppData.clear();
        ctx->pendingHandshakeReq = {};
        ctx->phase = StreamPhase::kSessionActive;
        ctx->session = std::move(ctx->pendingTcpSession);
        auto session = ctx->session;
        const bool pendingInputEof = ctx->pendingInputEof;
        if (!trailing.empty() && session) {
            session->handleUtpData(trailing.data(), trailing.size());
        }
        if (pendingInputEof && session && m_streams.find(streamKey) != m_streams.end()) {
            session->handleInputEof();
        }
        return;
    }

    if (ctx->pendingTcpSession != nullptr) {
        ctx->pendingTcpSession->setConnectCallback(nullptr);
        ctx->pendingTcpSession->setCloseCallback(nullptr);
        ctx->pendingTcpSession.reset();
    }

    HandshakeRequest savedReq = std::move(ctx->pendingHandshakeReq);
    std::vector<uint8_t> savedData = std::move(ctx->pendingAppData);
    ctx->pendingHandshakeReq = {};
    ctx->pendingAppData.clear();
    ctx->pendingTargetEndpoint.clear();

    if (savedReq.mode == ChannelMode::kAuto) {
        MOLE_LOG_INFO("DAEMON", "SSH connection failed in auto mode (", reason, "), falling back to PTY");
        startPtyHandshake(ctx, savedReq, savedData);
        return;
    }

    const std::string errMsg =
        reason.empty() ? "Failed to connect to target SSH" : ("Failed to connect to target SSH: " + reason);
    HandshakeResponse resp{HandshakeStatus::kTargetUnreachable, ChannelMode::kSsh, errMsg};
    sendResponseAndClose(ctx, resp.serialize());
}

MOLESSH_PROTECTED void SessionManager::startPtyHandshake(StreamContext* ctx, const HandshakeRequest& req,
                                       const std::vector<uint8_t>& extraData) {
    auto stream = ctx->activeStream;
    IMoleStream* streamKey = ctx->rawStream.get();

    if (!ctx->isEncrypted) {
        MOLE_LOG_WARN("DAEMON", "Rejected unencrypted PTY request on stream id=", ctx->streamId);
        emitAuditFailure(ctx, "plaintext_rejected");
        HandshakeResponse resp{HandshakeStatus::kModeNotSupported, ChannelMode::kPty,
                               "PTY requires encrypted P2P channel"};
        sendResponseAndClose(ctx, resp.serialize());
        return;
    }

    if (ctx->isDirect && m_config.authToken.empty()) {
        MOLE_LOG_WARN("DAEMON", "Rejected direct PTY request on stream id=", ctx->streamId,
                      " from ", ctx->remoteAddr, ": daemon auth_token is not configured");
        emitAuditFailure(ctx, "pty_denied");
        HandshakeResponse resp{HandshakeStatus::kModeNotSupported, ChannelMode::kPty,
                               "Direct PTY mode requires daemon auth_token to be configured"};
        sendResponseAndClose(ctx, resp.serialize());
        return;
    }

    if (!m_config.authToken.empty() && !ConstantTimeEquals(req.authToken, m_config.authToken)) {
        ctx->authFailures++;
        emitAuditFailure(ctx, "invalid_token");
        if (ctx->isDirect) {
            recordDirectFailure(ctx->remoteAddr);
        }
        MOLE_LOG_WARN("DAEMON", "PTY auth failed for stream id=", ctx->streamId,
                      ": invalid token (attempt ", ctx->authFailures, "/3)");
        HandshakeResponse resp{HandshakeStatus::kAuthFailed, ChannelMode::kPty,
                               "Authentication failed: invalid token"};
        auto frame = resp.serialize();
        if (ctx->authFailures >= 3) {
            MOLE_LOG_WARN("DAEMON", "Max auth failures reached for stream id=", ctx->streamId,
                          ", terminating stream");
            sendResponseAndClose(ctx, frame);
        } else {
            if (stream != nullptr) {
                stream->write(frame.data(), frame.size());
            }
            ctx->phase = StreamPhase::kAppHandshake;
            scheduleKexTimer(ctx, kAppHandshakeTimeoutMs);
        }
        return;
    }

    auto ptySession = std::make_shared<PtySession>(m_base, stream, m_config.defaultShell, req.rows, req.cols,
                                                   [this, streamKey](Session*) { removeStream(streamKey); });

    if (ptySession->start()) {
        cancelKexTimer(ctx);
        decrementPendingDirect(ctx);
        emitAuditAccepted(ctx, "pty", m_config.defaultShell);
        MOLE_LOG_INFO("DAEMON", "Negotiated PTY mode for stream id=", ctx->streamId);
        HandshakeResponse resp{HandshakeStatus::kSuccess, ChannelMode::kPty, "PTY shell spawned"};
        auto frame = resp.serialize();
        if (stream != nullptr) {
            stream->write(frame.data(), frame.size());
        }

        ctx->phase = StreamPhase::kSessionActive;
        ctx->session = std::move(ptySession);
        auto session = ctx->session;
        const bool pendingInputEof = ctx->pendingInputEof;
        if (!extraData.empty()) {
            session->handleUtpData(extraData.data(), extraData.size());
        }
        if (pendingInputEof && m_streams.find(streamKey) != m_streams.end()) {
            session->handleInputEof();
        }
        return;
    }

    HandshakeResponse resp{HandshakeStatus::kInternalError, ChannelMode::kPty, "Failed to spawn PTY process"};
    sendResponseAndClose(ctx, resp.serialize());
}

void SessionManager::removeStream(IMoleStream* streamKey) {
    if (streamKey == nullptr) {
        return;
    }

    auto it = m_streams.find(streamKey);
    if (it == m_streams.end()) {
        return;
    }

    // Extract unique_ptr before erasing so re-entrant calls find it gone
    auto ctx = std::move(it->second);
    m_streams.erase(it);

    cancelKexTimer(ctx.get());
    cancelCloseTimer(ctx.get());
    decrementPendingDirect(ctx.get());

    if (ctx->pendingTcpSession) {
        ctx->pendingTcpSession->setConnectCallback(nullptr);
        ctx->pendingTcpSession->setCloseCallback(nullptr);
        ctx->pendingTcpSession->stop();
        ctx->pendingTcpSession.reset();
    }

    if (ctx->activeStream != nullptr) {
        ctx->activeStream->setOnReadable(nullptr);
        ctx->activeStream->setOnWritable(nullptr);
        ctx->activeStream->setOnClosed(nullptr);
        ctx->activeStream->close();
    }
    if (ctx->rawStream != nullptr && ctx->rawStream != ctx->activeStream) {
        ctx->rawStream->setOnReadable(nullptr);
        ctx->rawStream->setOnWritable(nullptr);
        ctx->rawStream->setOnClosed(nullptr);
        ctx->rawStream->close();
    }

    if (ctx->session) {
        // Disconnect close callback so session->stop() won't re-trigger removeStream
        ctx->session->setCloseCallback(nullptr);
        ctx->session->stop();
    }

    MOLE_LOG_INFO("DAEMON", "Stream removed: id=", ctx->streamId, ", ptr=", streamKey);
}

}  // namespace molessh
