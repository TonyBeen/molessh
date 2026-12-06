#include "molessh/transport.hpp"

#include <algorithm>
#include <c4core.hpp>
#include <cstring>

#include "molessh/logger.hpp"
#include "molessh/socket_runtime.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#endif

namespace molessh {

namespace {

tcppunch_log_level_t TcpPunchLogLevel(LogLevel level) {
    switch (level) {
        case LogLevel::kDebug: return TCPPUNCH_LOG_DEBUG;
        case LogLevel::kInfo: return TCPPUNCH_LOG_INFO;
        case LogLevel::kWarn: return TCPPUNCH_LOG_WARN;
        case LogLevel::kError: return TCPPUNCH_LOG_ERROR;
        default: return TCPPUNCH_LOG_OFF;
    }
}

void OnTcpPunchLog(tcppunch_log_level_t level, const char* message, void*) {
    if (message == nullptr) return;
    std::string_view text(message);
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.remove_suffix(1);
    switch (level) {
        case TCPPUNCH_LOG_DEBUG: MOLE_LOG_DEBUG("LIBTCPPUNCH", text); break;
        case TCPPUNCH_LOG_INFO: MOLE_LOG_INFO("LIBTCPPUNCH", text); break;
        case TCPPUNCH_LOG_WARN: MOLE_LOG_WARN("LIBTCPPUNCH", text); break;
        case TCPPUNCH_LOG_ERROR: MOLE_LOG_ERROR("LIBTCPPUNCH", text); break;
        default: break;
    }
}

void ConfigureTcpPunchLog(tcppunch_context_t* ctx, LogLevel level) {
    tcppunch_context_set_log_callback(ctx, OnTcpPunchLog, nullptr);
    tcppunch_context_set_log_level(ctx, TcpPunchLogLevel(level));
}

std::string NormalizeIpString(const std::string& raw) {
    if (raw.size() > 7) {
        std::string prefix = raw.substr(0, 7);
        for (char& c : prefix) {
            if (c >= 'A' && c <= 'Z') {
                c = static_cast<char>(c - 'A' + 'a');
            }
        }
        if (prefix == "::ffff:" && raw.find('.', 7) != std::string::npos) {
            return raw.substr(7);
        }
    }
    return raw;
}

void ExtractPeerEndpoint(evutil_socket_t fd, std::string& outIp, uint16_t& outPort) {
    outIp.clear();
    outPort = 0;
    if (fd == -1) {
        return;
    }
    struct sockaddr_storage ss {};
    ev_socklen_t len = sizeof(ss);
    if (getpeername(fd, reinterpret_cast<struct sockaddr*>(&ss), &len) != 0) {
        return;
    }
    char ipBuf[INET6_ADDRSTRLEN] = {0};
    if (ss.ss_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const struct sockaddr_in*>(&ss);
        if (evutil_inet_ntop(AF_INET, &s4->sin_addr, ipBuf, sizeof(ipBuf)) != nullptr) {
            outIp = ipBuf;
        }
        outPort = ntohs(s4->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(&ss);
        if (evutil_inet_ntop(AF_INET6, &s6->sin6_addr, ipBuf, sizeof(ipBuf)) != nullptr) {
            outIp = NormalizeIpString(ipBuf);
        }
        outPort = ntohs(s6->sin6_port);
    }
}

bool ResolveHostnameStrictFamily(const std::string& host, uint16_t port, bool ipv6, std::string& outIp) {
    outIp.clear();
    if (host.empty()) {
        return false;
    }
    struct addrinfo hints {};
    hints.ai_family = ipv6 ? AF_INET6 : AF_INET;
    hints.ai_socktype = SOCK_DGRAM;

    struct addrinfo* res = nullptr;
    const std::string portStr = std::to_string(port);
    const int rc = getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        return false;
    }

    char ipBuf[INET6_ADDRSTRLEN] = {0};
    bool ok = false;
    if (!ipv6 && res->ai_family == AF_INET) {
        auto* ipv4 = reinterpret_cast<struct sockaddr_in*>(res->ai_addr);
        if (inet_ntop(AF_INET, &(ipv4->sin_addr), ipBuf, sizeof(ipBuf)) != nullptr) {
            outIp = ipBuf;
            ok = true;
        }
    } else if (ipv6 && res->ai_family == AF_INET6) {
        auto* ipv6Addr = reinterpret_cast<struct sockaddr_in6*>(res->ai_addr);
        if (inet_ntop(AF_INET6, &(ipv6Addr->sin6_addr), ipBuf, sizeof(ipBuf)) != nullptr) {
            outIp = NormalizeIpString(ipBuf);
            ok = (outIp.find(':') != std::string::npos);
        }
    }
    freeaddrinfo(res);
    return ok;
}

bool ParseStrictPort(std::string_view portStr, uint16_t& outPort) {
    if (portStr.empty() || portStr.size() > 5) {
        return false;
    }
    if (portStr.size() > 1 && portStr[0] == '0') {
        return false;
    }
    for (const char ch : portStr) {
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    const c4::csubstr sub(portStr.data(), portStr.size());
    uint32_t parsed = 0;
    if (c4::overflows<uint32_t>(sub) || !c4::atou(sub, &parsed) || parsed == 0 || parsed > 65535) {
        return false;
    }
    outPort = static_cast<uint16_t>(parsed);
    return true;
}

}  // namespace

const char* NatClassToString(utp_nat_class_t natClass) {
    switch (natClass) {
        case UTP_NAT_CLASS_OPEN_PUBLIC:
            return "Open Public";
        case UTP_NAT_CLASS_OPEN_PUBLIC_WITH_FIREWALL:
            return "Open Public (Firewalled)";
        case UTP_NAT_CLASS_FULL_CONE:
            return "Full Cone NAT";
        case UTP_NAT_CLASS_IP_RESTRICTED:
            return "IP-Restricted Cone NAT";
        case UTP_NAT_CLASS_PORT_RESTRICTED:
            return "Port-Restricted Cone NAT";
        case UTP_NAT_CLASS_SYMMETRIC:
            return "Symmetric NAT";
        case UTP_NAT_CLASS_SYMMETRIC_MULTI_LINE:
            return "Symmetric Multi-Line NAT";
        case UTP_NAT_CLASS_UDP_BLOCKED:
            return "UDP Blocked";
        default:
            return "Unknown";
    }
}

std::string TransportManager::FormatNtrsEndpoint(std::string_view ip, uint16_t port) {
    if (ip.empty() || port == 0 || ip.find('\0') != std::string_view::npos) {
        return {};
    }
    const std::string ipStr(ip);
    struct in_addr addr4 {};
    if (inet_pton(AF_INET, ipStr.c_str(), &addr4) == 1) {
        char buf[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, &addr4, buf, sizeof(buf)) != nullptr) {
            return std::string(buf) + ":" + std::to_string(port);
        }
        return ipStr + ":" + std::to_string(port);
    }
    struct in6_addr addr6 {};
    if (inet_pton(AF_INET6, ipStr.c_str(), &addr6) == 1) {
        if (IN6_IS_ADDR_V4MAPPED(&addr6)) {
            return {};
        }
        char buf[INET6_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET6, &addr6, buf, sizeof(buf)) != nullptr) {
            return "[" + std::string(buf) + "]:" + std::to_string(port);
        }
        return "[" + ipStr + "]:" + std::to_string(port);
    }
    return {};
}

bool TransportManager::ParseNtrsEndpoint(std::string_view endpoint, std::string& outIp, uint16_t& outPort,
                                         std::string& outFamily) {
    outIp.clear();
    outPort = 0;
    outFamily.clear();

    if (endpoint.empty() || endpoint.find('\0') != std::string_view::npos ||
        endpoint.find('%') != std::string_view::npos) {
        return false;
    }

    if (endpoint.front() == '[') {
        const size_t closeBracket = endpoint.find(']');
        if (closeBracket == std::string_view::npos || closeBracket + 2 >= endpoint.size() ||
            endpoint[closeBracket + 1] != ':') {
            return false;
        }
        const std::string host(endpoint.substr(1, closeBracket - 1));
        const std::string_view portStr = endpoint.substr(closeBracket + 2);
        if (!ParseStrictPort(portStr, outPort)) {
            return false;
        }
        struct in6_addr addr6 {};
        if (inet_pton(AF_INET6, host.c_str(), &addr6) != 1) {
            return false;
        }
        // Disallow IPv4-mapped IPv6 addresses (must use ipv4 literal instead)
        if (IN6_IS_ADDR_V4MAPPED(&addr6)) {
            return false;
        }
        char buf[INET6_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET6, &addr6, buf, sizeof(buf)) == nullptr) {
            return false;
        }
        outIp = buf;
        outFamily = "ipv6";
        return true;
    }

    const size_t colon = endpoint.rfind(':');
    if (colon == std::string_view::npos || endpoint.find(':') != colon) {
        return false;
    }
    const std::string host(endpoint.substr(0, colon));
    const std::string_view portStr = endpoint.substr(colon + 1);
    if (!ParseStrictPort(portStr, outPort)) {
        return false;
    }
    struct in_addr addr4 {};
    if (inet_pton(AF_INET, host.c_str(), &addr4) != 1) {
        return false;
    }
    char buf[INET_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET, &addr4, buf, sizeof(buf)) == nullptr) {
        return false;
    }
    outIp = buf;
    outFamily = "ipv4";
    return true;
}

uint32_t TransportManager::ComputeNatResolveBackoffMs(uint32_t retryCount) noexcept {
    constexpr uint32_t kBaseDelayMs = 2000u;
    constexpr uint32_t kMaxBackoffSteps = 5u;
    return kBaseDelayMs << (std::min)(retryCount, kMaxBackoffSteps);
}

TransportManager::TransportManager(const CommonConfig& config, std::string localPeerId)
    : m_config(config), m_localPeerId(std::move(localPeerId)), m_utpOptions(UTP_CONTEXT_OPTIONS_INIT) {}

TransportManager::~TransportManager() {
    stop();
}

bool TransportManager::NatRegistrationInfo::operator==(const NatRegistrationInfo& other) const noexcept {
    if (natClass != other.natClass || endpoint.family != other.endpoint.family ||
        endpoint.port != other.endpoint.port || endpoint.scope_id != other.endpoint.scope_id) return false;
    if (endpoint.family == 4) return std::memcmp(endpoint.address.ipv4, other.endpoint.address.ipv4, 4) == 0;
    if (endpoint.family == 6) return std::memcmp(endpoint.address.ipv6, other.endpoint.address.ipv6, 16) == 0;
    return true;
}

void TransportManager::OnUtpLog(utp_log_level_t level, const char* message) {
    switch (level) {
        case UTP_LOG_LEVEL_DEBUG:
            MOLE_LOG_DEBUG("LIBUTP", message);
            break;
        case UTP_LOG_LEVEL_INFO:
            MOLE_LOG_INFO("LIBUTP", message);
            break;
        case UTP_LOG_LEVEL_WARNING:
            MOLE_LOG_WARN("LIBUTP", message);
            break;
        case UTP_LOG_LEVEL_ERROR:
            MOLE_LOG_ERROR("LIBUTP", message);
            break;
        default:
            break;
    }
}

void TransportManager::OnUtpConnected(utp_connection_t* conn, void* userData) {
    auto* tag = static_cast<UtpContextTag*>(userData);
    if (tag == nullptr || tag->self == nullptr) {
        return;
    }
    TransportManager* self = tag->self;
    const bool isV6 = tag->isV6;
    const char* protoName = isV6 ? "uTP IPv6" : "uTP IPv4";

    utp_connection_description_t desc{};
    std::string remoteIp;
    uint16_t remotePort = 0;
    if (utp_connection_get_description(conn, &desc) == UTP_STATUS_OK) {
        remoteIp = NormalizeIpString(desc.remote_host);
        remotePort = desc.remote_port;
        MOLE_LOG_INFO("TRANSPORT", protoName, " connection established: peer_cid=", desc.peer_cid,
                      ", remote=", remoteIp, ":", remotePort);
    }

    // Passive incoming uTP connection accepted on daemon
    if (self->m_registerNtrs && !self->m_connectActive) {
        if (conn != nullptr) {
            utp_connection_set_on_incoming_stream(conn, OnUtpIncomingStream, self);
        }
        return;
    }

    if (!self->m_connectActive || self->m_sessionConnected) {
        MOLE_LOG_INFO("TRANSPORT", "Discarding late or cancelled ", protoName, " connection");
        if (conn != nullptr) {
            utp_connection_close(conn);
        }
        return;
    }

    utp_connection_set_on_incoming_stream(conn, OnUtpIncomingStream, self);
    if (isV6) {
        self->m_utpConnectPendingV6 = false;
    } else {
        self->m_utpConnectPendingV4 = false;
    }

    uint32_t streamId = 0;
    const utp_status_t st = utp_connection_create_stream(conn, UTP_STREAM_TYPE_BIDIRECTIONAL, &streamId);
    if (st == UTP_STATUS_OK) {
        utp_stream_t* ustream = utp_connection_get_stream(conn, streamId);
        if (ustream != nullptr) {
            auto stream = std::make_shared<UtpStreamWrapper>(ustream, std::move(remoteIp), remotePort);
            self->handleConnectionSuccess(stream, protoName);
            return;
        }
    }
    MOLE_LOG_ERROR("TRANSPORT", "Failed to create bidirectional ", protoName, " stream on connected connection");
    if (conn != nullptr) {
        utp_connection_close(conn);
    }
    if (self->hasRemainingUtpCandidates(isV6)) {
        self->launchNextUtpConnect(isV6);
        return;
    }
    if (!isV6 && self->hasRemainingUtpCandidates(true) && !self->m_utpConnectPendingV6) {
        if (self->m_utpV6Timer) self->m_utpV6Timer->stop();
        self->launchNextUtpConnect(true);
        return;
    }
    self->maybeNotifyAllRoutesFailed(st, std::string("Failed to create ") + protoName + " stream");
}

bool TransportManager::consumeSyncFailedUtpAttempt(bool isV6, const utp_connect_attempt_info_t* attempt) {
    auto& failedAttempts = isV6 ? m_utpSyncFailedAttemptsV6 : m_utpSyncFailedAttemptsV4;
    if (attempt == nullptr || failedAttempts.empty()) {
        return false;
    }
    char ipBuf[INET6_ADDRSTRLEN] = {0};
    if (attempt->remote.family == 4) {
        inet_ntop(AF_INET, attempt->remote.address.ipv4, ipBuf, sizeof(ipBuf));
    } else if (attempt->remote.family == 6) {
        inet_ntop(AF_INET6, attempt->remote.address.ipv6, ipBuf, sizeof(ipBuf));
    }
    const std::string normalizedIp = NormalizeIpString(ipBuf);
    for (auto it = failedAttempts.begin(); it != failedAttempts.end(); ++it) {
        if (it->second == attempt->remote.port && it->first == normalizedIp) {
            failedAttempts.erase(it);
            return true;
        }
    }
    return false;
}

void TransportManager::OnUtpConnectError(utp_status_t status, const char* message,
                                         const utp_connect_attempt_info_t* attempt, void* userData) {
    auto* tag = static_cast<UtpContextTag*>(userData);
    if (tag == nullptr || tag->self == nullptr) {
        return;
    }
    TransportManager* self = tag->self;
    const bool isV6 = tag->isV6;
    const char* protoName = isV6 ? "uTP IPv6" : "uTP IPv4";

    if (self->consumeSyncFailedUtpAttempt(isV6, attempt)) {
        return;
    }

    bool& pendingFlag = isV6 ? self->m_utpConnectPendingV6 : self->m_utpConnectPendingV4;
    if (!self->m_connectActive || self->m_sessionConnected || !pendingFlag) {
        return;
    }

    pendingFlag = false;
    std::string errStr = message ? message : StatusToString(static_cast<MoleStatus>(status)).data();
    MOLE_LOG_WARN("TRANSPORT", protoName, " Connect error: ", errStr, " (status: ", status, ")");

    if (self->hasRemainingUtpCandidates(isV6)) {
        MOLE_LOG_INFO("TRANSPORT", "Trying next ", protoName, " route candidate...");
        self->launchNextUtpConnect(isV6);
        return;
    }
    if (!isV6 && self->hasRemainingUtpCandidates(true) && !self->m_utpConnectPendingV6) {
        MOLE_LOG_INFO("TRANSPORT", "uTP IPv4 lane exhausted; accelerating uTP IPv6 launch immediately");
        if (self->m_utpV6Timer) self->m_utpV6Timer->stop();
        self->launchNextUtpConnect(true);
        return;
    }
    self->maybeNotifyAllRoutesFailed(status, errStr);
}

bool TransportManager::OnUtpNewConnection(const utp_new_connection_info_t* info, void* userData) {
    auto* tag = static_cast<UtpContextTag*>(userData);
    if (tag == nullptr || tag->self == nullptr) {
        return false;
    }
    TransportManager* self = tag->self;
    if (self->m_config.transport == TransportPreference::kTcp) return false;
    const bool isV6 = tag->isV6;
    MOLE_LOG_INFO("TRANSPORT", "Incoming ", (isV6 ? "uTP IPv6" : "uTP IPv4"),
                  " connection request: local_cid=", info->local_cid, ", peer_cid=", info->peer_cid);
    utp_context_t* ctx = isV6 ? self->m_utpContextV6 : self->m_utpContextV4;
    if (ctx != nullptr) {
        utp_context_accept(ctx);
    }
    return true;
}

void TransportManager::OnUtpIncomingStream(utp_connection_t* conn, utp_stream_t* stream, void* userData) {
    auto* self = static_cast<TransportManager*>(userData);
    if (self == nullptr) {
        return;
    }

    std::string remoteIp;
    uint16_t remotePort = 0;
    utp_connection_description_t desc{};
    if (conn != nullptr && utp_connection_get_description(conn, &desc) == UTP_STATUS_OK) {
        remoteIp = NormalizeIpString(desc.remote_host);
        remotePort = desc.remote_port;
    }

    const uint32_t streamId = utp_stream_id(stream);
    MOLE_LOG_INFO("TRANSPORT", "New incoming stream on connection: stream_id=", streamId,
                  (remoteIp.empty() ? "" : ", remote=" + remoteIp + ":" + std::to_string(remotePort)));

    if (self->m_onIncomingStream) {
        auto streamWrapper = std::make_shared<UtpStreamWrapper>(stream, std::move(remoteIp), remotePort);
        self->m_onIncomingStream(streamWrapper);
    }
}

void TransportManager::OnTcpKeepaliveState(tcppunch_context_t* ctx, bool alive, const tcppunch_endpoint_t* ep,
                                           void* user_data) {
    auto* self = static_cast<TransportManager*>(user_data);
    if (self != nullptr) {
        self->handleTcpKeepaliveState(ctx, alive, ep);
    }
}

void TransportManager::handleTcpKeepaliveState(tcppunch_context_t* ctx, bool alive, const tcppunch_endpoint_t* ep) {
    const bool isV6 = (ctx != nullptr && tcppunch_context_get_af(ctx) == TCPPUNCH_AF_INET6);
    const char* afStr = isV6 ? "IPv6" : "IPv4";
    if (isV6) {
        m_ntrsTcpRegisteredV6 = alive;
    } else {
        m_ntrsTcpRegisteredV4 = alive;
    }

    if (alive && ep != nullptr) {
        MOLE_LOG_INFO("TRANSPORT", "NTRS-TCP Keepalive registered (", afStr, ")! Observed public endpoint: ", ep->ip,
                      ":", ep->port);
    } else {
        MOLE_LOG_WARN("TRANSPORT", "NTRS-TCP Keepalive state changed (", afStr, "): alive=", alive);
    }

    const std::string routeId = isV6 ? "tcp-v6" : "tcp-v4";
    const std::string af = isV6 ? "ipv6" : "ipv4";
    const std::string& ntrsIp = isV6 ? m_resolvedNtrsTcpIpV6 : m_resolvedNtrsTcpIpV4;
    const std::string ntrsEndpoint = FormatNtrsEndpoint(ntrsIp, m_config.ntrsTcpPort);
    updateChannelRouteState(routeId, "tcp", af, ntrsEndpoint, alive);

    if (m_onNtrsState) {
        m_onNtrsState(isNtrsRegistered());
    }
}

void TransportManager::OnTcpConnected(tcppunch_context_t* ctx, tcppunch_status_t status, const char* peer_id,
                                      evutil_socket_t sock, tcppunch_role_t role, void* user_data) {
    auto* self = static_cast<TransportManager*>(user_data);
    if (self != nullptr) {
        self->handleTcpConnected(ctx, status, peer_id, sock, role);
    }
}

void TransportManager::handleTcpConnected(tcppunch_context_t* ctx, tcppunch_status_t status, const char* peer_id,
                                          evutil_socket_t sock, tcppunch_role_t role) {
    const std::string peer = peer_id ? peer_id : "";
    const bool isV6 = (ctx != nullptr && tcppunch_context_get_af(ctx) == TCPPUNCH_AF_INET6);
    const std::string protoName = isV6 ? "TCP IPv6" : "TCP IPv4";
    const char* roleName = (role == TCPPUNCH_ROLE_DIRECT)
                               ? "DIRECT"
                               : (role == TCPPUNCH_ROLE_SIMULTANEOUS ? "SIMULTANEOUS" : "PASSIVE");

    if (m_registerNtrs && !m_connectActive) {
        if (status == TCPPUNCH_STATUS_OK && sock != TCPPUNCH_INVALID_SOCKET) {
            std::string remoteIp;
            uint16_t remotePort = 0;
            ExtractPeerEndpoint(sock, remoteIp, remotePort);
            MOLE_LOG_INFO("TRANSPORT", "TCP inbound connection established from peer [", peer, "] via ", protoName,
                          " (Role=", roleName, ", sock=", sock,
                          (remoteIp.empty() ? "" : ", remote=" + remoteIp + ":" + std::to_string(remotePort)), ")");
            auto stream = std::make_shared<TcpStreamWrapper>(m_loop->loop(), sock, ++m_nextStreamId,
                                                             /*isDirect=*/false, std::move(remoteIp), remotePort);
            if (m_onIncomingStream) {
                m_onIncomingStream(stream);
            } else {
                stream->close();
            }
        } else {
            MOLE_LOG_WARN("TRANSPORT", "TCP inbound connection failed or rejected (", protoName, ", Role=", roleName,
                          ", status=", status, ")");
            if (sock != TCPPUNCH_INVALID_SOCKET) {
                evutil_closesocket(sock);
            }
        }
        return;
    }

    if (isV6) {
        m_tcpConnectPendingV6 = false;
    } else {
        m_tcpConnectPendingV4 = false;
    }

    if (status == TCPPUNCH_STATUS_OK && sock != TCPPUNCH_INVALID_SOCKET) {
        if (m_sessionConnected) {
            MOLE_LOG_INFO("TRANSPORT", "Discarding late ", protoName, " connection for peer [", peer, "]");
            evutil_closesocket(sock);
            return;
        }
        std::string remoteIp;
        uint16_t remotePort = 0;
        ExtractPeerEndpoint(sock, remoteIp, remotePort);
        MOLE_LOG_INFO("TRANSPORT", "Hole punch SUCCESS via ", protoName, "! Role=", roleName, ", sock=", sock,
                      " (peer: ", peer, ")");
        auto stream = std::make_shared<TcpStreamWrapper>(m_loop->loop(), sock, ++m_nextStreamId,
                                                         /*isDirect=*/false, std::move(remoteIp), remotePort);
        handleConnectionSuccess(stream, protoName);
        return;
    }

    MOLE_LOG_WARN("TRANSPORT", protoName, " hole punch attempt failed (status=", status, ")");
    if (sock != TCPPUNCH_INVALID_SOCKET) {
        evutil_closesocket(sock);
    }

    if (m_sessionConnected) {
        return;
    }

    const tcppunch_af_t af = isV6 ? TCPPUNCH_AF_INET6 : TCPPUNCH_AF_INET;
    if (hasRemainingTcpCandidates(af)) {
        MOLE_LOG_INFO("TRANSPORT", "Trying next ", protoName, " route candidate...");
        launchNextTcpPunch(af);
        return;
    }

    // Current TCP lane exhausted; accelerate subsequent lanes if idle
    if (!isV6) {
        if (hasRemainingTcpCandidates(TCPPUNCH_AF_INET6) && !m_tcpConnectPendingV6) {
            MOLE_LOG_INFO("TRANSPORT", "TCP IPv4 lane exhausted; accelerating TCP IPv6 launch immediately");
            if (m_tcpV6Timer) m_tcpV6Timer->stop();
            launchNextTcpPunch(TCPPUNCH_AF_INET6);
            return;
        }
        if (!m_tcpConnectPendingV6 && hasAnyRemainingUtpCandidates() && !m_utpConnectPendingV4 &&
            !m_utpConnectPendingV6) {
            MOLE_LOG_INFO("TRANSPORT", "TCP IPv4 lane exhausted; accelerating uTP launch immediately");
            if (m_utpTimer) m_utpTimer->stop();
            launchUtpLanes();
            return;
        }
    } else {
        if (!m_tcpConnectPendingV4 && hasAnyRemainingUtpCandidates() && !m_utpConnectPendingV4 &&
            !m_utpConnectPendingV6) {
            MOLE_LOG_INFO("TRANSPORT", "TCP IPv6 lane exhausted; accelerating uTP fallback launch immediately");
            if (m_utpTimer) m_utpTimer->stop();
            launchUtpLanes();
            return;
        }
    }

    maybeNotifyAllRoutesFailed(UTP_STATUS_IO, protoName + " hole punch failed");
}

bool TransportManager::checkLocalIpv6Support() {
    tcppunch_endpoint_t candidates[4];
    const int count = tcppunch_gather_local_candidates(0, TCPPUNCH_AF_INET6, candidates, 4);
    if (count > 0) {
        MOLE_LOG_INFO("TRANSPORT", "Detected valid local IPv6 address: ", candidates[0].ip);
        return true;
    }
    return false;
}

std::vector<ChannelRouteInfo> TransportManager::channelRoutes() const {
    std::lock_guard<std::mutex> lock(m_routesMutex);
    return m_channelRoutes;
}

void TransportManager::updateChannelRouteState(const std::string& routeId, const std::string& transport,
                                               const std::string& addressFamily, const std::string& ntrsEndpoint,
                                               bool alive) {
    if (routeId.empty() || ntrsEndpoint.empty()) {
        return;
    }
    ChannelRouteInfo updated;
    updated.routeId = routeId;
    updated.transport = transport;
    updated.addressFamily = addressFamily;
    updated.peerId = m_localPeerId;
    updated.ntrsEndpoint = ntrsEndpoint;
    updated.alive = alive;

    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(m_routesMutex);
        auto it = std::find_if(m_channelRoutes.begin(), m_channelRoutes.end(),
                               [&](const ChannelRouteInfo& item) { return item.routeId == routeId; });
        if (it == m_channelRoutes.end()) {
            m_channelRoutes.push_back(updated);
            changed = true;
        } else {
            if (it->alive != updated.alive || it->ntrsEndpoint != updated.ntrsEndpoint ||
                it->peerId != updated.peerId) {
                changed = true;
            }
            *it = updated;
        }
    }
    if (changed && m_onChannelRoute) {
        m_onChannelRoute(updated);
    }
}

bool TransportManager::init(bool enableP2p) {
    m_stopping = false;
    if (const int err = InitializeSocketRuntime(); err != 0) {
        MOLE_LOG_ERROR("TRANSPORT", "Winsock initialization failed: ", err);
        return false;
    }
    m_p2pInitialized = enableP2p;
    m_loop = std::make_unique<ev::EventLoop>();
    m_taskSignal = std::make_unique<ev::SingleAsync>(m_loop->loop(), [this]() {
        for (;;) {
            std::function<void()> task;
            {
                std::lock_guard<std::mutex> lock(m_taskMutex);
                if (m_tasks.empty()) break;
                task = std::move(m_tasks.front());
                m_tasks.pop();
            }
            task();
        }
    });
    if (!m_taskSignal->start()) {
        MOLE_LOG_ERROR("TRANSPORT", "Failed to start event loop dispatcher");
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(m_taskMutex);
        m_acceptTasks = true;
    }

    if (!enableP2p) {
        m_localHasIpv6 = m_config.enableIpv6;
        MOLE_LOG_INFO("TRANSPORT", "Initialized TransportManager in direct-only TCP mode (P2P disabled)");
        return true;
    }

    m_utpOptions.event_base = m_loop->loop();
    m_utpOptions.peer_id = m_localPeerId.c_str();
    m_utpOptions.log_sink = OnUtpLog;
    m_utpOptions.log_level = UTP_LOG_LEVEL_INFO;
    // Middleboxes can clear DF and fragment probes, falsely confirming a larger MTU.
    m_utpOptions.enable_dplpmtud = false;
    m_utpOptions.initial_max_streams_bidi = 100;
    m_utpOptions.initial_max_data = 16 * 1024 * 1024;
    m_utpOptions.initial_max_stream_data_bidi_local = 4 * 1024 * 1024;
    m_utpOptions.initial_max_stream_data_bidi_remote = 4 * 1024 * 1024;

    const bool wantIpv6 = m_config.enableIpv6 && checkLocalIpv6Support();
    if (!wantIpv6) {
        MOLE_LOG_INFO("TRANSPORT", "IPv6 not available locally or disabled");
    }

    m_utpContextV4 = createAndBindUtpContext(false, m_boundPortV4);
    if (wantIpv6) {
        m_utpContextV6 = createAndBindUtpContext(true, m_boundPortV6);
    }
    if (m_utpContextV4 == nullptr && m_utpContextV6 == nullptr) {
        MOLE_LOG_ERROR("TRANSPORT", "Failed to initialize both IPv4 and IPv6 UTP contexts");
        return false;
    }

    m_tcppunchCallbacks.on_keepalive_state = &TransportManager::OnTcpKeepaliveState;
    m_tcppunchCallbacks.on_connected = &TransportManager::OnTcpConnected;
    m_tcppunchCallbacks.user_data = this;

    // 1. Create IPv4 libtcppunch context when TCP punching is enabled
    if (m_config.transport != TransportPreference::kUtp) {
        m_tcppunchContextV4 = tcppunch_context_create(m_loop->loop(), TCPPUNCH_AF_INET, &m_tcppunchCallbacks);
        if (m_tcppunchContextV4 == nullptr) {
            MOLE_LOG_WARN("TRANSPORT", "Failed to create libtcppunch IPv4 context");
        } else {
            ConfigureTcpPunchLog(m_tcppunchContextV4, m_config.logLevel);
            MOLE_LOG_INFO("TRANSPORT", "libtcppunch IPv4 context created (bound port: ",
                          tcppunch_context_get_bind_port(m_tcppunchContextV4), ")");
        }
    }

    // 2. Create IPv6 libtcppunch context if supported
    if (wantIpv6 && m_config.transport != TransportPreference::kUtp) {
        m_tcppunchContextV6 = tcppunch_context_create(m_loop->loop(), TCPPUNCH_AF_INET6, &m_tcppunchCallbacks);
        if (m_tcppunchContextV6 != nullptr) {
            ConfigureTcpPunchLog(m_tcppunchContextV6, m_config.logLevel);
            MOLE_LOG_INFO("TRANSPORT", "libtcppunch IPv6 context created (bound port: ",
                          tcppunch_context_get_bind_port(m_tcppunchContextV6), ")");
        } else {
            MOLE_LOG_WARN("TRANSPORT", "Failed to create libtcppunch IPv6 context");
        }
    }

    m_localHasIpv6 = (m_utpContextV6 != nullptr || m_tcppunchContextV6 != nullptr);

static_assert(UTP_OBFUSCATION_KEYSET_SLOT_COUNT == ObfuscationKeyset::kSlotCount,
              "utp obfuscation slot count mismatch");
static_assert(UTP_OBFUSCATION_SEED_SIZE == ObfuscationKeyset::kSeedSize,
              "utp obfuscation seed size mismatch");
static_assert(TCPPUNCH_OBFUSCATION_KEYSET_SLOT_COUNT == ObfuscationKeyset::kSlotCount,
              "tcppunch obfuscation slot count mismatch");
static_assert(TCPPUNCH_OBFUSCATION_SEED_SIZE == ObfuscationKeyset::kSeedSize,
              "tcppunch obfuscation seed size mismatch");

    if (m_config.upnpEnabled) {
        m_upnpManager = std::make_unique<UpnpManager>(m_loop.get(), m_config.upnpLeaseSeconds,
                                                      m_config.upnpCheckIntervalSeconds);
    }

    if (m_hasObfuscationKeyset && !applyObfuscationKeysetToContexts()) {
        return false;
    }

    return true;
}

utp_context_t* TransportManager::createAndBindUtpContext(bool isV6, uint16_t& outPort) {
    outPort = 0;
    const char* afLabel = isV6 ? "IPv6" : "IPv4";
    const char* bindAddr = isV6 ? "::" : "0.0.0.0";

    utp_context_t* ctx = nullptr;
    const utp_status_t status = utp_context_create(&m_utpOptions, &ctx);
    if (status != UTP_STATUS_OK || ctx == nullptr) {
        MOLE_LOG_WARN("TRANSPORT", "Failed to create UTP ", afLabel, " context (status: ", status, ")");
        return nullptr;
    }

    utp_status_t bindStatus = utp_context_bind(ctx, bindAddr, m_config.bindPort, nullptr, &outPort);
    if (bindStatus != UTP_STATUS_OK && m_config.bindPort != 0) {
        MOLE_LOG_WARN("TRANSPORT", "Failed to bind UTP ", afLabel, " UDP port ", m_config.bindPort,
                      " (status=", bindStatus, "); falling back to ephemeral port 0");
        bindStatus = utp_context_bind(ctx, bindAddr, 0, nullptr, &outPort);
    }
    if (bindStatus != UTP_STATUS_OK) {
        MOLE_LOG_WARN("TRANSPORT", "Failed to bind UTP ", afLabel, " UDP socket on ", bindAddr,
                      " (status=", bindStatus, ")");
        utp_context_destroy(ctx);
        outPort = 0;
        return nullptr;
    }

    UtpContextTag* tag = isV6 ? &m_utpTagV6 : &m_utpTagV4;
    utp_context_set_on_connected(ctx, OnUtpConnected, tag);
    utp_context_set_on_connect_error(ctx, OnUtpConnectError, tag);
    utp_context_set_on_new_connection(ctx, OnUtpNewConnection, tag);
    MOLE_LOG_INFO("TRANSPORT", "UTP ", afLabel, " Context bound to ", bindAddr, ":", outPort,
                  ", peer_id: ", m_localPeerId);
    return ctx;
}

bool TransportManager::applyObfuscationKeysetToContexts() {
    if (!m_hasObfuscationKeyset) {
        return true;
    }

    utp_obfuscation_keyset_t utpKs{};
    utpKs.epoch = m_obfuscationKeyset.epoch;
    tcppunch_obfuscation_keyset_t tcpKs{};
    tcpKs.epoch = m_obfuscationKeyset.epoch;

    for (size_t i = 0; i < ObfuscationKeyset::kSlotCount; ++i) {
        std::memcpy(utpKs.seeds[i], m_obfuscationKeyset.seeds[i].data(), ObfuscationKeyset::kSeedSize);
        std::memcpy(tcpKs.seeds[i], m_obfuscationKeyset.seeds[i].data(), ObfuscationKeyset::kSeedSize);
    }

    bool allOk = true;
    if (m_utpContextV4 != nullptr) {
        const utp_status_t st = utp_context_set_obfuscation_keyset(m_utpContextV4, &utpKs);
        if (st != UTP_STATUS_OK) {
            MOLE_LOG_ERROR("TRANSPORT", "utp_context_set_obfuscation_keyset(IPv4) failed (status=", st,
                           ", epoch=", m_obfuscationKeyset.epoch, ")");
            allOk = false;
        }
    }
    if (m_utpContextV6 != nullptr) {
        const utp_status_t st = utp_context_set_obfuscation_keyset(m_utpContextV6, &utpKs);
        if (st != UTP_STATUS_OK) {
            MOLE_LOG_ERROR("TRANSPORT", "utp_context_set_obfuscation_keyset(IPv6) failed (status=", st,
                           ", epoch=", m_obfuscationKeyset.epoch, ")");
            allOk = false;
        }
    }
    if (m_tcppunchContextV4 != nullptr) {
        if (tcppunch_context_set_obfuscation_keyset(m_tcppunchContextV4, &tcpKs) != 0) {
            MOLE_LOG_ERROR("TRANSPORT", "tcppunch_context_set_obfuscation_keyset(IPv4) failed (epoch=",
                           m_obfuscationKeyset.epoch, ")");
            allOk = false;
        }
    }
    if (m_tcppunchContextV6 != nullptr) {
        if (tcppunch_context_set_obfuscation_keyset(m_tcppunchContextV6, &tcpKs) != 0) {
            MOLE_LOG_ERROR("TRANSPORT", "tcppunch_context_set_obfuscation_keyset(IPv6) failed (epoch=",
                           m_obfuscationKeyset.epoch, ")");
            allOk = false;
        }
    }

    if (allOk && m_p2pInitialized) {
        MOLE_LOG_INFO("TRANSPORT", "Applied dynamic obfuscation keyset (epoch=", m_obfuscationKeyset.epoch, ")");
    }
    return allOk;
}

bool TransportManager::setObfuscationKeyset(const ObfuscationKeyset& keyset) {
    m_obfuscationKeyset = keyset;
    m_hasObfuscationKeyset = true;
    return applyObfuscationKeysetToContexts();
}

bool TransportManager::resolveStaticNtrsHosts() {
    m_resolvedNtrsIpV4.clear();
    m_resolvedNtrsIpV6.clear();
    m_resolvedNtrsTcpIpV4.clear();
    m_resolvedNtrsTcpIpV6.clear();

    MOLE_LOG_INFO("TRANSPORT", "Resolving NTRS server (", m_config.ntrsHost, ":", m_config.ntrsPort, ")...");
    if (m_utpContextV4 != nullptr &&
        ResolveHostnameStrictFamily(m_config.ntrsHost, m_config.ntrsPort, false, m_resolvedNtrsIpV4)) {
        MOLE_LOG_INFO("TRANSPORT", "Resolved NTRS IPv4: ", m_resolvedNtrsIpV4);
    }
    if (m_localHasIpv6 && m_utpContextV6 != nullptr &&
        ResolveHostnameStrictFamily(m_config.ntrsHost, m_config.ntrsPort, true, m_resolvedNtrsIpV6)) {
        MOLE_LOG_INFO("TRANSPORT", "Resolved NTRS IPv6: ", m_resolvedNtrsIpV6);
    }

    const std::string tcpHost = m_config.getNtrsTcpHost();
    MOLE_LOG_INFO("TRANSPORT", "Resolving NTRS-TCP server (", tcpHost, ":", m_config.ntrsTcpPort, ")...");
    if (tcpHost == m_config.ntrsHost && !m_resolvedNtrsIpV4.empty()) {
        m_resolvedNtrsTcpIpV4 = m_resolvedNtrsIpV4;
    } else if (!ResolveHostnameStrictFamily(tcpHost, m_config.ntrsTcpPort, false, m_resolvedNtrsTcpIpV4)) {
        MOLE_LOG_WARN("TRANSPORT", "Failed to resolve NTRS-TCP IPv4: ", tcpHost);
    }
    if (!m_resolvedNtrsTcpIpV4.empty()) {
        MOLE_LOG_INFO("TRANSPORT", "Resolved NTRS-TCP IPv4: ", m_resolvedNtrsTcpIpV4);
    }

    if (m_localHasIpv6) {
        if (tcpHost == m_config.ntrsHost && !m_resolvedNtrsIpV6.empty()) {
            m_resolvedNtrsTcpIpV6 = m_resolvedNtrsIpV6;
        } else {
            ResolveHostnameStrictFamily(tcpHost, m_config.ntrsTcpPort, true, m_resolvedNtrsTcpIpV6);
        }
        if (!m_resolvedNtrsTcpIpV6.empty()) {
            MOLE_LOG_INFO("TRANSPORT", "Resolved NTRS-TCP IPv6: ", m_resolvedNtrsTcpIpV6);
        }
    }

    if (m_resolvedNtrsIpV4.empty() && m_resolvedNtrsIpV6.empty() && m_resolvedNtrsTcpIpV4.empty() &&
        m_resolvedNtrsTcpIpV6.empty()) {
        MOLE_LOG_ERROR("TRANSPORT", "Failed to resolve any NTRS IPv4/IPv6 endpoint for host: ", m_config.ntrsHost);
        return false;
    }
    return true;
}

bool TransportManager::start() {
    return startAsDaemon();
}

void TransportManager::resolveNatHost() {
    if (m_config.natHost.empty() || m_natDnsResolving || m_stopping) return;
    if (!m_natDnsBase) {
        m_natDnsBase = evdns_base_new(m_loop->loop(), EVDNS_BASE_INITIALIZE_NAMESERVERS);
        if (!m_natDnsBase) {
            MOLE_LOG_WARN("TRANSPORT", "Failed to initialize NAT DNS resolver");
            scheduleNatResolveRetry();
            return;
        }
    }
    MOLE_LOG_INFO("TRANSPORT", "Resolving NAT server asynchronously: ", m_config.natHost);
    evutil_addrinfo hints{};
    hints.ai_family = m_utpContextV4 && m_utpContextV6 ? AF_UNSPEC : (m_utpContextV6 ? AF_INET6 : AF_INET);
    hints.ai_socktype = SOCK_DGRAM;
    m_natDnsResolving = true;
    auto* request = evdns_getaddrinfo(m_natDnsBase, m_config.natHost.c_str(), nullptr, &hints,
                                      &TransportManager::OnNatResolved, this);
    if (m_natDnsResolving) m_natDnsRequest = request;
}

void TransportManager::OnNatResolved(int result, evutil_addrinfo* addresses, void* arg) {
    auto* self = static_cast<TransportManager*>(arg);
    self->m_natDnsRequest = nullptr;
    self->m_natDnsResolving = false;
    std::string v4, v6;
    if (!self->m_stopping && result == 0) {
        for (auto* addr = addresses; addr; addr = addr->ai_next) {
            char ip[INET6_ADDRSTRLEN]{};
            if (addr->ai_family == AF_INET && self->m_utpContextV4 && v4.empty()) {
                const auto* a = reinterpret_cast<const sockaddr_in*>(addr->ai_addr);
                if (inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip))) v4 = ip;
            } else if (addr->ai_family == AF_INET6 && self->m_utpContextV6 && v6.empty()) {
                const auto* a = reinterpret_cast<const sockaddr_in6*>(addr->ai_addr);
                if (inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof(ip))) v6 = ip;
            }
        }
    }
    if (addresses) evutil_freeaddrinfo(addresses);
    if (self->m_stopping) return;
    if (v4.empty() && v6.empty()) {
        MOLE_LOG_WARN("TRANSPORT", "Failed to resolve NAT host: ", self->m_config.natHost);
        self->scheduleNatResolveRetry();
        return;
    }
    self->m_resolvedNatIpV4 = std::move(v4);
    self->m_resolvedNatIpV6 = std::move(v6);
    self->m_natResolveRetryCount = 0;
    self->probeNat();
}

void TransportManager::scheduleNatResolveRetry() {
    if (!m_registerNtrs || m_config.natHost.empty() || !m_loop) {
        return;
    }
    const uint32_t delayMs = ComputeNatResolveBackoffMs(m_natResolveRetryCount);
    if (m_natResolveRetryCount < 5u) {
        ++m_natResolveRetryCount;
    }
    MOLE_LOG_WARN("TRANSPORT", "Scheduling NAT host (", m_config.natHost, ") DNS retry in ", delayMs, "ms...");
    if (!m_natResolveTimer) {
        m_natResolveTimer = std::make_shared<ev::EventTimer>();
        m_natResolveTimer->reset(m_loop->loop(), [this]() {
            if (!m_registerNtrs || (m_utpContextV4 == nullptr && m_utpContextV6 == nullptr)) {
                return;
            }
            resolveNatHost();
        });
    }
    m_natResolveTimer->start(delayMs, 0);
}

void TransportManager::startNetworkPrep() {
    m_startingPrep = true;
    m_upnpPending = false;
    m_waitForNatV6InClientPrep = false;

    resolveNatHost();

    setupUpnp();

    if (!m_registerNtrs) {
        m_waitForNatV6InClientPrep = (!m_natProbePendingV4 && !m_upnpPending && m_natProbePendingV6);
    }
    m_startingPrep = false;
    checkPrepProgress();
}

void TransportManager::checkPrepProgress() {
    if (m_startingPrep || m_probingNat) {
        return;
    }
    if (m_registerNtrs) {
        if (!m_ntrsStartedV4 && !m_natProbePendingV4 && !m_upnpPending) {
            m_ntrsStartedV4 = true;
            registerNtrsUtp(false);
            startTcpKeepaliveOnce(false);
        }
        if (!m_ntrsStartedV6 && !m_natProbePendingV6) {
            m_ntrsStartedV6 = true;
            registerNtrsUtp(true);
            startTcpKeepaliveOnce(true);
        }
        if (m_ntrsStartedV4 && m_ntrsStartedV6) {
            m_prepCompleted = true;
        }
        return;
    }

    if (!m_prepCompleted && !m_natProbePendingV4 && !m_upnpPending &&
        (!m_waitForNatV6InClientPrep || !m_natProbePendingV6)) {
        m_prepCompleted = true;
        if (m_onPrepComplete) {
            m_onPrepComplete();
        }
    }
}

bool TransportManager::startAsDaemon() {
    if (!m_p2pInitialized || (m_utpContextV4 == nullptr && m_utpContextV6 == nullptr)) {
        MOLE_LOG_WARN("TRANSPORT", "startAsDaemon called while P2P is disabled");
        return false;
    }
    m_registerNtrs = true;
    m_prepCompleted = false;
    m_startingPrep = false;
    m_upnpPending = false;
    m_waitForNatV6InClientPrep = false;
    m_ntrsStartedV4 = false;
    m_ntrsStartedV6 = false;
    m_ntrsRegistrationPendingV4 = false;
    m_ntrsRegistrationPendingV6 = false;
    m_natInfoV4 = {};
    m_natInfoV6 = {};
    m_registeredNatInfoV4 = {};
    m_registeredNatInfoV6 = {};
    m_tcpKeepaliveStartedV4 = false;
    m_tcpKeepaliveStartedV6 = false;
    m_natResolveRetryCount = 0;
    if (m_natResolveTimer) {
        m_natResolveTimer->stop();
        m_natResolveTimer.reset();
    }
    m_resolvedNatIpV4.clear();
    m_resolvedNatIpV6.clear();

    if (!resolveStaticNtrsHosts()) {
        return false;
    }

    // Launch NAT probe (V4/V6) and IPv4 UPnP in parallel
    startNetworkPrep();
    return true;
}

bool TransportManager::startAsClient(bool resolveStaticNtrs) {
    m_registerNtrs = false;
    m_prepCompleted = false;
    m_startingPrep = false;
    m_upnpPending = false;
    m_waitForNatV6InClientPrep = false;
    m_resolvedNatIpV4.clear();
    m_resolvedNatIpV6.clear();

    if (resolveStaticNtrs) {
        if (!resolveStaticNtrsHosts()) {
            return false;
        }
    }

    startNetworkPrep();
    return true;
}

void TransportManager::probeNat() {
    m_probingNat = true;

    auto startProbe = [this](bool isV6, utp_context_t* ctx, const std::string& natIp, UtpContextTag* tag) {
        if (ctx == nullptr || natIp.empty()) {
            return;
        }
        bool& pending = isV6 ? m_natProbePendingV6 : m_natProbePendingV4;
        if (pending) {
            return;
        }
        pending = true;

        MOLE_LOG_INFO("TRANSPORT", "[Step 1/", (m_registerNtrs ? "3" : "2"), "] Initiating ",
                      (isV6 ? "IPv6" : "IPv4"), " NAT probe to ", natIp, ":", m_config.natPort, "...");

        utp_nat_probe_options_t probeOpts = UTP_NAT_PROBE_OPTIONS_INIT;
        probeOpts.nat_service_address = natIp.c_str();
        probeOpts.nat_service_port = m_config.natPort;
        probeOpts.phase_timeout_ms = 3000;

        const utp_status_t status = utp_context_probe_nat(
            ctx, &probeOpts,
            [](utp_context_t* c, utp_status_t st, const utp_nat_probe_result_t* res, void* u) {
                (void)c;
                auto* t = static_cast<UtpContextTag*>(u);
                if (t != nullptr && t->self != nullptr) {
                    t->self->onNatProbeComplete(t->isV6, st, res);
                }
            },
            tag);

        if (status != UTP_STATUS_OK) {
            pending = false;
            MOLE_LOG_WARN("TRANSPORT", "Failed to start ", (isV6 ? "IPv6" : "IPv4"),
                          " NAT probe task (status: ", status, ")");
        }
    };

    startProbe(false, m_utpContextV4, m_resolvedNatIpV4, &m_utpTagV4);
    startProbe(true, m_utpContextV6, m_resolvedNatIpV6, &m_utpTagV6);

    m_probingNat = false;
    checkPrepProgress();
}

void TransportManager::onNatProbeComplete(bool isV6, utp_status_t status, const utp_nat_probe_result_t* result) {
    (isV6 ? m_natProbePendingV6 : m_natProbePendingV4) = false;
    const char* afLabel = isV6 ? "IPv6" : "IPv4";
    if (status == UTP_STATUS_OK && result != nullptr) {
        char mappedIp[INET6_ADDRSTRLEN] = {0};
        if (result->address_family == 4) {
            inet_ntop(AF_INET, result->primary_mapped_endpoint.address.ipv4, mappedIp, sizeof(mappedIp));
        } else {
            inet_ntop(AF_INET6, result->primary_mapped_endpoint.address.ipv6, mappedIp, sizeof(mappedIp));
        }

        MOLE_LOG_INFO("TRANSPORT", afLabel, " NAT probe complete! Class: [", NatClassToString(result->nat_class),
                      "], Public mapped endpoint: ", mappedIp, ":", result->primary_mapped_endpoint.port,
                      ", RTT: ", result->primary_rtt_ms, "ms");
        m_hasNatProbeSucceeded = true;

        auto& natInfo = isV6 ? m_natInfoV6 : m_natInfoV4;
        const bool natClassChanged = natInfo.natClass != result->nat_class;
        natInfo.natClass = result->nat_class;
        const auto& endpoint = result->primary_mapped_endpoint;
        natInfo.endpoint = endpoint.family == (isV6 ? 6 : 4) && endpoint.port != 0 ? endpoint : utp_endpoint_t{};

        tcppunch_context_t* tcpCtx = isV6 ? m_tcppunchContextV6 : m_tcppunchContextV4;
        if (tcpCtx != nullptr && natClassChanged) {
            tcppunch_context_set_nat_class(tcpCtx, static_cast<tcppunch_nat_class_t>(result->nat_class));
        }
        const bool started = isV6 ? m_ntrsStartedV6 : m_ntrsStartedV4;
        const bool pending = isV6 ? m_ntrsRegistrationPendingV6 : m_ntrsRegistrationPendingV4;
        const auto& registered = isV6 ? m_registeredNatInfoV6 : m_registeredNatInfoV4;
        if (m_registerNtrs && started && !pending && natInfo != registered) {
            registerNtrsUtp(isV6);
        }
    } else {
        MOLE_LOG_WARN("TRANSPORT", afLabel, " NAT probe timed out or failed (status: ", status, ")");
    }

    if (m_onNatProbe) {
        m_onNatProbe(status, result);
    }

    // Schedule periodic NAT probe every 5 minutes (300 seconds) for daemons (without restarting UPnP/TCP keepalive)
    if (m_registerNtrs && !m_natTimer) {
        m_natTimer = std::make_shared<ev::EventTimer>();
        m_natTimer->reset(m_loop->loop(), [this]() {
            MOLE_LOG_INFO("TRANSPORT", "Executing periodic scheduled NAT probe...");
            if (!m_config.natHost.empty() && ((m_utpContextV4 != nullptr && m_resolvedNatIpV4.empty()) ||
                                              (m_utpContextV6 != nullptr && m_resolvedNatIpV6.empty()))) {
                resolveNatHost();
            } else {
                probeNat();
            }
        });
        m_natTimer->start(300000, 300000);
    }

    checkPrepProgress();
}

void TransportManager::setupUpnp() {
    const uint16_t udpPort = (m_config.transport != TransportPreference::kTcp && m_utpContextV4) ? m_boundPortV4 : 0;
    const uint16_t tcpPort = (m_config.transport != TransportPreference::kUtp && m_tcppunchContextV4)
                                 ? tcppunch_context_get_bind_port(m_tcppunchContextV4) : 0;
    if (!m_config.upnpEnabled || m_upnpManager == nullptr || (udpPort == 0 && tcpPort == 0)) {
        m_upnpPending = false;
        MOLE_LOG_INFO("TRANSPORT", "[Step 2/", (m_registerNtrs ? "3" : "2"),
                      "] UPnP disabled or IPv4 uTP unavailable, skipping UPnP");
        return;
    }

    m_upnpPending = true;
    MOLE_LOG_INFO("TRANSPORT", "[Step 2/", (m_registerNtrs ? "3" : "2"), "] Initiating UPnP mapping (UDP ",
                  udpPort, ", TCP ", tcpPort, ")...");
    m_upnpManager->requestMapping(udpPort, tcpPort, [this](const UpnpManager::Mappings& mappings) {
        onUpnpComplete(mappings);
    });
}

void TransportManager::onUpnpComplete(const UpnpManager::Mappings& mappings) {
    const bool initialMapping = m_upnpPending;
    m_upnpPending = false;
    if (m_utpContextV4 != nullptr) {
        const utp_status_t st = utp_context_set_ntrs_upnp_mappings(m_utpContextV4,
                                                                  mappings.udp ? &*mappings.udp : nullptr,
                                                                  mappings.udp ? 1 : 0);
        if (st != UTP_STATUS_OK) {
            MOLE_LOG_WARN("TRANSPORT", "utp_context_set_ntrs_upnp_mappings(IPv4) failed (status=", st, ")");
        } else if (mappings.udp) {
            MOLE_LOG_INFO("TRANSPORT", "UDP UPnP mapping applied to libutp");
        }
    }
    if (m_tcppunchContextV4 != nullptr) {
        const int st = tcppunch_context_set_upnp_mappings(m_tcppunchContextV4,
                                                           mappings.tcp ? &*mappings.tcp : nullptr,
                                                           mappings.tcp ? 1 : 0);
        if (st != 0) {
            MOLE_LOG_WARN("TRANSPORT", "tcppunch_context_set_upnp_mappings failed (status=", st, ")");
        } else if (mappings.tcp) {
            MOLE_LOG_INFO("TRANSPORT", "TCP UPnP mapping applied to libtcppunch");
        }
    }
    if (!mappings.udp && !mappings.tcp) {
        MOLE_LOG_INFO("TRANSPORT", "UPnP mapping not available or failed; proceeding with normal P2P punch");
    }

    if (!initialMapping && m_registerNtrs && m_ntrsRegisteredV4 && !m_ntrsRegistrationPendingV4) {
        registerNtrsUtp(false);
    } else if (!initialMapping && m_registerNtrs && m_ntrsRegistrationPendingV4) {
        m_upnpRegistrationDirty = true;
    }

    checkPrepProgress();
}

void TransportManager::registerNtrsUtp(bool isV6) {
    if (m_config.transport == TransportPreference::kTcp) return;
    utp_context_t* ctx = isV6 ? m_utpContextV6 : m_utpContextV4;
    const std::string& ntrsIp = isV6 ? m_resolvedNtrsIpV6 : m_resolvedNtrsIpV4;
    if (ctx == nullptr || ntrsIp.empty()) {
        return;
    }
    bool& pending = isV6 ? m_ntrsRegistrationPendingV6 : m_ntrsRegistrationPendingV4;
    if (pending) return;

    const char* afLabel = isV6 ? "IPv6" : "IPv4";
    MOLE_LOG_INFO("TRANSPORT", "[Step 3/3] Registering uTP ", afLabel, " to NTRS at ", ntrsIp, ":", m_config.ntrsPort,
                  " (peer_id: ", m_localPeerId, ")...");

    utp_ntrs_register_options_t regOpts = UTP_NTRS_REGISTER_OPTIONS_INIT;
    regOpts.ntrs_address = ntrsIp.c_str();
    regOpts.ntrs_port = m_config.ntrsPort;
    regOpts.timeout_ms = 3000;
    regOpts.retries = 3;
    regOpts.keepalive_interval_ms = 15000;
    regOpts.keepalive_timeout_ms = 3000;

    UtpContextTag* tag = isV6 ? &m_utpTagV6 : &m_utpTagV4;
    const utp_status_t status = utp_context_register_ntrs(
        ctx, &regOpts,
        [](utp_context_t* c, utp_status_t st, const utp_ntrs_register_result_t* res, void* u) {
            (void)c;
            auto* t = static_cast<UtpContextTag*>(u);
            if (t != nullptr && t->self != nullptr) {
                t->self->onNtrsRegisterResult(t->isV6, st, res);
            }
        },
        tag);

    if (status == UTP_STATUS_OK) {
        pending = true;
        if (!isV6) m_upnpRegistrationDirty = false;
        (isV6 ? m_registeredNatInfoV6 : m_registeredNatInfoV4) = isV6 ? m_natInfoV6 : m_natInfoV4;
    } else {
        MOLE_LOG_ERROR("TRANSPORT", "Failed to initiate NTRS ", afLabel, " registration (status: ", status, ")");
        scheduleNtrsReconnect(isV6);
    }
}

void TransportManager::startTcpKeepaliveOnce(bool isV6) {
    if (m_config.transport == TransportPreference::kUtp) return;
    bool& startedFlag = isV6 ? m_tcpKeepaliveStartedV6 : m_tcpKeepaliveStartedV4;
    if (startedFlag) {
        return;
    }
    startedFlag = true;

    if (!isV6) {
        if (m_tcppunchContextV4 != nullptr && !m_resolvedNtrsTcpIpV4.empty()) {
            tcppunch_listen_options_t listenOpts = TCPPUNCH_LISTEN_OPTIONS_INIT;
            listenOpts.local_peer_id = m_localPeerId.c_str();
            listenOpts.ntrs_host = m_resolvedNtrsTcpIpV4.c_str();
            listenOpts.ntrs_port = m_config.ntrsTcpPort;
            listenOpts.keepalive_interval_ms = 15000;
            const int rc = tcppunch_context_listen(m_tcppunchContextV4, &listenOpts);
            if (rc != 0) {
                MOLE_LOG_WARN("TRANSPORT", "tcppunch_context_listen IPv4 failed (rc: ", rc, ")");
            } else {
                MOLE_LOG_INFO("TRANSPORT", "libtcppunch listen & keepalive IPv4 started towards ",
                              m_resolvedNtrsTcpIpV4, ":", m_config.ntrsTcpPort);
            }
        }
        return;
    }

    if (m_tcppunchContextV6 != nullptr && !m_resolvedNtrsTcpIpV6.empty()) {
        tcppunch_listen_options_t listenOpts = TCPPUNCH_LISTEN_OPTIONS_INIT;
        listenOpts.local_peer_id = m_localPeerId.c_str();
        listenOpts.ntrs_host = m_resolvedNtrsTcpIpV6.c_str();
        listenOpts.ntrs_port = m_config.ntrsTcpPort;
        listenOpts.keepalive_interval_ms = 15000;
        const int rc = tcppunch_context_listen(m_tcppunchContextV6, &listenOpts);
        if (rc != 0) {
            MOLE_LOG_WARN("TRANSPORT", "tcppunch_context_listen IPv6 failed (rc: ", rc, ")");
        } else {
            MOLE_LOG_INFO("TRANSPORT", "libtcppunch listen & keepalive IPv6 started towards ",
                          m_resolvedNtrsTcpIpV6, ":", m_config.ntrsTcpPort);
        }
    }
}

void TransportManager::onNtrsRegisterResult(bool isV6, utp_status_t status, const utp_ntrs_register_result_t* result) {
    (isV6 ? m_ntrsRegistrationPendingV6 : m_ntrsRegistrationPendingV4) = false;
    const std::string routeId = isV6 ? "utp-v6" : "utp-v4";
    const std::string af = isV6 ? "ipv6" : "ipv4";
    const char* afLabel = isV6 ? "IPv6" : "IPv4";
    const std::string& ntrsIp = isV6 ? m_resolvedNtrsIpV6 : m_resolvedNtrsIpV4;
    const std::string ntrsEndpoint = FormatNtrsEndpoint(ntrsIp, m_config.ntrsPort);

    bool& registeredFlag = isV6 ? m_ntrsRegisteredV6 : m_ntrsRegisteredV4;
    uint32_t& delayMs = isV6 ? m_ntrsReconnectDelayMsV6 : m_ntrsReconnectDelayMsV4;

    if (status == UTP_STATUS_OK) {
        registeredFlag = true;
        delayMs = 1000;
        MOLE_LOG_INFO("TRANSPORT", "NTRS ", afLabel, " Registered successfully! Peer ID [", m_localPeerId,
                      "] is online");
        updateChannelRouteState(routeId, "utp", af, ntrsEndpoint, true);

        if (m_onNtrsState) {
            m_onNtrsState(isNtrsRegistered());
        }
        if ((!isV6 && m_upnpRegistrationDirty) || (isV6 ? m_natInfoV6 : m_natInfoV4) !=
            (isV6 ? m_registeredNatInfoV6 : m_registeredNatInfoV4)) {
            registerNtrsUtp(isV6);
        }
    } else {
        registeredFlag = false;
        const uint16_t reason = result ? result->reason_code : 0;
        MOLE_LOG_WARN("TRANSPORT", "NTRS ", afLabel, " registration failed or disconnected (status: ", status,
                      ", reason: ", reason, ")");
        updateChannelRouteState(routeId, "utp", af, ntrsEndpoint, false);

        if (m_onNtrsState) {
            m_onNtrsState(isNtrsRegistered());
        }
        scheduleNtrsReconnect(isV6);
    }
}

void TransportManager::scheduleNtrsReconnect(bool isV6) {
    uint32_t& delayMs = isV6 ? m_ntrsReconnectDelayMsV6 : m_ntrsReconnectDelayMsV4;
    std::shared_ptr<ev::EventTimer>& timer = isV6 ? m_reconnectTimerV6 : m_reconnectTimerV4;
    const char* afLabel = isV6 ? "IPv6" : "IPv4";

    MOLE_LOG_INFO("TRANSPORT", "Scheduling NTRS ", afLabel, " reconnect in ", delayMs, "ms...");

    if (!timer) {
        timer = std::make_shared<ev::EventTimer>();
    }

    timer->reset(m_loop->loop(), [this, isV6, afLabel]() {
        MOLE_LOG_INFO("TRANSPORT", "Reconnecting uTP ", afLabel, " to NTRS...");
        registerNtrsUtp(isV6);
    });

    timer->start(delayMs, 0);
    delayMs = (std::min)(delayMs * 2, 30000u);
}

bool TransportManager::hasRemainingTcpCandidates(tcppunch_af_t af) const noexcept {
    if (af == TCPPUNCH_AF_INET6) {
        return m_tcpV6NextIdx < m_tcpV6Candidates.size();
    }
    return m_tcpV4NextIdx < m_tcpV4Candidates.size();
}

bool TransportManager::hasRemainingUtpCandidates(bool isV6) const noexcept {
    return isV6 ? (m_utpV6NextIdx < m_utpV6Candidates.size()) : (m_utpV4NextIdx < m_utpV4Candidates.size());
}

bool TransportManager::hasAnyRemainingUtpCandidates() const noexcept {
    return hasRemainingUtpCandidates(false) || hasRemainingUtpCandidates(true);
}

void TransportManager::launchNextTcpPunch(tcppunch_af_t af) {
    const bool isV6 = (af == TCPPUNCH_AF_INET6);
    tcppunch_context_t* ctx = isV6 ? m_tcppunchContextV6 : m_tcppunchContextV4;
    const auto& candidates = isV6 ? m_tcpV6Candidates : m_tcpV4Candidates;
    size_t& nextIdx = isV6 ? m_tcpV6NextIdx : m_tcpV4NextIdx;
    const char* afStr = isV6 ? "TCP IPv6" : "TCP IPv4";

    if (ctx == nullptr) {
        MOLE_LOG_WARN("TRANSPORT", "Cannot launch ", afStr, ": context unavailable");
        nextIdx = candidates.size();
        return;
    }
    if (m_sessionConnected || nextIdx >= candidates.size()) {
        return;
    }

    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(m_connectDeadline - std::chrono::steady_clock::now()).count();
    if (remaining <= 0) return;
    const DialCandidate cand = candidates[nextIdx++];
    if (isV6) {
        m_tcpConnectPendingV6 = true;
    } else {
        m_tcpConnectPendingV4 = true;
    }

    tcppunch_target_t target = TCPPUNCH_TARGET_INIT;
    target.local_peer_id = m_localPeerId.c_str();
    target.target_peer_id = cand.peerId.c_str();
    target.ntrs_host = cand.ntrsIp.c_str();
    target.ntrs_port = cand.ntrsPort;
    if (m_config.transport == TransportPreference::kTcp) {
        target.timeout_ms = static_cast<uint32_t>(remaining);
    } else {
        target.timeout_ms = m_config.tcpTimeoutMs;
    }
    target.retries = 1;

    MOLE_LOG_INFO("TRANSPORT", "Initiating ", afStr, " hole punch route [", cand.routeId, "] to peer [", cand.peerId,
                  "] via NTRS-TCP ", cand.ntrsIp, ":", cand.ntrsPort, " (timeout: ", target.timeout_ms, "ms)...");

    const int rc = tcppunch_context_connect_peer(ctx, &target);
    if (rc != 0) {
        MOLE_LOG_WARN("TRANSPORT", "tcppunch_context_connect_peer ", afStr, " failed immediately (rc: ", rc, ")");
        if (isV6) {
            m_tcpConnectPendingV6 = false;
        } else {
            m_tcpConnectPendingV4 = false;
        }
        if (hasRemainingTcpCandidates(af)) {
            launchNextTcpPunch(af);
        } else {
            maybeNotifyAllRoutesFailed(UTP_STATUS_IO, std::string(afStr) + " punch initiation failed");
        }
    }
}

void TransportManager::launchUtpLanes() {
    if (hasRemainingUtpCandidates(false) && !m_utpConnectPendingV4) {
        launchNextUtpConnect(false);
        if (!m_sessionConnected && hasRemainingUtpCandidates(true) && !m_utpConnectPendingV6) {
            if (!m_utpV6Timer) m_utpV6Timer = std::make_shared<ev::EventTimer>();
            m_utpV6Timer->reset(m_loop->loop(), [this]() {
                if (!m_sessionConnected && !m_utpConnectPendingV6 && hasRemainingUtpCandidates(true)) {
                    MOLE_LOG_INFO("TRANSPORT", "Stagger timer fired (", m_config.tcpV6DelayMs,
                                  "ms): launching uTP IPv6 racing");
                    launchNextUtpConnect(true);
                }
            });
            m_utpV6Timer->start(m_config.tcpV6DelayMs, 0);
        }
    } else if (hasRemainingUtpCandidates(true) && !m_utpConnectPendingV6) {
        launchNextUtpConnect(true);
    }
}

void TransportManager::launchNextUtpConnect(bool isV6) {
    utp_context_t* ctx = isV6 ? m_utpContextV6 : m_utpContextV4;
    auto& candidates = isV6 ? m_utpV6Candidates : m_utpV4Candidates;
    size_t& nextIdx = isV6 ? m_utpV6NextIdx : m_utpV4NextIdx;
    bool& pendingFlag = isV6 ? m_utpConnectPendingV6 : m_utpConnectPendingV4;
    auto& syncFailedAttempts = isV6 ? m_utpSyncFailedAttemptsV6 : m_utpSyncFailedAttemptsV4;
    const char* afLabel = isV6 ? "uTP IPv6" : "uTP IPv4";

    if (ctx == nullptr) {
        MOLE_LOG_ERROR("TRANSPORT", "Cannot launch ", afLabel, ": context is null");
        nextIdx = candidates.size();
        return;
    }
    if (!m_connectActive || m_sessionConnected || pendingFlag || nextIdx >= candidates.size()) {
        return;
    }

    const DialCandidate cand = candidates[nextIdx++];
    pendingFlag = true;
    MOLE_LOG_INFO("TRANSPORT", "Initiating ", afLabel, " connect route [", cand.routeId, "] to peer [", cand.peerId,
                  "] via ", cand.ntrsIp, ":", cand.ntrsPort, "...");

    utp_connect_options_t connOpts = UTP_CONNECT_OPTIONS_INIT;
    connOpts.address = cand.ntrsIp.c_str();
    connOpts.port = cand.ntrsPort;
    connOpts.target_peer_id = cand.peerId.c_str();
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(m_connectDeadline - std::chrono::steady_clock::now()).count();
    if (remaining <= 0) { pendingFlag = false; return; }
    connOpts.timeout_ms = static_cast<uint32_t>(remaining);
    connOpts.retries = 2;
    // Keep libutp encryption off to avoid double encryption: authenticated encryption for PTY/auto
    // is applied uniformly over IMoleStream via EncryptedStreamWrapper (shared by both TCP and uTP).
    connOpts.encryption = UTP_ENCRYPTION_NONE;

    const utp_status_t status = utp_context_connect(ctx, &connOpts);
    if (status != UTP_STATUS_OK && pendingFlag) {
        MOLE_LOG_ERROR("TRANSPORT", "utp_context_connect (", afLabel, ") failed synchronously (status: ", status, ")");
        pendingFlag = false;
        syncFailedAttempts.emplace_back(cand.ntrsIp, cand.ntrsPort);
        if (hasRemainingUtpCandidates(isV6)) {
            launchNextUtpConnect(isV6);
        } else if (!isV6 && hasRemainingUtpCandidates(true) && !m_utpConnectPendingV6) {
            if (m_utpV6Timer) m_utpV6Timer->stop();
            launchNextUtpConnect(true);
        } else {
            maybeNotifyAllRoutesFailed(status, std::string("Failed to initiate ") + afLabel + " connect");
        }
    }
}

void TransportManager::maybeNotifyAllRoutesFailed(utp_status_t lastStatus, const std::string& lastErr) {
    if (!m_connectActive || m_sessionConnected || m_tcpConnectPendingV4 || m_tcpConnectPendingV6 ||
        m_utpConnectPendingV4 || m_utpConnectPendingV6 || m_directPending) {
        return;
    }
    if (hasRemainingTcpCandidates(TCPPUNCH_AF_INET) || hasRemainingTcpCandidates(TCPPUNCH_AF_INET6) ||
        hasAnyRemainingUtpCandidates()) {
        return;
    }
    m_connectActive = false;
    if (m_tcpV6Timer) m_tcpV6Timer->stop();
    if (m_utpTimer) m_utpTimer->stop();
    if (m_utpV6Timer) m_utpV6Timer->stop();
    if (m_overallTimeoutTimer) m_overallTimeoutTimer->stop();

    if (m_onConnectError) {
        m_onConnectError(lastStatus, lastErr);
    }
}

void TransportManager::handleConnectionSuccess(std::shared_ptr<IMoleStream> stream, const std::string& via) {
    if (m_sessionConnected || !m_connectActive) {
        MOLE_LOG_INFO("TRANSPORT", "Discarding late-arriving connection via ", via);
        if (stream) stream->close();
        return;
    }
    m_sessionConnected = true;
    m_connectActive = false;

    if (m_tcpV6Timer) m_tcpV6Timer->stop();
    if (m_utpTimer) m_utpTimer->stop();
    if (m_utpV6Timer) m_utpV6Timer->stop();
    if (m_overallTimeoutTimer) m_overallTimeoutTimer->stop();

    if (m_tcpConnectPendingV4 && m_tcppunchContextV4) {
        tcppunch_context_cancel(m_tcppunchContextV4);
        m_tcpConnectPendingV4 = false;
    }
    if (m_tcpConnectPendingV6 && m_tcppunchContextV6) {
        tcppunch_context_cancel(m_tcppunchContextV6);
        m_tcpConnectPendingV6 = false;
    }
    if (m_directConnector) {
        m_directConnector->cancel();
    }
    m_directPending = false;
    m_utpConnectPendingV4 = false;
    m_utpConnectPendingV6 = false;
    m_tcpV4NextIdx = m_tcpV4Candidates.size();
    m_tcpV6NextIdx = m_tcpV6Candidates.size();
    m_utpV4NextIdx = m_utpV4Candidates.size();
    m_utpV6NextIdx = m_utpV6Candidates.size();

    MOLE_LOG_INFO("TRANSPORT", "Connection WON by [", via, "]! Delivering stream (transport: ",
                  (stream->transportType() == StreamTransportType::kTcp ? "TCP" : "uTP"), ")");

    if (m_onConnected) {
        m_onConnected(std::move(stream));
    }
}

void TransportManager::cancelAllConnectAttempts() {
    m_connectActive = false;
    if (m_tcpV6Timer) m_tcpV6Timer->stop();
    if (m_utpTimer) m_utpTimer->stop();
    if (m_utpV6Timer) m_utpV6Timer->stop();
    if (m_overallTimeoutTimer) m_overallTimeoutTimer->stop();

    if (m_tcpConnectPendingV4 && m_tcppunchContextV4) {
        tcppunch_context_cancel(m_tcppunchContextV4);
        m_tcpConnectPendingV4 = false;
    }
    if (m_tcpConnectPendingV6 && m_tcppunchContextV6) {
        tcppunch_context_cancel(m_tcppunchContextV6);
        m_tcpConnectPendingV6 = false;
    }
    if (m_directConnector) {
        m_directConnector->cancel();
    }
    m_directPending = false;
    m_utpConnectPendingV4 = false;
    m_utpConnectPendingV6 = false;
    m_utpSyncFailedAttemptsV4.clear();
    m_utpSyncFailedAttemptsV6.clear();
    m_tcpV4Candidates.clear();
    m_tcpV6Candidates.clear();
    m_utpV4Candidates.clear();
    m_utpV6Candidates.clear();
    m_tcpV4NextIdx = 0;
    m_tcpV6NextIdx = 0;
    m_utpV4NextIdx = 0;
    m_utpV6NextIdx = 0;
}

bool TransportManager::connectToPeer(const std::string& targetPeerId, uint32_t timeoutMs, std::string* errOut) {
    if (targetPeerId.empty()) {
        return false;
    }
    std::vector<ResolvedRoute> directRoutes;
    if (m_tcppunchContextV4 != nullptr && !m_resolvedNtrsTcpIpV4.empty()) {
        ResolvedRoute r;
        r.routeId = "tcp-v4";
        r.transport = "tcp";
        r.addressFamily = "ipv4";
        r.peerId = targetPeerId;
        r.ntrsEndpoint = FormatNtrsEndpoint(m_resolvedNtrsTcpIpV4, m_config.ntrsTcpPort);
        directRoutes.push_back(std::move(r));
    }
    if (m_localHasIpv6 && m_tcppunchContextV6 != nullptr && !m_resolvedNtrsTcpIpV6.empty()) {
        ResolvedRoute r;
        r.routeId = "tcp-v6";
        r.transport = "tcp";
        r.addressFamily = "ipv6";
        r.peerId = targetPeerId;
        r.ntrsEndpoint = FormatNtrsEndpoint(m_resolvedNtrsTcpIpV6, m_config.ntrsTcpPort);
        directRoutes.push_back(std::move(r));
    }
    if (m_utpContextV4 != nullptr && !m_resolvedNtrsIpV4.empty()) {
        ResolvedRoute r;
        r.routeId = "utp-v4";
        r.transport = "utp";
        r.addressFamily = "ipv4";
        r.peerId = targetPeerId;
        r.ntrsEndpoint = FormatNtrsEndpoint(m_resolvedNtrsIpV4, m_config.ntrsPort);
        directRoutes.push_back(std::move(r));
    }
    if (m_localHasIpv6 && m_utpContextV6 != nullptr && !m_resolvedNtrsIpV6.empty()) {
        ResolvedRoute r;
        r.routeId = "utp-v6";
        r.transport = "utp";
        r.addressFamily = "ipv6";
        r.peerId = targetPeerId;
        r.ntrsEndpoint = FormatNtrsEndpoint(m_resolvedNtrsIpV6, m_config.ntrsPort);
        directRoutes.push_back(std::move(r));
    }
    return connectToRoutes(directRoutes, timeoutMs, errOut);
}

bool TransportManager::connectToRoutes(const std::vector<ResolvedRoute>& routes, uint32_t timeoutMs, std::string* errOut) {
    if (errOut) errOut->clear();
    cancelAllConnectAttempts();
    m_sessionConnected = false;
    m_connectActive = true;

    for (const auto& route : routes) {
        if (route.peerId.empty() || route.peerId.size() > 128) {
            MOLE_LOG_WARN("TRANSPORT", "Skipping route [", route.routeId, "] with invalid peer_id");
            continue;
        }
        std::string ip;
        uint16_t port = 0;
        std::string parsedFamily;
        if (!ParseNtrsEndpoint(route.ntrsEndpoint, ip, port, parsedFamily)) {
            MOLE_LOG_WARN("TRANSPORT", "Skipping route [", route.routeId, "] with invalid ntrs_endpoint: ",
                          route.ntrsEndpoint);
            continue;
        }
        if (!route.addressFamily.empty() && route.addressFamily != parsedFamily) {
            MOLE_LOG_WARN("TRANSPORT", "Skipping route [", route.routeId, "] address_family mismatch (",
                          route.addressFamily, " vs ", parsedFamily, ")");
            continue;
        }

        DialCandidate cand;
        cand.routeId = route.routeId;
        cand.peerId = route.peerId;
        cand.ntrsIp = std::move(ip);
        cand.ntrsPort = port;

        if (route.transport == "tcp" && m_config.transport != TransportPreference::kUtp) {
            if (parsedFamily == "ipv4") {
                if (m_tcppunchContextV4 != nullptr) {
                    m_tcpV4Candidates.push_back(std::move(cand));
                }
            } else if (parsedFamily == "ipv6") {
                if (m_localHasIpv6 && m_tcppunchContextV6 != nullptr) {
                    m_tcpV6Candidates.push_back(std::move(cand));
                }
            }
        } else if (route.transport == "utp" && m_config.transport != TransportPreference::kTcp) {
            if (parsedFamily == "ipv4") {
                if (m_utpContextV4 != nullptr) {
                    m_utpV4Candidates.push_back(std::move(cand));
                }
            } else if (parsedFamily == "ipv6") {
                if (m_localHasIpv6 && m_utpContextV6 != nullptr) {
                    m_utpV6Candidates.push_back(std::move(cand));
                }
            }
        }
    }

    const bool hasTcpV4 = !m_tcpV4Candidates.empty();
    const bool hasTcpV6 = !m_tcpV6Candidates.empty();
    const bool hasUtpV4 = !m_utpV4Candidates.empty();
    const bool hasUtpV6 = !m_utpV6Candidates.empty();
    const bool hasUtp = hasUtpV4 || hasUtpV6;

    if (!hasTcpV4 && !hasTcpV6 && !hasUtp) {
        m_connectActive = false;
        MOLE_LOG_ERROR("TRANSPORT", "No dialable routes compatible with local transport capabilities");
        if (errOut) {
            const char* preferred = m_config.transport == TransportPreference::kTcp ? "tcp" : "utp";
            const bool anySelected = std::any_of(routes.begin(), routes.end(), [&](const ResolvedRoute& route) {
                return route.transport == preferred;
            });
            *errOut = m_config.transport != TransportPreference::kAuto && !anySelected && !routes.empty()
                          ? std::string("Remote has no ") + preferred + " P2P route"
                          : "No usable routes for local transport and address families";
        }
        return false;
    }

    const uint32_t totalTimeout = timeoutMs > 0 ? timeoutMs : m_config.connectTimeoutMs;
    m_connectDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(totalTimeout);
    MOLE_LOG_INFO("TRANSPORT", "Starting Happy Eyeballs multi-route connect: tcpV4=", m_tcpV4Candidates.size(),
                  ", tcpV6=", m_tcpV6Candidates.size(), ", utpV4=", m_utpV4Candidates.size(),
                  ", utpV6=", m_utpV6Candidates.size(), ", timeout=", totalTimeout, "ms");

    if (!m_overallTimeoutTimer) m_overallTimeoutTimer = std::make_shared<ev::EventTimer>();
    m_overallTimeoutTimer->reset(m_loop->loop(), [this, totalTimeout]() {
        if (!m_sessionConnected && m_connectActive) {
            MOLE_LOG_WARN("TRANSPORT", "Overall connect timeout reached (", totalTimeout, "ms)");
            cancelAllConnectAttempts();
            if (m_onConnectError) {
                m_onConnectError(UTP_STATUS_TIMEOUT, "Overall connect timeout reached");
            }
        }
    });
    m_overallTimeoutTimer->start(totalTimeout, 0);

    if (hasTcpV4) {
        launchNextTcpPunch(TCPPUNCH_AF_INET);
        if (hasTcpV6) {
            if (!m_tcpV6Timer) m_tcpV6Timer = std::make_shared<ev::EventTimer>();
            m_tcpV6Timer->reset(m_loop->loop(), [this]() {
                if (!m_sessionConnected && !m_tcpConnectPendingV6 && hasRemainingTcpCandidates(TCPPUNCH_AF_INET6)) {
                    MOLE_LOG_INFO("TRANSPORT", "Stagger timer fired (", m_config.tcpV6DelayMs,
                                  "ms): launching TCP IPv6 racing");
                    launchNextTcpPunch(TCPPUNCH_AF_INET6);
                }
            });
            m_tcpV6Timer->start(m_config.tcpV6DelayMs, 0);
        }
        if (hasUtp) {
            const uint32_t utpWaitMs = hasTcpV6 ? m_config.tcpTimeoutMs : m_config.utpDelayMs;
            if (!m_utpTimer) m_utpTimer = std::make_shared<ev::EventTimer>();
            m_utpTimer->reset(m_loop->loop(), [this, utpWaitMs]() {
                if (!m_sessionConnected && !m_utpConnectPendingV4 && !m_utpConnectPendingV6 &&
                    hasAnyRemainingUtpCandidates()) {
                    MOLE_LOG_INFO("TRANSPORT", "uTP stagger timer fired (", utpWaitMs, "ms): launching uTP racing");
                    launchUtpLanes();
                }
            });
            m_utpTimer->start(utpWaitMs, 0);
        }
    } else if (hasTcpV6) {
        launchNextTcpPunch(TCPPUNCH_AF_INET6);
        if (hasUtp) {
            if (!m_utpTimer) m_utpTimer = std::make_shared<ev::EventTimer>();
            m_utpTimer->reset(m_loop->loop(), [this]() {
                if (!m_sessionConnected && !m_utpConnectPendingV4 && !m_utpConnectPendingV6 &&
                    hasAnyRemainingUtpCandidates()) {
                    MOLE_LOG_INFO("TRANSPORT", "uTP stagger timer fired (", m_config.utpDelayMs,
                                  "ms): launching uTP racing");
                    launchUtpLanes();
                }
            });
            m_utpTimer->start(m_config.utpDelayMs, 0);
        }
    } else if (hasUtp) {
        launchUtpLanes();
    }

    return true;
}

bool TransportManager::startDirectListener(const std::string& bindHost, uint16_t port, bool enableIpv6,
                                           std::string* errOut) {
    if (m_loop == nullptr) {
        if (errOut != nullptr) *errOut = "TransportManager not initialized";
        return false;
    }
    stopDirectListener();
    m_directListener = std::make_unique<DirectTcpListener>(
        m_loop->loop(), m_nextStreamId, [this](std::shared_ptr<IMoleStream> stream) {
            if (m_onIncomingStream) {
                m_onIncomingStream(std::move(stream));
            } else if (stream) {
                stream->close();
            }
        });
    if (!m_directListener->start(bindHost, port, enableIpv6, errOut)) {
        m_directListener.reset();
        return false;
    }
    return true;
}

void TransportManager::stopDirectListener() {
    if (m_directListener) {
        m_directListener->stop();
        m_directListener.reset();
    }
}

uint16_t TransportManager::directBoundPort() const noexcept {
    return m_directListener ? m_directListener->boundPort() : 0;
}

std::vector<std::string> TransportManager::directBoundEndpoints() const {
    return m_directListener ? m_directListener->boundEndpoints() : std::vector<std::string>{};
}

bool TransportManager::connectDirect(const std::string& host, uint16_t port, uint32_t timeoutMs) {
    std::vector<ResolvedDirectAddr> addrs;
    std::string resolveErr;
    if (!ResolveDirectAddresses(host, port, m_config.enableIpv6, addrs, &resolveErr)) {
        MOLE_LOG_ERROR("TRANSPORT", resolveErr);
        return false;
    }
    return connectDirectResolved(std::move(addrs), timeoutMs);
}

bool TransportManager::connectDirectResolved(std::vector<ResolvedDirectAddr> addrs, uint32_t timeoutMs) {
    if (m_loop == nullptr || addrs.empty()) {
        return false;
    }
    cancelAllConnectAttempts();
    m_sessionConnected = false;
    m_connectActive = true;
    m_directPending = true;

    const uint32_t effectiveTimeout = timeoutMs > 0 ? timeoutMs : m_config.connectTimeoutMs;
    m_directConnector = std::make_unique<DirectTcpConnector>(m_loop->loop(), m_nextStreamId);
    const bool started = m_directConnector->start(
        std::move(addrs), effectiveTimeout,
        [this](std::shared_ptr<IMoleStream> stream, const std::string& via) {
            m_directPending = false;
            handleConnectionSuccess(std::move(stream), via);
        },
        [this](utp_status_t status, const std::string& message) {
            m_directPending = false;
            m_connectActive = false;
            if (m_onConnectError) {
                m_onConnectError(status, message);
            }
        });
    if (!started) {
        m_directPending = false;
        m_connectActive = false;
        m_directConnector.reset();
        return false;
    }
    return true;
}

void TransportManager::run() {
    if (m_loop) {
        {
            std::lock_guard<std::mutex> lock(m_taskMutex);
            m_loopThreadId = std::this_thread::get_id();
        }
        m_loop->dispatch();
        {
            std::lock_guard<std::mutex> lock(m_taskMutex);
            m_acceptTasks = false;
            m_loopThreadId = {};
            std::queue<std::function<void()>> abandoned;
            m_tasks.swap(abandoned);
        }
    }
}

void TransportManager::breakLoop() {
    {
        std::lock_guard<std::mutex> lock(m_taskMutex);
        m_acceptTasks = false;
    }
    if (m_loop) {
        m_loop->breakLoop();
    }
}

void TransportManager::stop() {
    m_stopping = true;
    {
        std::lock_guard<std::mutex> lock(m_taskMutex);
        m_acceptTasks = false;
        m_taskSignal.reset();
        std::queue<std::function<void()>> abandoned;
        m_tasks.swap(abandoned);
    }
    cancelAllConnectAttempts();
    stopDirectListener();
    m_directConnector.reset();
    if (m_natTimer) {
        m_natTimer->stop();
        m_natTimer.reset();
    }
    if (m_natResolveTimer) {
        m_natResolveTimer->stop();
        m_natResolveTimer.reset();
    }
    if (m_reconnectTimerV4) {
        m_reconnectTimerV4->stop();
        m_reconnectTimerV4.reset();
    }
    if (m_reconnectTimerV6) {
        m_reconnectTimerV6->stop();
        m_reconnectTimerV6.reset();
    }
    if (m_tcpV6Timer) {
        m_tcpV6Timer->stop();
        m_tcpV6Timer.reset();
    }
    if (m_utpTimer) {
        m_utpTimer->stop();
        m_utpTimer.reset();
    }
    if (m_utpV6Timer) {
        m_utpV6Timer->stop();
        m_utpV6Timer.reset();
    }
    if (m_overallTimeoutTimer) {
        m_overallTimeoutTimer->stop();
        m_overallTimeoutTimer.reset();
    }
    if (m_tcppunchContextV4) {
        tcppunch_context_cancel(m_tcppunchContextV4);
        tcppunch_context_destroy(m_tcppunchContextV4);
        m_tcppunchContextV4 = nullptr;
    }
    if (m_tcppunchContextV6) {
        tcppunch_context_cancel(m_tcppunchContextV6);
        tcppunch_context_destroy(m_tcppunchContextV6);
        m_tcppunchContextV6 = nullptr;
    }
    if (m_utpContextV4) {
        utp_context_destroy(m_utpContextV4);
        m_utpContextV4 = nullptr;
    }
    if (m_utpContextV6) {
        utp_context_destroy(m_utpContextV6);
        m_utpContextV6 = nullptr;
    }
    m_boundPortV4 = 0;
    m_boundPortV6 = 0;
    m_ntrsRegisteredV4 = false;
    m_upnpRegistrationDirty = false;
    m_ntrsRegisteredV6 = false;
    m_ntrsTcpRegisteredV4 = false;
    m_ntrsTcpRegisteredV6 = false;
    m_prepCompleted = false;
    m_startingPrep = false;
    m_upnpPending = false;
    m_waitForNatV6InClientPrep = false;
    m_ntrsStartedV4 = false;
    m_ntrsStartedV6 = false;
    m_tcpKeepaliveStartedV4 = false;
    m_tcpKeepaliveStartedV6 = false;
    m_natResolveRetryCount = 0;
    m_probingNat = false;
    m_natProbePendingV4 = false;
    m_natProbePendingV6 = false;
    if (m_upnpManager) m_upnpManager->shutdown();
    m_upnpManager.reset();
    if (m_natDnsRequest) {
        evdns_getaddrinfo_cancel(m_natDnsRequest);
        m_natDnsRequest = nullptr;
        // Cancellation is deferred. Stop transport events before draining DNS callbacks.
        event_base_loop(m_loop->loop(), EVLOOP_NONBLOCK);
    }
    if (m_natDnsBase) {
        evdns_base_free(m_natDnsBase, 0);
        m_natDnsBase = nullptr;
    }
    m_natDnsResolving = false;
}

}  // namespace molessh
