#include "molessh/direct_transport.hpp"
#include "address_error.hpp"

#include <c4core.hpp>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>

#include "molessh/logger.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <unistd.h>
#endif

namespace molessh {

namespace {

bool HasUnsafeEndpointChars(std::string_view s) noexcept {
    if (s.empty()) {
        return true;
    }
    for (unsigned char ch : s) {
        if (ch <= 0x20 || ch == 0x7F || ch == '%' || ch == '@' || ch == '/' || ch == '\\') {
            return true;
        }
    }
    return false;
}

bool ParseStrictPort(std::string_view portStr, uint16_t& outPort) noexcept {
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

bool IsValidHostname(std::string_view host, bool requireDotOrLocalhost) noexcept {
    if (host.empty() || host.size() > 253) {
        return false;
    }
    if (host.front() == '.' || host.back() == '.') {
        return false;
    }

    size_t labelStart = 0;
    size_t labelCount = 0;
    bool lastLabelAllDigits = false;
    bool hasDot = false;

    for (size_t i = 0; i <= host.size(); ++i) {
        if (i == host.size() || host[i] == '.') {
            if (i < host.size()) {
                hasDot = true;
            }
            const size_t labelLen = i - labelStart;
            if (labelLen == 0 || labelLen > 63) {
                return false;
            }
            const std::string_view label = host.substr(labelStart, labelLen);
            if (label.front() == '-' || label.back() == '-') {
                return false;
            }
            bool allDigits = true;
            for (unsigned char c : label) {
                const bool isAlphaNum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
                if (!isAlphaNum && c != '-') {
                    return false;
                }
                if (c < '0' || c > '9') {
                    allDigits = false;
                }
            }
            lastLabelAllDigits = allDigits;
            ++labelCount;
            labelStart = i + 1;
        }
    }

    if (labelCount == 0) {
        return false;
    }
    if (hasDot && lastLabelAllDigits) {
        // Avoid treating malformed dotted numeric strings like "999.1.2.3" as DNS hostnames.
        return false;
    }

    std::string lower(host);
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (requireDotOrLocalhost) {
        return hasDot || lower == "localhost";
    }
    return true;
}

bool ParseIpv4Literal(std::string_view host, std::string& canonical) {
    const std::string hostStr(host);
    struct in_addr addr4 {};
    if (inet_pton(AF_INET, hostStr.c_str(), &addr4) != 1) {
        return false;
    }
    char buf[INET_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET, &addr4, buf, sizeof(buf)) == nullptr) {
        return false;
    }
    canonical = buf;
    return true;
}

bool ParseIpv6Literal(std::string_view host, std::string& canonical) {
    const std::string hostStr(host);
    struct in6_addr addr6 {};
    if (inet_pton(AF_INET6, hostStr.c_str(), &addr6) != 1) {
        return false;
    }
    char buf[INET6_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET6, &addr6, buf, sizeof(buf)) == nullptr) {
        return false;
    }
    canonical = buf;
    return true;
}

std::string LastSocketErrorString(int errCode) {
#if defined(MOLESSH_OS_WINDOWS)
    return "WSA error " + std::to_string(errCode);
#else
    return std::strerror(errCode);
#endif
}

int LastSocketErrorCode() noexcept {
#if defined(MOLESSH_OS_WINDOWS)
    return WSAGetLastError();
#else
    return errno;
#endif
}

bool IsConnectInProgress(int errCode) noexcept {
#if defined(MOLESSH_OS_WINDOWS)
    return errCode == WSAEWOULDBLOCK || errCode == WSAEINPROGRESS || errCode == WSAEINVAL;
#else
    return errCode == EINPROGRESS;
#endif
}

std::string SockaddrToIpPort(const struct sockaddr* sa, uint16_t& outPort) {
    outPort = 0;
    if (sa == nullptr) {
        return {};
    }
    char ipBuf[INET6_ADDRSTRLEN] = {0};
    if (sa->sa_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const struct sockaddr_in*>(sa);
        inet_ntop(AF_INET, &s4->sin_addr, ipBuf, sizeof(ipBuf));
        outPort = ntohs(s4->sin_port);
        return ipBuf;
    }
    if (sa->sa_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
        inet_ntop(AF_INET6, &s6->sin6_addr, ipBuf, sizeof(ipBuf));
        outPort = ntohs(s6->sin6_port);
        std::string ip(ipBuf);
        if (ip.size() > 7) {
            std::string prefix = ip.substr(0, 7);
            for (char& c : prefix) {
                if (c >= 'A' && c <= 'Z') {
                    c = static_cast<char>(c - 'A' + 'a');
                }
            }
            if (prefix == "::ffff:" && ip.find('.', 7) != std::string::npos) {
                return ip.substr(7);
            }
        }
        return ip;
    }
    return {};
}

}  // namespace

bool ParseDirectEndpoint(std::string_view input, uint16_t defaultPort, bool allowBareHostname, DirectEndpoint& out) {
    out = {};
    if (HasUnsafeEndpointChars(input)) {
        return false;
    }

    const uint16_t effDefaultPort = (defaultPort == 0) ? kDefaultDirectPort : defaultPort;

    if (input.front() == '[') {
        const size_t closeBracket = input.find(']');
        if (closeBracket == std::string_view::npos || closeBracket <= 1) {
            return false;
        }
        const std::string_view hostPart = input.substr(1, closeBracket - 1);
        std::string canonical;
        if (!ParseIpv6Literal(hostPart, canonical)) {
            return false;
        }
        if (closeBracket + 1 == input.size()) {
            out.host = std::move(canonical);
            out.port = effDefaultPort;
            out.explicitPort = false;
            return true;
        }
        if (closeBracket + 2 >= input.size() || input[closeBracket + 1] != ':') {
            return false;
        }
        uint16_t parsedPort = 0;
        if (!ParseStrictPort(input.substr(closeBracket + 2), parsedPort)) {
            return false;
        }
        out.host = std::move(canonical);
        out.port = parsedPort;
        out.explicitPort = true;
        return true;
    }

    const size_t firstColon = input.find(':');
    const size_t lastColon = input.rfind(':');
    if (firstColon != std::string_view::npos) {
        if (firstColon != lastColon) {
            // Multiple colons without brackets: bare IPv6 address literal
            std::string canonical;
            if (!ParseIpv6Literal(input, canonical)) {
                return false;
            }
            out.host = std::move(canonical);
            out.port = effDefaultPort;
            out.explicitPort = false;
            return true;
        }

        const std::string_view hostPart = input.substr(0, firstColon);
        const std::string_view portPart = input.substr(firstColon + 1);
        uint16_t parsedPort = 0;
        if (!ParseStrictPort(portPart, parsedPort)) {
            return false;
        }
        std::string canonical;
        if (ParseIpv4Literal(hostPart, canonical)) {
            out.host = std::move(canonical);
        } else if (IsValidHostname(hostPart, false)) {
            out.host = std::string(hostPart);
        } else {
            return false;
        }
        out.port = parsedPort;
        out.explicitPort = true;
        return true;
    }

    std::string canonical;
    if (ParseIpv4Literal(input, canonical)) {
        out.host = std::move(canonical);
        out.port = effDefaultPort;
        out.explicitPort = false;
        return true;
    }

    if (IsValidHostname(input, !allowBareHostname)) {
        out.host = std::string(input);
        out.port = effDefaultPort;
        out.explicitPort = false;
        return true;
    }

    return false;
}

std::string FormatDirectEndpoint(std::string_view host, uint16_t port) {
    std::string h(host);
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        h = h.substr(1, h.size() - 2);
    }
    if (h.empty() || port == 0) {
        return {};
    }
    struct in6_addr addr6 {};
    if (h.find(':') != std::string::npos || inet_pton(AF_INET6, h.c_str(), &addr6) == 1) {
        return "[" + h + "]:" + std::to_string(port);
    }
    return h + ":" + std::to_string(port);
}

bool ResolveDirectAddresses(const std::string& host, uint16_t port, bool enableIpv6,
                            std::vector<ResolvedDirectAddr>& outAddrs, std::string* errOut) {
    outAddrs.clear();
    if (host.empty() || port == 0) {
        if (errOut != nullptr) {
            *errOut = "Invalid host or port for direct resolution";
        }
        return false;
    }

    std::string cleanHost = host;
    if (cleanHost.size() >= 2 && cleanHost.front() == '[' && cleanHost.back() == ']') {
        cleanHost = cleanHost.substr(1, cleanHost.size() - 2);
    }

    struct addrinfo hints {};
    hints.ai_family = enableIpv6 ? AF_UNSPEC : AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo* res = nullptr;
    const std::string portStr = std::to_string(port);
    const int rc = getaddrinfo(cleanHost.c_str(), portStr.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        if (errOut != nullptr) {
            *errOut = "Failed to resolve '" + cleanHost + "': " + AddressResolutionError(rc);
        }
        if (res != nullptr) {
            freeaddrinfo(res);
        }
        return false;
    }

    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family != AF_INET && p->ai_family != AF_INET6) {
            continue;
        }
        if (p->ai_addr == nullptr || p->ai_addrlen > sizeof(sockaddr_storage)) {
            continue;
        }
        ResolvedDirectAddr item{};
        std::memcpy(&item.addr, p->ai_addr, p->ai_addrlen);
        item.addrLen = static_cast<socklen_t>(p->ai_addrlen);
        item.family = p->ai_family;
        item.ip = SockaddrToIpPort(p->ai_addr, item.port);

        bool duplicate = false;
        for (const auto& existing : outAddrs) {
            if (existing.family == item.family && existing.port == item.port && existing.ip == item.ip) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            outAddrs.push_back(std::move(item));
        }
    }

    freeaddrinfo(res);
    if (outAddrs.empty()) {
        if (errOut != nullptr) {
            *errOut = "No usable IPv4/IPv6 addresses found for '" + cleanHost + "'";
        }
        return false;
    }
    return true;
}

// ============================================================================
// DirectTcpListener
// ============================================================================

DirectTcpListener::DirectTcpListener(struct event_base* base, std::atomic<uint32_t>& nextStreamId,
                                     IncomingCallback onIncoming)
    : m_base(base), m_nextStreamId(nextStreamId), m_onIncoming(std::move(onIncoming)) {}

DirectTcpListener::~DirectTcpListener() {
    stop();
}

bool DirectTcpListener::bindOne(int family, const std::string& ip, uint16_t port, uint16_t& outBoundPort,
                                struct evconnlistener*& outListener, std::string* errOut) {
    outBoundPort = 0;
    outListener = nullptr;

    sockaddr_storage ss{};
    socklen_t ssLen = 0;
    if (family == AF_INET) {
        auto* s4 = reinterpret_cast<struct sockaddr_in*>(&ss);
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        if (inet_pton(AF_INET, ip.c_str(), &s4->sin_addr) != 1) {
            if (errOut != nullptr) *errOut = "Invalid IPv4 bind address: " + ip;
            return false;
        }
        ssLen = sizeof(sockaddr_in);
    } else if (family == AF_INET6) {
        auto* s6 = reinterpret_cast<struct sockaddr_in6*>(&ss);
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        if (inet_pton(AF_INET6, ip.c_str(), &s6->sin6_addr) != 1) {
            if (errOut != nullptr) *errOut = "Invalid IPv6 bind address: " + ip;
            return false;
        }
        ssLen = sizeof(sockaddr_in6);
    } else {
        if (errOut != nullptr) *errOut = "Unsupported address family";
        return false;
    }

    evutil_socket_t fd = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (fd == -1) {
        if (errOut != nullptr) {
            *errOut = "Failed to create listen socket (" + ip + "): " + LastSocketErrorString(LastSocketErrorCode());
        }
        return false;
    }

    evutil_make_socket_nonblocking(fd);
    evutil_make_listen_socket_reuseable(fd);

    if (family == AF_INET6) {
        int v6only = 1;
#if defined(MOLESSH_OS_WINDOWS)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
#else
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
#endif
    }

    if (bind(fd, reinterpret_cast<const struct sockaddr*>(&ss), ssLen) != 0) {
        const int err = LastSocketErrorCode();
        if (errOut != nullptr) {
            *errOut = "Failed to bind direct TCP listener to " + FormatDirectEndpoint(ip, port) + ": " +
                      LastSocketErrorString(err);
        }
        evutil_closesocket(fd);
        return false;
    }

    if (listen(fd, 128) != 0) {
        const int err = LastSocketErrorCode();
        if (errOut != nullptr) {
            *errOut = "Failed to listen on " + FormatDirectEndpoint(ip, port) + ": " + LastSocketErrorString(err);
        }
        evutil_closesocket(fd);
        return false;
    }

    sockaddr_storage actual{};
    socklen_t actualLen = sizeof(actual);
    if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&actual), &actualLen) == 0) {
        if (actual.ss_family == AF_INET) {
            outBoundPort = ntohs(reinterpret_cast<const struct sockaddr_in*>(&actual)->sin_port);
        } else if (actual.ss_family == AF_INET6) {
            outBoundPort = ntohs(reinterpret_cast<const struct sockaddr_in6*>(&actual)->sin6_port);
        }
    }

    outListener = evconnlistener_new(m_base, &DirectTcpListener::OnAccept, this,
                                     LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE, -1, fd);
    if (outListener == nullptr) {
        if (errOut != nullptr) {
            *errOut = "evconnlistener_new failed for " + FormatDirectEndpoint(ip, port);
        }
        evutil_closesocket(fd);
        outBoundPort = 0;
        return false;
    }
    evconnlistener_set_error_cb(outListener, &DirectTcpListener::OnAcceptError);
    return true;
}

bool DirectTcpListener::start(const std::string& bindHost, uint16_t port, bool enableIpv6, std::string* errOut) {
    stop();
    if (m_base == nullptr) {
        if (errOut != nullptr) *errOut = "Event base is null";
        return false;
    }

    if (bindHost.empty()) {
        std::string v4Err;
        if (bindOne(AF_INET, "0.0.0.0", port, m_boundPortV4, m_listenerV4, &v4Err)) {
            m_boundAddrV4 = "0.0.0.0";
        } else {
            MOLE_LOG_WARN("TRANSPORT", v4Err);
        }

        if (enableIpv6) {
            const uint16_t targetV6Port = (port == 0 && m_boundPortV4 != 0) ? m_boundPortV4 : port;
            std::string v6Err;
            if (bindOne(AF_INET6, "::", targetV6Port, m_boundPortV6, m_listenerV6, &v6Err)) {
                m_boundAddrV6 = "::";
            } else {
                MOLE_LOG_WARN("TRANSPORT", "IPv6 direct TCP listener skipped: ", v6Err);
            }
        }

        if (!isRunning()) {
            if (errOut != nullptr) {
                *errOut = v4Err.empty() ? "Failed to bind direct TCP listener on any interface" : v4Err;
            }
            return false;
        }
        return true;
    }

    std::string cleanHost = bindHost;
    if (cleanHost.size() >= 2 && cleanHost.front() == '[' && cleanHost.back() == ']') {
        cleanHost = cleanHost.substr(1, cleanHost.size() - 2);
    }

    std::string canonical;
    if (ParseIpv4Literal(cleanHost, canonical)) {
        if (!bindOne(AF_INET, canonical, port, m_boundPortV4, m_listenerV4, errOut)) {
            return false;
        }
        m_boundAddrV4 = std::move(canonical);
        return true;
    }

    if (ParseIpv6Literal(cleanHost, canonical)) {
        if (!bindOne(AF_INET6, canonical, port, m_boundPortV6, m_listenerV6, errOut)) {
            return false;
        }
        m_boundAddrV6 = std::move(canonical);
        return true;
    }

    // Hostname specified as bind_host: resolve and bind first matching address
    std::vector<ResolvedDirectAddr> addrs;
    if (!ResolveDirectAddresses(cleanHost, port == 0 ? kDefaultDirectPort : port, enableIpv6, addrs, errOut)) {
        return false;
    }
    const auto& first = addrs.front();
    if (first.family == AF_INET) {
        if (!bindOne(AF_INET, first.ip, port, m_boundPortV4, m_listenerV4, errOut)) {
            return false;
        }
        m_boundAddrV4 = first.ip;
        return true;
    }
    if (!bindOne(AF_INET6, first.ip, port, m_boundPortV6, m_listenerV6, errOut)) {
        return false;
    }
    m_boundAddrV6 = first.ip;
    return true;
}

void DirectTcpListener::stop() {
    if (m_listenerV4 != nullptr) {
        evconnlistener_free(m_listenerV4);
        m_listenerV4 = nullptr;
    }
    if (m_listenerV6 != nullptr) {
        evconnlistener_free(m_listenerV6);
        m_listenerV6 = nullptr;
    }
    m_boundAddrV4.clear();
    m_boundAddrV6.clear();
    m_boundPortV4 = 0;
    m_boundPortV6 = 0;
}

uint16_t DirectTcpListener::boundPort() const noexcept {
    return m_boundPortV4 != 0 ? m_boundPortV4 : m_boundPortV6;
}

std::vector<std::string> DirectTcpListener::boundEndpoints() const {
    std::vector<std::string> endpoints;
    if (m_listenerV4 != nullptr && m_boundPortV4 != 0) {
        endpoints.push_back(FormatDirectEndpoint(m_boundAddrV4, m_boundPortV4));
    }
    if (m_listenerV6 != nullptr && m_boundPortV6 != 0) {
        endpoints.push_back(FormatDirectEndpoint(m_boundAddrV6, m_boundPortV6));
    }
    return endpoints;
}

void DirectTcpListener::OnAccept(struct evconnlistener*, evutil_socket_t fd, struct sockaddr* addr, int socklen,
                                 void* ctx) {
    (void)socklen;
    auto* self = static_cast<DirectTcpListener*>(ctx);
    if (self == nullptr || self->m_base == nullptr) {
        evutil_closesocket(fd);
        return;
    }

    uint16_t remotePort = 0;
    std::string remoteIp = SockaddrToIpPort(addr, remotePort);
    const uint32_t id = ++self->m_nextStreamId;
    MOLE_LOG_INFO("TRANSPORT", "Accepted direct TCP connection id=", id, " from ",
                  FormatDirectEndpoint(remoteIp.empty() ? "unknown" : remoteIp, remotePort));

    auto stream = std::make_shared<TcpStreamWrapper>(self->m_base, fd, id, /*isDirect=*/true, std::move(remoteIp),
                                                     remotePort);
    if (self->m_onIncoming) {
        self->m_onIncoming(std::move(stream));
    }
}

void DirectTcpListener::OnAcceptError(struct evconnlistener* listener, void*) {
    const int err = EVUTIL_SOCKET_ERROR();
    MOLE_LOG_WARN("TRANSPORT", "Direct TCP listener accept error on ", listener, ": ",
                  evutil_socket_error_to_string(err));
}

// ============================================================================
// DirectTcpConnector
// ============================================================================

DirectTcpConnector::DirectTcpConnector(struct event_base* base, std::atomic<uint32_t>& nextStreamId)
    : m_base(base), m_nextStreamId(nextStreamId) {}

DirectTcpConnector::~DirectTcpConnector() {
    cancel();
}

void DirectTcpConnector::cleanupCurrentAttempt() noexcept {
    if (m_connectEvent != nullptr) {
        event_del(m_connectEvent);
        event_free(m_connectEvent);
        m_connectEvent = nullptr;
    }
    if (m_currentSock != -1) {
        evutil_closesocket(m_currentSock);
        m_currentSock = -1;
    }
}

void DirectTcpConnector::cancel() {
    m_active = false;
    cleanupCurrentAttempt();
    if (m_overallTimer != nullptr) {
        event_del(m_overallTimer);
        event_free(m_overallTimer);
        m_overallTimer = nullptr;
    }
    m_addrs.clear();
    m_nextIdx = 0;
    m_onConnected = nullptr;
    m_onError = nullptr;
}

bool DirectTcpConnector::start(std::vector<ResolvedDirectAddr> addrs, uint32_t timeoutMs,
                               ConnectedCallback onConnected, ErrorCallback onError) {
    cancel();
    if (m_base == nullptr || addrs.empty()) {
        return false;
    }

    m_addrs = std::move(addrs);
    m_nextIdx = 0;
    m_active = true;
    m_lastError.clear();
    m_onConnected = std::move(onConnected);
    m_onError = std::move(onError);

    const uint32_t effectiveTimeoutMs = timeoutMs == 0 ? 15000u : timeoutMs;
    m_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(effectiveTimeoutMs);

    m_overallTimer = evtimer_new(m_base, &DirectTcpConnector::OnOverallTimeout, this);
    if (m_overallTimer != nullptr) {
        struct timeval tv{};
        tv.tv_sec = static_cast<long>(effectiveTimeoutMs / 1000);
        tv.tv_usec = static_cast<long>((effectiveTimeoutMs % 1000) * 1000);
        evtimer_add(m_overallTimer, &tv);
    }

    tryNextCandidate();
    return true;
}

void DirectTcpConnector::finishSuccess(evutil_socket_t sock, ResolvedDirectAddr addr) {
    auto cb = std::move(m_onConnected);
    m_active = false;
    if (m_connectEvent != nullptr) {
        event_del(m_connectEvent);
        event_free(m_connectEvent);
        m_connectEvent = nullptr;
    }
    m_currentSock = -1;  // Ownership passes to TcpStreamWrapper
    if (m_overallTimer != nullptr) {
        event_del(m_overallTimer);
        event_free(m_overallTimer);
        m_overallTimer = nullptr;
    }
    m_addrs.clear();
    m_onError = nullptr;

    const uint32_t id = ++m_nextStreamId;
    auto stream = std::make_shared<TcpStreamWrapper>(m_base, sock, id, /*isDirect=*/true, addr.ip, addr.port);
    const std::string via = "Direct TCP (" + FormatDirectEndpoint(addr.ip, addr.port) + ")";
    if (cb) {
        cb(std::move(stream), via);
    } else {
        stream->close();
    }
}

void DirectTcpConnector::finishError(utp_status_t status, const std::string& message) {
    auto cb = std::move(m_onError);
    cancel();
    if (cb) {
        cb(status, message);
    }
}

void DirectTcpConnector::tryNextCandidate() {
    while (m_active && m_nextIdx < m_addrs.size()) {
        cleanupCurrentAttempt();

        const auto now = std::chrono::steady_clock::now();
        if (now >= m_deadline) {
            finishError(UTP_STATUS_TIMEOUT, m_lastError.empty() ? "Direct TCP connection timed out" : m_lastError);
            return;
        }
        const uint32_t remainingMs = static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(m_deadline - now).count());
        const size_t remainingCount = m_addrs.size() - m_nextIdx;
        const uint32_t attemptMs =
            (remainingCount > 1) ? (std::min)(remainingMs, uint32_t{4000}) : remainingMs;

        const ResolvedDirectAddr cand = m_addrs[m_nextIdx++];
        evutil_socket_t fd = socket(cand.family, SOCK_STREAM, IPPROTO_TCP);
        if (fd == -1) {
            m_lastError = "Socket error for " + FormatDirectEndpoint(cand.ip, cand.port) + ": " +
                          LastSocketErrorString(LastSocketErrorCode());
            MOLE_LOG_WARN("TRANSPORT", m_lastError);
            continue;
        }

        evutil_make_socket_nonblocking(fd);
        MOLE_LOG_INFO("TRANSPORT", "Connecting direct TCP to ", FormatDirectEndpoint(cand.ip, cand.port),
                      " (timeout=", attemptMs, "ms)...");

        const int rc = connect(fd, reinterpret_cast<const struct sockaddr*>(&cand.addr), cand.addrLen);
        if (rc == 0) {
            finishSuccess(fd, cand);
            return;
        }

        const int err = LastSocketErrorCode();
        if (!IsConnectInProgress(err)) {
            m_lastError = "Direct TCP connect failed for " + FormatDirectEndpoint(cand.ip, cand.port) + ": " +
                          LastSocketErrorString(err);
            MOLE_LOG_WARN("TRANSPORT", m_lastError);
            evutil_closesocket(fd);
            continue;
        }

        m_currentSock = fd;
        m_currentAddr = cand;
        m_connectEvent = event_new(m_base, fd, EV_WRITE | EV_TIMEOUT, &DirectTcpConnector::OnConnectEvent, this);
        if (m_connectEvent == nullptr) {
            m_lastError = "Failed to allocate libevent connect watcher";
            evutil_closesocket(fd);
            m_currentSock = -1;
            continue;
        }

        struct timeval tv{};
        tv.tv_sec = static_cast<long>(attemptMs / 1000);
        tv.tv_usec = static_cast<long>((attemptMs % 1000) * 1000);
        event_add(m_connectEvent, &tv);
        return;
    }

    if (m_active) {
        finishError(UTP_STATUS_IO, m_lastError.empty() ? "All direct TCP connection attempts failed" : m_lastError);
    }
}

void DirectTcpConnector::OnConnectEvent(evutil_socket_t fd, short events, void* arg) {
    auto* self = static_cast<DirectTcpConnector*>(arg);
    if (self == nullptr || !self->m_active || fd != self->m_currentSock) {
        return;
    }

    if (events & EV_TIMEOUT) {
        self->m_lastError =
            "Direct TCP connection timed out for " + FormatDirectEndpoint(self->m_currentAddr.ip, self->m_currentAddr.port);
        MOLE_LOG_WARN("TRANSPORT", self->m_lastError);
        self->cleanupCurrentAttempt();
        self->tryNextCandidate();
        return;
    }

    int soErr = 0;
    socklen_t optLen = sizeof(soErr);
#if defined(MOLESSH_OS_WINDOWS)
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) != 0) {
        soErr = LastSocketErrorCode();
    }
#else
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &optLen) != 0) {
        soErr = errno;
    }
#endif

    if (soErr != 0) {
        self->m_lastError = "Direct TCP connect failed for " +
                          FormatDirectEndpoint(self->m_currentAddr.ip, self->m_currentAddr.port) + ": " +
                          LastSocketErrorString(soErr);
        MOLE_LOG_WARN("TRANSPORT", self->m_lastError);
        self->cleanupCurrentAttempt();
        self->tryNextCandidate();
        return;
    }

    const ResolvedDirectAddr wonAddr = self->m_currentAddr;
    self->finishSuccess(fd, wonAddr);
}

void DirectTcpConnector::OnOverallTimeout(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<DirectTcpConnector*>(arg);
    if (self == nullptr || !self->m_active) {
        return;
    }
    const std::string msg =
        self->m_lastError.empty() ? "Direct TCP connection timed out" : self->m_lastError;
    MOLE_LOG_WARN("TRANSPORT", msg);
    self->finishError(UTP_STATUS_TIMEOUT, msg);
}

}  // namespace molessh
