#include "molessh/http_client.hpp"
#include "address_error.hpp"

#include "molessh/common.hpp"

#include <c4core.hpp>
#include <event/single_async.h>
#include <event2/event.h>
#include <event2/util.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if defined(MOLESSH_OS_WINDOWS)
#include <wincrypt.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace molessh {

namespace {

constexpr size_t kMaxHttpResponseBodyBytes = 2 * 1024 * 1024;
constexpr size_t kMaxHttpHeaderBytes = 64 * 1024;

std::once_flag g_psaInitOnce;
bool g_psaInitOk{false};

bool EnsurePsaCryptoInitialized() {
    std::call_once(g_psaInitOnce, []() { g_psaInitOk = (psa_crypto_init() == PSA_SUCCESS); });
    return g_psaInitOk;
}

bool ContainsControlOrNul(std::string_view s) noexcept {
    for (unsigned char ch : s) {
        if (ch == '\0' || ch == '\r' || ch == '\n') {
            return true;
        }
    }
    return false;
}

bool ContainsUrlBadChars(std::string_view s) noexcept {
    for (unsigned char ch : s) {
        if (ch <= 0x20 || ch == 0x7F) {
            return true;
        }
    }
    return false;
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        const char ca = (a[i] >= 'A' && a[i] <= 'Z') ? static_cast<char>(a[i] - 'A' + 'a') : a[i];
        const char cb = (b[i] >= 'A' && b[i] <= 'Z') ? static_cast<char>(b[i] - 'A' + 'a') : b[i];
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

std::string ToLowerAscii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

std::string_view TrimOws(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return s;
}

bool IsLoopbackHost(std::string_view host) noexcept {
    if (host.empty() || host.size() >= 128 || host.find('\0') != std::string_view::npos) {
        return false;
    }
    if (EqualsIgnoreCaseAscii(host, "localhost")) {
        return true;
    }
    char buf[128]{};
    std::memcpy(buf, host.data(), host.size());
    buf[host.size()] = '\0';

    struct in_addr a4 {};
    if (inet_pton(AF_INET, buf, &a4) == 1) {
        return (ntohl(a4.s_addr) >> 24) == 127;
    }
    struct in6_addr a6 {};
    if (inet_pton(AF_INET6, buf, &a6) == 1) {
        return IN6_IS_ADDR_LOOPBACK(&a6) != 0;
    }
    return false;
}

bool ParseStrictDecUint(std::string_view s, uint64_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    for (char ch : s) {
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    const c4::csubstr cs(s.data(), s.size());
    if (c4::overflows<uint64_t>(cs)) {
        return false;
    }
    return c4::atou(cs, &out);
}

bool ParseHexUint(std::string_view s, uint64_t& out) noexcept {
    if (s.empty() || s.size() > 16) {
        return false;
    }
    uint64_t val = 0;
    for (char ch : s) {
        uint64_t digit = 0;
        if (ch >= '0' && ch <= '9') {
            digit = static_cast<uint64_t>(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            digit = 10 + static_cast<uint64_t>(ch - 'a');
        } else if (ch >= 'A' && ch <= 'F') {
            digit = 10 + static_cast<uint64_t>(ch - 'A');
        } else {
            return false;
        }
        val = (val << 4) | digit;
    }
    out = val;
    return true;
}

bool LoadSystemCaCertificates(mbedtls_x509_crt& caChain, const std::string& customCaPath, std::string& errOut) {
    if (!customCaPath.empty()) {
        const int rc = mbedtls_x509_crt_parse_file(&caChain, customCaPath.c_str());
        if (rc != 0 || caChain.raw.len == 0) {
            char errBuf[128]{};
            mbedtls_strerror(rc, errBuf, sizeof(errBuf));
            errOut = std::string("failed to load tracker CA file: ") + errBuf;
            return false;
        }
        return true;
    }

#if defined(MOLESSH_OS_WINDOWS)
    HCERTSTORE store = CertOpenSystemStoreA(0, "ROOT");
    if (store == nullptr) {
        errOut = "failed to open Windows ROOT certificate store";
        return false;
    }
    size_t loadedCount = 0;
    PCCERT_CONTEXT ctx = nullptr;
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != nullptr) {
        if (ctx->dwCertEncodingType == X509_ASN_ENCODING) {
            if (mbedtls_x509_crt_parse_der(&caChain, ctx->pbCertEncoded, ctx->cbCertEncoded) == 0) {
                ++loadedCount;
            }
        }
    }
    CertCloseStore(store, 0);
    if (loadedCount == 0) {
        errOut = "no trusted root certificates found in Windows store";
        return false;
    }
    return true;
#else
    static constexpr const char* kCandidateCaFiles[] = {
        "/etc/ssl/cert.pem",                  // macOS / Alpine / OpenBSD
        "/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu / Gentoo
        "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL / CentOS / Fedora
        "/etc/ssl/ca-bundle.pem",             // openSUSE
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    };
    std::error_code ec;
    for (const char* path : kCandidateCaFiles) {
        if (std::filesystem::exists(path, ec)) {
            if (mbedtls_x509_crt_parse_file(&caChain, path) >= 0 && caChain.raw.len > 0) {
                return true;
            }
        }
    }
    if (std::filesystem::is_directory("/etc/ssl/certs", ec)) {
        if (mbedtls_x509_crt_parse_path(&caChain, "/etc/ssl/certs") >= 0 && caChain.raw.len > 0) {
            return true;
        }
    }
    errOut = "no system CA bundle found (specify --tracker-ca)";
    return false;
#endif
}

bool DecodeChunkedBody(std::string_view raw, std::string& outBody, bool& complete) {
    complete = false;
    outBody.clear();
    size_t pos = 0;
    while (pos < raw.size()) {
        const size_t lineEnd = raw.find("\r\n", pos);
        if (lineEnd == std::string_view::npos) {
            return true;  // need more data
        }
        std::string_view sizePart = raw.substr(pos, lineEnd - pos);
        const size_t semi = sizePart.find(';');
        if (semi != std::string_view::npos) {
            sizePart = sizePart.substr(0, semi);
        }
        sizePart = TrimOws(sizePart);
        uint64_t chunkSize = 0;
        if (!ParseHexUint(sizePart, chunkSize)) {
            return false;
        }
        pos = lineEnd + 2;
        if (chunkSize == 0) {
            if (raw.size() - pos >= 2 && raw.substr(pos, 2) == "\r\n") {
                complete = true;
                return true;
            }
            const size_t trailerEnd = raw.find("\r\n\r\n", pos);
            if (trailerEnd != std::string_view::npos) {
                complete = true;
            }
            return true;
        }
        if (chunkSize > kMaxHttpResponseBodyBytes || outBody.size() + chunkSize > kMaxHttpResponseBodyBytes) {
            return false;
        }
        if (raw.size() - pos < chunkSize + 2) {
            return true;  // wait for remaining bytes
        }
        outBody.append(raw.data() + pos, static_cast<size_t>(chunkSize));
        pos += static_cast<size_t>(chunkSize);
        if (raw[pos] != '\r' || raw[pos + 1] != '\n') {
            return false;
        }
        pos += 2;
    }
    return true;
}

class AsyncHttpContext;

}  // namespace

struct HttpRequestHandle::State {
    std::mutex mu;
    std::atomic<bool> cancelled{false};
    std::thread::id ownerThreadId;
    AsyncHttpContext* ctx{nullptr};
};

namespace {

struct ResolvedAddr {
    struct sockaddr_storage addr {};
    socklen_t addrLen{0};
    int family{AF_UNSPEC};
    int socktype{SOCK_STREAM};
    int protocol{0};
};

void DedupAndRotateAddrs(std::vector<ResolvedAddr>& addrs) {
    std::vector<ResolvedAddr> unique;
    unique.reserve(addrs.size());
    for (const auto& candidate : addrs) {
        bool dup = false;
        for (const auto& existing : unique) {
            if (candidate.family == existing.family && candidate.addrLen == existing.addrLen &&
                std::memcmp(&candidate.addr, &existing.addr, candidate.addrLen) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            unique.push_back(candidate);
        }
    }
    addrs.swap(unique);
    if (addrs.size() > 1) {
        static std::atomic<uint64_t> g_addrRr{0};
        const size_t shift = static_cast<size_t>(g_addrRr.fetch_add(1, std::memory_order_relaxed) % addrs.size());
        std::rotate(addrs.begin(), addrs.begin() + static_cast<ptrdiff_t>(shift), addrs.end());
    }
}

struct DnsJob {
    std::mutex mu;
    bool cancelled{false};
    ev::SingleAsync* async{nullptr};
    std::vector<ResolvedAddr> addrs;
    std::string error;
};

#if !defined(MOLESSH_OS_WINDOWS) && defined(MSG_NOSIGNAL)
constexpr int kPlatformSendFlags = MSG_NOSIGNAL;
#else
constexpr int kPlatformSendFlags = 0;
#endif

class AsyncHttpContext {
public:
    AsyncHttpContext(struct event_base* base, HttpRequest req, ParsedUrl parsed, HttpClient::Callback cb,
                     std::shared_ptr<HttpRequestHandle::State> handleState)
        : m_base(base),
          m_req(std::move(req)),
          m_parsed(std::move(parsed)),
          m_cb(std::move(cb)),
          m_handleState(std::move(handleState)) {}

    ~AsyncHttpContext() { cleanup(); }

    void start() {
        if (m_handleState->cancelled.load()) {
            finishCancelled();
            return;
        }

        if (!buildWireRequest()) {
            fail("invalid characters in HTTP request line or headers");
            return;
        }

        // Start overall timeout timer immediately (covers DNS + TLS + HTTP I/O)
        m_timerEv = evtimer_new(m_base, OnTimeout, this);
        m_attemptTimer = evtimer_new(m_base, OnAttemptTimeout, this);
        if (m_timerEv == nullptr || m_attemptTimer == nullptr) {
            fail("failed to create HTTP timeout event");
            return;
        }
        struct timeval tv {};
        const uint32_t timeoutMs = m_req.timeoutMs == 0 ? 5000 : m_req.timeoutMs;
        tv.tv_sec = static_cast<decltype(tv.tv_sec)>(timeoutMs / 1000);
        tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeoutMs % 1000) * 1000);
        evtimer_add(m_timerEv, &tv);

        // Fast-path override IPs (for deterministic multi-IP failover testing) or numeric IP literals
        if (!m_req.overrideIps.empty()) {
            if (!tryFillOverrideAddresses()) {
                fail("no usable addresses in overrideIps");
                return;
            }
            tryConnectNextAddr();
            return;
        }
        if (tryFillLiteralAddress()) {
            tryConnectNextAddr();
            return;
        }

        // Asynchronous DNS resolution on worker thread -> notifies reactor via SingleAsync
        m_dnsJob = std::make_shared<DnsJob>();
        m_dnsAsync = std::make_unique<ev::SingleAsync>(m_base, [this]() { onDnsComplete(); });
        if (!m_dnsAsync->start()) {
            fail("failed to start async DNS notifier");
            return;
        }
        m_dnsJob->async = m_dnsAsync.get();

        const std::string host = m_parsed.host;
        const uint16_t port = m_parsed.port;
        std::shared_ptr<DnsJob> job = m_dnsJob;
        std::thread([host, port, job]() {
            struct addrinfo hints {};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            const std::string portStr = std::to_string(port);
            struct addrinfo* res = nullptr;
            const int gai = getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res);

            std::vector<ResolvedAddr> addrs;
            std::string err;
            if (gai != 0 || res == nullptr) {
                err = std::string("DNS resolution failed for ") + host + ": " + AddressResolutionError(gai);
            } else {
                for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
                    if (p->ai_addr == nullptr || p->ai_addrlen > sizeof(struct sockaddr_storage)) {
                        continue;
                    }
                    ResolvedAddr ra;
                    std::memcpy(&ra.addr, p->ai_addr, p->ai_addrlen);
                    ra.addrLen = static_cast<socklen_t>(p->ai_addrlen);
                    ra.family = p->ai_family;
                    ra.socktype = p->ai_socktype;
                    ra.protocol = p->ai_protocol;
                    addrs.push_back(ra);
                }
                freeaddrinfo(res);
                if (addrs.empty()) {
                    err = "DNS returned no usable addresses for " + host;
                }
            }

            std::lock_guard<std::mutex> lock(job->mu);
            if (job->cancelled || job->async == nullptr) {
                return;
            }
            job->addrs = std::move(addrs);
            job->error = std::move(err);
            job->async->notify();
        }).detach();
    }

    void cancelNow() {
        if (m_finished) {
            return;
        }
        m_finished = true;
        cleanup();
        m_cb = nullptr;
        delete this;
    }

private:
    enum class State {
        kConnecting,
        kTlsHandshake,
        kSending,
        kReceiving,
    };

    bool tryFillOverrideAddresses() {
        m_addrs.clear();
        for (const auto& ip : m_req.overrideIps) {
            if (ip.empty() || ip.size() >= 128) {
                continue;
            }
            struct in_addr a4 {};
            if (inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
                ResolvedAddr ra;
                auto* sin = reinterpret_cast<struct sockaddr_in*>(&ra.addr);
                sin->sin_family = AF_INET;
                sin->sin_port = htons(m_parsed.port);
                sin->sin_addr = a4;
                ra.addrLen = sizeof(struct sockaddr_in);
                ra.family = AF_INET;
                ra.socktype = SOCK_STREAM;
                ra.protocol = IPPROTO_TCP;
                m_addrs.push_back(ra);
                continue;
            }
            struct in6_addr a6 {};
            if (inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
                ResolvedAddr ra;
                auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&ra.addr);
                sin6->sin6_family = AF_INET6;
                sin6->sin6_port = htons(m_parsed.port);
                sin6->sin6_addr = a6;
                ra.addrLen = sizeof(struct sockaddr_in6);
                ra.family = AF_INET6;
                ra.socktype = SOCK_STREAM;
                ra.protocol = IPPROTO_TCP;
                m_addrs.push_back(ra);
            }
        }
        DedupAndRotateAddrs(m_addrs);
        return !m_addrs.empty();
    }

    bool tryFillLiteralAddress() {
        if (m_parsed.host.empty() || m_parsed.host.size() >= 128) {
            return false;
        }
        char buf[128]{};
        std::memcpy(buf, m_parsed.host.data(), m_parsed.host.size());
        buf[m_parsed.host.size()] = '\0';

        struct in_addr a4 {};
        if (inet_pton(AF_INET, buf, &a4) == 1) {
            ResolvedAddr ra;
            auto* sin = reinterpret_cast<struct sockaddr_in*>(&ra.addr);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(m_parsed.port);
            sin->sin_addr = a4;
            ra.addrLen = sizeof(struct sockaddr_in);
            ra.family = AF_INET;
            ra.socktype = SOCK_STREAM;
            ra.protocol = IPPROTO_TCP;
            m_addrs.push_back(ra);
            return true;
        }

        struct in6_addr a6 {};
        if (inet_pton(AF_INET6, buf, &a6) == 1) {
            ResolvedAddr ra;
            auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&ra.addr);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(m_parsed.port);
            sin6->sin6_addr = a6;
            ra.addrLen = sizeof(struct sockaddr_in6);
            ra.family = AF_INET6;
            ra.socktype = SOCK_STREAM;
            ra.protocol = IPPROTO_TCP;
            m_addrs.push_back(ra);
            return true;
        }
        return false;
    }

    void onDnsComplete() {
        if (m_finished || m_handleState->cancelled.load()) {
            finishCancelled();
            return;
        }
        std::string dnsErr;
        if (m_dnsJob) {
            std::lock_guard<std::mutex> lock(m_dnsJob->mu);
            m_addrs = std::move(m_dnsJob->addrs);
            dnsErr = std::move(m_dnsJob->error);
            m_dnsJob->async = nullptr;
        }
        if (m_dnsAsync) {
            m_dnsAsync->stop();
        }
        m_dnsJob.reset();

        DedupAndRotateAddrs(m_addrs);
        if (!dnsErr.empty() || m_addrs.empty()) {
            fail(dnsErr.empty() ? "DNS resolution failed" : std::move(dnsErr));
            return;
        }
        tryConnectNextAddr();
    }

    void armAttemptTimerIfMoreAddrs() {
        if (m_attemptTimer == nullptr) {
            return;
        }
        event_del(m_attemptTimer);
        if (m_addrs.size() <= 1 || m_nextAddrIdx >= m_addrs.size()) {
            return;
        }
        const uint32_t totalMs = m_req.timeoutMs == 0 ? 5000 : m_req.timeoutMs;
        const uint32_t slice = totalMs / static_cast<uint32_t>(m_addrs.size());
        const uint32_t minMs = (std::min)(uint32_t{800}, (std::max)(uint32_t{200}, slice));
        const uint32_t attemptMs = (std::min)(uint32_t{2500}, (std::max)(minMs, slice));
        struct timeval tv {};
        tv.tv_sec = static_cast<decltype(tv.tv_sec)>(attemptMs / 1000);
        tv.tv_usec = static_cast<decltype(tv.tv_usec)>((attemptMs % 1000) * 1000);
        evtimer_add(m_attemptTimer, &tv);
    }

    void resetAttemptState() {
        if (m_attemptTimer != nullptr) {
            event_del(m_attemptTimer);
        }
        if (m_sockEv != nullptr) {
            event_del(m_sockEv);
            event_free(m_sockEv);
            m_sockEv = nullptr;
        }
        if (m_sock >= 0) {
            evutil_closesocket(m_sock);
            m_sock = -1;
        }
        if (m_tlsInited) {
            mbedtls_ssl_free(&m_ssl);
            mbedtls_ssl_config_free(&m_sslConfig);
            mbedtls_x509_crt_free(&m_caChain);
            mbedtls_ctr_drbg_free(&m_drbg);
            mbedtls_entropy_free(&m_entropy);
            m_tlsInited = false;
        }
        m_writeOffset = 0;
        m_rawResp.clear();
        m_headersParsed = false;
        m_bodyStartOffset = 0;
        m_hasContentLength = false;
        m_contentLength = 0;
        m_isChunked = false;
        m_resp = HttpResponse{};
        m_tlsCertError = false;
        m_state = State::kConnecting;
    }

    bool isIdempotentMethod() const noexcept {
        return m_req.method == "GET" || m_req.method == "HEAD";
    }

    bool canFailoverToNextAddr(bool localFatal) const noexcept {
        if (localFatal || m_nextAddrIdx >= m_addrs.size()) {
            return false;
        }
        return m_state == State::kConnecting || m_state == State::kTlsHandshake || m_writeOffset == 0 ||
               isIdempotentMethod();
    }

    void failOrFailover(std::string err, bool isTlsCertErr = false, bool localFatal = false) {
        if (isTlsCertErr) {
            m_anyTlsCertError = true;
        }
        if (canFailoverToNextAddr(localFatal)) {
            m_lastAttemptErr = std::move(err);
            resetAttemptState();
            tryConnectNextAddr();
            return;
        }
        m_tlsCertError = isTlsCertErr || m_anyTlsCertError;
        fail(std::move(err));
    }

    void tryConnectNextAddr() {
        if (m_finished || m_handleState->cancelled.load()) {
            finishCancelled();
            return;
        }
        if (m_attemptTimer != nullptr) {
            event_del(m_attemptTimer);
        }
        if (m_sockEv != nullptr) {
            event_del(m_sockEv);
            event_free(m_sockEv);
            m_sockEv = nullptr;
        }
        if (m_sock >= 0) {
            evutil_closesocket(m_sock);
            m_sock = -1;
        }

        while (m_nextAddrIdx < m_addrs.size()) {
            const ResolvedAddr& ra = m_addrs[m_nextAddrIdx++];
            evutil_socket_t sock = socket(ra.family, ra.socktype, ra.protocol);
            if (sock < 0) {
                m_lastConnectErr = evutil_socket_geterror(sock);
                continue;
            }
#if defined(SO_NOSIGPIPE)
            int one = 1;
            setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            if (evutil_make_socket_nonblocking(sock) != 0) {
                evutil_closesocket(sock);
                continue;
            }
            const int rc = connect(sock, reinterpret_cast<const struct sockaddr*>(&ra.addr), ra.addrLen);
            if (rc == 0) {
                m_sock = sock;
                armAttemptTimerIfMoreAddrs();
                onTcpConnected();
                return;
            }
            const int err = evutil_socket_geterror(sock);
#if defined(MOLESSH_OS_WINDOWS)
            if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
#else
            if (err == EINPROGRESS || err == EWOULDBLOCK) {
#endif
                m_sock = sock;
                m_state = State::kConnecting;
                armAttemptTimerIfMoreAddrs();
                armSocketEvent(EV_WRITE);
                return;
            }
            m_lastConnectErr = err;
            evutil_closesocket(sock);
        }

        m_tlsCertError = m_anyTlsCertError;
        if (m_lastConnectErr == 0 && !m_lastAttemptErr.empty()) {
            fail(std::move(m_lastAttemptErr));
            return;
        }
        fail(std::string("connect failed to ") + m_parsed.host + ":" + std::to_string(m_parsed.port) + " (errno=" +
             std::to_string(m_lastConnectErr) + ")");
    }

    bool buildWireRequest() {
        if (m_req.method.empty() || ContainsControlOrNul(m_req.method) || ContainsControlOrNul(m_parsed.host) ||
            ContainsControlOrNul(m_parsed.pathAndQuery)) {
            return false;
        }
        for (const auto& [k, v] : m_req.headers) {
            if (k.empty() || ContainsControlOrNul(k) || ContainsControlOrNul(v) || k.find(':') != std::string::npos ||
                k.find(' ') != std::string::npos) {
                return false;
            }
        }

        m_writeBuf.clear();
        m_writeBuf.reserve(256 + m_req.body.size());
        m_writeBuf.append(m_req.method);
        m_writeBuf.push_back(' ');
        m_writeBuf.append(m_parsed.pathAndQuery);
        m_writeBuf.append(" HTTP/1.1\r\n");

        const bool isDefaultPort = (m_parsed.isHttps && m_parsed.port == 443) || (!m_parsed.isHttps && m_parsed.port == 80);
        const bool isIpv6 = m_parsed.host.find(':') != std::string::npos;
        m_writeBuf.append("Host: ");
        if (isIpv6) {
            m_writeBuf.push_back('[');
            m_writeBuf.append(m_parsed.host);
            m_writeBuf.push_back(']');
        } else {
            m_writeBuf.append(m_parsed.host);
        }
        if (!isDefaultPort) {
            m_writeBuf.push_back(':');
            m_writeBuf.append(std::to_string(m_parsed.port));
        }
        m_writeBuf.append("\r\n");

        bool hasUserAgent = false;
        bool hasConnection = false;
        bool hasContentLength = false;
        for (const auto& [k, v] : m_req.headers) {
            const std::string lower = ToLowerAscii(k);
            if (lower == "host") {
                continue;
            }
            if (lower == "user-agent") {
                hasUserAgent = true;
            } else if (lower == "connection") {
                hasConnection = true;
            } else if (lower == "content-length") {
                hasContentLength = true;
            }
            m_writeBuf.append(k);
            m_writeBuf.append(": ");
            m_writeBuf.append(v);
            m_writeBuf.append("\r\n");
        }
        if (!hasUserAgent) {
            m_writeBuf.append("User-Agent: molessh/0.1\r\n");
        }
        if (!hasConnection) {
            m_writeBuf.append("Connection: close\r\n");
        }
        if (!m_req.body.empty() && !hasContentLength) {
            m_writeBuf.append("Content-Length: ");
            m_writeBuf.append(std::to_string(m_req.body.size()));
            m_writeBuf.append("\r\n");
        }
        m_writeBuf.append("\r\n");
        m_writeBuf.append(m_req.body);
        return true;
    }

    bool initTls() {
        if (m_tlsInited) {
            return true;
        }
        if (!EnsurePsaCryptoInitialized()) {
            fail("failed to initialize PSA crypto subsystem for TLS 1.3");
            return false;
        }

        mbedtls_ssl_init(&m_ssl);
        mbedtls_ssl_config_init(&m_sslConfig);
        mbedtls_x509_crt_init(&m_caChain);
        mbedtls_ctr_drbg_init(&m_drbg);
        mbedtls_entropy_init(&m_entropy);
        m_tlsInited = true;

        static const unsigned char kPers[] = "molessh-http-tls";
        if (mbedtls_ctr_drbg_seed(&m_drbg, mbedtls_entropy_func, &m_entropy, kPers, sizeof(kPers) - 1) != 0) {
            fail("failed to seed TLS DRBG");
            return false;
        }
        if (mbedtls_ssl_config_defaults(&m_sslConfig, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
            fail("failed to configure TLS defaults");
            return false;
        }

        std::string caErr;
        if (!LoadSystemCaCertificates(m_caChain, m_req.caPath, caErr)) {
            failOrFailover(std::move(caErr), true, true);
            return false;
        }

        mbedtls_ssl_conf_ca_chain(&m_sslConfig, &m_caChain, nullptr);
        mbedtls_ssl_conf_authmode(&m_sslConfig, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_rng(&m_sslConfig, mbedtls_ctr_drbg_random, &m_drbg);

        if (mbedtls_ssl_setup(&m_ssl, &m_sslConfig) != 0) {
            failOrFailover("mbedtls_ssl_setup failed", false, true);
            return false;
        }
        if (mbedtls_ssl_set_hostname(&m_ssl, m_parsed.host.c_str()) != 0) {
            failOrFailover("mbedtls_ssl_set_hostname failed", true, true);
            return false;
        }
        mbedtls_ssl_set_bio(&m_ssl, this, BioSend, BioRecv, nullptr);
        return true;
    }

    static int BioSend(void* ctx, const unsigned char* buf, size_t len) {
        auto* self = static_cast<AsyncHttpContext*>(ctx);
#if defined(MOLESSH_OS_WINDOWS)
        const int rc = send(self->m_sock, reinterpret_cast<const char*>(buf), static_cast<int>(len), 0);
#else
        const ssize_t rc = send(self->m_sock, buf, len, kPlatformSendFlags);
#endif
        if (rc < 0) {
            const int err = evutil_socket_geterror(self->m_sock);
#if defined(MOLESSH_OS_WINDOWS)
            if (err == WSAEWOULDBLOCK) {
#else
            if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR) {
#endif
                return MBEDTLS_ERR_SSL_WANT_WRITE;
            }
            return -1;
        }
        return static_cast<int>(rc);
    }

    static int BioRecv(void* ctx, unsigned char* buf, size_t len) {
        auto* self = static_cast<AsyncHttpContext*>(ctx);
#if defined(MOLESSH_OS_WINDOWS)
        const int rc = recv(self->m_sock, reinterpret_cast<char*>(buf), static_cast<int>(len), 0);
#else
        const ssize_t rc = recv(self->m_sock, buf, len, 0);
#endif
        if (rc < 0) {
            const int err = evutil_socket_geterror(self->m_sock);
#if defined(MOLESSH_OS_WINDOWS)
            if (err == WSAEWOULDBLOCK) {
#else
            if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR) {
#endif
                return MBEDTLS_ERR_SSL_WANT_READ;
            }
            return -1;
        }
        if (rc == 0) {
            return 0;
        }
        return static_cast<int>(rc);
    }

    void armSocketEvent(short events) {
        if (m_sockEv != nullptr) {
            event_del(m_sockEv);
            event_free(m_sockEv);
            m_sockEv = nullptr;
        }
        m_sockEv = event_new(m_base, m_sock, events, OnSocketEvent, this);
        if (m_sockEv == nullptr) {
            fail("failed to allocate socket event");
            return;
        }
        event_add(m_sockEv, nullptr);
    }

    static void OnSocketEvent(evutil_socket_t, short events, void* arg) {
        static_cast<AsyncHttpContext*>(arg)->handleSocketEvent(events);
    }

    static void OnTimeout(evutil_socket_t, short, void* arg) {
        auto* self = static_cast<AsyncHttpContext*>(arg);
        if (self->m_handleState->cancelled.load()) {
            self->finishCancelled();
            return;
        }
        self->fail("HTTP request timed out");
    }

    static void OnAttemptTimeout(evutil_socket_t, short, void* arg) {
        auto* self = static_cast<AsyncHttpContext*>(arg);
        if (self->m_finished) {
            return;
        }
        if (self->m_handleState->cancelled.load()) {
            self->finishCancelled();
            return;
        }
        if (!self->canFailoverToNextAddr(false)) {
            return;
        }
        self->failOrFailover("HTTP request attempt timed out", false, false);
    }

    void handleSocketEvent(short) {
        if (m_finished) {
            return;
        }
        if (m_handleState->cancelled.load()) {
            finishCancelled();
            return;
        }
        switch (m_state) {
            case State::kConnecting: {
                int soErr = 0;
                socklen_t len = sizeof(soErr);
                if (getsockopt(m_sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len) != 0 ||
                    soErr != 0) {
                    m_lastConnectErr = soErr;
                    failOrFailover(std::string("TCP connect failed (so_error=") + std::to_string(soErr) + ")", false,
                                   false);
                    return;
                }
                onTcpConnected();
                break;
            }
            case State::kTlsHandshake:
                driveTlsHandshake();
                break;
            case State::kSending:
                driveSending();
                break;
            case State::kReceiving:
                driveReceiving();
                break;
        }
    }

    void onTcpConnected() {
        if (m_parsed.isHttps) {
            if (!initTls()) {
                return;
            }
            m_state = State::kTlsHandshake;
            driveTlsHandshake();
        } else {
            m_state = State::kSending;
            driveSending();
        }
    }

    void driveTlsHandshake() {
        const int rc = mbedtls_ssl_handshake(&m_ssl);
        if (rc == 0) {
            const uint32_t verifyFlags = mbedtls_ssl_get_verify_result(&m_ssl);
            if (verifyFlags != 0) {
                char vbuf[256]{};
                mbedtls_x509_crt_verify_info(vbuf, sizeof(vbuf), "", verifyFlags);
                failOrFailover(std::string("TLS certificate verification failed: ") + vbuf, true, false);
                return;
            }
            m_state = State::kSending;
            driveSending();
            return;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
            armSocketEvent(EV_READ);
            return;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            armSocketEvent(EV_WRITE);
            return;
        }
        const uint32_t verifyFlags = mbedtls_ssl_get_verify_result(&m_ssl);
        const bool isCertErr =
            (rc == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || (verifyFlags != 0 && verifyFlags != 0xFFFFFFFFu));
        char errBuf[128]{};
        mbedtls_strerror(rc, errBuf, sizeof(errBuf));
        failOrFailover(std::string("TLS handshake failed: ") + errBuf, isCertErr, false);
    }

    void driveSending() {
        while (m_writeOffset < m_writeBuf.size()) {
            const size_t remaining = m_writeBuf.size() - m_writeOffset;
            if (m_parsed.isHttps) {
                const int rc = mbedtls_ssl_write(
                    &m_ssl, reinterpret_cast<const unsigned char*>(m_writeBuf.data() + m_writeOffset), remaining);
                if (rc > 0) {
                    m_writeOffset += static_cast<size_t>(rc);
                    if (!isIdempotentMethod() && m_attemptTimer != nullptr) {
                        event_del(m_attemptTimer);
                    }
                    continue;
                }
                if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
                    armSocketEvent(EV_WRITE);
                    return;
                }
                if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
                    armSocketEvent(EV_READ);
                    return;
                }
                failOrFailover("TLS write failed", false, false);
                return;
            } else {
#if defined(MOLESSH_OS_WINDOWS)
                const int rc = send(m_sock, m_writeBuf.data() + m_writeOffset, static_cast<int>(remaining), 0);
#else
                const ssize_t rc = send(m_sock, m_writeBuf.data() + m_writeOffset, remaining, kPlatformSendFlags);
#endif
                if (rc > 0) {
                    m_writeOffset += static_cast<size_t>(rc);
                    if (!isIdempotentMethod() && m_attemptTimer != nullptr) {
                        event_del(m_attemptTimer);
                    }
                    continue;
                }
                const int err = evutil_socket_geterror(m_sock);
#if defined(MOLESSH_OS_WINDOWS)
                if (rc < 0 && err == WSAEWOULDBLOCK) {
#else
                if (rc < 0 && (err == EAGAIN || err == EWOULDBLOCK || err == EINTR)) {
#endif
                    armSocketEvent(EV_WRITE);
                    return;
                }
                failOrFailover("TCP write failed", false, false);
                return;
            }
        }

        m_state = State::kReceiving;
        driveReceiving();
    }

    void driveReceiving() {
        unsigned char buf[4096];
        for (;;) {
            int n = 0;
            if (m_parsed.isHttps) {
                n = mbedtls_ssl_read(&m_ssl, buf, sizeof(buf));
                if (n == MBEDTLS_ERR_SSL_WANT_READ) {
                    armSocketEvent(EV_READ);
                    return;
                }
                if (n == MBEDTLS_ERR_SSL_WANT_WRITE) {
                    armSocketEvent(EV_WRITE);
                    return;
                }
                if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || n == 0) {
                    onEof();
                    return;
                }
                if (n < 0) {
                    failOrFailover("TLS read failed", false, false);
                    return;
                }
            } else {
#if defined(MOLESSH_OS_WINDOWS)
                const int rc = recv(m_sock, reinterpret_cast<char*>(buf), static_cast<int>(sizeof(buf)), 0);
#else
                const ssize_t rc = recv(m_sock, buf, sizeof(buf), 0);
#endif
                if (rc == 0) {
                    onEof();
                    return;
                }
                if (rc < 0) {
                    const int err = evutil_socket_geterror(m_sock);
#if defined(MOLESSH_OS_WINDOWS)
                    if (err == WSAEWOULDBLOCK) {
#else
                    if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR) {
#endif
                        armSocketEvent(EV_READ);
                        return;
                    }
                    failOrFailover("TCP read failed", false, false);
                    return;
                }
                n = static_cast<int>(rc);
            }

            if (m_rawResp.size() + static_cast<size_t>(n) > kMaxHttpHeaderBytes + kMaxHttpResponseBodyBytes) {
                fail("HTTP response exceeded maximum size limit");
                return;
            }
            m_rawResp.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
            if (tryParseResponse(false)) {
                return;
            }
        }
    }

    bool tryParseResponse(bool atEof) {
        if (!m_headersParsed) {
            const size_t headerEnd = m_rawResp.find("\r\n\r\n");
            if (headerEnd == std::string::npos) {
                if (m_rawResp.size() > kMaxHttpHeaderBytes) {
                    fail("HTTP response header too large");
                    return true;
                }
                if (atEof) {
                    failOrFailover("incomplete HTTP response headers", false, false);
                    return true;
                }
                return false;
            }

            if (!parseHeaders(std::string_view(m_rawResp.data(), headerEnd))) {
                return true;
            }
            m_bodyStartOffset = headerEnd + 4;
            m_headersParsed = true;
        }

        if (m_resp.statusCode == 204 || m_resp.statusCode == 304 || m_req.method == "HEAD") {
            succeed();
            return true;
        }

        const std::string_view bodyRaw(m_rawResp.data() + m_bodyStartOffset, m_rawResp.size() - m_bodyStartOffset);
        if (m_isChunked) {
            std::string decoded;
            bool complete = false;
            if (!DecodeChunkedBody(bodyRaw, decoded, complete)) {
                failOrFailover("malformed chunked HTTP response", false, false);
                return true;
            }
            if (complete) {
                m_resp.body = std::move(decoded);
                succeed();
                return true;
            }
            if (atEof) {
                failOrFailover("truncated chunked HTTP response", false, false);
                return true;
            }
            return false;
        }

        if (m_hasContentLength) {
            if (bodyRaw.size() >= m_contentLength) {
                m_resp.body.assign(bodyRaw.data(), static_cast<size_t>(m_contentLength));
                succeed();
                return true;
            }
            if (atEof) {
                failOrFailover("truncated HTTP response body", false, false);
                return true;
            }
            return false;
        }

        if (atEof) {
            m_resp.body.assign(bodyRaw.data(), bodyRaw.size());
            succeed();
            return true;
        }
        return false;
    }

    bool parseHeaders(std::string_view headerBlock) {
        const size_t firstLineEnd = headerBlock.find("\r\n");
        const std::string_view statusLine =
            (firstLineEnd == std::string_view::npos) ? headerBlock : headerBlock.substr(0, firstLineEnd);
        if (statusLine.compare(0, 5, "HTTP/") != 0) {
            fail("invalid HTTP status line");
            return false;
        }
        const size_t sp1 = statusLine.find(' ');
        if (sp1 == std::string_view::npos) {
            fail("malformed HTTP status line");
            return false;
        }
        std::string_view rest = statusLine.substr(sp1 + 1);
        while (!rest.empty() && rest.front() == ' ') {
            rest.remove_prefix(1);
        }
        const size_t sp2 = rest.find(' ');
        const std::string_view codeStr = (sp2 == std::string_view::npos) ? rest : rest.substr(0, sp2);
        uint64_t codeVal = 0;
        if (!ParseStrictDecUint(codeStr, codeVal) || codeVal < 100 || codeVal > 599) {
            fail("invalid HTTP status code");
            return false;
        }
        m_resp.statusCode = static_cast<int>(codeVal);
        const bool noBodyResponse = (m_resp.statusCode == 204 || m_resp.statusCode == 304 || m_req.method == "HEAD");

        if (firstLineEnd == std::string_view::npos) {
            return true;
        }
        size_t pos = firstLineEnd + 2;
        while (pos < headerBlock.size()) {
            const size_t nextEnd = headerBlock.find("\r\n", pos);
            const std::string_view line = (nextEnd == std::string_view::npos)
                                              ? headerBlock.substr(pos)
                                              : headerBlock.substr(pos, nextEnd - pos);
            pos = (nextEnd == std::string_view::npos) ? headerBlock.size() : nextEnd + 2;
            if (line.empty()) {
                continue;
            }
            const size_t colon = line.find(':');
            if (colon == std::string_view::npos) {
                continue;
            }
            const std::string key = ToLowerAscii(TrimOws(line.substr(0, colon)));
            const std::string val(TrimOws(line.substr(colon + 1)));
            m_resp.headers[key] = val;

            if (key == "content-length") {
                uint64_t cl = 0;
                if (!ParseStrictDecUint(val, cl) || (!noBodyResponse && cl > kMaxHttpResponseBodyBytes)) {
                    fail("invalid or oversized Content-Length");
                    return false;
                }
                m_hasContentLength = true;
                m_contentLength = cl;
            } else if (key == "transfer-encoding") {
                if (ToLowerAscii(val).find("chunked") != std::string::npos) {
                    m_isChunked = true;
                }
            }
        }
        return true;
    }

    void onEof() {
        if (!tryParseResponse(true) && !m_finished) {
            failOrFailover("unexpected EOF while reading HTTP response", false, false);
        }
    }

    void finishCancelled() {
        if (m_finished) {
            return;
        }
        m_finished = true;
        cleanup();
        m_cb = nullptr;
        delete this;
    }

    void succeed() {
        if (m_finished) {
            return;
        }
        const bool cancelled = m_handleState->cancelled.load();
        m_finished = true;
        cleanup();
        auto cb = cancelled ? HttpClient::Callback{} : std::move(m_cb);
        auto resp = std::move(m_resp);
        delete this;
        if (cb) {
            cb(std::move(resp));
        }
    }

    void fail(std::string err) {
        if (m_finished) {
            return;
        }
        const bool cancelled = m_handleState->cancelled.load();
        m_finished = true;
        cleanup();
        HttpResponse resp;
        resp.error = std::move(err);
        resp.tlsCertError = m_tlsCertError;
        auto cb = cancelled ? HttpClient::Callback{} : std::move(m_cb);
        delete this;
        if (cb) {
            cb(std::move(resp));
        }
    }

    void cleanup() {
        if (m_handleState) {
            std::lock_guard<std::mutex> lock(m_handleState->mu);
            if (m_handleState->ctx == this) {
                m_handleState->ctx = nullptr;
            }
        }
        if (m_dnsJob) {
            std::lock_guard<std::mutex> lock(m_dnsJob->mu);
            m_dnsJob->cancelled = true;
            m_dnsJob->async = nullptr;
        }
        m_dnsAsync.reset();
        m_dnsJob.reset();
        if (m_sockEv != nullptr) {
            event_del(m_sockEv);
            event_free(m_sockEv);
            m_sockEv = nullptr;
        }
        if (m_timerEv != nullptr) {
            event_del(m_timerEv);
            event_free(m_timerEv);
            m_timerEv = nullptr;
        }
        if (m_attemptTimer != nullptr) {
            event_del(m_attemptTimer);
            event_free(m_attemptTimer);
            m_attemptTimer = nullptr;
        }
        if (m_tlsInited) {
            mbedtls_ssl_free(&m_ssl);
            mbedtls_ssl_config_free(&m_sslConfig);
            mbedtls_x509_crt_free(&m_caChain);
            mbedtls_ctr_drbg_free(&m_drbg);
            mbedtls_entropy_free(&m_entropy);
            m_tlsInited = false;
        }
        if (m_sock >= 0) {
            evutil_closesocket(m_sock);
            m_sock = -1;
        }
    }

    struct event_base* m_base{nullptr};
    HttpRequest m_req;
    ParsedUrl m_parsed;
    HttpClient::Callback m_cb;
    std::shared_ptr<HttpRequestHandle::State> m_handleState;

    std::shared_ptr<DnsJob> m_dnsJob;
    std::unique_ptr<ev::SingleAsync> m_dnsAsync;
    std::vector<ResolvedAddr> m_addrs;
    size_t m_nextAddrIdx{0};
    int m_lastConnectErr{0};
    std::string m_lastAttemptErr;

    State m_state{State::kConnecting};
    evutil_socket_t m_sock{-1};
    struct event* m_sockEv{nullptr};
    struct event* m_timerEv{nullptr};
    struct event* m_attemptTimer{nullptr};

    bool m_tlsInited{false};
    bool m_tlsCertError{false};
    bool m_anyTlsCertError{false};
    mbedtls_ssl_context m_ssl{};
    mbedtls_ssl_config m_sslConfig{};
    mbedtls_x509_crt m_caChain{};
    mbedtls_ctr_drbg_context m_drbg{};
    mbedtls_entropy_context m_entropy{};

    std::string m_writeBuf;
    size_t m_writeOffset{0};
    std::string m_rawResp;
    bool m_headersParsed{false};
    size_t m_bodyStartOffset{0};
    bool m_hasContentLength{false};
    uint64_t m_contentLength{0};
    bool m_isChunked{false};

    HttpResponse m_resp;
    bool m_finished{false};
};

}  // namespace

void HttpRequestHandle::cancel() {
    if (!m_state) {
        return;
    }
    m_state->cancelled.store(true);
    AsyncHttpContext* ctxToCancel = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_state->mu);
        if (m_state->ctx != nullptr && m_state->ownerThreadId == std::this_thread::get_id()) {
            ctxToCancel = m_state->ctx;
            m_state->ctx = nullptr;
        }
    }
    if (ctxToCancel != nullptr) {
        ctxToCancel->cancelNow();
    }
}

std::string HttpResponse::getHeader(std::string_view lowerName) const {
    auto it = headers.find(ToLowerAscii(lowerName));
    if (it != headers.end()) {
        return it->second;
    }
    return "";
}

bool HttpClient::ParseUrl(std::string_view url, ParsedUrl& out, std::string* errOut) {
    out = ParsedUrl{};
    if (url.empty() || ContainsUrlBadChars(url)) {
        if (errOut) {
            *errOut = "URL is empty or contains invalid whitespace/control characters";
        }
        return false;
    }
    const size_t hashPos = url.find('#');
    if (hashPos != std::string_view::npos) {
        url = url.substr(0, hashPos);
    }

    const size_t schemePos = url.find("://");
    if (schemePos == std::string_view::npos) {
        if (errOut) {
            *errOut = "URL missing scheme (expected http:// or https://)";
        }
        return false;
    }
    out.scheme = ToLowerAscii(url.substr(0, schemePos));
    if (out.scheme == "https") {
        out.isHttps = true;
    } else if (out.scheme == "http") {
        out.isHttps = false;
    } else {
        if (errOut) {
            *errOut = "unsupported URL scheme: " + out.scheme;
        }
        return false;
    }

    std::string_view rest = url.substr(schemePos + 3);
    const size_t pathPos = rest.find_first_of("/?");
    std::string_view authority = (pathPos == std::string_view::npos) ? rest : rest.substr(0, pathPos);
    if (pathPos == std::string_view::npos) {
        out.pathAndQuery = "/";
    } else if (rest[pathPos] == '/') {
        out.pathAndQuery = std::string(rest.substr(pathPos));
    } else {
        out.pathAndQuery = "/" + std::string(rest.substr(pathPos));
    }

    if (authority.empty()) {
        if (errOut) {
            *errOut = "URL missing host";
        }
        return false;
    }

    std::string_view portStr;
    if (authority.front() == '[') {
        const size_t closeBracket = authority.find(']');
        if (closeBracket == std::string_view::npos || closeBracket <= 1) {
            if (errOut) {
                *errOut = "malformed IPv6 host in URL";
            }
            return false;
        }
        out.host = std::string(authority.substr(1, closeBracket - 1));
        if (closeBracket + 1 < authority.size()) {
            if (authority[closeBracket + 1] != ':') {
                if (errOut) {
                    *errOut = "unexpected characters after IPv6 bracket in URL";
                }
                return false;
            }
            portStr = authority.substr(closeBracket + 2);
        }
    } else {
        const size_t colon = authority.find(':');
        if (colon == std::string_view::npos) {
            out.host = std::string(authority);
        } else {
            out.host = std::string(authority.substr(0, colon));
            portStr = authority.substr(colon + 1);
        }
    }

    if (out.host.empty()) {
        if (errOut) {
            *errOut = "URL host is empty";
        }
        return false;
    }

    if (portStr.empty()) {
        out.port = out.isHttps ? 443 : 80;
    } else {
        uint64_t p = 0;
        if (!ParseStrictDecUint(portStr, p) || p == 0 || p > 65535) {
            if (errOut) {
                *errOut = "invalid port in URL";
            }
            return false;
        }
        out.port = static_cast<uint16_t>(p);
    }

    out.isLoopback = IsLoopbackHost(out.host);
    return true;
}

std::shared_ptr<HttpRequestHandle> HttpClient::SendAsync(struct event_base* base, const HttpRequest& req, Callback cb) {
    if (base == nullptr) {
        HttpResponse resp;
        resp.error = "event_base is null";
        if (cb) {
            cb(std::move(resp));
        }
        return nullptr;
    }

    ParsedUrl parsed;
    std::string parseErr;
    if (!ParseUrl(req.url, parsed, &parseErr)) {
        HttpResponse resp;
        resp.error = std::move(parseErr);
        if (cb) {
            cb(std::move(resp));
        }
        return nullptr;
    }

    if (!parsed.isHttps && !parsed.isLoopback && !req.allowHttp) {
        HttpResponse resp;
        resp.error = "plaintext http:// is forbidden for non-loopback Tracker URLs (use https:// or --tracker-allow-http)";
        if (cb) {
            cb(std::move(resp));
        }
        return nullptr;
    }

    auto state = std::make_shared<HttpRequestHandle::State>();
    state->ownerThreadId = std::this_thread::get_id();
    auto handle = std::make_shared<HttpRequestHandle>(state);
    auto* ctx = new AsyncHttpContext(base, req, std::move(parsed), std::move(cb), state);
    {
        std::lock_guard<std::mutex> lock(state->mu);
        state->ctx = ctx;
    }
    ctx->start();
    return handle;
}

HttpResponse HttpClient::SendSync(const HttpRequest& req) {
    HttpResponse result;
    struct event_base* base = event_base_new();
    if (base == nullptr) {
        result.error = "failed to create libevent event_base";
        return result;
    }

    (void)SendAsync(base, req, [&result, base](HttpResponse resp) {
        result = std::move(resp);
        event_base_loopbreak(base);
    });

    event_base_dispatch(base);
    event_base_free(base);
    return result;
}

}  // namespace molessh
