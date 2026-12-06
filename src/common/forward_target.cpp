#include "molessh/forward_target.hpp"

#include <event2/bufferevent.h>
#include <event2/dns.h>
#include <event2/event.h>
#include <event2/util.h>

#include <algorithm>
#include <cstring>
#include <utility>

#include "molessh/forward_acl.hpp"
#include "molessh/protocol.hpp"

namespace molessh {

namespace {
constexpr size_t kMaxResolvedAddresses = 64;

bool AddressPermitted(const ForwardAcl* acl, const sockaddr* addr, uint16_t port) noexcept {
    if (!addr) return false;
    if (addr->sa_family != AF_INET && addr->sa_family != AF_INET6) return false;
    return !acl || acl->permits(addr, port);
}

// Retain only a bounded, policy-approved snapshot. Every retry uses one of
// these addresses directly and never performs another DNS lookup.
evutil_addrinfo* CopyAllowedAddresses(const evutil_addrinfo* addresses, const ForwardAcl* acl, uint16_t port) {
    evutil_addrinfo* head = nullptr;
    evutil_addrinfo** tail = &head;
    size_t count = 0;
    for (auto* addr = addresses; addr && count < kMaxResolvedAddresses; addr = addr->ai_next) {
        if (!addr->ai_addr || !AddressPermitted(acl, addr->ai_addr, port)) continue;
        bool duplicate = false;
        for (auto* prior = head; prior; prior = prior->ai_next) {
            if (prior->ai_family == addr->ai_family && prior->ai_addrlen == addr->ai_addrlen &&
                std::memcmp(prior->ai_addr, addr->ai_addr, addr->ai_addrlen) == 0) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        auto* copy = new evutil_addrinfo{};
        auto* address = new uint8_t[addr->ai_addrlen];
        std::memcpy(address, addr->ai_addr, addr->ai_addrlen);
        copy->ai_family = addr->ai_family;
        copy->ai_addrlen = addr->ai_addrlen;
        copy->ai_addr = reinterpret_cast<sockaddr*>(address);
        *tail = copy;
        tail = &copy->ai_next;
        ++count;
    }
    return head;
}

bool TryBuildLiteralAddress(const std::string& host, uint16_t port, sockaddr_storage& outAddr, socklen_t& outLen) {
    std::memset(&outAddr, 0, sizeof(outAddr));
    auto* a4 = reinterpret_cast<sockaddr_in*>(&outAddr);
    if (evutil_inet_pton(AF_INET, host.c_str(), &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons(port);
        outLen = sizeof(*a4);
        return true;
    }
    auto* a6 = reinterpret_cast<sockaddr_in6*>(&outAddr);
    if (evutil_inet_pton(AF_INET6, host.c_str(), &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons(port);
        outLen = sizeof(*a6);
        return true;
    }
    return false;
}

void FreeAllowedAddresses(evutil_addrinfo* address) {
    while (address) {
        auto* next = address->ai_next;
        delete[] reinterpret_cast<uint8_t*>(address->ai_addr);
        delete address;
        address = next;
    }
}
}  // namespace

std::shared_ptr<ForwardDnsResolver> ForwardDnsResolver::Create(event_base* base) {
    if (!base) return {};
    auto* dns = evdns_base_new(base, 1);
    if (!dns) return {};
    auto resolver = std::shared_ptr<ForwardDnsResolver>(new ForwardDnsResolver(base, dns, nullptr));
    resolver->m_cleanupEvent = event_new(base, -1, 0, OnDeferredCleanup, resolver.get());
    if (!resolver->m_cleanupEvent) {
        resolver->destroyNow();
        return {};
    }
    return resolver;
}

ForwardDnsResolver::ForwardDnsResolver(event_base* base, evdns_base* dns, event* cleanupEvent)
    : m_base(base), m_dns(dns), m_cleanupEvent(cleanupEvent) {}

ForwardDnsResolver::~ForwardDnsResolver() {
    destroyNow();
}

void ForwardDnsResolver::destroyNow() noexcept {
    if (m_cleanupEvent) {
        event_free(m_cleanupEvent);
        m_cleanupEvent = nullptr;
    }
    if (m_dns) {
        evdns_base_free(m_dns, 0);
        m_dns = nullptr;
    }
    m_needsDeferredFree = false;
}

void ForwardDnsResolver::onRequestStart() noexcept {
    ++m_inFlight;
}

void ForwardDnsResolver::onRequestAsyncStarted() noexcept {
    m_needsDeferredFree = true;
}

void ForwardDnsResolver::onRequestComplete(bool async) noexcept {
    if (m_inFlight > 0) --m_inFlight;
    if (async) m_needsDeferredFree = true;
    if (m_inFlight == 0 && m_needsDeferredFree && m_cleanupEvent) {
        // Schedule cleanup at the FIFO tail of the active queue so any trailing
        // deferred callbacks (e.g. mixed IPv4/IPv6 timeout cancel in evdns.c)
        // finish touching evdns_base before we clear m_needsDeferredFree or free.
        if (m_retired && !m_selfKeepAlive) m_selfKeepAlive = shared_from_this();
        event_active(m_cleanupEvent, EV_TIMEOUT, 0);
    }
}

void ForwardDnsResolver::retire() noexcept {
    if (m_retired) return;
    m_retired = true;
    if (m_inFlight == 0 && !m_needsDeferredFree) {
        destroyNow();
        return;
    }
    if (!m_selfKeepAlive) m_selfKeepAlive = shared_from_this();
    if (m_inFlight == 0 && m_cleanupEvent) {
        event_active(m_cleanupEvent, EV_TIMEOUT, 0);
    }
}

void ForwardDnsResolver::OnDeferredCleanup(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<ForwardDnsResolver*>(arg);
    if (!self) return;
    if (self->m_inFlight > 0) return;
    self->m_needsDeferredFree = false;
    if (!self->m_retired) return;
    auto keepAlive = std::move(self->m_selfKeepAlive);
    self->destroyNow();
}

struct ForwardTarget::DnsContext {
    ForwardTarget* owner{nullptr};
    std::shared_ptr<ForwardDnsResolver> resolver;
    bool isAsync{false};
};

ForwardTarget::ForwardTarget(event_base* base, std::shared_ptr<ForwardDnsResolver> dns)
    : m_base(base), m_sharedDns(std::move(dns)) {}

ForwardTarget::~ForwardTarget() { cancel(); }

void ForwardTarget::releaseOwnedDns() noexcept {
    if (m_ownedDns) {
        m_ownedDns->retire();
        m_ownedDns.reset();
    }
}

bool ForwardTarget::start(const std::string& host, uint16_t port, Callback callback,
                          std::string& error, uint32_t timeoutMs, const ForwardAcl* acl) {
    if (!m_base || m_bev || m_dnsReady || m_timer || !callback || host.empty() ||
        host.size() > kMaxHandshakeHostLen || host.find('\0') != std::string::npos ||
        port == 0 || timeoutMs == 0) {
        error = "invalid target connection parameters";
        return false;
    }

    m_callback = std::move(callback);
    m_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    m_acl = acl;
    m_port = port;
    m_cancelled = false;
    m_dnsResult = 0;

    timeval timeout{};
    timeout.tv_sec = static_cast<decltype(timeout.tv_sec)>(timeoutMs / 1000);
    timeout.tv_usec = static_cast<decltype(timeout.tv_usec)>((timeoutMs % 1000) * 1000);
    m_timer = evtimer_new(m_base, OnTimeout, this);
    m_dnsReady = event_new(m_base, -1, 0, OnDnsReady, this);
    if (!m_timer || !m_dnsReady || evtimer_add(m_timer, &timeout) != 0) {
        error = "failed to initiate asynchronous target connection";
        cancel();
        return false;
    }

    // Fast path for IPv4/IPv6 literals: enforce ACL and connect directly without
    // allocating or invoking evdns.
    sockaddr_storage literalAddr{};
    socklen_t literalLen = 0;
    if (TryBuildLiteralAddress(host, port, literalAddr, literalLen)) {
        evutil_addrinfo literal{};
        literal.ai_family = literalAddr.ss_family;
        literal.ai_addrlen = literalLen;
        literal.ai_addr = reinterpret_cast<sockaddr*>(&literalAddr);
        m_addresses = CopyAllowedAddresses(&literal, m_acl, m_port);
        event_active(m_dnsReady, EV_TIMEOUT, 0);
        error.clear();
        return true;
    }

    std::shared_ptr<ForwardDnsResolver> resolver = m_sharedDns;
    if (!resolver) {
        m_ownedDns = ForwardDnsResolver::Create(m_base);
        resolver = m_ownedDns;
    }
    if (!resolver || !resolver->raw()) {
        error = "failed to initialize asynchronous DNS";
        cancel();
        return false;
    }

    evutil_addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    const std::string service = std::to_string(port);

    auto* ctx = new DnsContext{this, resolver, false};
    m_dnsContext = ctx;
    resolver->onRequestStart();
    // evdns_getaddrinfo may invoke OnDns synchronously (e.g. /etc/hosts) and
    // delete ctx before returning nullptr.
    auto* req = evdns_getaddrinfo(resolver->raw(), host.c_str(), service.c_str(), &hints, OnDns, ctx);
    if (req) {
        ctx->isAsync = true;
        resolver->onRequestAsyncStarted();
        m_dnsRequest = req;
    }

    error.clear();
    return true;
}

void ForwardTarget::cancel() noexcept {
    m_callback = nullptr;
    m_cancelled = true;
    if (m_dnsContext) {
        m_dnsContext->owner = nullptr;
        m_dnsContext = nullptr;
    }
    if (m_dnsRequest) {
        auto* request = m_dnsRequest;
        m_dnsRequest = nullptr;
        evdns_getaddrinfo_cancel(request);
    }
    if (m_dnsReady) {
        event_free(m_dnsReady);
        m_dnsReady = nullptr;
    }
    if (m_attemptTimer) {
        event_free(m_attemptTimer);
        m_attemptTimer = nullptr;
    }
    if (m_addresses) {
        FreeAllowedAddresses(m_addresses);
        m_addresses = nullptr;
    }
    m_nextAddress = nullptr;
    if (m_timer) {
        event_free(m_timer);
        m_timer = nullptr;
    }
    if (m_bev) {
        bufferevent_setcb(m_bev, nullptr, nullptr, nullptr, nullptr);
        bufferevent_free(m_bev);
        m_bev = nullptr;
    }
    releaseOwnedDns();
    m_connected = false;
}

bufferevent* ForwardTarget::release() noexcept {
    if (!m_connected || !m_bev) return nullptr;
    auto* result = m_bev;
    m_bev = nullptr;
    m_connected = false;
    if (m_dnsReady) {
        event_free(m_dnsReady);
        m_dnsReady = nullptr;
    }
    if (m_attemptTimer) {
        event_free(m_attemptTimer);
        m_attemptTimer = nullptr;
    }
    if (m_addresses) {
        FreeAllowedAddresses(m_addresses);
        m_addresses = nullptr;
    }
    m_nextAddress = nullptr;
    if (m_timer) {
        event_free(m_timer);
        m_timer = nullptr;
    }
    bufferevent_setcb(result, nullptr, nullptr, nullptr, nullptr);
    bufferevent_set_timeouts(result, nullptr, nullptr);
    releaseOwnedDns();
    return result;
}

void ForwardTarget::OnDns(int result, evutil_addrinfo* addresses, void* arg) {
    auto* context = static_cast<DnsContext*>(arg);
    auto* self = context->owner;
    auto resolver = std::move(context->resolver);
    const bool isAsync = context->isAsync;
    if (self) self->m_dnsContext = nullptr;
    delete context;
    if (resolver) resolver->onRequestComplete(isAsync);
    if (!self || self->m_cancelled) {
        if (addresses) evutil_freeaddrinfo(addresses);
        return;
    }
    self->m_dnsRequest = nullptr;
    self->m_dnsResult = result;
    if (result == 0 && addresses) {
        self->m_addresses = CopyAllowedAddresses(addresses, self->m_acl, self->m_port);
    }
    if (addresses) evutil_freeaddrinfo(addresses);
    event_active(self->m_dnsReady, EV_TIMEOUT, 0);
}

void ForwardTarget::OnDnsReady(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<ForwardTarget*>(arg);
    if (!self || !self->m_callback || self->m_cancelled) return;
    if (self->m_dnsResult) {
        self->finishFailure("target DNS lookup failed");
        return;
    }
    self->m_nextAddress = self->m_addresses;
    if (!self->m_addresses) {
        self->finishFailure(self->m_acl ? "target denied by forwarding policy" : "target DNS lookup failed");
        return;
    }
    if (!self->tryNextAddress()) {
        self->finishFailure(self->m_acl ? "target denied by forwarding policy or unreachable"
                                        : "target connection failed");
    }
}

bool ForwardTarget::tryNextAddress() {
    if (m_attemptTimer) evtimer_del(m_attemptTimer);
    while (m_nextAddress) {
        auto* candidate = m_nextAddress;
        m_nextAddress = candidate->ai_next;
        if (!AddressPermitted(m_acl, candidate->ai_addr, m_port)) continue;
        if (m_bev) {
            bufferevent_setcb(m_bev, nullptr, nullptr, nullptr, nullptr);
            bufferevent_free(m_bev);
            m_bev = nullptr;
        }
        m_bev = bufferevent_socket_new(m_base, -1, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
        if (!m_bev) return false;
        bufferevent_setcb(m_bev, nullptr, nullptr, OnEvent, this);
        if (bufferevent_enable(m_bev, EV_WRITE) != 0 ||
            bufferevent_socket_connect(m_bev, candidate->ai_addr, static_cast<int>(candidate->ai_addrlen)) != 0)
            continue;
        size_t remaining = 0;
        for (auto* next = m_nextAddress; next; next = next->ai_next)
            if (AddressPermitted(m_acl, next->ai_addr, m_port)) ++remaining;
        if (remaining) {
            auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                            m_deadline - std::chrono::steady_clock::now())
                            .count();
            if (left <= 0) return false;
            const auto budget =
                (std::min)(int64_t{2500}, (std::max)(int64_t{1}, left / static_cast<int64_t>(remaining + 1)));
            if (!m_attemptTimer) m_attemptTimer = evtimer_new(m_base, OnAttemptTimeout, this);
            if (!m_attemptTimer) return false;
            timeval timeout{};
            timeout.tv_sec = static_cast<decltype(timeout.tv_sec)>(budget / 1000);
            timeout.tv_usec = static_cast<decltype(timeout.tv_usec)>((budget % 1000) * 1000);
            if (evtimer_add(m_attemptTimer, &timeout) != 0) return false;
        }
        return true;
    }
    return false;
}

void ForwardTarget::finishFailure(const std::string& error) {
    auto cb = std::move(m_callback);
    cancel();
    if (cb) cb(false, error);
}

void ForwardTarget::OnAttemptTimeout(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<ForwardTarget*>(arg);
    if (!self || !self->m_callback) return;
    if (!self->tryNextAddress()) self->finishFailure("target connection timed out");
}

void ForwardTarget::OnEvent(bufferevent* bev, short events, void* arg) {
    auto* self = static_cast<ForwardTarget*>(arg);
    if (!self || !self->m_callback || self->m_bev != bev) return;
    if (events & BEV_EVENT_CONNECTED) {
        if (self->m_timer) evtimer_del(self->m_timer);
        if (self->m_attemptTimer) evtimer_del(self->m_attemptTimer);
        self->m_connected = true;
        auto cb = std::move(self->m_callback);
        cb(true, {});
        return;  // callback may destroy self
    }
    if (events & (BEV_EVENT_ERROR | BEV_EVENT_EOF | BEV_EVENT_TIMEOUT)) {
        if (self->m_addresses && self->tryNextAddress()) return;
        if (self->m_timer) evtimer_del(self->m_timer);
        std::string error;
        if (events & BEV_EVENT_TIMEOUT)
            error = "target connection timed out";
        else if (const int socketError = EVUTIL_SOCKET_ERROR()) {
            const char* detail = evutil_socket_error_to_string(socketError);
            error = detail ? detail : "target socket error";
        } else {
            error = "target connection failed";
        }
        self->finishFailure(error);
    }
}

void ForwardTarget::OnTimeout(evutil_socket_t, short, void* arg) {
    auto* self = static_cast<ForwardTarget*>(arg);
    if (!self || !self->m_callback) return;
    self->finishFailure("target connection timed out");
}

}  // namespace molessh
