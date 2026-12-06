#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include <event2/util.h>

struct event_base;
struct evdns_base;
struct bufferevent;
struct event;
struct evdns_getaddrinfo_request;
struct evutil_addrinfo;

namespace molessh {
class ForwardAcl;

// Shared, event-loop-confined wrapper around evdns_base that guarantees the
// underlying evdns_base is never freed while any evdns_getaddrinfo request or
// its libevent deferred callback is still pending.
class ForwardDnsResolver : public std::enable_shared_from_this<ForwardDnsResolver> {
public:
    static std::shared_ptr<ForwardDnsResolver> Create(event_base* base);
    ~ForwardDnsResolver();
    ForwardDnsResolver(const ForwardDnsResolver&) = delete;
    ForwardDnsResolver& operator=(const ForwardDnsResolver&) = delete;

    void retire() noexcept;
    [[nodiscard]] evdns_base* raw() const noexcept { return m_dns; }

    void onRequestStart() noexcept;
    void onRequestAsyncStarted() noexcept;
    void onRequestComplete(bool async) noexcept;

private:
    ForwardDnsResolver(event_base* base, evdns_base* dns, event* cleanupEvent);
    static void OnDeferredCleanup(evutil_socket_t, short, void* arg);
    void destroyNow() noexcept;

    event_base* m_base{nullptr};
    evdns_base* m_dns{nullptr};
    event* m_cleanupEvent{nullptr};
    size_t m_inFlight{0};
    bool m_needsDeferredFree{false};
    bool m_retired{false};
    std::shared_ptr<ForwardDnsResolver> m_selfKeepAlive;
};

// The connector and callbacks are confined to its event-loop thread.
// A successful callback may take ownership of the connected bufferevent with
// release(); destroying or cancelling the connector closes an unclaimed socket.
class ForwardTarget {
public:
    using Callback = std::function<void(bool, const std::string&)>;
    explicit ForwardTarget(event_base* base, std::shared_ptr<ForwardDnsResolver> dns = nullptr);
    ~ForwardTarget();
    ForwardTarget(const ForwardTarget&) = delete;
    ForwardTarget& operator=(const ForwardTarget&) = delete;

    [[nodiscard]] bool start(const std::string& host, uint16_t port, Callback callback,
                             std::string& error, uint32_t timeoutMs = 10000, const ForwardAcl* acl = nullptr);
    void cancel() noexcept;
    [[nodiscard]] bufferevent* release() noexcept;

private:
    struct DnsContext;
    static void OnEvent(bufferevent*, short, void*);
    static void OnTimeout(evutil_socket_t, short, void*);
    static void OnDns(int, evutil_addrinfo*, void*);
    static void OnDnsReady(evutil_socket_t, short, void*);
    static void OnAttemptTimeout(evutil_socket_t, short, void*);
    bool tryNextAddress();
    void finishFailure(const std::string& error);
    void releaseOwnedDns() noexcept;

    event_base* m_base;
    std::shared_ptr<ForwardDnsResolver> m_sharedDns;
    std::shared_ptr<ForwardDnsResolver> m_ownedDns;
    bufferevent* m_bev{nullptr};
    event* m_timer{nullptr};
    event* m_dnsReady{nullptr};
    event* m_attemptTimer{nullptr};
    evdns_getaddrinfo_request* m_dnsRequest{nullptr};
    DnsContext* m_dnsContext{nullptr};
    evutil_addrinfo* m_addresses{nullptr};
    evutil_addrinfo* m_nextAddress{nullptr};
    const ForwardAcl* m_acl{nullptr};
    uint16_t m_port{0};
    int m_dnsResult{0};
    std::chrono::steady_clock::time_point m_deadline;
    bool m_cancelled{false};
    Callback m_callback;
    bool m_connected{false};
};

}  // namespace molessh
