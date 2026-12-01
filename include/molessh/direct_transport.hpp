#pragma once

#include <event2/event.h>
#include <event2/listener.h>
#include <event2/util.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "molessh/common.hpp"
#include "molessh/stream.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#endif

#include <utp/utp.h>

namespace molessh {

struct DirectEndpoint {
    std::string host;
    uint16_t port{kDefaultDirectPort};
    bool explicitPort{false};
};

struct ResolvedDirectAddr {
    sockaddr_storage addr{};
    socklen_t addrLen{0};
    std::string ip;
    uint16_t port{0};
    int family{AF_UNSPEC};
};

[[nodiscard]] bool ParseDirectEndpoint(std::string_view input, uint16_t defaultPort, bool allowBareHostname,
                                       DirectEndpoint& out);

[[nodiscard]] std::string FormatDirectEndpoint(std::string_view host, uint16_t port);

[[nodiscard]] bool ResolveDirectAddresses(const std::string& host, uint16_t port, bool enableIpv6,
                                          std::vector<ResolvedDirectAddr>& outAddrs,
                                          std::string* errOut = nullptr);

class DirectTcpListener {
public:
    using IncomingCallback = std::function<void(std::shared_ptr<IMoleStream> stream)>;

    DirectTcpListener(struct event_base* base, std::atomic<uint32_t>& nextStreamId, IncomingCallback onIncoming);
    ~DirectTcpListener();

    DirectTcpListener(const DirectTcpListener&) = delete;
    DirectTcpListener& operator=(const DirectTcpListener&) = delete;

    bool start(const std::string& bindHost, uint16_t port, bool enableIpv6, std::string* errOut = nullptr);
    void stop();

    [[nodiscard]] bool isRunning() const noexcept { return m_listenerV4 != nullptr || m_listenerV6 != nullptr; }
    [[nodiscard]] uint16_t boundPort() const noexcept;
    [[nodiscard]] uint16_t boundPortV4() const noexcept { return m_boundPortV4; }
    [[nodiscard]] uint16_t boundPortV6() const noexcept { return m_boundPortV6; }
    [[nodiscard]] std::vector<std::string> boundEndpoints() const;

private:
    bool bindOne(int family, const std::string& ip, uint16_t port, uint16_t& outBoundPort,
                 struct evconnlistener*& outListener, std::string* errOut);

    static void OnAccept(struct evconnlistener* listener, evutil_socket_t fd, struct sockaddr* addr, int socklen,
                         void* ctx);
    static void OnAcceptError(struct evconnlistener* listener, void* ctx);

    struct event_base* m_base{nullptr};
    std::atomic<uint32_t>& m_nextStreamId;
    IncomingCallback m_onIncoming;

    struct evconnlistener* m_listenerV4{nullptr};
    struct evconnlistener* m_listenerV6{nullptr};
    std::string m_boundAddrV4;
    std::string m_boundAddrV6;
    uint16_t m_boundPortV4{0};
    uint16_t m_boundPortV6{0};
};

class DirectTcpConnector {
public:
    using ConnectedCallback = std::function<void(std::shared_ptr<IMoleStream> stream, const std::string& via)>;
    using ErrorCallback = std::function<void(utp_status_t status, const std::string& message)>;

    DirectTcpConnector(struct event_base* base, std::atomic<uint32_t>& nextStreamId);
    ~DirectTcpConnector();

    DirectTcpConnector(const DirectTcpConnector&) = delete;
    DirectTcpConnector& operator=(const DirectTcpConnector&) = delete;

    bool start(std::vector<ResolvedDirectAddr> addrs, uint32_t timeoutMs, ConnectedCallback onConnected,
               ErrorCallback onError);
    void cancel();
    [[nodiscard]] bool isActive() const noexcept { return m_active; }

private:
    void tryNextCandidate();
    void finishSuccess(evutil_socket_t sock, ResolvedDirectAddr addr);
    void finishError(utp_status_t status, const std::string& message);
    void cleanupCurrentAttempt() noexcept;

    static void OnConnectEvent(evutil_socket_t fd, short events, void* arg);
    static void OnOverallTimeout(evutil_socket_t fd, short events, void* arg);

    struct event_base* m_base{nullptr};
    std::atomic<uint32_t>& m_nextStreamId;
    std::vector<ResolvedDirectAddr> m_addrs;
    size_t m_nextIdx{0};
    bool m_active{false};
    std::chrono::steady_clock::time_point m_deadline{};
    evutil_socket_t m_currentSock{-1};
    ResolvedDirectAddr m_currentAddr{};
    struct event* m_connectEvent{nullptr};
    struct event* m_overallTimer{nullptr};
    std::string m_lastError;

    ConnectedCallback m_onConnected;
    ErrorCallback m_onError;
};

}  // namespace molessh
