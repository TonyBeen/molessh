#pragma once

#include <event/loop.h>
#include <event/single_async.h>
#include <event/timer.h>
#include <event2/dns.h>
#include <utp/utp.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

#include "molessh/common.hpp"
#include "molessh/config.hpp"
#include "molessh/direct_transport.hpp"
#include "molessh/stream.hpp"
#include "molessh/tracker_client.hpp"
#include "molessh/upnp_client.hpp"
#include "tcppunch/tcppunch.h"

namespace molessh {

const char* NatClassToString(utp_nat_class_t natClass);

struct ChannelRouteInfo {
    std::string routeId;
    std::string transport;      // "tcp" or "utp"
    std::string addressFamily;  // "ipv4" or "ipv6"
    std::string peerId;
    std::string ntrsEndpoint;   // Canonical "ip:port" or "[ipv6]:port"
    bool alive{false};
};

class TransportManager {
public:
    using ConnectedCallback = std::function<void(std::shared_ptr<IMoleStream> stream)>;
    using ConnectErrorCallback = std::function<void(utp_status_t status, const std::string& message)>;
    using IncomingStreamCallback = std::function<void(std::shared_ptr<IMoleStream> stream)>;
    using NtrsStateCallback = std::function<void(bool registered)>;
    using NatProbeCallback = std::function<void(utp_status_t status, const utp_nat_probe_result_t* result)>;
    using ChannelRouteCallback = std::function<void(const ChannelRouteInfo& route)>;
    using PrepCompleteCallback = std::function<void()>;

    TransportManager(const CommonConfig& config, std::string localPeerId);
    ~TransportManager();

    TransportManager(const TransportManager&) = delete;
    TransportManager& operator=(const TransportManager&) = delete;

    bool init(bool enableP2p = true);
    bool start();
    bool startAsDaemon();
    bool startAsClient(bool resolveStaticNtrs = false);
    void stop();
    void run();
    void breakLoop();

    // Direct TCP listener (daemon) & direct TCP connector (client)
    bool startDirectListener(const std::string& bindHost, uint16_t port, bool enableIpv6,
                             std::string* errOut = nullptr);
    void stopDirectListener();
    [[nodiscard]] uint16_t directBoundPort() const noexcept;
    [[nodiscard]] std::vector<std::string> directBoundEndpoints() const;
    bool connectDirect(const std::string& host, uint16_t port, uint32_t timeoutMs = 15000);
    bool connectDirectResolved(std::vector<ResolvedDirectAddr> addrs, uint32_t timeoutMs = 15000);

    template <typename F>
    auto invoke(F&& fn) -> std::invoke_result_t<F> {
        using Result = std::invoke_result_t<F>;
        bool inLoop = false;
        {
            std::lock_guard<std::mutex> lock(m_taskMutex);
            inLoop = std::this_thread::get_id() == m_loopThreadId;
        }
        if (inLoop) {
            return std::forward<F>(fn)();
        }
        auto task = std::make_shared<std::packaged_task<Result()>>(std::forward<F>(fn));
        auto result = task->get_future();
        {
            std::lock_guard<std::mutex> lock(m_taskMutex);
            if (!m_acceptTasks || !m_taskSignal) {
                throw std::runtime_error("transport event loop is stopped");
            }
            m_tasks.emplace([task] { (*task)(); });
            m_taskSignal->notify();
        }
        task.reset();
        return result.get();
    }

    // Dynamic wire obfuscation keyset (uTP + libtcppunch IPv4/IPv6).
    // Must be called before starting the event loop or from the event loop thread.
    bool setObfuscationKeyset(const ObfuscationKeyset& keyset);
    [[nodiscard]] bool hasObfuscationKeyset() const noexcept { return m_hasObfuscationKeyset; }
    [[nodiscard]] uint64_t obfuscationKeysetEpoch() const noexcept {
        return m_hasObfuscationKeyset ? m_obfuscationKeyset.epoch : 0;
    }

    // Client connection initiation
    bool connectToPeer(const std::string& targetPeerId, uint32_t timeoutMs = 15000, std::string* errOut = nullptr);
    bool connectToRoutes(const std::vector<ResolvedRoute>& routes, uint32_t timeoutMs = 15000, std::string* errOut = nullptr);

    // Canonical NTRS endpoint helpers (must only be used with literal IPv4 / bracketed IPv6 + port)
    [[nodiscard]] static std::string FormatNtrsEndpoint(std::string_view ip, uint16_t port);
    static bool ParseNtrsEndpoint(std::string_view endpoint, std::string& outIp, uint16_t& outPort,
                                  std::string& outFamily);
    [[nodiscard]] static uint32_t ComputeNatResolveBackoffMs(uint32_t retryCount) noexcept;

    // Callbacks
    void setOnConnected(ConnectedCallback cb) { m_onConnected = std::move(cb); }
    void setOnConnectError(ConnectErrorCallback cb) { m_onConnectError = std::move(cb); }
    void setOnIncomingStream(IncomingStreamCallback cb) { m_onIncomingStream = std::move(cb); }
    void setOnNtrsState(NtrsStateCallback cb) { m_onNtrsState = std::move(cb); }
    void setOnNatProbe(NatProbeCallback cb) { m_onNatProbe = std::move(cb); }
    void setOnChannelRoute(ChannelRouteCallback cb) { m_onChannelRoute = std::move(cb); }
    void setOnPrepComplete(PrepCompleteCallback cb) { m_onPrepComplete = std::move(cb); }

    [[nodiscard]] ev::EventLoop* eventLoop() noexcept { return m_loop.get(); }
    [[nodiscard]] utp_context_t* utpContext() noexcept {
        return m_utpContextV4 ? m_utpContextV4 : m_utpContextV6;
    }
    [[nodiscard]] utp_context_t* utpContextV4() noexcept { return m_utpContextV4; }
    [[nodiscard]] utp_context_t* utpContextV6() noexcept { return m_utpContextV6; }
    [[nodiscard]] tcppunch_context_t* tcppunchContext() noexcept {
        return m_tcppunchContextV4 ? m_tcppunchContextV4 : m_tcppunchContextV6;
    }
    [[nodiscard]] tcppunch_context_t* tcppunchContextV4() noexcept { return m_tcppunchContextV4; }
    [[nodiscard]] tcppunch_context_t* tcppunchContextV6() noexcept { return m_tcppunchContextV6; }
    [[nodiscard]] uint16_t boundPort() const noexcept {
        return m_boundPortV4 != 0 ? m_boundPortV4 : m_boundPortV6;
    }
    [[nodiscard]] uint16_t boundPortV4() const noexcept { return m_boundPortV4; }
    [[nodiscard]] uint16_t boundPortV6() const noexcept { return m_boundPortV6; }
    [[nodiscard]] bool isNtrsRegistered() const noexcept {
        return m_ntrsRegisteredV4 || m_ntrsRegisteredV6 || m_ntrsTcpRegisteredV4 || m_ntrsTcpRegisteredV6;
    }
    [[nodiscard]] const std::string& localPeerId() const noexcept { return m_localPeerId; }
    [[nodiscard]] bool localHasIpv6() const noexcept { return m_localHasIpv6; }
    [[nodiscard]] std::vector<ChannelRouteInfo> channelRoutes() const;

private:
    struct DialCandidate {
        std::string routeId;
        std::string peerId;
        std::string ntrsIp;
        uint16_t ntrsPort{0};
    };

    struct UtpContextTag {
        TransportManager* self{nullptr};
        bool isV6{false};
    };

    utp_context_t* createAndBindUtpContext(bool isV6, uint16_t& outPort);
    bool resolveStaticNtrsHosts();
    void resolveNatHost();
    static void OnNatResolved(int result, struct evutil_addrinfo* addresses, void* arg);
    void scheduleNatResolveRetry();
    void startNetworkPrep();
    void checkPrepProgress();
    void probeNat();
    void onNatProbeComplete(bool isV6, utp_status_t status, const utp_nat_probe_result_t* result);

    void setupUpnp();
    void onUpnpComplete(const UpnpManager::Mappings& mappings);

    void registerNtrsUtp(bool isV6);
    void startTcpKeepaliveOnce(bool isV6);
    void onNtrsRegisterResult(bool isV6, utp_status_t status, const utp_ntrs_register_result_t* result);
    void scheduleNtrsReconnect(bool isV6);
    void updateChannelRouteState(const std::string& routeId, const std::string& transport,
                                 const std::string& addressFamily, const std::string& ntrsEndpoint, bool alive);

    bool applyObfuscationKeysetToContexts();
    bool checkLocalIpv6Support();
    void launchNextTcpPunch(tcppunch_af_t af);
    void launchUtpLanes();
    void launchNextUtpConnect(bool isV6);
    bool hasRemainingTcpCandidates(tcppunch_af_t af) const noexcept;
    bool hasRemainingUtpCandidates(bool isV6) const noexcept;
    bool hasAnyRemainingUtpCandidates() const noexcept;
    void handleConnectionSuccess(std::shared_ptr<IMoleStream> stream, const std::string& via);
    void maybeNotifyAllRoutesFailed(utp_status_t lastStatus, const std::string& lastErr);
    void cancelAllConnectAttempts();
    [[nodiscard]] bool consumeSyncFailedUtpAttempt(bool isV6, const utp_connect_attempt_info_t* attempt);

    void handleTcpConnected(tcppunch_context_t* ctx, tcppunch_status_t status, const char* peer_id,
                            evutil_socket_t sock, tcppunch_role_t role);
    void handleTcpKeepaliveState(tcppunch_context_t* ctx, bool alive, const tcppunch_endpoint_t* ep);

    // Static C callbacks for libtcppunch
    static void OnTcpKeepaliveState(tcppunch_context_t* ctx, bool alive, const tcppunch_endpoint_t* ep, void* user_data);
    static void OnTcpConnected(tcppunch_context_t* ctx, tcppunch_status_t status, const char* peer_id, evutil_socket_t sock,
                               tcppunch_role_t role, void* user_data);

    // Static C callbacks for libutp
    static void OnUtpLog(utp_log_level_t level, const char* message);
    static void OnUtpConnected(utp_connection_t* conn, void* userData);
    static void OnUtpConnectError(utp_status_t status, const char* message, const utp_connect_attempt_info_t* attempt,
                                  void* userData);
    static bool OnUtpNewConnection(const utp_new_connection_info_t* info, void* userData);
    static void OnUtpIncomingStream(utp_connection_t* conn, utp_stream_t* stream, void* userData);

    CommonConfig m_config;
    std::string m_localPeerId;
    bool m_registerNtrs{true};
    bool m_prepCompleted{false};
    bool m_startingPrep{false};
    bool m_upnpPending{false};
    bool m_waitForNatV6InClientPrep{false};
    bool m_ntrsStartedV4{false};
    bool m_ntrsStartedV6{false};
    bool m_tcpKeepaliveStartedV4{false};
    bool m_tcpKeepaliveStartedV6{false};
    uint32_t m_natResolveRetryCount{0};
    std::string m_resolvedNatIpV4;
    std::string m_resolvedNatIpV6;
    std::string m_resolvedNtrsIpV4;
    std::string m_resolvedNtrsIpV6;
    std::string m_resolvedNtrsTcpIpV4;
    std::string m_resolvedNtrsTcpIpV6;
    uint16_t m_boundPortV4{0};
    uint16_t m_boundPortV6{0};
    bool m_ntrsRegisteredV4{false};
    bool m_ntrsRegisteredV6{false};
    bool m_ntrsTcpRegisteredV4{false};
    bool m_ntrsTcpRegisteredV6{false};
    bool m_localHasIpv6{false};
    uint32_t m_ntrsReconnectDelayMsV4{1000};
    uint32_t m_ntrsReconnectDelayMsV6{1000};
    bool m_probingNat{false};
    bool m_natProbePendingV4{false};
    bool m_natProbePendingV6{false};
    bool m_hasNatProbeSucceeded{false};
    struct NatRegistrationInfo {
        utp_nat_class_t natClass{UTP_NAT_CLASS_UNKNOWN};
        utp_endpoint_t endpoint{};
        bool operator==(const NatRegistrationInfo& other) const noexcept;
        bool operator!=(const NatRegistrationInfo& other) const noexcept { return !(*this == other); }
    };
    NatRegistrationInfo m_natInfoV4{}, m_natInfoV6{};
    NatRegistrationInfo m_registeredNatInfoV4{}, m_registeredNatInfoV6{};
    bool m_ntrsRegistrationPendingV4{false}, m_ntrsRegistrationPendingV6{false};
    bool m_upnpRegistrationDirty{false};
    struct evdns_base* m_natDnsBase{nullptr};
    struct evdns_getaddrinfo_request* m_natDnsRequest{nullptr};
    bool m_natDnsResolving{false};
    bool m_stopping{false};

    mutable std::mutex m_routesMutex;
    std::vector<ChannelRouteInfo> m_channelRoutes;

    // Multi-route Happy Eyeballs racing state
    bool m_connectActive{false};
    bool m_sessionConnected{false};
    bool m_tcpConnectPendingV4{false};
    bool m_tcpConnectPendingV6{false};
    bool m_utpConnectPendingV4{false};
    bool m_utpConnectPendingV6{false};
    bool m_directPending{false};
    bool m_p2pInitialized{false};
    bool m_hasObfuscationKeyset{false};
    ObfuscationKeyset m_obfuscationKeyset{};
    std::vector<std::pair<std::string, uint16_t>> m_utpSyncFailedAttemptsV4;
    std::vector<std::pair<std::string, uint16_t>> m_utpSyncFailedAttemptsV6;
    std::vector<DialCandidate> m_tcpV4Candidates;
    std::vector<DialCandidate> m_tcpV6Candidates;
    std::vector<DialCandidate> m_utpV4Candidates;
    std::vector<DialCandidate> m_utpV6Candidates;
    size_t m_tcpV4NextIdx{0};
    std::chrono::steady_clock::time_point m_connectDeadline{};
    size_t m_tcpV6NextIdx{0};
    size_t m_utpV4NextIdx{0};
    size_t m_utpV6NextIdx{0};
    std::atomic<uint32_t> m_nextStreamId{0};
    std::unique_ptr<ev::EventLoop> m_loop;
    std::unique_ptr<ev::SingleAsync> m_taskSignal;
    std::mutex m_taskMutex;
    std::queue<std::function<void()>> m_tasks;
    std::thread::id m_loopThreadId;
    bool m_acceptTasks{false};
    utp_context_options_t m_utpOptions;
    utp_context_t* m_utpContextV4{nullptr};
    utp_context_t* m_utpContextV6{nullptr};
    UtpContextTag m_utpTagV4{this, false};
    UtpContextTag m_utpTagV6{this, true};
    tcppunch_callbacks_t m_tcppunchCallbacks{};
    tcppunch_context_t* m_tcppunchContextV4{nullptr};
    tcppunch_context_t* m_tcppunchContextV6{nullptr};
    std::unique_ptr<UpnpManager> m_upnpManager;
    std::unique_ptr<DirectTcpListener> m_directListener;
    std::unique_ptr<DirectTcpConnector> m_directConnector;
    std::shared_ptr<ev::EventTimer> m_natTimer;
    std::shared_ptr<ev::EventTimer> m_natResolveTimer;
    std::shared_ptr<ev::EventTimer> m_reconnectTimerV4;
    std::shared_ptr<ev::EventTimer> m_reconnectTimerV6;
    std::shared_ptr<ev::EventTimer> m_tcpV6Timer;
    std::shared_ptr<ev::EventTimer> m_utpTimer;
    std::shared_ptr<ev::EventTimer> m_utpV6Timer;
    std::shared_ptr<ev::EventTimer> m_overallTimeoutTimer;

    ConnectedCallback m_onConnected;
    ConnectErrorCallback m_onConnectError;
    IncomingStreamCallback m_onIncomingStream;
    NtrsStateCallback m_onNtrsState;
    NatProbeCallback m_onNatProbe;
    ChannelRouteCallback m_onChannelRoute;
    PrepCompleteCallback m_onPrepComplete;
};

}  // namespace molessh
