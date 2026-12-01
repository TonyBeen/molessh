#pragma once

#include <event/timer.h>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "molessh/crypto_util.hpp"
#include "molessh/tracker_client.hpp"
#include "molessh/transport.hpp"

struct event_base;

namespace molessh {

class TrackerDaemonCoordinator {
public:
    enum class State {
        kIdle,
        kBootstrapping,
        kReady,
        kShuttingDown,
        kStopped,
    };

    using FatalErrorCallback = std::function<void(const std::string& reason)>;
    using PublishedCallback = std::function<void(size_t routeCount)>;

    TrackerDaemonCoordinator(struct event_base* base, TrackerClientConfig trackerCfg, Ed25519KeyPair keyPair,
                             std::string peerId, FatalErrorCallback onFatal = nullptr,
                             PublishedCallback onPublished = nullptr);
    ~TrackerDaemonCoordinator();

    TrackerDaemonCoordinator(const TrackerDaemonCoordinator&) = delete;
    TrackerDaemonCoordinator& operator=(const TrackerDaemonCoordinator&) = delete;

    void start();
    void onChannelRoute(const ChannelRouteInfo& route);
    void shutdown(uint32_t timeoutMs, std::function<void()> onDone);

    [[nodiscard]] State state() const noexcept { return m_state; }
    [[nodiscard]] bool isPublished() const noexcept { return m_published; }
    [[nodiscard]] bool isStopped() const noexcept { return m_state == State::kStopped; }
    [[nodiscard]] uint64_t bindingEpoch() const noexcept { return m_bindingEpoch; }
    [[nodiscard]] uint64_t serviceEpoch() const noexcept { return m_serviceEpoch; }
    [[nodiscard]] uint64_t confirmedSeq() const noexcept { return m_confirmedSeq; }
    [[nodiscard]] size_t publishedRouteCount() const noexcept { return m_publishedRoutes.size(); }

private:
    enum class Step {
        kNone,
        kClaim,
        kSessionCurrent,
        kSessionOpen,
    };

    struct PendingMutation {
        enum class Op { kNone, kPublish, kUpdate, kDelete, kHeartbeat };
        Op op{Op::kNone};
        MutationContext mut{};
        std::vector<ResolvedRoute> routes;
        ResolvedRoute singleRoute{};
        std::string deleteRouteId;
        std::vector<std::string> heartbeatRouteIds;

        void clear() {
            op = Op::kNone;
            mut = MutationContext{};
            routes.clear();
            singleRoute = ResolvedRoute{};
            deleteRouteId.clear();
            heartbeatRouteIds.clear();
        }
    };

    struct ShutdownState {
        bool finished{false};
        std::function<void()> onDone;
    };

    void stopTimers();
    void resetSessionOnly();
    void resetSessionAndBinding();
    void scheduleRetry(uint32_t delayMs);
    void scheduleHeartbeat(bool onlyIfInactive = false);
    void syncState();

    void doClaim();
    void doSessionCurrent();
    void doSessionOpen(uint64_t expectedServiceEpoch);
    void dispatchPendingMutation();
    void startPublish(const std::vector<ResolvedRoute>& routes);
    void startUpdateRoute(const ResolvedRoute& route);
    void startDeleteRoute(const std::string& routeId);
    void startHeartbeat();

    void handleError(const TrackerError& err, uint64_t attemptedSeq, bool wasBootstrap);
    void enterStoppedConflict(const std::string& message);
    void enterStoppedFatal(const std::string& message);
    void advanceBackoffAndRetry(int retryAfterSec, bool minImmediate = false);

    struct event_base* m_base{nullptr};
    TrackerClient m_client;
    Ed25519KeyPair m_keyPair;
    std::string m_peerId;
    FatalErrorCallback m_onFatal;
    PublishedCallback m_onPublished;

    State m_state{State::kIdle};
    Step m_bootstrapStep{Step::kNone};
    bool m_hasBinding{false};
    bool m_sessionOpen{false};
    bool m_published{false};
    bool m_inFlight{false};
    bool m_dirty{false};
    bool m_forceFullPublish{false};
    bool m_heartbeatDue{false};

    uint64_t m_bindingEpoch{0};
    uint64_t m_serviceEpoch{0};
    std::string m_pendingOpenSessionId;
    std::string m_pendingOpenRequestId;
    std::string m_serviceSessionId;
    std::string m_leaseId;
    uint64_t m_confirmedSeq{0};
    uint32_t m_backoffMs{1000};
    PendingMutation m_pendingMutation;

    std::map<std::string, ResolvedRoute> m_desiredRoutes;
    std::map<std::string, ResolvedRoute> m_publishedRoutes;

    std::unique_ptr<ev::EventTimer> m_retryTimer;
    std::unique_ptr<ev::EventTimer> m_heartbeatTimer;
    std::unique_ptr<ev::EventTimer> m_shutdownTimer;
    std::shared_ptr<ShutdownState> m_shutdownState;
    std::shared_ptr<bool> m_alive;
};

class TrackerSeedRefresher {
public:
    using SeedUpdateCallback = std::function<void(const ObfuscationKeyset& keyset)>;

    TrackerSeedRefresher(struct event_base* base, TrackerClientConfig trackerCfg, SeedUpdateCallback onSeedsUpdated);
    ~TrackerSeedRefresher();

    TrackerSeedRefresher(const TrackerSeedRefresher&) = delete;
    TrackerSeedRefresher& operator=(const TrackerSeedRefresher&) = delete;

    void start(const ObfuscationKeyset* initialKeyset = nullptr);
    void stop();
    void setMinRefreshDelayMsForTest(uint32_t minDelayMs) noexcept { m_minRefreshDelayMs = minDelayMs; }

    [[nodiscard]] static uint32_t ComputeSuccessDelayMs(const ObfuscationKeyset& keyset,
                                                        uint32_t minRefreshDelayMs = 5000) noexcept;

    [[nodiscard]] bool isRunning() const noexcept { return m_running; }
    [[nodiscard]] bool hasKeyset() const noexcept { return m_hasKeyset; }
    [[nodiscard]] uint64_t currentEpoch() const noexcept { return m_lastEpoch; }

private:
    void fetchNow();
    void scheduleAfter(uint32_t delayMs);
    uint32_t computeSuccessDelayMs(const ObfuscationKeyset& keyset) const noexcept;

    struct event_base* m_base{nullptr};
    TrackerClient m_client;
    SeedUpdateCallback m_onSeedsUpdated;
    bool m_running{false};
    bool m_inFlight{false};
    bool m_hasKeyset{false};
    uint64_t m_lastEpoch{0};
    std::array<std::array<uint8_t, ObfuscationKeyset::kSeedSize>, ObfuscationKeyset::kSlotCount> m_lastSeeds{};
    uint32_t m_retryBackoffMs{5000};
    uint32_t m_minRefreshDelayMs{5000};
    std::unique_ptr<ev::EventTimer> m_timer;
    std::shared_ptr<bool> m_alive;
};

}  // namespace molessh
