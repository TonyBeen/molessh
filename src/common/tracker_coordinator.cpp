#include "molessh/tracker_coordinator.hpp"

#include <algorithm>
#include <iostream>
#include <random>
#include <utility>

#include "molessh/logger.hpp"

namespace molessh {

namespace {

constexpr int kRouteTtlSec = 45;
constexpr uint32_t kHeartbeatIntervalMs = 15000;
constexpr uint32_t kMinBackoffMs = 1000;
constexpr uint32_t kMaxBackoffMs = 30000;

bool SameRoute(const ResolvedRoute& a, const ResolvedRoute& b) {
    return a.routeId == b.routeId && a.transport == b.transport && a.addressFamily == b.addressFamily &&
           a.peerId == b.peerId && a.ntrsEndpoint == b.ntrsEndpoint;
}

}  // namespace

TrackerDaemonCoordinator::TrackerDaemonCoordinator(struct event_base* base, TrackerClientConfig trackerCfg,
                                                   Ed25519KeyPair keyPair, std::string peerId,
                                                   FatalErrorCallback onFatal, PublishedCallback onPublished)
    : m_base(base),
      m_client(std::move(trackerCfg)),
      m_keyPair(keyPair),
      m_peerId(std::move(peerId)),
      m_onFatal(std::move(onFatal)),
      m_onPublished(std::move(onPublished)),
      m_alive(std::make_shared<bool>(true)) {}

TrackerDaemonCoordinator::~TrackerDaemonCoordinator() {
    if (m_alive) {
        *m_alive = false;
    }
    stopTimers();
    m_shutdownState.reset();
}

void TrackerDaemonCoordinator::stopTimers() {
    if (m_retryTimer) {
        m_retryTimer->stop();
        m_retryTimer.reset();
    }
    if (m_heartbeatTimer) {
        m_heartbeatTimer->stop();
        m_heartbeatTimer.reset();
    }
    if (m_shutdownTimer) {
        m_shutdownTimer->stop();
        m_shutdownTimer.reset();
    }
}

void TrackerDaemonCoordinator::resetSessionOnly() {
    m_sessionOpen = false;
    m_published = false;
    m_publishedRoutes.clear();
    m_serviceEpoch = 0;
    m_pendingOpenSessionId.clear();
    m_pendingOpenRequestId.clear();
    m_serviceSessionId.clear();
    m_leaseId.clear();
    m_confirmedSeq = 0;
    m_forceFullPublish = false;
    m_heartbeatDue = false;
    m_pendingMutation.clear();
    if (m_heartbeatTimer) {
        m_heartbeatTimer->stop();
    }
}

void TrackerDaemonCoordinator::resetSessionAndBinding() {
    resetSessionOnly();
    m_hasBinding = false;
    m_bindingEpoch = 0;
}

void TrackerDaemonCoordinator::start() {
    if (m_state == State::kStopped || m_state == State::kShuttingDown) {
        return;
    }
    m_state = State::kBootstrapping;
    syncState();
}

void TrackerDaemonCoordinator::onChannelRoute(const ChannelRouteInfo& route) {
    if (m_state == State::kStopped || m_state == State::kShuttingDown) {
        return;
    }
    if (route.routeId.empty()) {
        return;
    }

    if (route.alive) {
        ResolvedRoute r;
        r.routeId = route.routeId;
        r.transport = route.transport;
        r.addressFamily = route.addressFamily;
        r.peerId = route.peerId.empty() ? m_peerId : route.peerId;
        r.ntrsEndpoint = route.ntrsEndpoint;
        m_desiredRoutes[route.routeId] = std::move(r);
    } else {
        m_desiredRoutes.erase(route.routeId);
    }

    if (m_state == State::kIdle) {
        return;
    }
    if (m_inFlight) {
        m_dirty = true;
        return;
    }
    syncState();
}

void TrackerDaemonCoordinator::shutdown(uint32_t timeoutMs, std::function<void()> onDone) {
    if (m_state == State::kShuttingDown) {
        return;
    }
    m_state = State::kShuttingDown;
    stopTimers();
    m_pendingMutation.clear();

    if (!m_published || !m_sessionOpen || m_base == nullptr) {
        m_state = State::kStopped;
        if (onDone) {
            onDone();
        }
        return;
    }

    m_shutdownState = std::make_shared<ShutdownState>();
    m_shutdownState->onDone = std::move(onDone);
    std::weak_ptr<ShutdownState> weakState = m_shutdownState;
    std::shared_ptr<bool> alive = m_alive;

    auto finishOnce = [weakState, alive, this]() {
        auto st = weakState.lock();
        if (!st || st->finished) {
            return;
        }
        st->finished = true;
        auto doneCb = std::move(st->onDone);
        if (*alive) {
            if (m_shutdownTimer) {
                m_shutdownTimer->stop();
            }
            m_state = State::kStopped;
            m_published = false;
            m_publishedRoutes.clear();
            m_shutdownState.reset();
        }
        if (doneCb) {
            doneCb();
        }
    };

    m_shutdownTimer = std::make_unique<ev::EventTimer>();
    m_shutdownTimer->reset(m_base, [finishOnce]() {
        MOLE_LOG_WARN("TRACKER", "Graceful routes/delete timed out; exiting loop");
        finishOnce();
    });
    m_shutdownTimer->start(timeoutMs > 0 ? timeoutMs : 1800, 0);

    MutationContext mut;
    mut.bindingEpoch = m_bindingEpoch;
    mut.serviceEpoch = m_serviceEpoch;
    mut.serviceSessionId = m_serviceSessionId;
    mut.leaseId = m_leaseId;
    mut.baseSeq = m_confirmedSeq;
    mut.mutationSeq = m_confirmedSeq + 1;
    mut.mutationId = CryptoUtil::RandomHex(16);
    mut.mutationAtUnixMs = m_client.calibratedNowMs();

    m_client.deleteRouteAsync(
        m_base, m_keyPair, m_peerId, mut, "",
        [finishOnce](bool ok, MutationResult res, TrackerError err) {
            (void)res;
            if (ok) {
                MOLE_LOG_INFO("TRACKER", "Graceful whole-node routes/delete completed");
            } else {
                MOLE_LOG_WARN("TRACKER", "Graceful whole-node routes/delete failed: code=", err.code,
                              " msg=", err.message);
            }
            finishOnce();
        });
}

void TrackerDaemonCoordinator::scheduleRetry(uint32_t delayMs) {
    if (m_base == nullptr || m_state == State::kStopped || m_state == State::kShuttingDown) {
        return;
    }
    if (!m_retryTimer) {
        m_retryTimer = std::make_unique<ev::EventTimer>();
    }
    auto alive = m_alive;
    m_retryTimer->reset(m_base, [this, alive]() {
        if (!*alive || m_state == State::kStopped || m_state == State::kShuttingDown) {
            return;
        }
        if (!m_inFlight) {
            syncState();
        }
    });
    m_retryTimer->start(delayMs, 0);
}

void TrackerDaemonCoordinator::scheduleHeartbeat(bool onlyIfInactive) {
    if (m_base == nullptr || m_state != State::kReady || !m_published || m_publishedRoutes.empty()) {
        if (m_heartbeatTimer) {
            m_heartbeatTimer->stop();
        }
        return;
    }
    if (onlyIfInactive && m_heartbeatTimer && m_heartbeatTimer->isActive()) {
        return;
    }
    if (!m_heartbeatTimer) {
        m_heartbeatTimer = std::make_unique<ev::EventTimer>();
    }
    auto alive = m_alive;
    m_heartbeatTimer->reset(m_base, [this, alive]() {
        if (!*alive || m_state != State::kReady || !m_published || m_publishedRoutes.empty()) {
            return;
        }
        m_heartbeatDue = true;
        if (m_inFlight) {
            m_dirty = true;
            return;
        }
        syncState();
    });
    m_heartbeatTimer->start(kHeartbeatIntervalMs, 0);
}

void TrackerDaemonCoordinator::advanceBackoffAndRetry(int retryAfterSec, bool minImmediate) {
    uint32_t delay = minImmediate ? 100u : m_backoffMs;
    if (retryAfterSec > 0) {
        const int clampedSec = (std::min)(retryAfterSec, 3600);
        const uint32_t serverMs = static_cast<uint32_t>(clampedSec) * 1000u;
        delay = (std::max)(delay, serverMs);
    }
    m_backoffMs = (std::min)(m_backoffMs * 2u, kMaxBackoffMs);
    scheduleRetry(delay);
}

void TrackerDaemonCoordinator::enterStoppedConflict(const std::string& message) {
    stopTimers();
    m_inFlight = false;
    m_pendingMutation.clear();
    m_state = State::kStopped;
    MOLE_LOG_ERROR("TRACKER", "CONFLICT ALERT: ", message);
    std::cerr << "[molesshd] Tracker conflict alert: " << message << "\n";
}

void TrackerDaemonCoordinator::enterStoppedFatal(const std::string& message) {
    stopTimers();
    m_inFlight = false;
    m_pendingMutation.clear();
    m_state = State::kStopped;
    MOLE_LOG_ERROR("TRACKER", "FATAL ERROR: ", message);
    std::cerr << "[molesshd] Tracker fatal error: " << message << "\n";
    if (m_onFatal) {
        m_onFatal(message);
    }
}

void TrackerDaemonCoordinator::handleError(const TrackerError& err, uint64_t attemptedSeq, bool wasBootstrap) {
    const std::string detail = err.key.empty() ? err.message : (err.key + ": " + err.message);

    // Non-recoverable conflict: must NOT automatically re-open (prevents duplicate instances fighting)
    if (err.code == 40103 || err.code == 40901 || err.code == 40902 || err.code == 40904) {
        enterStoppedConflict("code=" + std::to_string(err.code) + " (" + detail + ")");
        return;
    }

    // Fatal auth / revocation / identity ownership mismatch
    if (err.code == 40101 || err.code == 40102 || err.code == 40302 || err.code == 40903) {
        enterStoppedFatal("code=" + std::to_string(err.code) + " (" + detail + ")");
        return;
    }

    // 40002 CLOCK_SKEW on mutation: request was rejected prior to state update; refresh mutation_at_unix_ms & retry
    if (err.code == 40002) {
        if (!wasBootstrap && m_pendingMutation.op != PendingMutation::Op::kNone) {
            m_pendingMutation.mut.mutationAtUnixMs = m_client.calibratedNowMs();
        }
        advanceBackoffAndRetry(err.retryAfterSec, true);
        return;
    }

    // Malformed request
    if (err.code == 40001 || err.httpStatus == 400) {
        enterStoppedFatal("bad request code=" + std::to_string(err.code) + " (" + detail + ")");
        return;
    }

    // Binding lost or node fully unregistered -> rebuild from claim
    if (err.code == 40301 || err.code == 41002) {
        MOLE_LOG_WARN("TRACKER", "Tracker state missing (code=", err.code, "), rebuilding session from claim...");
        resetSessionAndBinding();
        m_state = State::kBootstrapping;
        advanceBackoffAndRetry(err.retryAfterSec, true);
        return;
    }

    // Baseline missing / expired / stale seq -> full publish next with higher seq & fresh mutation_id
    if (!wasBootstrap && (err.code == 41001 || err.code == 41003 || err.code == 40906)) {
        MOLE_LOG_WARN("TRACKER", "Route mutation requires full republish (code=", err.code, ")");
        if (attemptedSeq > m_confirmedSeq) {
            m_confirmedSeq = attemptedSeq;
        }
        m_pendingMutation.clear();
        m_forceFullPublish = true;
        advanceBackoffAndRetry(err.retryAfterSec, true);
        return;
    }

    // Rate limited / cluster unavailable / transient network error -> preserve pending mutation/open IDs for idempotent retry
    MOLE_LOG_WARN("TRACKER", "Transient Tracker error (http=", err.httpStatus, ", code=", err.code, "): ", detail,
                  "; retrying in ", m_backoffMs, "ms");
    advanceBackoffAndRetry(err.retryAfterSec, false);
}

void TrackerDaemonCoordinator::syncState() {
    if (m_inFlight || m_state == State::kStopped || m_state == State::kShuttingDown || m_base == nullptr) {
        return;
    }

    if (!m_hasBinding) {
        m_state = State::kBootstrapping;
        doClaim();
        return;
    }

    if (!m_sessionOpen) {
        m_state = State::kBootstrapping;
        doSessionCurrent();
        return;
    }

    m_state = State::kReady;

    // Preserve exact mutation_seq/mutation_id/mutation_at_unix_ms across transient retries (§3.4)
    if (m_pendingMutation.op != PendingMutation::Op::kNone) {
        dispatchPendingMutation();
        return;
    }

    if (m_desiredRoutes.empty()) {
        if (m_published) {
            startDeleteRoute("");
        } else if (m_heartbeatTimer) {
            m_heartbeatTimer->stop();
        }
        return;
    }

    if (!m_published || m_forceFullPublish) {
        std::vector<ResolvedRoute> all;
        all.reserve(m_desiredRoutes.size());
        for (const auto& [id, r] : m_desiredRoutes) {
            (void)id;
            all.push_back(r);
        }
        startPublish(all);
        return;
    }

    std::vector<ResolvedRoute> addedOrUpdated;
    std::vector<std::string> removed;
    for (const auto& [id, desired] : m_desiredRoutes) {
        auto it = m_publishedRoutes.find(id);
        if (it == m_publishedRoutes.end() || !SameRoute(it->second, desired)) {
            addedOrUpdated.push_back(desired);
        }
    }
    for (const auto& [id, published] : m_publishedRoutes) {
        (void)published;
        if (m_desiredRoutes.find(id) == m_desiredRoutes.end()) {
            removed.push_back(id);
        }
    }

    if (addedOrUpdated.empty() && removed.empty()) {
        if (m_heartbeatDue) {
            startHeartbeat();
        } else {
            scheduleHeartbeat(true);
        }
        return;
    }

    if (addedOrUpdated.size() == 1 && removed.empty()) {
        startUpdateRoute(addedOrUpdated.front());
        return;
    }

    if (addedOrUpdated.empty() && removed.size() == 1) {
        startDeleteRoute(removed.front());
        return;
    }

    std::vector<ResolvedRoute> all;
    all.reserve(m_desiredRoutes.size());
    for (const auto& [id, r] : m_desiredRoutes) {
        (void)id;
        all.push_back(r);
    }
    startPublish(all);
}

void TrackerDaemonCoordinator::doClaim() {
    m_inFlight = true;
    m_dirty = false;
    m_bootstrapStep = Step::kClaim;
    auto alive = m_alive;

    m_client.claimAsync(m_base, m_keyPair, m_peerId, [this, alive](bool ok, ClaimResult res, TrackerError err) {
        if (!*alive || m_state == State::kStopped || m_state == State::kShuttingDown) {
            return;
        }
        m_inFlight = false;
        if (ok) {
            m_hasBinding = true;
            m_bindingEpoch = res.bindingEpoch;
            m_backoffMs = kMinBackoffMs;
            MOLE_LOG_INFO("TRACKER", "Claimed identity for peer_id=", m_peerId, " (binding_epoch=", m_bindingEpoch, ")");
            syncState();
        } else {
            handleError(err, 0, true);
        }
    });
}

void TrackerDaemonCoordinator::doSessionCurrent() {
    m_inFlight = true;
    m_dirty = false;
    m_bootstrapStep = Step::kSessionCurrent;
    auto alive = m_alive;

    m_client.sessionCurrentAsync(
        m_base, m_keyPair, m_peerId, [this, alive](bool ok, SessionCurrentResult res, TrackerError err) {
            if (!*alive || m_state == State::kStopped || m_state == State::kShuttingDown) {
                return;
            }
            m_inFlight = false;
            if (ok) {
                m_bindingEpoch = res.bindingEpoch > 0 ? res.bindingEpoch : m_bindingEpoch;
                m_backoffMs = kMinBackoffMs;
                doSessionOpen(res.serviceEpoch);
            } else {
                handleError(err, 0, true);
            }
        });
}

void TrackerDaemonCoordinator::doSessionOpen(uint64_t expectedServiceEpoch) {
    m_inFlight = true;
    m_dirty = false;
    m_bootstrapStep = Step::kSessionOpen;
    auto alive = m_alive;

    if (m_pendingOpenSessionId.empty()) {
        m_pendingOpenSessionId = "sess-" + CryptoUtil::RandomHex(8);
    }
    if (m_pendingOpenRequestId.empty()) {
        m_pendingOpenRequestId = "open-" + CryptoUtil::RandomHex(8);
    }

    m_client.sessionOpenAsync(
        m_base, m_keyPair, m_peerId, m_bindingEpoch, expectedServiceEpoch, m_pendingOpenSessionId,
        m_pendingOpenRequestId, [this, alive](bool ok, SessionOpenResult res, TrackerError err) {
            if (!*alive || m_state == State::kStopped || m_state == State::kShuttingDown) {
                return;
            }
            m_inFlight = false;
            if (ok) {
                m_bindingEpoch = res.bindingEpoch;
                m_serviceEpoch = res.serviceEpoch;
                m_pendingOpenSessionId.clear();
                m_pendingOpenRequestId.clear();
                m_serviceSessionId = std::move(res.serviceSessionId);
                m_leaseId = std::move(res.leaseId);
                m_confirmedSeq = 0;
                m_sessionOpen = true;
                m_published = false;
                m_publishedRoutes.clear();
                m_forceFullPublish = false;
                m_heartbeatDue = false;
                m_pendingMutation.clear();
                m_backoffMs = kMinBackoffMs;
                m_state = State::kReady;
                MOLE_LOG_INFO("TRACKER", "Opened service session (service_epoch=", m_serviceEpoch, ")");
                syncState();
            } else {
                handleError(err, 0, true);
            }
        });
}

void TrackerDaemonCoordinator::startPublish(const std::vector<ResolvedRoute>& routes) {
    m_pendingMutation.clear();
    m_pendingMutation.op = PendingMutation::Op::kPublish;
    m_pendingMutation.mut.bindingEpoch = m_bindingEpoch;
    m_pendingMutation.mut.serviceEpoch = m_serviceEpoch;
    m_pendingMutation.mut.serviceSessionId = m_serviceSessionId;
    m_pendingMutation.mut.leaseId = m_leaseId;
    m_pendingMutation.mut.baseSeq = 0;
    m_pendingMutation.mut.mutationSeq = m_confirmedSeq + 1;
    m_pendingMutation.mut.mutationId = CryptoUtil::RandomHex(16);
    m_pendingMutation.mut.mutationAtUnixMs = m_client.calibratedNowMs();
    m_pendingMutation.routes = routes;
    dispatchPendingMutation();
}

void TrackerDaemonCoordinator::startUpdateRoute(const ResolvedRoute& route) {
    m_pendingMutation.clear();
    m_pendingMutation.op = PendingMutation::Op::kUpdate;
    m_pendingMutation.mut.bindingEpoch = m_bindingEpoch;
    m_pendingMutation.mut.serviceEpoch = m_serviceEpoch;
    m_pendingMutation.mut.serviceSessionId = m_serviceSessionId;
    m_pendingMutation.mut.leaseId = m_leaseId;
    m_pendingMutation.mut.baseSeq = m_confirmedSeq;
    m_pendingMutation.mut.mutationSeq = m_confirmedSeq + 1;
    m_pendingMutation.mut.mutationId = CryptoUtil::RandomHex(16);
    m_pendingMutation.mut.mutationAtUnixMs = m_client.calibratedNowMs();
    m_pendingMutation.singleRoute = route;
    dispatchPendingMutation();
}

void TrackerDaemonCoordinator::startDeleteRoute(const std::string& routeId) {
    m_pendingMutation.clear();
    m_pendingMutation.op = PendingMutation::Op::kDelete;
    m_pendingMutation.mut.bindingEpoch = m_bindingEpoch;
    m_pendingMutation.mut.serviceEpoch = m_serviceEpoch;
    m_pendingMutation.mut.serviceSessionId = m_serviceSessionId;
    m_pendingMutation.mut.leaseId = m_leaseId;
    m_pendingMutation.mut.baseSeq = m_confirmedSeq;
    m_pendingMutation.mut.mutationSeq = m_confirmedSeq + 1;
    m_pendingMutation.mut.mutationId = CryptoUtil::RandomHex(16);
    m_pendingMutation.mut.mutationAtUnixMs = m_client.calibratedNowMs();
    m_pendingMutation.deleteRouteId = routeId;
    dispatchPendingMutation();
}

void TrackerDaemonCoordinator::startHeartbeat() {
    if (!m_published || m_publishedRoutes.empty()) {
        m_heartbeatDue = false;
        return;
    }
    m_pendingMutation.clear();
    m_pendingMutation.op = PendingMutation::Op::kHeartbeat;
    m_pendingMutation.mut.bindingEpoch = m_bindingEpoch;
    m_pendingMutation.mut.serviceEpoch = m_serviceEpoch;
    m_pendingMutation.mut.serviceSessionId = m_serviceSessionId;
    m_pendingMutation.mut.leaseId = m_leaseId;
    m_pendingMutation.mut.baseSeq = m_confirmedSeq;
    m_pendingMutation.mut.mutationSeq = m_confirmedSeq + 1;
    m_pendingMutation.mut.mutationId = CryptoUtil::RandomHex(16);
    m_pendingMutation.mut.mutationAtUnixMs = m_client.calibratedNowMs();
    m_pendingMutation.heartbeatRouteIds.reserve(m_publishedRoutes.size());
    for (const auto& [id, r] : m_publishedRoutes) {
        (void)r;
        m_pendingMutation.heartbeatRouteIds.push_back(id);
    }
    dispatchPendingMutation();
}

void TrackerDaemonCoordinator::dispatchPendingMutation() {
    if (m_inFlight || m_pendingMutation.op == PendingMutation::Op::kNone) {
        return;
    }
    m_inFlight = true;
    m_dirty = false;
    auto alive = m_alive;
    const uint64_t attemptedSeq = m_pendingMutation.mut.mutationSeq;

    switch (m_pendingMutation.op) {
        case PendingMutation::Op::kPublish: {
            std::map<std::string, ResolvedRoute> sentMap;
            for (const auto& r : m_pendingMutation.routes) {
                sentMap[r.routeId] = r;
            }
            m_client.publishAsync(
                m_base, m_keyPair, m_peerId, m_pendingMutation.mut, m_pendingMutation.routes, kRouteTtlSec,
                [this, alive, attemptedSeq, sentMap = std::move(sentMap)](bool ok, MutationResult res,
                                                                          TrackerError err) {
                    if (!*alive || m_state == State::kStopped || m_state == State::kShuttingDown) {
                        return;
                    }
                    m_inFlight = false;
                    if (ok) {
                        m_confirmedSeq = (std::max)(m_confirmedSeq, res.confirmedSeq);
                        m_publishedRoutes = sentMap;
                        m_published = true;
                        m_forceFullPublish = false;
                        m_heartbeatDue = false;
                        m_pendingMutation.clear();
                        m_backoffMs = kMinBackoffMs;
                        MOLE_LOG_INFO("TRACKER", "Published ", m_publishedRoutes.size(),
                                      " routes to Tracker (confirmed_seq=", m_confirmedSeq, ")");
                        if (m_onPublished) {
                            m_onPublished(m_publishedRoutes.size());
                        }
                        scheduleHeartbeat(false);
                        if (m_dirty) {
                            syncState();
                        }
                    } else {
                        handleError(err, attemptedSeq, false);
                    }
                });
            break;
        }
        case PendingMutation::Op::kUpdate: {
            const ResolvedRoute route = m_pendingMutation.singleRoute;
            m_client.updateRouteAsync(
                m_base, m_keyPair, m_peerId, m_pendingMutation.mut, route, kRouteTtlSec,
                [this, alive, attemptedSeq, route](bool ok, MutationResult res, TrackerError err) {
                    if (!*alive || m_state == State::kStopped || m_state == State::kShuttingDown) {
                        return;
                    }
                    m_inFlight = false;
                    if (ok) {
                        m_confirmedSeq = (std::max)(m_confirmedSeq, res.confirmedSeq);
                        m_publishedRoutes[route.routeId] = route;
                        m_pendingMutation.clear();
                        m_backoffMs = kMinBackoffMs;
                        MOLE_LOG_INFO("TRACKER", "Updated route [", route.routeId, "] on Tracker (confirmed_seq=",
                                      m_confirmedSeq, ")");
                        if (m_onPublished) {
                            m_onPublished(m_publishedRoutes.size());
                        }
                        // Only arm heartbeat if not active so frequent single-route updates don't starve other routes
                        scheduleHeartbeat(true);
                        if (m_dirty || m_heartbeatDue) {
                            syncState();
                        }
                    } else {
                        handleError(err, attemptedSeq, false);
                    }
                });
            break;
        }
        case PendingMutation::Op::kDelete: {
            const std::string routeId = m_pendingMutation.deleteRouteId;
            m_client.deleteRouteAsync(
                m_base, m_keyPair, m_peerId, m_pendingMutation.mut, routeId,
                [this, alive, attemptedSeq, routeId](bool ok, MutationResult res, TrackerError err) {
                    if (!*alive || m_state == State::kStopped || m_state == State::kShuttingDown) {
                        return;
                    }
                    m_inFlight = false;
                    if (ok) {
                        m_confirmedSeq = (std::max)(m_confirmedSeq, res.confirmedSeq);
                        m_pendingMutation.clear();
                        m_backoffMs = kMinBackoffMs;
                        if (routeId.empty()) {
                            MOLE_LOG_INFO("TRACKER", "Whole-node routes deleted (confirmed_seq=", m_confirmedSeq, ")");
                            resetSessionOnly();
                        } else {
                            m_publishedRoutes.erase(routeId);
                            MOLE_LOG_INFO("TRACKER", "Deleted route [", routeId, "] on Tracker (confirmed_seq=",
                                          m_confirmedSeq, ")");
                            if (m_publishedRoutes.empty()) {
                                resetSessionOnly();
                            } else {
                                scheduleHeartbeat(true);
                            }
                        }
                        if (m_onPublished) {
                            m_onPublished(m_publishedRoutes.size());
                        }
                        if (m_dirty || m_heartbeatDue || !m_desiredRoutes.empty()) {
                            syncState();
                        }
                    } else {
                        handleError(err, attemptedSeq, false);
                    }
                });
            break;
        }
        case PendingMutation::Op::kHeartbeat: {
            m_client.heartbeatAsync(
                m_base, m_keyPair, m_peerId, m_pendingMutation.mut, m_pendingMutation.heartbeatRouteIds, kRouteTtlSec,
                [this, alive, attemptedSeq](bool ok, MutationResult res, TrackerError err) {
                    if (!*alive || m_state == State::kStopped || m_state == State::kShuttingDown) {
                        return;
                    }
                    m_inFlight = false;
                    if (ok) {
                        m_confirmedSeq = (std::max)(m_confirmedSeq, res.confirmedSeq);
                        m_heartbeatDue = false;
                        m_pendingMutation.clear();
                        m_backoffMs = kMinBackoffMs;
                        scheduleHeartbeat(false);
                        if (m_dirty) {
                            syncState();
                        }
                    } else {
                        handleError(err, attemptedSeq, false);
                    }
                });
            break;
        }
        case PendingMutation::Op::kNone:
            m_inFlight = false;
            break;
    }
}

// ============================================================================
// TrackerSeedRefresher
// ============================================================================

namespace {

constexpr uint32_t kSeedRetryInitialMs = 5000;
constexpr uint32_t kSeedRetryMaxMs = 60000;
constexpr uint32_t kSeedTlsRetryMaxMs = 300000;
constexpr uint32_t kSeedUnchangedPollMs = 15000;
constexpr int64_t kSeedMaxRefreshIntervalSec = 30 * 60;

}  // namespace

TrackerSeedRefresher::TrackerSeedRefresher(struct event_base* base, TrackerClientConfig trackerCfg,
                                           SeedUpdateCallback onSeedsUpdated)
    : m_base(base),
      m_client(std::move(trackerCfg)),
      m_onSeedsUpdated(std::move(onSeedsUpdated)),
      m_alive(std::make_shared<bool>(true)) {}

TrackerSeedRefresher::~TrackerSeedRefresher() {
    stop();
}

void TrackerSeedRefresher::start(const ObfuscationKeyset* initialKeyset) {
    if (m_base == nullptr || m_running) {
        return;
    }
    m_alive = std::make_shared<bool>(true);
    m_inFlight = false;
    m_running = true;
    m_retryBackoffMs = (std::min)(kSeedRetryInitialMs, (std::max)(m_minRefreshDelayMs, kSeedRetryInitialMs));
    if (m_minRefreshDelayMs < kSeedRetryInitialMs) {
        m_retryBackoffMs = m_minRefreshDelayMs;
    }

    if (initialKeyset != nullptr) {
        m_hasKeyset = true;
        m_lastEpoch = initialKeyset->epoch;
        m_lastSeeds = initialKeyset->seeds;
        scheduleAfter(computeSuccessDelayMs(*initialKeyset));
    } else {
        fetchNow();
    }
}

void TrackerSeedRefresher::stop() {
    m_running = false;
    m_inFlight = false;
    if (m_alive) {
        *m_alive = false;
    }
    if (m_timer) {
        m_timer->stop();
        m_timer.reset();
    }
}

uint32_t TrackerSeedRefresher::ComputeSuccessDelayMs(const ObfuscationKeyset& keyset,
                                                     uint32_t minRefreshDelayMs) noexcept {
    if (keyset.ttlSeconds > 0) {
        uint32_t jitterMs = 0;
        if (minRefreshDelayMs >= 1000) {
            std::random_device rd;
            jitterMs = static_cast<uint32_t>(rd() % 5000u);
        }
        const int64_t maxSec = (std::min)(kSeedMaxRefreshIntervalSec,
                                          (std::max)(int64_t{60}, keyset.rotationIntervalSec));
        const int64_t targetSec = (std::min)(keyset.ttlSeconds + 2, maxSec);
        const int64_t rawMs = targetSec * 1000LL + static_cast<int64_t>(jitterMs);
        const int64_t clamped = (std::max)(rawMs, static_cast<int64_t>(minRefreshDelayMs));
        return static_cast<uint32_t>(clamped);
    }
    return (minRefreshDelayMs < kSeedRetryInitialMs) ? minRefreshDelayMs : kSeedUnchangedPollMs;
}

uint32_t TrackerSeedRefresher::computeSuccessDelayMs(const ObfuscationKeyset& keyset) const noexcept {
    return ComputeSuccessDelayMs(keyset, m_minRefreshDelayMs);
}

void TrackerSeedRefresher::scheduleAfter(uint32_t delayMs) {
    if (!m_running || m_base == nullptr) {
        return;
    }
    if (!m_timer) {
        m_timer = std::make_unique<ev::EventTimer>();
    }
    auto alive = m_alive;
    m_timer->reset(m_base, [this, alive]() {
        if (!*alive || !m_running) {
            return;
        }
        fetchNow();
    });
    m_timer->start(delayMs, 0);
}

void TrackerSeedRefresher::fetchNow() {
    if (!m_running || m_inFlight || m_base == nullptr) {
        return;
    }
    m_inFlight = true;
    auto alive = m_alive;
    m_client.fetchCurrentSeedsAsync(
        m_base, [this, alive](bool ok, ObfuscationKeyset keyset, TrackerError err) {
            if (!*alive || !m_running) {
                return;
            }
            m_inFlight = false;
            if (ok) {
                m_retryBackoffMs = (m_minRefreshDelayMs < kSeedRetryInitialMs) ? m_minRefreshDelayMs : kSeedRetryInitialMs;
                const bool changed = !m_hasKeyset || keyset.epoch != m_lastEpoch || keyset.seeds != m_lastSeeds;
                if (changed) {
                    m_hasKeyset = true;
                    m_lastEpoch = keyset.epoch;
                    m_lastSeeds = keyset.seeds;
                    MOLE_LOG_INFO("TRACKER", "Fetched updated obfuscation keyset (epoch=", keyset.epoch,
                                  ", ttl=", keyset.ttlSeconds, "s)");
                    if (m_onSeedsUpdated) {
                        m_onSeedsUpdated(keyset);
                    }
                }
                scheduleAfter(computeSuccessDelayMs(keyset));
                return;
            }

            const uint32_t delay = m_retryBackoffMs;
            const uint32_t maxBackoffMs = err.isTlsCertError ? kSeedTlsRetryMaxMs : kSeedRetryMaxMs;
            m_retryBackoffMs = (std::min)(m_retryBackoffMs * 2u, maxBackoffMs);
            if (err.isTlsCertError) {
                MOLE_LOG_ERROR("TRACKER", "TLS certificate verification failed while refreshing obfuscation keyset: ",
                               err.message, "; keeping current keyset and retrying in ", delay, "ms");
            } else {
                MOLE_LOG_WARN("TRACKER", "Failed to refresh obfuscation keyset: ", err.message,
                              "; retrying in ", delay, "ms");
            }
            scheduleAfter(delay);
        });
}

}  // namespace molessh
