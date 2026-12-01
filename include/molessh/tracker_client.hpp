#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "molessh/crypto_util.hpp"
#include "molessh/http_client.hpp"

struct event_base;

namespace molessh {

struct TrackerClientConfig {
    std::string primaryUrl;
    std::vector<std::string> fallbackUrls;
    std::string caPath;
    bool allowHttp{false};
    std::string cacheDir;
    uint32_t requestTimeoutMs{5000};
};

struct ResolvedRoute {
    std::string routeId;
    std::string transport;
    std::string addressFamily;
    std::string peerId;
    std::string ntrsEndpoint;
    int64_t expiresAtMs{0};
};

struct RouteResponseSignature {
    std::string issuer;
    std::string kid;
    std::string type;
    int64_t issuedAtUnixMs{0};
    int64_t expiresAtUnixMs{0};
    std::string value;
};

struct ResolveResult {
    std::string namespaceName;
    std::string nodeId;
    std::string status;
    uint64_t bindingEpoch{0};
    uint64_t serviceEpoch{0};
    std::string devicePublicKey;
    std::vector<ResolvedRoute> routes;
    int64_t serverTimeMs{0};
    RouteResponseSignature signature;
    bool hasSignature{false};
};

struct OwnedPage {
    std::vector<ResolveResult> items;
    std::string nextCursor;
    int64_t serverTimeMs{0};
};

struct MutationContext {
    uint64_t bindingEpoch{0};
    uint64_t serviceEpoch{0};
    std::string serviceSessionId;
    std::string leaseId;
    uint64_t mutationSeq{1};
    uint64_t baseSeq{0};
    std::string mutationId;
    int64_t mutationAtUnixMs{0};
};

struct ClaimResult {
    uint64_t bindingEpoch{0};
    bool newlyCreated{false};
};

struct SessionCurrentResult {
    uint64_t bindingEpoch{0};
    uint64_t serviceEpoch{0};
    bool closed{false};
    int64_t serverTimeMs{0};
};

struct SessionOpenResult {
    uint64_t bindingEpoch{0};
    uint64_t serviceEpoch{0};
    std::string serviceSessionId;
    std::string leaseId;
    int64_t serverTimeMs{0};
};

struct MutationResult {
    std::string status;
    uint64_t confirmedSeq{0};
    std::vector<ResolvedRoute> routes;
    int64_t serverTimeMs{0};
};

struct TrackerError {
    int httpStatus{0};
    int code{0};
    std::string key;
    std::string message;
    int retryAfterSec{0};
    bool isNetworkError{false};
    bool isTlsCertError{false};

    [[nodiscard]] bool isRetryable() const noexcept {
        return isNetworkError || httpStatus == 503 || httpStatus == 429 || (code >= 50301 && code <= 50305);
    }
};

struct ObfuscationKeyset {
    static constexpr size_t kSlotCount = 16;
    static constexpr size_t kSeedSize = 16;

    uint64_t epoch{0};
    int64_t effectiveAtSec{0};
    int64_t expiresAtSec{0};
    int64_t serverTimeSec{0};
    int64_t ttlSeconds{0};
    int64_t rotationIntervalSec{7200};
    std::array<std::array<uint8_t, kSeedSize>, kSlotCount> seeds{};
};

class TrackerClient {
public:
    using JwksKeyMap = std::unordered_map<std::string, std::array<uint8_t, 32>>;

    explicit TrackerClient(TrackerClientConfig config);
    ~TrackerClient();

    TrackerClient(const TrackerClient&) = delete;
    TrackerClient& operator=(const TrackerClient&) = delete;

    // Pure static verification helpers aligned with libtracker/internal/auth/tracker_signing.go
    [[nodiscard]] static bool ParseAndValidateJwks(std::string_view rawJson, JwksKeyMap& outKeys,
                                                   std::string* errOut = nullptr);
    [[nodiscard]] static bool BuildRouteResponseSignInput(const ResolveResult& resp, std::vector<uint8_t>& out,
                                                        std::string* errOut = nullptr);
    [[nodiscard]] static bool VerifyRouteResponseSignature(const ResolveResult& resp, const JwksKeyMap& keys,
                                                           std::string_view expectedNamespace,
                                                           std::string_view expectedNodeId, int64_t nowMs,
                                                           std::vector<ResolvedRoute>& outValidRoutes,
                                                           bool& outUnknownKid, std::string* errOut = nullptr);
    [[nodiscard]] static bool ParseObfuscationKeyset(std::string_view rawJson, ObfuscationKeyset& out,
                                                      std::string* errOut = nullptr);

    // Synchronous REST API (for CLI / tests)
    [[nodiscard]] bool claim(const Ed25519KeyPair& kp, std::string_view peerId, ClaimResult& out, TrackerError& err);
    [[nodiscard]] bool sessionCurrent(const Ed25519KeyPair& kp, std::string_view peerId, SessionCurrentResult& out,
                                      TrackerError& err);
    [[nodiscard]] bool sessionOpen(const Ed25519KeyPair& kp, std::string_view peerId, uint64_t bindingEpoch,
                                   uint64_t expectedServiceEpoch, std::string_view sessionId,
                                   std::string_view openRequestId, SessionOpenResult& out, TrackerError& err);
    [[nodiscard]] bool publish(const Ed25519KeyPair& kp, std::string_view peerId, const MutationContext& mut,
                               const std::vector<ResolvedRoute>& routes, int ttlSeconds, MutationResult& out,
                               TrackerError& err);
    [[nodiscard]] bool updateRoute(const Ed25519KeyPair& kp, std::string_view peerId, const MutationContext& mut,
                                   const ResolvedRoute& route, int ttlSeconds, MutationResult& out, TrackerError& err);
    [[nodiscard]] bool heartbeat(const Ed25519KeyPair& kp, std::string_view peerId, const MutationContext& mut,
                                 const std::vector<std::string>& routeIds, int renewTtlSeconds, MutationResult& out,
                                 TrackerError& err);
    [[nodiscard]] bool deleteRoute(const Ed25519KeyPair& kp, std::string_view peerId, const MutationContext& mut,
                                   std::string_view routeId, MutationResult& out, TrackerError& err);

    [[nodiscard]] bool issueClientToken(const Ed25519KeyPair& kp, std::string& outToken, int64_t& outExpiresAtMs,
                                        TrackerError& err);
    [[nodiscard]] bool getOrRefreshToken(const Ed25519KeyPair& kp, std::string& outToken, TrackerError& err);
    [[nodiscard]] bool fetchJwks(bool forceRefresh, TrackerError& err);

    [[nodiscard]] bool resolve(const Ed25519KeyPair& kp, std::string_view peerId, ResolveResult& out,
                               TrackerError& err);
    [[nodiscard]] bool listOwned(const Ed25519KeyPair& kp, int limit, std::string_view cursor, OwnedPage& out,
                                 TrackerError& err);
    [[nodiscard]] bool fetchCurrentSeeds(ObfuscationKeyset& out, TrackerError& err);

    // Non-blocking async API (for molesshd / molessh libevent reactor)
    void fetchCurrentSeedsAsync(struct event_base* base,
                                std::function<void(bool, ObfuscationKeyset, TrackerError)> cb);
    void claimAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                    std::function<void(bool, ClaimResult, TrackerError)> cb);
    void sessionCurrentAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                             std::function<void(bool, SessionCurrentResult, TrackerError)> cb);
    void sessionOpenAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                          uint64_t bindingEpoch, uint64_t expectedServiceEpoch, std::string_view sessionId,
                          std::string_view openRequestId,
                          std::function<void(bool, SessionOpenResult, TrackerError)> cb);
    void publishAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                      const MutationContext& mut, const std::vector<ResolvedRoute>& routes, int ttlSeconds,
                      std::function<void(bool, MutationResult, TrackerError)> cb);
    void updateRouteAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                          const MutationContext& mut, const ResolvedRoute& route, int ttlSeconds,
                          std::function<void(bool, MutationResult, TrackerError)> cb);
    void heartbeatAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                        const MutationContext& mut, const std::vector<std::string>& routeIds, int renewTtlSeconds,
                        std::function<void(bool, MutationResult, TrackerError)> cb);
    void deleteRouteAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                          const MutationContext& mut, std::string_view routeId,
                          std::function<void(bool, MutationResult, TrackerError)> cb);

    [[nodiscard]] int64_t calibratedNowMs() const noexcept;
    void setClockOffsetMs(int64_t offsetMs) noexcept;
    [[nodiscard]] int64_t clockOffsetMs() const noexcept;

private:
    struct CachedToken {
        std::string accessToken;
        int64_t expiresAtMs{0};
    };

    using SignedRequestBuilder =
        std::function<HttpRequest(const std::string& baseUrl, int64_t timestampMs, bool clockSkewRetry)>;

    [[nodiscard]] std::vector<std::string> candidateBaseUrls() const;
    void recordSuccessfulBaseUrl(const std::string& baseUrl);
    void updateClockOffsetFromServerTime(int64_t serverTimeMs) noexcept;
    void trackHandle(const std::shared_ptr<HttpRequestHandle>& handle);

    [[nodiscard]] bool calibrateClockViaSeedsSync(const std::string& baseUrl);
    [[nodiscard]] HttpResponse executeWithRetriesSync(const SignedRequestBuilder& builder, TrackerError& outErr);
    void executeWithRetriesAsync(struct event_base* base, SignedRequestBuilder builder,
                                 std::function<void(HttpResponse, TrackerError)> cb);

    [[nodiscard]] bool ensureJwksReady(bool forceRefresh, TrackerError& err);
    [[nodiscard]] bool verifyAndFilterResolveResult(const Ed25519KeyPair& kp, std::string_view expectedPeerId,
                                                    ResolveResult& result, TrackerError& err);

    [[nodiscard]] bool loadCachedToken(const std::string& bucketKey, CachedToken& out) const;
    [[nodiscard]] bool saveCachedToken(const std::string& bucketKey, const CachedToken& tok) const;
    [[nodiscard]] bool loadCachedJwks(int64_t nowWallMs);
    [[nodiscard]] bool saveCachedJwks(const std::string& etag, int64_t fetchedAtMs, const std::string& rawJson) const;

    TrackerClientConfig m_config;
    mutable std::mutex m_mutex;
    std::shared_ptr<std::atomic<bool>> m_alive;
    std::vector<std::weak_ptr<HttpRequestHandle>> m_activeHandles;
    std::string m_activeBaseUrl;
    std::atomic<int64_t> m_clockOffsetMs{0};

    JwksKeyMap m_jwksKeys;
    std::string m_jwksEtag;
    std::string m_jwksRawJson;
    int64_t m_jwksFetchedAtMs{0};
    int64_t m_lastForcedJwksRefreshMs{0};
    bool m_jwksTlsCertFailed{false};
};

}  // namespace molessh
