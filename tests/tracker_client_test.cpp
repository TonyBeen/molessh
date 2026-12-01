#include <catch2/catch.hpp>
#include "molessh/crypto_util.hpp"
#include "molessh/http_client.hpp"
#include "molessh/json.hpp"
#include "molessh/tracker_client.hpp"

#include <event2/buffer.h>
#include <event2/event.h>
#include <event2/http.h>
#include <event2/keyvalq_struct.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

using molessh::ClaimResult;
using molessh::CryptoUtil;
using molessh::Ed25519KeyPair;
using molessh::HttpClient;
using molessh::HttpRequest;
using molessh::HttpResponse;
using molessh::JsonDoc;
using molessh::MutationContext;
using molessh::MutationResult;
using molessh::OwnedPage;
using molessh::ParsedUrl;
using molessh::ResolvedRoute;
using molessh::ResolveResult;
using molessh::SessionCurrentResult;
using molessh::SessionOpenResult;
using molessh::TrackerClient;
using molessh::TrackerClientConfig;
using molessh::TrackerError;

int64_t NowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

void TestParseUrlAndHttpPolicy() {
    ParsedUrl u;
    REQUIRE((HttpClient::ParseUrl("https://tracker.example.com:8443/api/v1/seeds/current", u)));
    REQUIRE((u.isHttps == true));
    REQUIRE((u.host == "tracker.example.com"));
    REQUIRE((u.port == 8443));
    REQUIRE((u.pathAndQuery == "/api/v1/seeds/current"));
    REQUIRE((u.isLoopback == false));

    REQUIRE((HttpClient::ParseUrl("http://[::1]:8080/api/v1/routes/resolve?namespace=molessh&node_id=p-1", u)));
    REQUIRE((u.isHttps == false));
    REQUIRE((u.host == "::1"));
    REQUIRE((u.port == 8080));
    REQUIRE((u.pathAndQuery == "/api/v1/routes/resolve?namespace=molessh&node_id=p-1"));
    REQUIRE((u.isLoopback == true));

    REQUIRE((HttpClient::ParseUrl("http://[0::1]:8080/a#frag", u)));
    REQUIRE((u.isLoopback == true));
    REQUIRE((u.pathAndQuery == "/a"));

    REQUIRE((HttpClient::ParseUrl("http://LOCALHOST:8080/b", u)));
    REQUIRE((u.isLoopback == true));

    REQUIRE((!HttpClient::ParseUrl("https://example.com/a\r\nX: y", u)));
    REQUIRE((!HttpClient::ParseUrl("ftp://example.com", u)));
    REQUIRE((!HttpClient::ParseUrl("https://example.com:99999/a", u)));

    // Plaintext http to non-loopback must be blocked unless allowHttp=true
    HttpRequest blocked;
    blocked.method = "GET";
    blocked.url = "http://203.0.113.1:8080/test";
    blocked.allowHttp = false;
    HttpResponse resp = HttpClient::SendSync(blocked);
    REQUIRE((!resp.ok()));
    REQUIRE((resp.error.find("forbidden") != std::string::npos));
}

void TestLocalEvhttpLoopback() {
    struct event_base* srvBase = event_base_new();
    REQUIRE((srvBase != nullptr));
    struct evhttp* http = evhttp_new(srvBase);
    REQUIRE((http != nullptr));

    struct evhttp_bound_socket* bound = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
    REQUIRE((bound != nullptr));

    struct sockaddr_storage ss {};
    ev_socklen_t slen = sizeof(ss);
    evutil_socket_t fd = evhttp_bound_socket_get_fd(bound);
    REQUIRE((getsockname(fd, reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0));
    const uint16_t port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);

    evhttp_set_gencb(
        http,
        [](struct evhttp_request* req, void* arg) {
            auto* base = static_cast<struct event_base*>(arg);
            const char* uri = evhttp_request_get_uri(req);
            if (std::string_view(uri) == "/quit") {
                struct evbuffer* out = evbuffer_new();
                evbuffer_add_printf(out, "bye");
                evhttp_send_reply(req, 200, "OK", out);
                evbuffer_free(out);
                struct timeval exitDelay {0, 10000};
                event_base_loopexit(base, &exitDelay);
                return;
            }
            if (std::string_view(uri) == "/echo") {
                struct evbuffer* in = evhttp_request_get_input_buffer(req);
                const size_t len = evbuffer_get_length(in);
                std::string body(len, '\0');
                evbuffer_remove(in, body.data(), len);

                struct evkeyvalq* outHeaders = evhttp_request_get_output_headers(req);
                evhttp_add_header(outHeaders, "X-Test-Header", "hello-molessh");
                struct evbuffer* out = evbuffer_new();
                evbuffer_add(out, body.data(), body.size());
                evhttp_send_reply(req, 200, "OK", out);
                evbuffer_free(out);
                return;
            }
            struct evbuffer* out = evbuffer_new();
            evbuffer_add_printf(out, R"({"status":"ok"})");
            evhttp_send_reply(req, 200, "OK", out);
            evbuffer_free(out);
        },
        srvBase);

    std::thread srvThread([srvBase]() { event_base_dispatch(srvBase); });

    const std::string baseUrl = "http://127.0.0.1:" + std::to_string(port);
    {
        HttpRequest postReq;
        postReq.method = "POST";
        postReq.url = baseUrl + "/echo";
        postReq.headers = {{"Content-Type", "application/json"}};
        postReq.body = R"({"hello":"world"})";
        postReq.timeoutMs = 3000;
        HttpResponse resp = HttpClient::SendSync(postReq);
        REQUIRE((resp.ok()));
        REQUIRE((resp.statusCode == 200));
        REQUIRE((resp.body == postReq.body));
        REQUIRE((resp.getHeader("x-test-header") == "hello-molessh"));
    }

    // Async call inside own event_base
    {
        struct event_base* cliBase = event_base_new();
        REQUIRE((cliBase != nullptr));
        HttpRequest getReq;
        getReq.method = "GET";
        getReq.url = baseUrl + "/ping";
        getReq.timeoutMs = 3000;
        bool called = false;
        bool responseOk = false;
        HttpClient::SendAsync(cliBase, getReq, [&](HttpResponse r) {
            called = true;
            responseOk = r.ok() && r.statusCode == 200 && r.body == R"({"status":"ok"})";
            event_base_loopbreak(cliBase);
        });
        event_base_dispatch(cliBase);
        REQUIRE((called));
        REQUIRE(responseOk);
        event_base_free(cliBase);
    }

    {
        HttpRequest quitReq;
        quitReq.method = "GET";
        quitReq.url = baseUrl + "/quit";
        quitReq.timeoutMs = 2000;
        const HttpResponse quitResp = HttpClient::SendSync(quitReq);
        REQUIRE((quitResp.ok() && quitResp.statusCode == 200));
    }
    srvThread.join();
    evhttp_free(http);
    event_base_free(srvBase);
}

void TestJwksAndRouteResponseSignature() {
    Ed25519KeyPair jwksKp{};
    REQUIRE((CryptoUtil::GenerateEd25519KeyPair(jwksKp)));
    const std::string jwksPubB64 = CryptoUtil::Base64UrlEncode(jwksKp.publicKey.data(), jwksKp.publicKey.size());

    JsonDoc jwksDoc = JsonDoc::Object();
    jwksDoc["version"] = 1;
    jwksDoc["issuer"] = "libtracker";
    auto keysArr = jwksDoc.addArray("keys");
    auto k1 = keysArr.appendObject();
    k1["kid"] = "tracker-sign-2026-01";
    k1["kty"] = "OKP";
    k1["crv"] = "Ed25519";
    k1["alg"] = "EdDSA";
    k1["use"] = "sig";
    k1["x"] = jwksPubB64;
    k1["status"] = "active";

    TrackerClient::JwksKeyMap parsedKeys;
    std::string err;
    REQUIRE((TrackerClient::ParseAndValidateJwks(jwksDoc.dump(), parsedKeys, &err)));
    REQUIRE((parsedKeys.size() == 1));
    REQUIRE((parsedKeys["tracker-sign-2026-01"] == jwksKp.publicKey));

    // Rejections
    TrackerClient::JwksKeyMap badKeys;
    REQUIRE((!TrackerClient::ParseAndValidateJwks(
        R"({"version":1,"issuer":"libtracker","keys":[{"kid":"k1","kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","x":")" +
            jwksPubB64 + R"(","d":"secret","status":"active"}]})",
        badKeys)));
    REQUIRE((!TrackerClient::ParseAndValidateJwks(
        R"({"version":1,"issuer":"libtracker","keys":[{"kid":"k1","kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","x":")" +
            jwksPubB64 + R"(","status":"active"},{"kid":"k1","kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","x":")" +
            jwksPubB64 + R"(","status":"retiring"}]})",
        badKeys)));
    REQUIRE((!TrackerClient::ParseAndValidateJwks(
        R"({"version":2,"issuer":"libtracker","keys":[{"kid":"k1","kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","x":")" +
            jwksPubB64 + R"(","status":"active"}]})",
        badKeys)));

    // Self-sign a ResolveResult and verify
    Ed25519KeyPair devKp{};
    REQUIRE((CryptoUtil::GenerateEd25519KeyPair(devKp)));
    const int64_t nowMs = NowMs();

    ResolveResult res;
    res.namespaceName = "molessh";
    res.nodeId = "p-4m8n2q6r9v3w5x7y1z2a4c6e8g";
    res.status = "ONLINE";
    res.bindingEpoch = 100;
    res.serviceEpoch = 200;
    res.devicePublicKey = CryptoUtil::Base64UrlEncode(devKp.publicKey.data(), devKp.publicKey.size());
    res.serverTimeMs = nowMs;
    res.routes = {
        {"tcp-v4", "tcp", "ipv4", res.nodeId, "203.0.113.10:7802", nowMs + 45000},
        {"utp-v6", "utp", "ipv6", res.nodeId, "[2001:db8::10]:7800", nowMs + 40000},
    };
    res.hasSignature = true;
    res.signature.issuer = "libtracker";
    res.signature.kid = "tracker-sign-2026-01";
    res.signature.type = "route-response-v1";
    res.signature.issuedAtUnixMs = nowMs;
    res.signature.expiresAtUnixMs = nowMs + 40000;

    std::vector<uint8_t> signInput;
    REQUIRE((TrackerClient::BuildRouteResponseSignInput(res, signInput, &err)));
    const auto sig = CryptoUtil::Ed25519Sign(jwksKp, signInput.data(), signInput.size());
    res.signature.value = CryptoUtil::Base64UrlEncode(sig.data(), sig.size());

    std::vector<ResolvedRoute> validRoutes;
    bool unknownKid = false;
    REQUIRE((TrackerClient::VerifyRouteResponseSignature(res, parsedKeys, "molessh", res.nodeId, nowMs + 1000,
                                                       validRoutes, unknownKid, &err)));
    REQUIRE((!unknownKid));
    REQUIRE((validRoutes.size() == 2));

    // Tamper route endpoint -> fail
    ResolveResult tampered = res;
    tampered.routes[0].ntrsEndpoint = "198.51.100.99:7802";
    REQUIRE((!TrackerClient::VerifyRouteResponseSignature(tampered, parsedKeys, "molessh", res.nodeId, nowMs + 1000,
                                                        validRoutes, unknownKid, &err)));

    // Unsorted routes -> fail
    ResolveResult unsorted = res;
    std::swap(unsorted.routes[0], unsorted.routes[1]);
    REQUIRE((!TrackerClient::BuildRouteResponseSignInput(unsorted, signInput, &err)));

    // Unknown kid -> outUnknownKid = true
    ResolveResult badKid = res;
    badKid.signature.kid = "tracker-sign-unknown";
    REQUIRE((!TrackerClient::VerifyRouteResponseSignature(badKid, parsedKeys, "molessh", res.nodeId, nowMs + 1000,
                                                        validRoutes, unknownKid, &err)));
    REQUIRE((unknownKid == true));
}

void TestClockOffsetPoisoningAndAsyncCancellation() {
    namespace fs = std::filesystem;
    const fs::path cacheDir = fs::temp_directory_path() / ("molessh_poison_test_" + CryptoUtil::RandomHex(4));
    std::error_code ec;
    fs::create_directories(cacheDir, ec);

    Ed25519KeyPair jwksKp{};
    Ed25519KeyPair devKp{};
    REQUIRE((CryptoUtil::GenerateEd25519KeyPair(jwksKp)));
    REQUIRE((CryptoUtil::GenerateEd25519KeyPair(devKp)));

    const std::string jwksPubB64 = CryptoUtil::Base64UrlEncode(jwksKp.publicKey.data(), jwksKp.publicKey.size());
    const std::string devPubB64 = CryptoUtil::Base64UrlEncode(devKp.publicKey.data(), devKp.publicKey.size());
    const std::string peerId = CryptoUtil::DerivePeerId("ubuntu-00000000000000000000000000");

    // Sign a response that expired 10 minutes ago, with matching old server_time_unix_ms
    const int64_t oldMs = NowMs() - 600LL * 1000;
    ResolveResult stale;
    stale.namespaceName = "molessh";
    stale.nodeId = peerId;
    stale.status = "ONLINE";
    stale.bindingEpoch = 1;
    stale.serviceEpoch = 2;
    stale.devicePublicKey = devPubB64;
    stale.serverTimeMs = oldMs;
    stale.routes = {{"tcp-v4", "tcp", "ipv4", peerId, "203.0.113.10:7802", oldMs + 45000}};
    stale.hasSignature = true;
    stale.signature.issuer = "libtracker";
    stale.signature.kid = "k-stale";
    stale.signature.type = "route-response-v1";
    stale.signature.issuedAtUnixMs = oldMs;
    stale.signature.expiresAtUnixMs = oldMs + 45000;
    std::vector<uint8_t> signInput;
    std::string sigErr;
    REQUIRE((TrackerClient::BuildRouteResponseSignInput(stale, signInput, &sigErr)));
    const auto sig = CryptoUtil::Ed25519Sign(jwksKp, signInput.data(), signInput.size());
    stale.signature.value = CryptoUtil::Base64UrlEncode(sig.data(), sig.size());

    JsonDoc respDoc = JsonDoc::Object();
    respDoc["namespace"] = "molessh";
    respDoc["node_id"] = peerId;
    respDoc["status"] = "ONLINE";
    respDoc["binding_epoch"] = JsonDoc::Uint64Str(stale.bindingEpoch);
    respDoc["service_epoch"] = JsonDoc::Uint64Str(stale.serviceEpoch);
    respDoc["device_public_key"] = devPubB64;
    respDoc["server_time_unix_ms"] = stale.serverTimeMs;
    auto arr = respDoc.addArray("routes");
    auto r0 = arr.appendObject();
    r0["route_id"] = "tcp-v4";
    r0["transport"] = "tcp";
    r0["address_family"] = "ipv4";
    r0["peer_id"] = peerId;
    r0["ntrs_endpoint"] = "203.0.113.10:7802";
    r0["expires_at_unix_ms"] = oldMs + 45000;
    auto sigObj = respDoc.addObject("signature");
    sigObj["issuer"] = "libtracker";
    sigObj["kid"] = "k-stale";
    sigObj["type"] = "route-response-v1";
    sigObj["issued_at_unix_ms"] = oldMs;
    sigObj["expires_at_unix_ms"] = oldMs + 45000;
    sigObj["value"] = stale.signature.value;

    const std::string resolveBody = respDoc.dump();
    const std::string jwksBody =
        R"({"version":1,"issuer":"libtracker","keys":[{"kid":"k-stale","kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","x":")" +
        jwksPubB64 + R"(","status":"active"}]})";

    struct ServerPayloads {
        struct event_base* base;
        std::string jwks;
        std::string resolve;
    };
    struct event_base* srvBase = event_base_new();
    REQUIRE((srvBase != nullptr));
    struct evhttp* http = evhttp_new(srvBase);
    struct evhttp_bound_socket* bound = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
    REQUIRE((bound != nullptr));
    struct sockaddr_storage ss {};
    ev_socklen_t slen = sizeof(ss);
    REQUIRE((getsockname(evhttp_bound_socket_get_fd(bound), reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0));
    const uint16_t port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);

    ServerPayloads ctx{srvBase, jwksBody, resolveBody};
    evhttp_set_gencb(
        http,
        [](struct evhttp_request* req, void* arg) {
            auto* sp = static_cast<ServerPayloads*>(arg);
            const std::string_view uri(evhttp_request_get_uri(req));
            struct evbuffer* out = evbuffer_new();
            if (uri == "/quit") {
                evbuffer_add_printf(out, "bye");
                evhttp_send_reply(req, 200, "OK", out);
                evbuffer_free(out);
                struct timeval tv {0, 10000};
                event_base_loopexit(sp->base, &tv);
                return;
            }
            if (uri == "/api/v1/clients/token") {
                evbuffer_add_printf(out, R"({"access_token":"tok1","expires_in":3600})");
                evhttp_send_reply(req, 200, "OK", out);
                evbuffer_free(out);
                return;
            }
            if (uri == "/.well-known/libtracker/tracker-keys.json") {
                evbuffer_add(out, sp->jwks.data(), sp->jwks.size());
                evhttp_send_reply(req, 200, "OK", out);
                evbuffer_free(out);
                return;
            }
            if (uri.rfind("/api/v1/routes/resolve", 0) == 0) {
                evbuffer_add(out, sp->resolve.data(), sp->resolve.size());
                evhttp_send_reply(req, 200, "OK", out);
                evbuffer_free(out);
                return;
            }
            evbuffer_add_printf(out, "{}");
            evhttp_send_reply(req, 404, "Not Found", out);
            evbuffer_free(out);
        },
        &ctx);

    std::thread srvThread([srvBase]() { event_base_dispatch(srvBase); });
    const std::string url = "http://127.0.0.1:" + std::to_string(port);

    TrackerClientConfig cfg;
    cfg.primaryUrl = url;
    cfg.allowHttp = true;
    cfg.cacheDir = cacheDir.string();
    cfg.requestTimeoutMs = 2000;

    TrackerClient client(cfg);
    ResolveResult outRes{};
    TrackerError err{};
    REQUIRE((!client.resolve(devKp, peerId, outRes, err)));
    REQUIRE((client.clockOffsetMs() == 0));  // Must NOT poison clockOffsetMs from rejected expired response

    // Async destruction with in-flight request must not UAF
    struct event_base* cliBase = event_base_new();
    REQUIRE((cliBase != nullptr));
    {
        auto doomedClient = std::make_unique<TrackerClient>(cfg);
        doomedClient->claimAsync(cliBase, devKp, peerId, [](bool, ClaimResult, TrackerError) {});
        doomedClient.reset();
    }
    struct timeval quick {0, 50000};
    event_base_loopexit(cliBase, &quick);
    event_base_dispatch(cliBase);
    event_base_free(cliBase);

    HttpRequest quitReq;
    quitReq.method = "GET";
    quitReq.url = url + "/quit";
    quitReq.timeoutMs = 2000;
    const HttpResponse quitResp = HttpClient::SendSync(quitReq);
    REQUIRE((quitResp.ok()));
    srvThread.join();
    evhttp_free(http);
    event_base_free(srvBase);
    fs::remove_all(cacheDir, ec);
}

void TestRealTrackerdEndToEndIfConfigured() {
    const char* trackerUrlEnv = std::getenv("MOLESSH_TEST_TRACKER_URL");
    if (trackerUrlEnv == nullptr || *trackerUrlEnv == '\0') {
        std::cout << "[tracker_client_test] MOLESSH_TEST_TRACKER_URL not set; skipping live trackerd E2E.\n";
        return;
    }

    std::cout << "[tracker_client_test] Running live E2E against trackerd at " << trackerUrlEnv << "...\n";
    namespace fs = std::filesystem;
    const fs::path cacheDir = fs::temp_directory_path() / "molessh_tracker_e2e_cache";
    std::error_code ec;
    fs::remove_all(cacheDir, ec);

    const char* caEnv = std::getenv("MOLESSH_TEST_TRACKER_CA");
    const bool isHttps = std::string_view(trackerUrlEnv).rfind("https://", 0) == 0;

    TrackerClientConfig cfg;
    cfg.primaryUrl = trackerUrlEnv;
    cfg.allowHttp = !isHttps;
    if (caEnv != nullptr && *caEnv != '\0') {
        cfg.caPath = caEnv;
    }
    cfg.cacheDir = cacheDir.string();
    cfg.requestTimeoutMs = 5000;

    if (isHttps && caEnv != nullptr && *caEnv != '\0') {
        // Verify HTTPS without trusted custom CA rejects self-signed cert with tlsCertError
        TrackerClientConfig untrustedCfg = cfg;
        untrustedCfg.caPath.clear();
        TrackerClient untrustedCli(untrustedCfg);
        TrackerError tlsErr;
        REQUIRE((!untrustedCli.fetchJwks(true, tlsErr)));
        REQUIRE((tlsErr.isTlsCertError == true));
    }

    TrackerClient daemonCli(cfg);
    TrackerClient ownerCli(cfg);
    TrackerClient otherCli(cfg);

    Ed25519KeyPair ownerKp{};
    Ed25519KeyPair otherKp{};
    REQUIRE((CryptoUtil::GenerateEd25519KeyPair(ownerKp)));
    REQUIRE((CryptoUtil::GenerateEd25519KeyPair(otherKp)));

    std::string fullUbuntu;
    std::string fullNas;
    REQUIRE((CryptoUtil::BuildFullNodeId("ubuntu", ownerKp.publicKey, true, fullUbuntu)));
    REQUIRE((CryptoUtil::BuildFullNodeId("nas", ownerKp.publicKey, true, fullNas)));
    const std::string peerUbuntu = CryptoUtil::DerivePeerId(fullUbuntu);
    const std::string peerNas = CryptoUtil::DerivePeerId(fullNas);

    TrackerError err;
    ClaimResult claim1{};
    REQUIRE((daemonCli.claim(ownerKp, peerUbuntu, claim1, err)));
    REQUIRE((claim1.newlyCreated == true && claim1.bindingEpoch > 0));

    // Idempotent claim returns 200 (newlyCreated=false)
    ClaimResult claim1Repeat{};
    REQUIRE((daemonCli.claim(ownerKp, peerUbuntu, claim1Repeat, err)));
    REQUIRE((claim1Repeat.newlyCreated == false && claim1Repeat.bindingEpoch == claim1.bindingEpoch));

    // One-to-many claim under same public key
    ClaimResult claim2{};
    REQUIRE((daemonCli.claim(ownerKp, peerNas, claim2, err)));
    REQUIRE((claim2.newlyCreated == true && claim2.bindingEpoch != claim1.bindingEpoch));

    // Different public key claiming peerUbuntu -> 40903 IDENTITY_CONFLICT
    ClaimResult conflictRes{};
    REQUIRE((!otherCli.claim(otherKp, peerUbuntu, conflictRes, err)));
    REQUIRE((err.code == 40903));

    // sessions/current -> sessions/open -> routes/publish -> routes/heartbeat -> routes/update
    SessionCurrentResult curRes{};
    REQUIRE((daemonCli.sessionCurrent(ownerKp, peerUbuntu, curRes, err)));
    REQUIRE((curRes.serviceEpoch == 0));

    SessionOpenResult openRes1{};
    REQUIRE((daemonCli.sessionOpen(ownerKp, peerUbuntu, claim1.bindingEpoch, curRes.serviceEpoch, "sess-u-1", "open-u-1",
                                 openRes1, err)));
    REQUIRE((openRes1.serviceEpoch > 0 && !openRes1.leaseId.empty()));

    MutationContext mut1{};
    mut1.bindingEpoch = openRes1.bindingEpoch;
    mut1.serviceEpoch = openRes1.serviceEpoch;
    mut1.serviceSessionId = openRes1.serviceSessionId;
    mut1.leaseId = openRes1.leaseId;
    mut1.mutationSeq = 1;
    mut1.baseSeq = 0;
    mut1.mutationId = CryptoUtil::RandomHex(16);
    mut1.mutationAtUnixMs = daemonCli.calibratedNowMs();

    const std::vector<ResolvedRoute> initialRoutes = {
        {"tcp-v4", "tcp", "ipv4", peerUbuntu, "203.0.113.10:7802", 0},
        {"utp-v6", "utp", "ipv6", peerUbuntu, "[2001:db8::10]:7800", 0},
    };
    MutationResult pubRes1{};
    REQUIRE((daemonCli.publish(ownerKp, peerUbuntu, mut1, initialRoutes, 45, pubRes1, err)));
    REQUIRE((pubRes1.status == "PUBLISHED" && pubRes1.confirmedSeq == 1 && pubRes1.routes.size() == 2));

    mut1.baseSeq = pubRes1.confirmedSeq;
    mut1.mutationSeq = pubRes1.confirmedSeq + 1;
    mut1.mutationId = CryptoUtil::RandomHex(16);
    mut1.mutationAtUnixMs = daemonCli.calibratedNowMs();
    MutationResult hbRes1{};
    REQUIRE((daemonCli.heartbeat(ownerKp, peerUbuntu, mut1, {"tcp-v4", "utp-v6"}, 45, hbRes1, err)));
    REQUIRE((hbRes1.status == "ALIVE" && hbRes1.confirmedSeq == 2));

    mut1.baseSeq = hbRes1.confirmedSeq;
    mut1.mutationSeq = hbRes1.confirmedSeq + 1;
    mut1.mutationId = CryptoUtil::RandomHex(16);
    mut1.mutationAtUnixMs = daemonCli.calibratedNowMs();
    MutationResult updRes1{};
    REQUIRE((daemonCli.updateRoute(ownerKp, peerUbuntu, mut1,
                                 {"tcp-v4", "tcp", "ipv4", peerUbuntu, "203.0.113.11:7802", 0}, 45, updRes1, err)));
    REQUIRE((updRes1.status == "UPDATED" && updRes1.confirmedSeq == 3));

    // Open & publish second node peerNas
    SessionOpenResult openRes2{};
    REQUIRE((daemonCli.sessionOpen(ownerKp, peerNas, claim2.bindingEpoch, 0, "sess-n-1", "open-n-1", openRes2, err)));
    MutationContext mut2{};
    mut2.bindingEpoch = openRes2.bindingEpoch;
    mut2.serviceEpoch = openRes2.serviceEpoch;
    mut2.serviceSessionId = openRes2.serviceSessionId;
    mut2.leaseId = openRes2.leaseId;
    mut2.mutationSeq = 1;
    mut2.baseSeq = 0;
    mut2.mutationId = CryptoUtil::RandomHex(16);
    mut2.mutationAtUnixMs = daemonCli.calibratedNowMs();
    MutationResult pubRes2{};
    REQUIRE((daemonCli.publish(ownerKp, peerNas, mut2,
                             {{"tcp-v4", "tcp", "ipv4", peerNas, "203.0.113.20:7802", 0}}, 45, pubRes2, err)));

    // Owner resolve + JWKS signature verification
    ResolveResult resolved{};
    REQUIRE((ownerCli.resolve(ownerKp, peerUbuntu, resolved, err)));
    REQUIRE((resolved.nodeId == peerUbuntu));
    REQUIRE((resolved.routes.size() == 2));
    REQUIRE((resolved.routes[0].ntrsEndpoint == "203.0.113.11:7802"));

    // Wrong key resolve -> 40307 NODE_KEY_MISMATCH
    ResolveResult unauthorized{};
    REQUIRE((!otherCli.resolve(otherKp, peerUbuntu, unauthorized, err)));
    REQUIRE((err.code == 40307));

    // Verify multi-key token cache file exists with 0600 and holds both keys
    const fs::path tokCache = cacheDir / "tracker_token.json";
    REQUIRE((fs::exists(tokCache)));
#if !defined(_WIN32)
    struct stat st {};
    REQUIRE((stat(tokCache.c_str(), &st) == 0));
    REQUIRE(((st.st_mode & 0777) == 0600));
#endif

    // routes/owned pagination (limit=1 across 2 nodes)
    OwnedPage page1{};
    REQUIRE((ownerCli.listOwned(ownerKp, 1, "", page1, err)));
    REQUIRE((page1.items.size() == 1));
    REQUIRE((!page1.nextCursor.empty()));

    OwnedPage page2{};
    REQUIRE((ownerCli.listOwned(ownerKp, 1, page1.nextCursor, page2, err)));
    REQUIRE((page2.items.size() == 1));
    REQUIRE((page1.items[0].nodeId != page2.items[0].nodeId));

    // Whole-node delete -> resolve returns 40401
    mut1.baseSeq = updRes1.confirmedSeq;
    mut1.mutationSeq = updRes1.confirmedSeq + 1;
    mut1.mutationId = CryptoUtil::RandomHex(16);
    mut1.mutationAtUnixMs = daemonCli.calibratedNowMs();
    MutationResult delRes{};
    REQUIRE((daemonCli.deleteRoute(ownerKp, peerUbuntu, mut1, "", delRes, err)));
    REQUIRE((delRes.status == "UNREGISTERED"));

    ResolveResult afterDelete{};
    REQUIRE((!ownerCli.resolve(ownerKp, peerUbuntu, afterDelete, err)));
    REQUIRE((err.httpStatus == 404 || err.code == 40401));

    fs::remove_all(cacheDir, ec);
    std::cout << "[tracker_client_test] Live trackerd E2E PASSED!\n";
}

void TestParseObfuscationKeyset() {
    const std::string validJson = R"({
        "epoch": 15,
        "effective_at": 108000,
        "expires_at": 115200,
        "server_time": 108100,
        "ttl_seconds": 7100,
        "rotation_interval_sec": 7200,
        "window_start_seq": 0,
        "window_end_seq": 15,
        "seeds": [
            "afac8db0bd8931960adbf5d663784e3c",
            "476eff45059ffa94cbdec4ea407a606e",
            "000102030405060708090a0b0c0d0e0f",
            "101112131415161718191a1b1c1d1e1f",
            "202122232425262728292a2b2c2d2e2f",
            "303132333435363738393a3b3c3d3e3f",
            "404142434445464748494a4b4c4d4e4f",
            "505152535455565758595a5b5c5d5e5f",
            "606162636465666768696a6b6c6d6e6f",
            "707172737475767778797a7b7c7d7e7f",
            "808182838485868788898a8b8c8d8e8f",
            "909192939495969798999a9b9c9d9e9f",
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
            "640f6e6c306e9c841472d2310875ddda"
        ]
    })";

    molessh::ObfuscationKeyset ks{};
    std::string err;
    REQUIRE((TrackerClient::ParseObfuscationKeyset(validJson, ks, &err)));
    REQUIRE((ks.epoch == 15));
    REQUIRE((ks.serverTimeSec == 108100));
    REQUIRE((ks.ttlSeconds == 7100));
    REQUIRE((ks.rotationIntervalSec == 7200));
    REQUIRE((ks.seeds[0][0] == 0xAF && ks.seeds[0][15] == 0x3C));
    REQUIRE((ks.seeds[1][0] == 0x47 && ks.seeds[1][15] == 0x6E));
    REQUIRE((ks.seeds[15][0] == 0x64 && ks.seeds[15][15] == 0xDA));

    // Reject missing epoch, short seeds array, bad hex length, non-hex char
    molessh::ObfuscationKeyset bad{};
    REQUIRE((!TrackerClient::ParseObfuscationKeyset(R"({"seeds":[]})", bad, &err)));
    REQUIRE((!TrackerClient::ParseObfuscationKeyset(R"({"epoch":1,"seeds":["0011"]})", bad, &err)));
    REQUIRE((!TrackerClient::ParseObfuscationKeyset(
        R"({"epoch":1,"seeds":["zzac8db0bd8931960adbf5d663784e3c","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f","000102030405060708090a0b0c0d0e0f"]})",
        bad, &err)));
    std::cout << "[tracker_client_test] TestParseObfuscationKeyset PASSED!\n";
}

void TestFetchCurrentSeedsSyncAndAsync() {
    struct event_base* srvBase = event_base_new();
    REQUIRE((srvBase != nullptr));
    struct evhttp* http = evhttp_new(srvBase);
    REQUIRE((http != nullptr));

    struct evhttp_bound_socket* bound = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
    REQUIRE((bound != nullptr));
    struct sockaddr_storage ss {};
    ev_socklen_t slen = sizeof(ss);
    REQUIRE((getsockname(evhttp_bound_socket_get_fd(bound), reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0));
    const uint16_t port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);

    const std::string body = R"({
        "epoch": 16,
        "effective_at": 115200,
        "expires_at": 122400,
        "server_time": 115250,
        "ttl_seconds": 7150,
        "rotation_interval_sec": 7200,
        "seeds": [
            "476eff45059ffa94cbdec4ea407a606e",
            "56b88160cfeb4ac8644758ed18cc8e4f",
            "000102030405060708090a0b0c0d0e0f",
            "101112131415161718191a1b1c1d1e1f",
            "202122232425262728292a2b2c2d2e2f",
            "303132333435363738393a3b3c3d3e3f",
            "404142434445464748494a4b4c4d4e4f",
            "505152535455565758595a5b5c5d5e5f",
            "606162636465666768696a6b6c6d6e6f",
            "707172737475767778797a7b7c7d7e7f",
            "808182838485868788898a8b8c8d8e8f",
            "909192939495969798999a9b9c9d9e9f",
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            "640f6e6c306e9c841472d2310875ddda",
            "67443d4f20227f8ff0cf7451f1433399"
        ]
    })";
    struct HandlerData {
        struct event_base* base;
        std::string body;
    } hdata{srvBase, body};

    evhttp_set_gencb(
        http,
        [](struct evhttp_request* req, void* arg) {
            auto* d = static_cast<HandlerData*>(arg);
            const char* uri = evhttp_request_get_uri(req);
            if (uri != nullptr && std::string_view(uri) == "/quit") {
                struct evbuffer* evb = evbuffer_new();
                evbuffer_add_printf(evb, "bye");
                evhttp_send_reply(req, HTTP_OK, "OK", evb);
                evbuffer_free(evb);
                struct timeval exitDelay{0, 10000};
                event_base_loopexit(d->base, &exitDelay);
                return;
            }
            if (uri != nullptr && std::string_view(uri) == "/api/v1/seeds/current") {
                struct evbuffer* evb = evbuffer_new();
                evbuffer_add(evb, d->body.data(), d->body.size());
                evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type", "application/json");
                evhttp_send_reply(req, HTTP_OK, "OK", evb);
                evbuffer_free(evb);
            } else {
                evhttp_send_reply(req, HTTP_NOTFOUND, "Not Found", nullptr);
            }
        },
        &hdata);

    std::thread srvThread([&]() { event_base_dispatch(srvBase); });

    TrackerClientConfig cfg;
    cfg.primaryUrl = "http://127.0.0.1:" + std::to_string(port);
    cfg.allowHttp = true;

    TrackerClient client(cfg);
    molessh::ObfuscationKeyset syncKs{};
    TrackerError err{};
    REQUIRE((client.fetchCurrentSeeds(syncKs, err)));
    REQUIRE((syncKs.epoch == 16));
    REQUIRE((syncKs.ttlSeconds == 7150));
    REQUIRE((syncKs.seeds[15][0] == 0x67 && syncKs.seeds[15][15] == 0x99));

    // Async fetch on separate event_base
    struct event_base* cliBase = event_base_new();
    REQUIRE((cliBase != nullptr));
    std::atomic<bool> asyncDone{false};
    bool asyncOk = false;
    molessh::ObfuscationKeyset asyncKs{};
    client.fetchCurrentSeedsAsync(cliBase, [&](bool ok, molessh::ObfuscationKeyset ks, TrackerError) {
        asyncOk = ok;
        asyncKs = ks;
        asyncDone = true;
        event_base_loopbreak(cliBase);
    });
    event_base_dispatch(cliBase);
    REQUIRE((asyncDone));
    REQUIRE(asyncOk);
    REQUIRE((asyncKs.epoch == 16));
    REQUIRE((asyncKs.seeds[0][0] == 0x47 && asyncKs.seeds[15][15] == 0x99));
    event_base_free(cliBase);

    HttpRequest quitReq;
    quitReq.method = "GET";
    quitReq.url = cfg.primaryUrl + "/quit";
    quitReq.timeoutMs = 2000;
    (void)HttpClient::SendSync(quitReq);
    srvThread.join();
    evhttp_free(http);
    event_base_free(srvBase);
    std::cout << "[tracker_client_test] TestFetchCurrentSeedsSyncAndAsync PASSED!\n";
}

void TestHttpClientMultiIpFailover() {
    struct event_base* srvBase = event_base_new();
    REQUIRE((srvBase != nullptr));
    struct evhttp* http = evhttp_new(srvBase);
    REQUIRE((http != nullptr));
    struct evhttp_bound_socket* bound = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
    REQUIRE((bound != nullptr));
    struct sockaddr_storage ss{};
    ev_socklen_t slen = sizeof(ss);
    REQUIRE((getsockname(evhttp_bound_socket_get_fd(bound), reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0));
    const uint16_t port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);

    evhttp_set_gencb(
        http,
        [](struct evhttp_request* req, void* arg) {
            const char* uri = evhttp_request_get_uri(req);
            if (uri != nullptr && std::string_view(uri) == "/quit") {
                evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
                event_base_loopbreak(static_cast<struct event_base*>(arg));
                return;
            }
            struct evbuffer* evb = evbuffer_new();
            evbuffer_add(evb, "ok", 2);
            evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type", "text/plain");
            evhttp_send_reply(req, HTTP_OK, "OK", evb);
            evbuffer_free(evb);
        },
        srvBase);

    std::thread srvThread([&]() { event_base_dispatch(srvBase); });

    // 1. Failover across unreachable TEST-NET-1 IP + healthy loopback across both RR orders
    for (int round = 0; round < 2; ++round) {
        HttpRequest req;
        req.method = "GET";
        req.url = "http://127.0.0.1:" + std::to_string(port) + "/health";
        req.overrideIps = {"192.0.2.1", "127.0.0.1"};
        req.timeoutMs = 2500;
        req.allowHttp = true;
        const HttpResponse resp = HttpClient::SendSync(req);
        REQUIRE((resp.ok()));
        REQUIRE((resp.statusCode == 200));
        REQUIRE((resp.body == "ok"));
    }

    // 2. Optional IPv6 loopback stalling server -> per-attempt timeout failover to 127.0.0.1
    int v6fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (v6fd >= 0) {
        int one = 1;
        setsockopt(v6fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        setsockopt(v6fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
        sockaddr_in6 addr6{};
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(port);
        inet_pton(AF_INET6, "::1", &addr6.sin6_addr);
        if (bind(v6fd, reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6)) == 0 && listen(v6fd, 4) == 0) {
            std::atomic<bool> stopV6{false};
            std::vector<int> acceptedFds;
            std::thread v6Thread([&]() {
                while (!stopV6.load()) {
                    fd_set rfds;
                    FD_ZERO(&rfds);
                    FD_SET(v6fd, &rfds);
                    timeval tv{0, 50000};
                    if (select(v6fd + 1, &rfds, nullptr, nullptr, &tv) <= 0) {
                        continue;
                    }
                    int c = accept(v6fd, nullptr, nullptr);
                    if (c >= 0) {
                        acceptedFds.push_back(c);
                    }
                }
            });

            for (int round = 0; round < 2; ++round) {
                HttpRequest req;
                req.method = "GET";
                req.url = "http://127.0.0.1:" + std::to_string(port) + "/health";
                req.overrideIps = {"::1", "127.0.0.1"};
                req.timeoutMs = 2500;
                req.allowHttp = true;
                const HttpResponse resp = HttpClient::SendSync(req);
                REQUIRE((resp.ok()));
                REQUIRE((resp.statusCode == 200));
                REQUIRE((resp.body == "ok"));
            }

            stopV6.store(true);
            v6Thread.join();
            for (int c : acceptedFds) {
                close(c);
            }
        }
        close(v6fd);
    }

    HttpRequest quitReq;
    quitReq.method = "GET";
    quitReq.url = "http://127.0.0.1:" + std::to_string(port) + "/quit";
    quitReq.timeoutMs = 2000;
    quitReq.allowHttp = true;
    (void)HttpClient::SendSync(quitReq);
    srvThread.join();
    evhttp_free(http);
    event_base_free(srvBase);

    // 3 & 4. Non-idempotent slow POST cancels attempt timer after write + oversized Content-Length on 304 & HEAD
    int rawListen = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE((rawListen >= 0));
    int one = 1;
    setsockopt(rawListen, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in rawAddr{};
    rawAddr.sin_family = AF_INET;
    rawAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t rawLen = sizeof(rawAddr);
    REQUIRE((bind(rawListen, reinterpret_cast<sockaddr*>(&rawAddr), rawLen) == 0));
    REQUIRE((getsockname(rawListen, reinterpret_cast<sockaddr*>(&rawAddr), &rawLen) == 0));
    REQUIRE((listen(rawListen, 8) == 0));
    const uint16_t rawPort = ntohs(rawAddr.sin_port);

    std::atomic<bool> stopRaw{false};
    std::thread rawThread([&]() {
        while (!stopRaw.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(rawListen, &rfds);
            timeval tv{0, 50000};
            if (select(rawListen + 1, &rfds, nullptr, nullptr, &tv) <= 0) {
                continue;
            }
            int cli = accept(rawListen, nullptr, nullptr);
            if (cli < 0) {
                continue;
            }
            std::string reqBuf;
            char buf[1024];
            while (reqBuf.find("\r\n\r\n") == std::string::npos) {
                ssize_t r = recv(cli, buf, sizeof(buf), 0);
                if (r <= 0) break;
                reqBuf.append(buf, static_cast<size_t>(r));
            }
            std::string resp;
            if (reqBuf.rfind("POST ", 0) == 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(800));
                resp = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nposted";
            } else if (reqBuf.rfind("HEAD ", 0) == 0) {
                resp = "HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n";
            } else {
                resp = "HTTP/1.1 304 Not Modified\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n";
            }
            size_t off = 0;
            while (off < resp.size()) {
                ssize_t s = send(cli, resp.data() + off, resp.size() - off, 0);
                if (s <= 0) break;
                off += static_cast<size_t>(s);
            }
            close(cli);
        }
    });

    for (int round = 0; round < 2; ++round) {
        HttpRequest postReq;
        postReq.method = "POST";
        postReq.url = "http://127.0.0.1:" + std::to_string(rawPort) + "/slow-post";
        postReq.body = "{\"x\":1}";
        postReq.overrideIps = {"::1", "127.0.0.1"};  // ::1 refuses immediately; 127.0.0.1 has 600ms attempt slice
        postReq.timeoutMs = 1800;
        postReq.allowHttp = true;
        const HttpResponse postResp = HttpClient::SendSync(postReq);
        REQUIRE((postResp.ok()));
        REQUIRE((postResp.statusCode == 200));
        REQUIRE((postResp.body == "posted"));
    }

    {
        HttpRequest headReq;
        headReq.method = "HEAD";
        headReq.url = "http://127.0.0.1:" + std::to_string(rawPort) + "/large-head";
        headReq.timeoutMs = 2000;
        headReq.allowHttp = true;
        const HttpResponse headResp = HttpClient::SendSync(headReq);
        REQUIRE((headResp.ok()));
        REQUIRE((headResp.statusCode == 200));
        REQUIRE((headResp.body.empty()));
        REQUIRE((headResp.getHeader("content-length") == "99999999"));

        HttpRequest notModReq;
        notModReq.method = "GET";
        notModReq.url = "http://127.0.0.1:" + std::to_string(rawPort) + "/large-304";
        notModReq.timeoutMs = 2000;
        notModReq.allowHttp = true;
        const HttpResponse notModResp = HttpClient::SendSync(notModReq);
        REQUIRE((notModResp.ok()));
        REQUIRE((notModResp.statusCode == 304));
        REQUIRE((notModResp.body.empty()));
    }

    stopRaw.store(true);
    rawThread.join();
    close(rawListen);
    std::cout << "[tracker_client_test] TestHttpClientMultiIpFailover PASSED!\n";
}

}  // namespace

TEST_CASE("TestParseUrlAndHttpPolicy", "[regression]") {
    TestParseUrlAndHttpPolicy();
}

TEST_CASE("TestLocalEvhttpLoopback", "[regression]") {
    TestLocalEvhttpLoopback();
}

TEST_CASE("TestJwksAndRouteResponseSignature", "[regression]") {
    TestJwksAndRouteResponseSignature();
}

TEST_CASE("TestClockOffsetPoisoningAndAsyncCancellation", "[regression]") {
    TestClockOffsetPoisoningAndAsyncCancellation();
}

TEST_CASE("TestRealTrackerdEndToEndIfConfigured", "[regression]") {
    TestRealTrackerdEndToEndIfConfigured();
}

TEST_CASE("TestParseObfuscationKeyset", "[regression]") {
    TestParseObfuscationKeyset();
}

TEST_CASE("TestFetchCurrentSeedsSyncAndAsync", "[regression]") {
    TestFetchCurrentSeedsSyncAndAsync();
}

TEST_CASE("TestHttpClientMultiIpFailover", "[regression]") {
    TestHttpClientMultiIpFailover();
}
