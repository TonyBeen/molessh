#include <catch2/catch.hpp>
#include "molessh/tracker_coordinator.hpp"

#include <event/loop.h>
#include <event/single_async.h>
#include <event2/buffer.h>
#include <event2/event.h>
#include <event2/http.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <queue>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#include "molessh/config.hpp"

namespace {

namespace fs = std::filesystem;

class LoopDispatcher {
public:
    LoopDispatcher() : m_loop(std::make_unique<ev::EventLoop>()) {
        m_async = std::make_unique<ev::SingleAsync>(m_loop->loop(), [this]() {
            for (;;) {
                std::function<void()> fn;
                {
                    std::lock_guard<std::mutex> lock(m_mu);
                    if (m_queue.empty()) {
                        break;
                    }
                    fn = std::move(m_queue.front());
                    m_queue.pop();
                }
                fn();
            }
        });
        REQUIRE((m_async->start()));
    }

    ~LoopDispatcher() { stop(); }

    void start() {
        m_thread = std::thread([this]() { m_loop->dispatch(); });
    }

    template <typename F>
    auto invoke(F&& fn) -> decltype(fn()) {
        using R = decltype(fn());
        auto task = std::make_shared<std::packaged_task<R()>>(std::forward<F>(fn));
        auto fut = task->get_future();
        {
            std::lock_guard<std::mutex> lock(m_mu);
            m_queue.emplace([task]() { (*task)(); });
            m_async->notify();
        }
        return fut.get();
    }

    struct event_base* base() const noexcept { return m_loop->loop(); }

    void breakAndJoin() {
        if (m_thread.joinable()) {
            invoke([this]() { m_loop->breakLoop(); });
            m_thread.join();
        }
    }

    void stop() {
        breakAndJoin();
        m_async.reset();
    }

private:
    std::unique_ptr<ev::EventLoop> m_loop;
    std::unique_ptr<ev::SingleAsync> m_async;
    std::mutex m_mu;
    std::queue<std::function<void()>> m_queue;
    std::thread m_thread;
};

void TestOfflineIdleShutdown() {
    LoopDispatcher loop;
    loop.start();

    molessh::TrackerClientConfig cfg;
    cfg.primaryUrl = "http://127.0.0.1:1";
    cfg.allowHttp = true;

    molessh::Ed25519KeyPair kp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kp)));

    auto coord = std::make_unique<molessh::TrackerDaemonCoordinator>(loop.base(), cfg, kp,
                                                                     "p-00000000000000000000000000");

    // Buffer route while idle; shutdown before start() must invoke callback immediately
    const bool published = loop.invoke([&]() {
        molessh::ChannelRouteInfo r{"tcp-v4", "tcp", "ipv4", "p-00000000000000000000000000", "203.0.113.10:7802", true};
        coord->onChannelRoute(r);
        return coord->isPublished();
    });
    REQUIRE_FALSE(published);

    std::promise<void> donePromise;
    auto doneFuture = donePromise.get_future();
    loop.invoke([&]() {
        coord->shutdown(500, [&]() { donePromise.set_value(); });
    });
    REQUIRE((doneFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready));
    loop.invoke([&]() { coord.reset(); });
    loop.breakAndJoin();
}

void TestShutdownTimeoutNoUaf() {
    // Regression test for Item 6: shutdown timeout while deleteRoute is pending must not UAF m_shutdownTimer
    LoopDispatcher loop;
    loop.start();

    molessh::Ed25519KeyPair kp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kp)));
    const std::string peerId = molessh::CryptoUtil::DerivePeerId("timeout-node-00000000000000000000000000");

    // Local evhttp server: handles claim/current/open/publish, hangs on routes/delete
    struct event_base* srvBase = event_base_new();
    REQUIRE((srvBase != nullptr));
    struct evhttp* http = evhttp_new(srvBase);
    struct evhttp_bound_socket* bound = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
    REQUIRE((bound != nullptr));
    struct sockaddr_storage ss {};
    ev_socklen_t slen = sizeof(ss);
    REQUIRE((getsockname(evhttp_bound_socket_get_fd(bound), reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0));
    const uint16_t port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);

    std::vector<struct evhttp_request*> heldReqs;
    struct SrvState {
        struct event_base* base;
        std::vector<struct evhttp_request*>* held;
    } state{srvBase, &heldReqs};

    evhttp_set_gencb(
        http,
        [](struct evhttp_request* req, void* arg) {
            auto* st = static_cast<SrvState*>(arg);
            const std::string_view uri(evhttp_request_get_uri(req));
            struct evbuffer* out = evbuffer_new();
            if (uri == "/quit") {
                evbuffer_add_printf(out, "bye");
                evhttp_send_reply(req, 200, "OK", out);
                evbuffer_free(out);
                struct timeval tv {0, 10000};
                event_base_loopexit(st->base, &tv);
                return;
            }
            const int64_t nowMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::system_clock::now().time_since_epoch())
                                      .count();
            if (uri == "/api/v1/identity/claim") {
                evbuffer_add_printf(out, R"({"binding_epoch":"10"})");
                evhttp_send_reply(req, 201, "Created", out);
            } else if (uri.rfind("/api/v1/sessions/current", 0) == 0) {
                evbuffer_add_printf(
                    out, R"({"binding_epoch":"10","service_epoch":"0","closed":false,"server_time_unix_ms":%lld})",
                    static_cast<long long>(nowMs));
                evhttp_send_reply(req, 200, "OK", out);
            } else if (uri == "/api/v1/sessions/open") {
                evbuffer_add_printf(
                    out,
                    R"({"binding_epoch":"10","service_epoch":"1","service_session_id":"s1","lease_id":"l1","server_time_unix_ms":%lld})",
                    static_cast<long long>(nowMs));
                evhttp_send_reply(req, 200, "OK", out);
            } else if (uri == "/api/v1/routes/publish") {
                evbuffer_add_printf(
                    out, R"({"status":"PUBLISHED","confirmed_seq":"1","routes":[],"server_time_unix_ms":%lld})",
                    static_cast<long long>(nowMs));
                evhttp_send_reply(req, 200, "OK", out);
            } else if (uri == "/api/v1/routes/delete") {
                // Intentionally hold request without replying so coordinator shutdown times out cleanly
                evbuffer_free(out);
                st->held->push_back(req);
                return;
            } else {
                evbuffer_add_printf(out, "{}");
                evhttp_send_reply(req, 404, "Not Found", out);
            }
            evbuffer_free(out);
        },
        &state);

    std::thread srvThread([srvBase]() { event_base_dispatch(srvBase); });
    const std::string url = "http://127.0.0.1:" + std::to_string(port);

    molessh::TrackerClientConfig cfg;
    cfg.primaryUrl = url;
    cfg.allowHttp = true;
    cfg.requestTimeoutMs = 3000;

    std::promise<void> pubPromise;
    auto pubFuture = pubPromise.get_future();
    std::atomic<bool> pubNotified{false};

    auto coord = std::make_unique<molessh::TrackerDaemonCoordinator>(
        loop.base(), cfg, kp, peerId, nullptr, [&](size_t count) {
            if (count > 0 && !pubNotified.exchange(true)) {
                pubPromise.set_value();
            }
        });

    loop.invoke([&]() {
        coord->start();
        coord->onChannelRoute({"tcp-v4", "tcp", "ipv4", peerId, "203.0.113.10:7802", true});
    });
    REQUIRE((pubFuture.wait_for(std::chrono::seconds(3)) == std::future_status::ready));

    // Shutdown with 120ms timeout while server holds routes/delete -> timer callback fires finishOnce safely
    std::promise<void> shutDone;
    auto shutFuture = shutDone.get_future();
    loop.invoke([&]() {
        coord->shutdown(120, [&]() { shutDone.set_value(); });
    });
    REQUIRE((shutFuture.wait_for(std::chrono::seconds(3)) == std::future_status::ready));
    REQUIRE((loop.invoke([&]() { return coord->isStopped(); })));

    loop.invoke([&]() { coord.reset(); });
    loop.breakAndJoin();

    molessh::HttpRequest quitReq;
    quitReq.method = "GET";
    quitReq.url = url + "/quit";
    quitReq.timeoutMs = 2000;
    const auto quitResp = molessh::HttpClient::SendSync(quitReq);
    REQUIRE((quitResp.ok()));
    srvThread.join();
    evhttp_free(http);
    event_base_free(srvBase);
}

void TestLiveCoordinatorLifecycleAndConflict() {
    const char* envUrl = std::getenv("MOLESSH_TEST_TRACKER_URL");
    if (envUrl == nullptr || *envUrl == '\0') {
        std::cout << "[tracker_coordinator_test] MOLESSH_TEST_TRACKER_URL not set; skipping live test.\n";
        return;
    }

    const fs::path cacheDir =
        fs::temp_directory_path() / ("molessh_coord_e2e_" + molessh::CryptoUtil::RandomHex(4));
    std::error_code ec;
    fs::remove_all(cacheDir, ec);
    fs::create_directories(cacheDir, ec);

    molessh::TrackerClientConfig cfg;
    cfg.primaryUrl = envUrl;
    cfg.allowHttp = true;
    cfg.cacheDir = cacheDir.string();
    cfg.requestTimeoutMs = 4000;

    molessh::Ed25519KeyPair kp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kp)));

    std::string fullNodeId;
    REQUIRE((molessh::CryptoUtil::BuildFullNodeId("coord-node", kp.publicKey, true, fullNodeId)));
    const std::string peerId = molessh::CryptoUtil::DerivePeerId(fullNodeId);

    molessh::TrackerClient inspector(cfg);

    // Scenario A: lifecycle publish -> updateRoute -> single deleteRoute -> graceful shutdown
    {
        LoopDispatcher loop;
        loop.start();

        std::mutex pubMu;
        size_t lastCount = 0;
        std::atomic<int> pubEvents{0};
        std::atomic<bool> fatalHit{false};

        auto coord = std::make_unique<molessh::TrackerDaemonCoordinator>(
            loop.base(), cfg, kp, peerId,
            [&](const std::string& reason) {
                (void)reason;
                fatalHit = true;
            },
            [&](size_t count) {
                std::lock_guard<std::mutex> lock(pubMu);
                lastCount = count;
                pubEvents++;
            });

        const auto waitForPubCount = [&](int minEvents, size_t expectedCount) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (std::chrono::steady_clock::now() < deadline) {
                {
                    std::lock_guard<std::mutex> lock(pubMu);
                    if (pubEvents >= minEvents && lastCount == expectedCount) {
                        return true;
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            return false;
        };

        loop.invoke([&]() {
            coord->start();
            coord->onChannelRoute({"tcp-v4", "tcp", "ipv4", peerId, "203.0.113.10:7802", true});
        });
        REQUIRE((waitForPubCount(1, 1)));
        REQUIRE((!fatalHit));

        molessh::ResolveResult res1{};
        molessh::TrackerError err{};
        REQUIRE((inspector.resolve(kp, peerId, res1, err)));
        REQUIRE((res1.routes.size() == 1 && res1.routes[0].routeId == "tcp-v4"));

        // Add utp-v4 -> updateRoute
        const int prevEvents = pubEvents.load();
        loop.invoke([&]() {
            coord->onChannelRoute({"utp-v4", "utp", "ipv4", peerId, "203.0.113.10:7800", true});
        });
        REQUIRE((waitForPubCount(prevEvents + 1, 2)));

        molessh::ResolveResult res2{};
        REQUIRE((inspector.resolve(kp, peerId, res2, err)));
        REQUIRE((res2.routes.size() == 2));

        // Remove tcp-v4 -> single route delete
        const int prevEvents2 = pubEvents.load();
        loop.invoke([&]() {
            coord->onChannelRoute({"tcp-v4", "tcp", "ipv4", peerId, "203.0.113.10:7802", false});
        });
        REQUIRE((waitForPubCount(prevEvents2 + 1, 1)));

        molessh::ResolveResult res3{};
        REQUIRE((inspector.resolve(kp, peerId, res3, err)));
        REQUIRE((res3.routes.size() == 1 && res3.routes[0].routeId == "utp-v4"));

        // Graceful shutdown -> whole-node routes/delete
        std::promise<void> shutPromise;
        auto shutFuture = shutPromise.get_future();
        loop.invoke([&]() {
            coord->shutdown(1800, [&]() { shutPromise.set_value(); });
        });
        REQUIRE((shutFuture.wait_for(std::chrono::seconds(3)) == std::future_status::ready));

        molessh::ResolveResult afterShut{};
        REQUIRE((!inspector.resolve(kp, peerId, afterShut, err)));
        REQUIRE((err.code == 40401 || err.httpStatus == 404));

        loop.invoke([&]() { coord.reset(); });
        loop.breakAndJoin();
    }

    // Scenario B: duplicate instance conflict (40901 / 40103) forces coordinator into kStopped without fighting
    {
        LoopDispatcher loop;
        loop.start();

        std::atomic<bool> published{false};
        auto coord = std::make_unique<molessh::TrackerDaemonCoordinator>(
            loop.base(), cfg, kp, peerId, nullptr, [&](size_t count) {
                if (count > 0) published = true;
            });

        loop.invoke([&]() {
            coord->start();
            coord->onChannelRoute({"tcp-v4", "tcp", "ipv4", peerId, "203.0.113.20:7802", true});
        });

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!published && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        REQUIRE((published));

        uint64_t epoch1 = 0;
        uint64_t bEpoch = 0;
        loop.invoke([&]() {
            epoch1 = coord->serviceEpoch();
            bEpoch = coord->bindingEpoch();
        });

        // Second instance steals session with higher service_epoch
        molessh::SessionOpenResult open2{};
        molessh::TrackerError err{};
        REQUIRE((inspector.sessionOpen(kp, peerId, bEpoch, epoch1, "sess-takeover", "open-takeover", open2, err)));
        REQUIRE((open2.serviceEpoch > epoch1));

        // Next mutation on first coordinator receives 40901/40103 and stops cleanly without re-opening
        loop.invoke([&]() {
            coord->onChannelRoute({"utp-v4", "utp", "ipv4", peerId, "203.0.113.20:7800", true});
        });

        bool stopped = false;
        const auto stopDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < stopDeadline) {
            stopped = loop.invoke([&]() { return coord->isStopped(); });
            if (stopped) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        REQUIRE((stopped));

        loop.invoke([&]() { coord.reset(); });
        loop.breakAndJoin();
    }

    fs::remove_all(cacheDir, ec);
    std::cout << "[tracker_coordinator_test] Live trackerd coordinator E2E PASSED!\n";
}

void TestTrackerSeedRefresherRotation() {
    LoopDispatcher srvLoop;
    struct evhttp* http = evhttp_new(srvLoop.base());
    REQUIRE((http != nullptr));
    struct evhttp_bound_socket* bound = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
    REQUIRE((bound != nullptr));
    struct sockaddr_storage ss {};
    ev_socklen_t slen = sizeof(ss);
    REQUIRE((getsockname(evhttp_bound_socket_get_fd(bound), reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0));
    const uint16_t port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);

    struct SeedServeState {
        std::atomic<uint64_t> epoch{15};
        std::atomic<uint8_t> slot0Byte{0xaf};
    } serveState;
    evhttp_set_gencb(
        http,
        [](struct evhttp_request* req, void* arg) {
            auto* st = static_cast<SeedServeState*>(arg);
            const uint64_t ep = st->epoch.load();
            char hexByte[4];
            snprintf(hexByte, sizeof(hexByte), "%02x", static_cast<unsigned>(st->slot0Byte.load()));
            const std::string body =
                "{\"epoch\":" + std::to_string(ep) +
                ",\"effective_at\":108000,\"expires_at\":115200,\"server_time\":108100,"
                "\"ttl_seconds\":0,\"rotation_interval_sec\":7200,\"seeds\":[\"" +
                std::string(hexByte) +
                "ac8db0bd8931960adbf5d663784e3c\",\"476eff45059ffa94cbdec4ea407a606e\","
                "\"000102030405060708090a0b0c0d0e0f\",\"101112131415161718191a1b1c1d1e1f\","
                "\"202122232425262728292a2b2c2d2e2f\",\"303132333435363738393a3b3c3d3e3f\","
                "\"404142434445464748494a4b4c4d4e4f\",\"505152535455565758595a5b5c5d5e5f\","
                "\"606162636465666768696a6b6c6d6e6f\",\"707172737475767778797a7b7c7d7e7f\","
                "\"808182838485868788898a8b8c8d8e8f\",\"909192939495969798999a9b9c9d9e9f\","
                "\"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\",\"b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\","
                "\"c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\",\"640f6e6c306e9c841472d2310875ddda\"]}";
            struct evbuffer* evb = evbuffer_new();
            evbuffer_add(evb, body.data(), body.size());
            evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type", "application/json");
            evhttp_send_reply(req, HTTP_OK, "OK", evb);
            evbuffer_free(evb);
        },
        &serveState);
    srvLoop.start();

    LoopDispatcher cliLoop;
    cliLoop.start();

    molessh::TrackerClientConfig cfg;
    cfg.primaryUrl = "http://127.0.0.1:" + std::to_string(port);
    cfg.allowHttp = true;

    std::atomic<uint64_t> lastAppliedEpoch{0};
    std::atomic<uint8_t> lastAppliedSlot0Byte{0};
    std::atomic<int> updateCount{0};
    std::unique_ptr<molessh::TrackerSeedRefresher> refresher;

    cliLoop.invoke([&]() {
        refresher = std::make_unique<molessh::TrackerSeedRefresher>(
            cliLoop.base(), cfg, [&](const molessh::ObfuscationKeyset& ks) {
                lastAppliedEpoch = ks.epoch;
                lastAppliedSlot0Byte = ks.seeds[0][0];
                ++updateCount;
            });
        refresher->setMinRefreshDelayMsForTest(50);
        refresher->start(nullptr);
    });

    const auto dl1 = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (lastAppliedEpoch.load() != 15 && std::chrono::steady_clock::now() < dl1) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    REQUIRE((lastAppliedEpoch.load() == 15));
    REQUIRE((lastAppliedSlot0Byte.load() == 0xaf));
    REQUIRE((updateCount.load() == 1));

    // Same epoch, different seed content -> must detect change and apply update
    serveState.slot0Byte = 0xbe;
    const auto dlSameEpoch = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (lastAppliedSlot0Byte.load() != 0xbe && std::chrono::steady_clock::now() < dlSameEpoch) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    REQUIRE((lastAppliedEpoch.load() == 15));
    REQUIRE((lastAppliedSlot0Byte.load() == 0xbe));
    REQUIRE((updateCount.load() == 2));

    // Unchanged seed across multiple polls -> must NOT trigger spurious update callbacks
    std::this_thread::sleep_for(std::chrono::milliseconds(180));
    REQUIRE((updateCount.load() == 2));

    // Advance Tracker seed epoch -> refresher must detect rollover and invoke update callback
    serveState.epoch = 16;
    const auto dl2 = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (lastAppliedEpoch.load() != 16 && std::chrono::steady_clock::now() < dl2) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    REQUIRE((lastAppliedEpoch.load() == 16));
    REQUIRE((updateCount.load() == 3));

    cliLoop.invoke([&]() { refresher.reset(); });
    cliLoop.breakAndJoin();
    srvLoop.invoke([&]() { evhttp_free(http); });
    srvLoop.breakAndJoin();
    std::cout << "[tracker_coordinator_test] TestTrackerSeedRefresherRotation PASSED!\n";
}

void TestTrackerSeedRefresherTlsCertErrorRetries() {
    int listenFd = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE((listenFd >= 0));
    int one = 1;
    setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof(addr);
    REQUIRE((bind(listenFd, reinterpret_cast<sockaddr*>(&addr), alen) == 0));
    REQUIRE((getsockname(listenFd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0));
    REQUIRE((listen(listenFd, 8) == 0));
    const uint16_t port = ntohs(addr.sin_port);

    std::atomic<bool> stopSrv{false};
    std::atomic<int> acceptCount{0};
    std::thread srvThread([&]() {
        while (!stopSrv.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(listenFd, &rfds);
            timeval tv{0, 50000};
            if (select(listenFd + 1, &rfds, nullptr, nullptr, &tv) <= 0) {
                continue;
            }
            int cli = accept(listenFd, nullptr, nullptr);
            if (cli >= 0) {
                ++acceptCount;
                close(cli);
            }
        }
    });

    LoopDispatcher cliLoop;
    cliLoop.start();

    molessh::TrackerClientConfig cfg;
    cfg.primaryUrl = "https://127.0.0.1:" + std::to_string(port);
    cfg.caPath = "/tmp/molessh_nonexistent_ca_cert_test.pem";
    cfg.allowHttp = false;

    std::atomic<int> updateCount{0};
    std::unique_ptr<molessh::TrackerSeedRefresher> refresher;
    cliLoop.invoke([&]() {
        refresher = std::make_unique<molessh::TrackerSeedRefresher>(
            cliLoop.base(), cfg, [&](const molessh::ObfuscationKeyset&) { ++updateCount; });
        refresher->setMinRefreshDelayMsForTest(50);
        refresher->start(nullptr);
    });

    const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (acceptCount.load() < 2 && std::chrono::steady_clock::now() < dl) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    REQUIRE((acceptCount.load() >= 2));
    bool running = false;
    cliLoop.invoke([&]() {
        running = refresher->isRunning();
        refresher.reset();
    });
    REQUIRE((running));
    REQUIRE((updateCount.load() == 0));

    cliLoop.breakAndJoin();
    stopSrv.store(true);
    srvThread.join();
    close(listenFd);
    std::cout << "[tracker_coordinator_test] TestTrackerSeedRefresherTlsCertErrorRetries PASSED!\n";
}

void TestTrackerSeedRefresherRestartAfterStop() {
    LoopDispatcher srvLoop;
    struct evhttp* http = evhttp_new(srvLoop.base());
    REQUIRE((http != nullptr));
    struct evhttp_bound_socket* bound = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
    REQUIRE((bound != nullptr));
    struct sockaddr_storage ss {};
    ev_socklen_t slen = sizeof(ss);
    REQUIRE((getsockname(evhttp_bound_socket_get_fd(bound), reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0));
    const uint16_t port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);

    std::atomic<uint64_t> serveEpoch{15};
    evhttp_set_gencb(
        http,
        [](struct evhttp_request* req, void* arg) {
            auto* epPtr = static_cast<std::atomic<uint64_t>*>(arg);
            const uint64_t ep = epPtr->load();
            const std::string body =
                "{\"epoch\":" + std::to_string(ep) +
                ",\"effective_at\":108000,\"expires_at\":115200,\"server_time\":108100,"
                "\"ttl_seconds\":0,\"rotation_interval_sec\":7200,\"seeds\":["
                "\"afac8db0bd8931960adbf5d663784e3c\",\"476eff45059ffa94cbdec4ea407a606e\","
                "\"000102030405060708090a0b0c0d0e0f\",\"101112131415161718191a1b1c1d1e1f\","
                "\"202122232425262728292a2b2c2d2e2f\",\"303132333435363738393a3b3c3d3e3f\","
                "\"404142434445464748494a4b4c4d4e4f\",\"505152535455565758595a5b5c5d5e5f\","
                "\"606162636465666768696a6b6c6d6e6f\",\"707172737475767778797a7b7c7d7e7f\","
                "\"808182838485868788898a8b8c8d8e8f\",\"909192939495969798999a9b9c9d9e9f\","
                "\"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\",\"b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\","
                "\"c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\",\"640f6e6c306e9c841472d2310875ddda\"]}";
            struct evbuffer* evb = evbuffer_new();
            evbuffer_add(evb, body.data(), body.size());
            evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type", "application/json");
            evhttp_send_reply(req, HTTP_OK, "OK", evb);
            evbuffer_free(evb);
        },
        &serveEpoch);
    srvLoop.start();

    LoopDispatcher cliLoop;
    cliLoop.start();

    molessh::TrackerClientConfig cfg;
    cfg.primaryUrl = "http://127.0.0.1:" + std::to_string(port);
    cfg.allowHttp = true;

    std::atomic<uint64_t> lastEpoch{0};
    std::atomic<int> updateCount{0};
    std::unique_ptr<molessh::TrackerSeedRefresher> refresher;

    cliLoop.invoke([&]() {
        refresher = std::make_unique<molessh::TrackerSeedRefresher>(
            cliLoop.base(), cfg, [&](const molessh::ObfuscationKeyset& ks) {
                lastEpoch = ks.epoch;
                ++updateCount;
            });
        refresher->setMinRefreshDelayMsForTest(50);
        refresher->start(nullptr);
    });

    const auto dl1 = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (lastEpoch.load() != 15 && std::chrono::steady_clock::now() < dl1) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    REQUIRE((lastEpoch.load() == 15));
    REQUIRE((updateCount.load() == 1));

    // Stop refresher and confirm it stops polling
    bool stopped = false;
    cliLoop.invoke([&]() {
        refresher->stop();
        stopped = !refresher->isRunning();
    });
    REQUIRE((stopped));
    serveEpoch = 16;
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    REQUIRE((updateCount.load() == 1));

    // Restart the same refresher instance -> must fetch epoch 16 and continue scheduled refreshes to epoch 17
    bool restarted = false;
    cliLoop.invoke([&]() {
        refresher->start(nullptr);
        restarted = refresher->isRunning();
    });
    REQUIRE((restarted));

    const auto dl2 = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (lastEpoch.load() != 16 && std::chrono::steady_clock::now() < dl2) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    REQUIRE((lastEpoch.load() == 16));
    REQUIRE((updateCount.load() == 2));

    serveEpoch = 17;
    const auto dl3 = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (lastEpoch.load() != 17 && std::chrono::steady_clock::now() < dl3) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    REQUIRE((lastEpoch.load() == 17));
    REQUIRE((updateCount.load() == 3));

    cliLoop.invoke([&]() { refresher.reset(); });
    cliLoop.breakAndJoin();
    srvLoop.invoke([&]() { evhttp_free(http); });
    srvLoop.breakAndJoin();
    std::cout << "[tracker_coordinator_test] TestTrackerSeedRefresherRestartAfterStop PASSED!\n";
}

void TestTrackerSeedRefresherDelayCap() {
    molessh::ObfuscationKeyset ks{};
    ks.rotationIntervalSec = 7200;
    ks.ttlSeconds = 7150;
    const uint32_t capped = molessh::TrackerSeedRefresher::ComputeSuccessDelayMs(ks);
    REQUIRE((capped >= 1800000u && capped < 1805000u));

    ks.ttlSeconds = 120;
    const uint32_t nearExpiry = molessh::TrackerSeedRefresher::ComputeSuccessDelayMs(ks);
    REQUIRE((nearExpiry >= 122000u && nearExpiry < 127000u));

    ks.rotationIntervalSec = 600;
    ks.ttlSeconds = 500;
    const uint32_t shortRot = molessh::TrackerSeedRefresher::ComputeSuccessDelayMs(ks);
    REQUIRE((shortRot >= 502000u && shortRot < 507000u));

    ks.ttlSeconds = 0;
    REQUIRE((molessh::TrackerSeedRefresher::ComputeSuccessDelayMs(ks) == 15000u));
    std::cout << "[tracker_coordinator_test] TestTrackerSeedRefresherDelayCap PASSED!\n";
}

}  // namespace

TEST_CASE("TestOfflineIdleShutdown", "[regression]") {
    TestOfflineIdleShutdown();
}

TEST_CASE("TestShutdownTimeoutNoUaf", "[regression]") {
    TestShutdownTimeoutNoUaf();
}

TEST_CASE("TestLiveCoordinatorLifecycleAndConflict", "[regression]") {
    TestLiveCoordinatorLifecycleAndConflict();
}

TEST_CASE("TestTrackerSeedRefresherRotation", "[regression]") {
    TestTrackerSeedRefresherRotation();
}

TEST_CASE("TestTrackerSeedRefresherTlsCertErrorRetries", "[regression]") {
    TestTrackerSeedRefresherTlsCertErrorRetries();
}

TEST_CASE("TestTrackerSeedRefresherRestartAfterStop", "[regression]") {
    TestTrackerSeedRefresherRestartAfterStop();
}

TEST_CASE("TestTrackerSeedRefresherDelayCap", "[regression]") {
    TestTrackerSeedRefresherDelayCap();
}
