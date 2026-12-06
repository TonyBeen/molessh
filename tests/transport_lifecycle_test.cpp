#include <catch2/catch.hpp>
#include "molessh/transport.hpp"
#include "molessh/upnp_client.hpp"
#include <event/loop.h>
#include <socket_utils.h>

#include <cassert>
#include <cstring>
#include <future>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

static_assert(UTP_ENABLE_WIRE_OBFUSCATION == 1, "uTP wire obfuscation must be enabled");

namespace {

void TestEndpointFormattingAndParsing() {
    REQUIRE((molessh::TransportManager::FormatNtrsEndpoint("1.2.3.4", 7802) == "1.2.3.4:7802"));
    REQUIRE((molessh::TransportManager::FormatNtrsEndpoint("2001:0db8::0001", 7800) == "[2001:db8::1]:7800"));
    REQUIRE((molessh::TransportManager::FormatNtrsEndpoint("not-an-ip", 7800).empty()));
    REQUIRE((molessh::TransportManager::FormatNtrsEndpoint("1.2.3.4", 0).empty()));
    REQUIRE((molessh::TransportManager::FormatNtrsEndpoint("::ffff:192.0.2.1", 7802).empty()));
    REQUIRE((molessh::TransportManager::FormatNtrsEndpoint(std::string_view("1.2.3.4\0x", 9), 7802).empty()));

    std::string ip;
    uint16_t port = 0;
    std::string af;

    REQUIRE((molessh::TransportManager::ParseNtrsEndpoint("203.0.113.10:7802", ip, port, af)));
    REQUIRE((ip == "203.0.113.10" && port == 7802 && af == "ipv4"));

    REQUIRE((molessh::TransportManager::ParseNtrsEndpoint("[2001:0db8::1]:7800", ip, port, af)));
    REQUIRE((ip == "2001:db8::1" && port == 7800 && af == "ipv6"));

    // Reject hostnames, missing port, invalid port, zone IDs, IPv4-mapped IPv6
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint("ntrs.example.com:7802", ip, port, af)));
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint("1.2.3.4", ip, port, af)));
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint("1.2.3.4:0", ip, port, af)));
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint("1.2.3.4:07802", ip, port, af)));
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint("1.2.3.4:65536", ip, port, af)));
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint("[fe80::1%eth0]:7800", ip, port, af)));
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint("[::ffff:192.0.2.1]:7800", ip, port, af)));
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint("2001:db8::1:7800", ip, port, af)));
    REQUIRE((!molessh::TransportManager::ParseNtrsEndpoint(std::string_view("1.2.3.4\0garbage:7802", 20), ip, port, af)));
}

void TestClientStartAndConnectToRoutes() {
    molessh::CommonConfig cfg;
    cfg.upnpEnabled = false;
    cfg.natHost = "";  // Skip STUN probe to keep unit test offline & deterministic
    cfg.enableIpv6 = false;

    molessh::TransportManager mgr(cfg, "c-00000000000000000000000000");
    REQUIRE((mgr.init()));

    std::promise<void> prepPromise;
    auto prepFuture = prepPromise.get_future();
    mgr.setOnPrepComplete([&]() { prepPromise.set_value(); });

    std::thread loopThread([&] { mgr.run(); });
    REQUIRE((mgr.invoke([&] { return mgr.startAsClient(false); })));
    REQUIRE((prepFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready));
    REQUIRE((!mgr.isNtrsRegistered()));

    // Invalid routes rejected without hanging
    std::vector<molessh::ResolvedRoute> badRoutes;
    badRoutes.push_back({"bad-host", "tcp", "ipv4", "p-target", "example.com:7802", 0});
    badRoutes.push_back({"bad-af", "tcp", "ipv6", "p-target", "1.2.3.4:7802", 0});
    REQUIRE((!mgr.invoke([&] { return mgr.connectToRoutes(badRoutes, 500); })));

    // Valid route initiates racing & invokes error callback or stops cleanly on breakLoop
    std::vector<molessh::ResolvedRoute> validRoutes;
    validRoutes.push_back({"tcp-v4", "tcp", "ipv4", "p-00000000000000000000000000", "127.0.0.1:19999", 0});
    REQUIRE((mgr.invoke([&] { return mgr.connectToRoutes(validRoutes, 300); })));

    // Apply & hot-rotate obfuscation keyset across uTP + libtcppunch contexts
    molessh::ObfuscationKeyset ks1{};
    ks1.epoch = 15;
    for (size_t i = 0; i < molessh::ObfuscationKeyset::kSlotCount; ++i) {
        std::memset(ks1.seeds[i].data(), static_cast<int>(0x10 + i), molessh::ObfuscationKeyset::kSeedSize);
    }
    REQUIRE((mgr.invoke([&] { return mgr.setObfuscationKeyset(ks1); })));
    REQUIRE((mgr.hasObfuscationKeyset() && mgr.obfuscationKeysetEpoch() == 15));

    ks1.epoch = 16;
    REQUIRE((mgr.invoke([&] { return mgr.setObfuscationKeyset(ks1); })));
    REQUIRE((mgr.obfuscationKeysetEpoch() == 16));

    mgr.invoke([&] { mgr.breakLoop(); });
    loopThread.join();
    mgr.stop();
}

void TestDualStackUtpContexts() {
    // 1. enableIpv6 = true: IPv4 uTP context must still be bound and accept IPv4 uTP routes
    {
        molessh::CommonConfig cfg;
        cfg.upnpEnabled = false;
        cfg.natHost = "";
        cfg.enableIpv6 = true;

        molessh::TransportManager mgr(cfg, "c-00000000000000000000000001");
        REQUIRE((mgr.init()));
        REQUIRE((mgr.utpContextV4() != nullptr));
        REQUIRE((mgr.boundPortV4() != 0));
        const bool hasV6 = (mgr.utpContextV6() != nullptr);
        if (hasV6) {
            REQUIRE((mgr.boundPortV6() != 0));
        } else {
            REQUIRE((mgr.boundPortV6() == 0));
        }

        std::promise<void> prepPromise;
        auto prepFuture = prepPromise.get_future();
        mgr.setOnPrepComplete([&]() { prepPromise.set_value(); });

        std::thread loopThread([&] { mgr.run(); });
        REQUIRE((mgr.invoke([&] { return mgr.startAsClient(false); })));
        REQUIRE((prepFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready));

        // IPv4 uTP route must actually dial over V4 context and time out cleanly rather than failing address-family validation
        std::promise<utp_status_t> errPromise;
        auto errFuture = errPromise.get_future();
        mgr.setOnConnectError([&](utp_status_t status, const std::string&) {
            errPromise.set_value(status);
        });
        std::vector<molessh::ResolvedRoute> utpV4Routes;
        utpV4Routes.push_back({"utp-v4", "utp", "ipv4", "p-00000000000000000000000001", "127.0.0.1:19999", 0});
        REQUIRE((mgr.invoke([&] { return mgr.connectToRoutes(utpV4Routes, 150); })));
        REQUIRE((errFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready));
        REQUIRE((errFuture.get() == UTP_STATUS_TIMEOUT));
        mgr.invoke([&] { mgr.setOnConnectError(nullptr); });

        if (hasV6) {
            std::vector<molessh::ResolvedRoute> utpV6Routes;
            utpV6Routes.push_back({"utp-v6", "utp", "ipv6", "p-00000000000000000000000001", "[::1]:19999", 0});
            REQUIRE((mgr.invoke([&] { return mgr.connectToRoutes(utpV6Routes, 300); })));

            std::vector<molessh::ResolvedRoute> mixedRoutes;
            mixedRoutes.push_back({"utp-v4", "utp", "ipv4", "p-00000000000000000000000001", "127.0.0.1:19999", 0});
            mixedRoutes.push_back({"utp-v6", "utp", "ipv6", "p-00000000000000000000000001", "[::1]:19999", 0});
            REQUIRE((mgr.invoke([&] { return mgr.connectToRoutes(mixedRoutes, 300); })));
        }

        molessh::ObfuscationKeyset ks{};
        ks.epoch = 21;
        for (size_t i = 0; i < molessh::ObfuscationKeyset::kSlotCount; ++i) {
            std::memset(ks.seeds[i].data(), static_cast<int>(0x30 + i), molessh::ObfuscationKeyset::kSeedSize);
        }
        REQUIRE((mgr.invoke([&] { return mgr.setObfuscationKeyset(ks); })));
        REQUIRE((mgr.obfuscationKeysetEpoch() == 21));

        mgr.invoke([&] { mgr.breakLoop(); });
        loopThread.join();
        mgr.stop();
        REQUIRE((mgr.utpContextV4() == nullptr));
        REQUIRE((mgr.utpContextV6() == nullptr));
    }

    // 2. enableIpv6 = false: only IPv4 uTP context exists; IPv6 uTP-only routes are rejected
    {
        molessh::CommonConfig cfg;
        cfg.upnpEnabled = false;
        cfg.natHost = "";
        cfg.enableIpv6 = false;

        molessh::TransportManager mgr(cfg, "c-00000000000000000000000002");
        REQUIRE((mgr.init()));
        REQUIRE((mgr.utpContextV4() != nullptr));
        REQUIRE((mgr.boundPortV4() != 0));
        REQUIRE((mgr.utpContextV6() == nullptr));
        REQUIRE((mgr.boundPortV6() == 0));

        std::promise<void> prepPromise;
        auto prepFuture = prepPromise.get_future();
        mgr.setOnPrepComplete([&]() { prepPromise.set_value(); });

        std::thread loopThread([&] { mgr.run(); });
        REQUIRE((mgr.invoke([&] { return mgr.startAsClient(false); })));
        REQUIRE((prepFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready));

        std::vector<molessh::ResolvedRoute> utpV6Only;
        utpV6Only.push_back({"utp-v6", "utp", "ipv6", "p-00000000000000000000000002", "[::1]:19999", 0});
        REQUIRE((!mgr.invoke([&] { return mgr.connectToRoutes(utpV6Only, 300); })));

        std::vector<molessh::ResolvedRoute> utpV4Only;
        utpV4Only.push_back({"utp-v4", "utp", "ipv4", "p-00000000000000000000000002", "127.0.0.1:19999", 0});
        REQUIRE((mgr.invoke([&] { return mgr.connectToRoutes(utpV4Only, 300); })));

        mgr.invoke([&] { mgr.breakLoop(); });
        loopThread.join();
        mgr.stop();
    }
}

void TestUpnpPublicIpv4Validation() {
    REQUIRE((molessh::UpnpManager::IsPublicIpv4("1.1.1.1")));
    REQUIRE((molessh::UpnpManager::IsPublicIpv4("8.8.8.8")));
    REQUIRE((molessh::UpnpManager::IsPublicIpv4("82.157.8.46")));

    // Private, CGNAT, loopback, link-local, multicast, unspecified
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("10.0.0.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("172.16.0.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("192.168.1.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("100.64.0.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("127.0.0.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("169.254.1.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("224.0.0.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("0.0.0.0")));

    // RFC 6890 special-purpose ranges
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("192.0.0.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("192.0.2.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("192.88.99.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("198.18.0.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("198.19.255.254")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("198.51.100.1")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("203.0.113.1")));

    // Invalid inputs
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("")));
    REQUIRE((!molessh::UpnpManager::IsPublicIpv4("not-an-ip")));
}

void TestNatResolveBackoffSchedule() {
    REQUIRE((molessh::TransportManager::ComputeNatResolveBackoffMs(0) == 2000u));
    REQUIRE((molessh::TransportManager::ComputeNatResolveBackoffMs(1) == 4000u));
    REQUIRE((molessh::TransportManager::ComputeNatResolveBackoffMs(2) == 8000u));
    REQUIRE((molessh::TransportManager::ComputeNatResolveBackoffMs(3) == 16000u));
    REQUIRE((molessh::TransportManager::ComputeNatResolveBackoffMs(4) == 32000u));
    REQUIRE((molessh::TransportManager::ComputeNatResolveBackoffMs(5) == 64000u));
    REQUIRE((molessh::TransportManager::ComputeNatResolveBackoffMs(6) == 64000u));
    REQUIRE((molessh::TransportManager::ComputeNatResolveBackoffMs(100) == 64000u));
}

void TestParallelPrepAndFaultIsolation() {
    // 1. Daemon startup must not fail when NAT hostname is unresolvable (with UPnP enabled or disabled)
    for (bool upnpEnabled : {false, true}) {
        molessh::CommonConfig cfg;
        cfg.upnpEnabled = upnpEnabled;
        cfg.natHost = "nonexistent.invalid";
        cfg.ntrsHost = "127.0.0.1";
        cfg.ntrsTcpHost = "127.0.0.1";
        cfg.enableIpv6 = false;

        molessh::TransportManager mgr(cfg, "p-00000000000000000000000001");
        REQUIRE((mgr.init()));
        std::thread loopThread([&] { mgr.run(); });
        REQUIRE((mgr.invoke([&] { return mgr.startAsDaemon(); })));
        mgr.invoke([&] { mgr.breakLoop(); });
        loopThread.join();
        mgr.stop();
        REQUIRE((!mgr.isNtrsRegistered()));
    }

    // 2. Client parallel prep with UPnP enabled and unresolvable NAT host must complete without hanging
    {
        molessh::CommonConfig cfg;
        cfg.upnpEnabled = true;
        cfg.natHost = "nonexistent.invalid";
        cfg.enableIpv6 = false;

        molessh::TransportManager mgr(cfg, "c-00000000000000000000000003");
        REQUIRE((mgr.init()));

        std::promise<void> prepPromise;
        auto prepFuture = prepPromise.get_future();
        mgr.setOnPrepComplete([&]() { prepPromise.set_value(); });

        std::thread loopThread([&] { mgr.run(); });
        REQUIRE((mgr.invoke([&] { return mgr.startAsClient(false); })));
        REQUIRE((prepFuture.wait_for(std::chrono::seconds(5)) == std::future_status::ready));

        mgr.invoke([&] { mgr.breakLoop(); });
        loopThread.join();
        mgr.stop();
        REQUIRE((!mgr.isNtrsRegistered()));
    }
}

void TestAsyncNatResolution() {
    molessh::CommonConfig cfg;
    cfg.upnpEnabled = false;
    cfg.enableIpv6 = false;
    cfg.natHost = "localhost";
    cfg.natPort = 19999;
    molessh::TransportManager mgr(cfg, "c-00000000000000000000000004");
    REQUIRE(mgr.init());

    std::promise<utp_status_t> probePromise;
    auto probeFuture = probePromise.get_future();
    mgr.setOnNatProbe([&](utp_status_t status, const utp_nat_probe_result_t*) { probePromise.set_value(status); });
    std::thread loopThread([&] { mgr.run(); });
    REQUIRE(mgr.invoke([&] { return mgr.startAsClient(false); }));
    // A NAT request to an inactive local port still resolves and completes without holding the reactor.
    REQUIRE(mgr.invoke([] { return true; }));
    const auto ready = probeFuture.wait_for(std::chrono::seconds(12));
    mgr.invoke([&] { mgr.breakLoop(); });
    loopThread.join();
    mgr.stop();
    REQUIRE(ready == std::future_status::ready);
}

}  // namespace

static int run_existing_test() {
    molessh::CommonConfig config;
    config.upnpEnabled = false;
    molessh::TransportManager transport(config, "lifecycle-test");
    if (!transport.init()) return 1;
    std::thread loop([&] { transport.run(); });
    if (transport.invoke([] { return 42; }) != 42) return 2;
    transport.invoke([&] { transport.breakLoop(); });
    loop.join();
    bool rejected = false;
    try {
        transport.invoke([] {});
    } catch (const std::runtime_error&) {
        rejected = true;
    }
    transport.stop();
    if (!rejected) return 3;

    molessh::TransportManager stopped(config, "stopped-test");
    if (!stopped.init()) return 4;
    auto pending = std::async(std::launch::async, [&] {
        try {
            stopped.invoke([] {});
        } catch (const std::exception&) {
            return true;
        }
        return false;
    });
    stopped.stop();
    if (pending.wait_for(std::chrono::seconds(2)) != std::future_status::ready) return 5;
    if (!pending.get()) return 6;

    TestEndpointFormattingAndParsing();
    TestClientStartAndConnectToRoutes();
    TestDualStackUtpContexts();
    TestUpnpPublicIpv4Validation();
    TestNatResolveBackoffSchedule();
    TestParallelPrepAndFaultIsolation();
    TestAsyncNatResolution();
    return 0;
}

TEST_CASE("transport_lifecycle_test", "[regression]") {
    REQUIRE(run_existing_test() == 0);
}

TEST_CASE("UPnP discovery starts on an active interface", "[upnp]") {
    std::vector<eular::upnp::NetInterface> interfaces;
    if (!eular::upnp::GetActiveIPv4Interfaces(interfaces)) {
        WARN("No active IPv4 interface; skipping discovery startup check");
        return;
    }
    ev::EventLoop loop;
    molessh::UpnpManager manager(&loop);
    bool completed = false;
    manager.requestMapping(45678, 45679, [&](const molessh::UpnpManager::Mappings&) { completed = true; });
    // With an interface, discovery must be scheduled on the event loop rather
    // than reporting DescriptionNotFound synchronously for an empty path list.
    REQUIRE_FALSE(completed);
}

TEST_CASE("transport preference filters routes", "[regression]") {
    for (auto mode : {molessh::TransportPreference::kTcp, molessh::TransportPreference::kUtp}) {
        molessh::CommonConfig cfg;
        cfg.transport = mode;
        cfg.enableIpv6 = false;
        cfg.upnpEnabled = false;
        molessh::TransportManager mgr(cfg, "c-00000000000000000000000005");
        REQUIRE(mgr.init());
        REQUIRE(mgr.utpContextV4() != nullptr);
        REQUIRE((mgr.tcppunchContextV4() != nullptr) == (mode == molessh::TransportPreference::kTcp));
        std::vector<molessh::ResolvedRoute> routes{{"route", mode == molessh::TransportPreference::kTcp ? "utp" : "tcp",
                                                   "ipv4", "p-target", "127.0.0.1:19999", 0}};
        std::string error;
        REQUIRE_FALSE(mgr.connectToRoutes(routes, 500, &error));
        REQUIRE_FALSE(error.empty());
        routes[0].transport = mode == molessh::TransportPreference::kTcp ? "tcp" : "utp";
        REQUIRE(mgr.connectToRoutes(routes, 500, &error));
        mgr.stop();
    }
}
