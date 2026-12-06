#include <catch2/catch.hpp>
#include <event/loop.h>
#include <event/single_async.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/listener.h>
#include <event2/util.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "molessh/common.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "molessh/activity_signal.hpp"
#include "molessh/config.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/direct_transport.hpp"
#include "molessh/peer_hostkey.hpp"
#include "molessh/protocol.hpp"
#include "molessh/secure_stream.hpp"
#include "molessh/transport.hpp"
#include "session_manager.hpp"
#include "molessh/mux_session.hpp"
#include "molessh/forward_client.hpp"

namespace {

std::string ReadWholeFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void TestEndpointParsingAndFormatting() {
    molessh::DirectEndpoint ep{};

    REQUIRE((molessh::ParseDirectEndpoint("203.0.113.5", 20022, false, ep)));
    REQUIRE((ep.host == "203.0.113.5" && ep.port == 20022 && !ep.explicitPort));

    REQUIRE((molessh::ParseDirectEndpoint("203.0.113.5:22022", 20022, false, ep)));
    REQUIRE((ep.host == "203.0.113.5" && ep.port == 22022 && ep.explicitPort));

    REQUIRE((molessh::ParseDirectEndpoint("[2001:0db8::1]:20022", 20022, false, ep)));
    REQUIRE((ep.host == "2001:db8::1" && ep.port == 20022 && ep.explicitPort));

    REQUIRE((molessh::ParseDirectEndpoint("[2001:0db8::1]", 20022, false, ep)));
    REQUIRE((ep.host == "2001:db8::1" && ep.port == 20022 && !ep.explicitPort));

    REQUIRE((molessh::ParseDirectEndpoint("2001:0db8::1", 20022, false, ep)));
    REQUIRE((ep.host == "2001:db8::1" && ep.port == 20022 && !ep.explicitPort));

    REQUIRE((molessh::ParseDirectEndpoint("ssh.example.com", 20022, false, ep)));
    REQUIRE((ep.host == "ssh.example.com" && ep.port == 20022 && !ep.explicitPort));

    REQUIRE((molessh::ParseDirectEndpoint("ssh.example.com:20443", 20022, false, ep)));
    REQUIRE((ep.host == "ssh.example.com" && ep.port == 20443 && ep.explicitPort));

    REQUIRE((molessh::ParseDirectEndpoint("localhost", 20022, false, ep)));
    REQUIRE((ep.host == "localhost" && ep.port == 20022 && !ep.explicitPort));

    REQUIRE((molessh::ParseDirectEndpoint("localhost:20099", 20022, false, ep)));
    REQUIRE((ep.host == "localhost" && ep.port == 20099 && ep.explicitPort));

    // Bare single-label names must NOT trigger direct auto-detection unless explicitly allowed
    REQUIRE((!molessh::ParseDirectEndpoint("prod-web", 20022, false, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("mole-0123456789abcdefghjkmnpqrs", 20022, false, ep)));
    REQUIRE((molessh::ParseDirectEndpoint("prod-web", 20022, true, ep)));
    REQUIRE((ep.host == "prod-web" && ep.port == 20022 && !ep.explicitPort));

    // Reject invalid forms
    REQUIRE((!molessh::ParseDirectEndpoint("", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("1.2.3.4:0", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("1.2.3.4:022", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("1.2.3.4:65536", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("999.1.2.3", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("[fe80::1%eth0]:20022", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("user@host:20022", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("host/path", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint(".example.com", 20022, true, ep)));
    REQUIRE((!molessh::ParseDirectEndpoint("example..com", 20022, true, ep)));

    REQUIRE((molessh::FormatDirectEndpoint("1.2.3.4", 20022) == "1.2.3.4:20022"));
    REQUIRE((molessh::FormatDirectEndpoint("2001:db8::1", 20022) == "[2001:db8::1]:20022"));
    REQUIRE((molessh::FormatDirectEndpoint("host.example.com", 20022) == "host.example.com:20022"));
    std::cout << "[direct_connect_test] Endpoint parsing & formatting tests passed.\n";
}

void TestConfigDefaultsAndHostsYaml() {
    namespace fs = std::filesystem;
    const fs::path tmpDir = fs::temp_directory_path() / "molessh_direct_cfg_test";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir, ec);

    // 1. Daemon defaults & hiding built-in NTRS/NAT defaults
    molessh::DaemonConfig defDmn;
    REQUIRE(defDmn.trackerUrl.empty());
    REQUIRE(molessh::ClientConfig{}.trackerUrl == defDmn.trackerUrl);
    REQUIRE(defDmn.ntrsHost.empty());
    REQUIRE(defDmn.natHost.empty());
    REQUIRE((defDmn.listenPort == molessh::kDefaultDirectPort));
    REQUIRE((defDmn.listenPort == 20022));
    REQUIRE((defDmn.bindPort == 0));
    REQUIRE((defDmn.p2pEnabled == true));
    defDmn.nodeId = "prod-web";
    defDmn.bindHost = "127.0.0.1";
    defDmn.p2pEnabled = false;

    const std::string defDmnYaml = (tmpDir / "daemon_default.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveDaemonConfig(defDmnYaml, defDmn)));
    const std::string dumped = ReadWholeFile(defDmnYaml);
    REQUIRE(dumped.find("ntrs_host:") == std::string::npos);
    REQUIRE(dumped.find("nat_host:") == std::string::npos);
    REQUIRE(dumped.find("tracker_url:") == std::string::npos);
    REQUIRE((dumped.find("direct_enabled") == std::string::npos));
    REQUIRE((dumped.find("listen_host: \"127.0.0.1\"") != std::string::npos));
    REQUIRE((dumped.find("listen_port: 20022") != std::string::npos));
    REQUIRE((dumped.find("bind_port:") == std::string::npos));
    REQUIRE((dumped.find("p2p_enabled: false") != std::string::npos));

    molessh::DaemonConfig loadedDmn;
    REQUIRE((molessh::ConfigManager::LoadDaemonConfig(defDmnYaml, loadedDmn)));
    REQUIRE((loadedDmn.listenPort == 20022));
    REQUIRE((loadedDmn.bindPort == 0));
    REQUIRE((loadedDmn.bindHost == "127.0.0.1"));
    REQUIRE((loadedDmn.p2pEnabled == false));
    REQUIRE((loadedDmn.ntrsHost == molessh::DefaultNtrsHost()));
    REQUIRE((loadedDmn.ntrsPort == molessh::kDefaultNtrsPort));
    REQUIRE((loadedDmn.natHost == molessh::DefaultNatHost()));
    REQUIRE((loadedDmn.natPort == molessh::kDefaultNatPort));
    REQUIRE(loadedDmn.trackerUrl == defDmn.trackerUrl);

    defDmn.trackerUrl.clear();
    REQUIRE(molessh::ConfigManager::SaveDaemonConfig(defDmnYaml, defDmn));
    REQUIRE(ReadWholeFile(defDmnYaml).find("tracker_url:") == std::string::npos);
    molessh::DaemonConfig noTracker;
    REQUIRE(molessh::ConfigManager::LoadDaemonConfig(defDmnYaml, noTracker));
    REQUIRE(noTracker.trackerUrl.empty());
    molessh::ClientConfig noTrackerClient;
    noTrackerClient.trackerUrl.clear();
    const std::string noTrackerClientYaml = (tmpDir / "client_no_tracker.yaml").string();
    REQUIRE(molessh::ConfigManager::SaveClientConfig(noTrackerClientYaml, noTrackerClient));
    molessh::ClientConfig reloadedClient;
    REQUIRE(molessh::ConfigManager::LoadClientConfig(noTrackerClientYaml, reloadedClient));
    REQUIRE(reloadedClient.trackerUrl.empty());

    // 2. Custom NTRS/NAT and independent listen_port / bind_port overrides are persisted when non-default
    molessh::DaemonConfig customDmn;
    customDmn.nodeId = "custom-node";
    customDmn.listenPort = 22022;
    customDmn.bindPort = 34567;
    customDmn.ntrsHost = "custom-ntrs.internal";
    customDmn.ntrsPort = 16600;
    customDmn.natHost = "custom-nat.internal";
    customDmn.natPort = 17800;
    customDmn.forwardAllowNetworks = {"127.0.0.1", "192.168.3.0/24", "::1/128"};
    customDmn.forwardAllowPorts = {"22", "8000-9000"};
    const std::string customDmnYaml = (tmpDir / "daemon_custom.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveDaemonConfig(customDmnYaml, customDmn)));
    const std::string customDumped = ReadWholeFile(customDmnYaml);
    REQUIRE((customDumped.find("listen_port: 22022") != std::string::npos));
    REQUIRE((customDumped.find("bind_port: 34567") != std::string::npos));
    molessh::DaemonConfig loadedCustomDmn;
    REQUIRE((molessh::ConfigManager::LoadDaemonConfig(customDmnYaml, loadedCustomDmn)));
    REQUIRE((loadedCustomDmn.listenPort == 22022));
    REQUIRE((loadedCustomDmn.bindPort == 34567));
    REQUIRE((loadedCustomDmn.ntrsHost == "custom-ntrs.internal"));
    REQUIRE((loadedCustomDmn.ntrsPort == 16600));
    REQUIRE((loadedCustomDmn.natHost == "custom-nat.internal"));
    REQUIRE((loadedCustomDmn.natPort == 17800));
    REQUIRE(loadedCustomDmn.forwardAllowNetworks == customDmn.forwardAllowNetworks);
    REQUIRE(loadedCustomDmn.forwardAllowPorts == customDmn.forwardAllowPorts);
    {
        const std::string invalidYaml = (tmpDir / "invalid_forward.yaml").string();
        std::ofstream out(invalidYaml);
        out << "daemon:\n  forward_allow_networks: [\"192.168.3.0/33\"]\n  forward_allow_ports: [\"22\"]\n";
        out.close();
        molessh::DaemonConfig invalid;
        REQUIRE_FALSE(molessh::ConfigManager::LoadDaemonConfig(invalidYaml, invalid));
    }

    // 2b. Legacy config with bind_port: 0 keeps ephemeral UDP bindPort=0 while defaulting direct TCP listenPort=20022
    {
        const std::string legacyYaml = (tmpDir / "legacy_daemon.yaml").string();
        std::ofstream out(legacyYaml);
        out << "daemon:\n  node_id: \"legacy-node\"\nnetwork:\n  bind_port: 0\n";
        out.close();
        molessh::DaemonConfig legacyLoaded;
        REQUIRE((molessh::ConfigManager::LoadDaemonConfig(legacyYaml, legacyLoaded)));
        REQUIRE((legacyLoaded.nodeId == "legacy-node"));
        REQUIRE((legacyLoaded.bindPort == 0));
        REQUIRE((legacyLoaded.listenPort == molessh::kDefaultDirectPort));
    }

    // 3. Client hosts config (shorthand + full block) & token resolution
    molessh::ClientConfig cli;
    REQUIRE((cli.bindPort == 0));
    cli.authToken = "global-tok";

    molessh::HostConfig hShort{};
    hShort.address = "db.example.com";
    cli.hosts["db-server"] = hShort;

    molessh::HostConfig hFull{};
    hFull.address = "203.0.113.5:20022";
    hFull.user = "alice";
    hFull.sshKeyPath = "~/.ssh/id_rsa";
    hFull.authToken = "prod-tok";
    hFull.mode = "ssh";
    cli.hosts["prod-web"] = hFull;

    molessh::HostConfig hP2p{};
    hP2p.nodeId = "my-mac";
    hP2p.authToken = "mac-tok";
    cli.hosts["office-mac"] = hP2p;

    const std::string cliYaml = (tmpDir / "client.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveClientConfig(cliYaml, cli)));
    const std::string cliDumped = ReadWholeFile(cliYaml);
    REQUIRE(cliDumped.find("ntrs_host:") == std::string::npos);

    molessh::ClientConfig loadedCli;
    REQUIRE((molessh::ConfigManager::LoadClientConfig(cliYaml, loadedCli)));
    const auto* dbs = loadedCli.findHost("db-server");
    REQUIRE((dbs != nullptr && dbs->address == "db.example.com"));
    const auto* prod = loadedCli.findHost("prod-web");
    REQUIRE((prod != nullptr && prod->address == "203.0.113.5:20022" && prod->user == "alice" &&
           prod->sshKeyPath == "~/.ssh/id_rsa" && prod->authToken == "prod-tok" &&
           prod->mode == "ssh"));
    REQUIRE((loadedCli.resolvePeer("office-mac") == "my-mac"));
    REQUIRE((loadedCli.resolveToken("prod-web", "prod-web") == "prod-tok"));
    REQUIRE((loadedCli.resolveToken("db-server", "db-server") == "global-tok"));

    fs::remove_all(tmpDir, ec);
    std::cout << "[direct_connect_test] Config defaults & hosts YAML tests passed.\n";
}

void TestPeerHostKeyVerifierTofu() {
    namespace fs = std::filesystem;
    const fs::path tmpDir = fs::temp_directory_path() / "molessh_known_peers_test";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir, ec);
    const std::string knownPeers = (tmpDir / "known_peers").string();

    molessh::Ed25519KeyPair kpA{};
    molessh::Ed25519KeyPair kpB{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kpA)));
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kpB)));

    int promptCount = 0;
    std::string err;

    // 1. Unknown -> prompt rejected leaves file clean
    auto st = molessh::PeerHostKeyVerifier::VerifyOrTrust(
        knownPeers, "Example.COM", 20022, kpA.publicKey,
        [&](const molessh::PeerHostKeyPromptInfo& info) {
            ++promptCount;
            REQUIRE((info.endpointKey == "[example.com]:20022"));
            REQUIRE((info.sha256Fingerprint.rfind("SHA256:", 0) == 0));
            return false;
        },
        &err);
    REQUIRE((st == molessh::PeerHostKeyStatus::kRejected && promptCount == 1));
    REQUIRE((!fs::exists(knownPeers, ec)));

    // 2. First trust -> kAddedAndTrusted
    st = molessh::PeerHostKeyVerifier::VerifyOrTrust(
        knownPeers, "Example.COM", 20022, kpA.publicKey,
        [&](const molessh::PeerHostKeyPromptInfo&) {
            ++promptCount;
            return true;
        },
        &err);
    REQUIRE((st == molessh::PeerHostKeyStatus::kAddedAndTrusted && promptCount == 2));
    REQUIRE((fs::exists(knownPeers, ec)));

#if !defined(MOLESSH_OS_WINDOWS)
    struct stat stBuf {};
    REQUIRE((stat(knownPeers.c_str(), &stBuf) == 0));
    REQUIRE(((stBuf.st_mode & 0777) == 0600));
#endif

    // 3. Second check with lowercase host -> kMatch, prompt NOT invoked
    st = molessh::PeerHostKeyVerifier::VerifyOrTrust(
        knownPeers, "example.com", 20022, kpA.publicKey,
        [&](const molessh::PeerHostKeyPromptInfo&) {
            ++promptCount;
            return true;
        },
        &err);
    REQUIRE((st == molessh::PeerHostKeyStatus::kMatch && promptCount == 2));

    // 4. Changed key -> kMismatch, prompt MUST NOT be invoked
    st = molessh::PeerHostKeyVerifier::VerifyOrTrust(
        knownPeers, "example.com", 20022, kpB.publicKey,
        [&](const molessh::PeerHostKeyPromptInfo&) {
            ++promptCount;
            return true;
        },
        &err);
    REQUIRE((st == molessh::PeerHostKeyStatus::kMismatch && promptCount == 2));

    // 5. IPv6 canonicalization (0:0:0:0:0:0:0:1 == [::1])
    st = molessh::PeerHostKeyVerifier::VerifyOrTrust(
        knownPeers, "[0:0:0:0:0:0:0:1]", 20022, kpB.publicKey,
        [&](const molessh::PeerHostKeyPromptInfo& info) {
            REQUIRE((info.endpointKey == "[::1]:20022"));
            return true;
        },
        &err);
    REQUIRE((st == molessh::PeerHostKeyStatus::kAddedAndTrusted));
    st = molessh::PeerHostKeyVerifier::VerifyOrTrust(
        knownPeers, "::1", 20022, kpB.publicKey,
        [&](const molessh::PeerHostKeyPromptInfo&) {
            REQUIRE((false && "Should match canonicalized IPv6"));
            return false;
        },
        &err);
    REQUIRE((st == molessh::PeerHostKeyStatus::kMatch));

    fs::remove_all(tmpDir, ec);
    std::cout << "[direct_connect_test] PeerHostKeyVerifier TOFU tests passed.\n";
}

void TestSecureHandshakeTofuPoisoningDefense() {
    molessh::Ed25519KeyPair serverKp{};
    molessh::Ed25519KeyPair clientKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(serverKp)));
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(clientKp)));

    int peerVerifierCalls = 0;
    molessh::SecureClientHandshake clientKex(
        clientKp, [&](const std::array<uint8_t, 32>&) {
            ++peerVerifierCalls;
            return true;
        });
    molessh::SecureServerHandshake serverKex(
        serverKp, [&](const std::array<uint8_t, 32>&) { return true; });

    std::vector<uint8_t> clientHello;
    REQUIRE((clientKex.buildClientHello(clientHello)));

    size_t consumed = 0;
    std::vector<uint8_t> serverHello;
    REQUIRE((serverKex.processClientHello(clientHello.data(), clientHello.size(), consumed, serverHello) ==
           molessh::HandshakeStepResult::kComplete));

    // Tamper 1 bit of the server signature (last 64 bytes of ServerHello)
    serverHello.back() ^= 0x01;

    std::vector<uint8_t> clientAuth;
    molessh::SecureSessionKeys keys{};
    std::string err;
    const auto res = clientKex.processServerHello(serverHello.data(), serverHello.size(), consumed, clientAuth, keys,
                                                  &err);
    REQUIRE((res == molessh::HandshakeStepResult::kFailed));
    REQUIRE((peerVerifierCalls == 0));
    std::cout << "[direct_connect_test] MENC TOFU-poisoning defense test passed.\n";
}

// Local mock SSH echo server for end-to-end TCP bridge verification
struct EchoServer {
    std::unique_ptr<ev::EventLoop> loop;
    std::unique_ptr<ev::SingleAsync> stopSignal;
    struct evconnlistener* listener{nullptr};
    std::vector<struct bufferevent*> clients;
    uint16_t port{0};
    std::thread thread;

    static void OnRead(struct bufferevent* bev, void*) {
        struct evbuffer* in = bufferevent_get_input(bev);
        struct evbuffer* out = bufferevent_get_output(bev);
        evbuffer_add_buffer(out, in);
    }

    static void OnEvent(struct bufferevent* bev, short events, void* ctx) {
        auto* self = static_cast<EchoServer*>(ctx);
        if (events & (BEV_EVENT_EOF | BEV_EVENT_ERROR)) {
            if (self != nullptr) {
                auto it = std::find(self->clients.begin(), self->clients.end(), bev);
                if (it != self->clients.end()) self->clients.erase(it);
            }
            bufferevent_free(bev);
        }
    }

    static void OnAccept(struct evconnlistener*, evutil_socket_t fd, struct sockaddr*, int, void* ctx) {
        auto* self = static_cast<EchoServer*>(ctx);
        auto* bev = bufferevent_socket_new(self->loop->loop(), fd, BEV_OPT_CLOSE_ON_FREE);
        if (bev != nullptr) {
            self->clients.push_back(bev);
            bufferevent_setcb(bev, OnRead, nullptr, OnEvent, self);
            bufferevent_enable(bev, EV_READ | EV_WRITE);
        } else {
            evutil_closesocket(fd);
        }
    }

    bool start() {
        loop = std::make_unique<ev::EventLoop>();
        stopSignal = std::make_unique<ev::SingleAsync>(loop->loop(), [this]() {
            for (auto* bev : clients) {
                bufferevent_free(bev);
            }
            clients.clear();
            if (listener) {
                evconnlistener_free(listener);
                listener = nullptr;
            }
            loop->breakLoop();
        });
        if (!stopSignal->start()) return false;

        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        sin.sin_port = 0;
        listener = evconnlistener_new_bind(loop->loop(), OnAccept, this, LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE, 32,
                                           reinterpret_cast<const struct sockaddr*>(&sin), sizeof(sin));
        if (!listener) return false;
        sockaddr_in actual{};
        socklen_t len = sizeof(actual);
        if (getsockname(evconnlistener_get_fd(listener), reinterpret_cast<struct sockaddr*>(&actual), &len) != 0) {
            return false;
        }
        port = ntohs(actual.sin_port);
        thread = std::thread([this]() { loop->dispatch(); });
        return true;
    }

    void stop() {
        if (stopSignal) {
            stopSignal->notify();
        }
        if (thread.joinable()) {
            thread.join();
        }
        stopSignal.reset();
        loop.reset();
    }
};

// Runs a client direct TCP session over TransportManager(enableP2p=false)
struct DirectClientSessionResult {
    bool connected{false};
    bool handshakeCompleted{false};
    bool closedUnexpectedly{false};
    molessh::HandshakeResponse resp{};
    std::string echoed;
    std::array<uint8_t, 32> serverPubKey{};
};

std::shared_ptr<molessh::IMoleStream> OpenDirectMencClient(molessh::TransportManager& clientMgr,
                                                           std::thread& clientLoopThread, uint16_t port,
                                                           const molessh::Ed25519KeyPair& clientKp,
                                                           molessh::ActivitySignal& activity,
                                                           std::atomic<bool>& streamClosed,
                                                           std::array<uint8_t, 32>& outServerPub) {
    std::atomic<bool> connected{false};
    std::atomic<bool> failed{false};
    std::shared_ptr<molessh::IMoleStream> stream;

    clientMgr.setOnConnected([&](std::shared_ptr<molessh::IMoleStream> s) {
        stream = std::move(s);
        connected = true;
        activity.notify();
    });
    clientMgr.setOnConnectError([&](utp_status_t, const std::string&) {
        failed = true;
        activity.notify();
    });

    REQUIRE((clientMgr.init(false)));
    REQUIRE((!clientMgr.isNtrsRegistered()));
    clientLoopThread = std::thread([&]() { clientMgr.run(); });

    REQUIRE((clientMgr.invoke([&]() { return clientMgr.connectDirect("127.0.0.1", port, 3000); })));

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!connected && !failed && std::chrono::steady_clock::now() < deadline) {
        const auto gen = activity.generation();
        if (!connected && !failed) activity.wait(gen);
    }
    REQUIRE((connected && stream != nullptr));

    clientMgr.invoke([&]() {
        stream->setOnReadable([&]() { activity.notify(); });
        stream->setOnWritable([&]() { activity.notify(); });
        stream->setOnClosed([&]() {
            streamClosed = true;
            activity.notify();
        });
    });

    molessh::SecureClientHandshake kex(clientKp, [&](const std::array<uint8_t, 32>& pub) {
        outServerPub = pub;
        return true;
    });
    std::vector<uint8_t> ch;
    REQUIRE((kex.buildClientHello(ch)));
    REQUIRE((clientMgr.invoke([&]() { return stream->write(ch.data(), ch.size()); }) == UTP_STATUS_OK));

    std::vector<uint8_t> shBuf;
    std::vector<uint8_t> ca;
    molessh::SecureSessionKeys keys{};
    molessh::HandshakeStepResult res = molessh::HandshakeStepResult::kNeedMoreData;
    size_t consumed = 0;

    while (std::chrono::steady_clock::now() < deadline) {
        const auto gen = activity.generation();
        uint8_t buf[1024];
        size_t n = 0;
        const utp_status_t st = clientMgr.invoke([&]() { return stream->read(buf, sizeof(buf), &n); });
        if (st == UTP_STATUS_OK && n > 0) {
            shBuf.insert(shBuf.end(), buf, buf + n);
            res = kex.processServerHello(shBuf.data(), shBuf.size(), consumed, ca, keys);
            if (res != molessh::HandshakeStepResult::kNeedMoreData) break;
        } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
            break;
        } else {
            activity.wait(gen);
        }
    }
    REQUIRE((res == molessh::HandshakeStepResult::kComplete));
    REQUIRE((clientMgr.invoke([&]() { return stream->write(ca.data(), ca.size()); }) == UTP_STATUS_OK));

    std::vector<uint8_t> trailing(shBuf.begin() + consumed, shBuf.end());
    const bool wrapped = clientMgr.invoke([&]() {
        auto enc = molessh::EncryptedStreamWrapper::Create(stream, keys, trailing);
        if (!enc) return false;
        enc->setOnReadable([&]() { activity.notify(); });
        enc->setOnWritable([&]() { activity.notify(); });
        enc->setOnClosed([&]() {
            streamClosed = true;
            activity.notify();
        });
        stream = std::move(enc);
        return true;
    });
    REQUIRE(wrapped);
    keys.wipe();
    return stream;
}

molessh::HandshakeResponse SendHandshakeAndReadResponse(molessh::TransportManager& mgr,
                                                        const std::shared_ptr<molessh::IMoleStream>& stream,
                                                        const molessh::HandshakeRequest& req,
                                                        molessh::ActivitySignal& activity,
                                                        std::vector<uint8_t>& outTrailing) {
    outTrailing.clear();
    auto frame = req.serialize();
    REQUIRE((!frame.empty()));
    REQUIRE((mgr.invoke([&]() { return stream->write(frame.data(), frame.size()); }) == UTP_STATUS_OK));

    std::vector<uint8_t> respBuf;
    molessh::HandshakeResponse resp{};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
        const auto gen = activity.generation();
        uint8_t buf[1024];
        size_t n = 0;
        const utp_status_t st = mgr.invoke([&]() { return stream->read(buf, sizeof(buf), &n); });
        if (st == UTP_STATUS_OK && n > 0) {
            respBuf.insert(respBuf.end(), buf, buf + n);
            if (molessh::HandshakeResponse::DeserializeWithTrailing(respBuf, resp, outTrailing)) {
                return resp;
            }
        } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
            REQUIRE((false && "Stream closed waiting for HandshakeResponse"));
        } else {
            activity.wait(gen);
        }
    }
    REQUIRE((false && "Timed out waiting for HandshakeResponse"));
    return resp;
}

void TestDirectLoopbackEndToEndAndSecurity() {
    EchoServer echo;
    REQUIRE((echo.start()));

    molessh::Ed25519KeyPair daemonKp{};
    molessh::Ed25519KeyPair clientKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(daemonKp)));
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(clientKp)));
    REQUIRE((daemonKp.publicKey != clientKp.publicKey));

    molessh::DaemonConfig dCfg;
    dCfg.bindHost = "127.0.0.1";
    dCfg.bindPort = 0;
    dCfg.enableIpv6 = false;
    dCfg.p2pEnabled = false;
    dCfg.localSshPort = echo.port;
    dCfg.authToken = "secret-token-xyz";
    dCfg.allowJumpHost = false;

    molessh::TransportManager daemonMgr(dCfg, "direct-daemon");
    REQUIRE((daemonMgr.init(false)));
    REQUIRE((!daemonMgr.isNtrsRegistered()));

    molessh::SessionManager sessMgr(daemonMgr.eventLoop()->loop(), dCfg, daemonKp);
    std::atomic<size_t> acceptedCount{0};
    std::atomic<bool> allAcceptedDirect{true};
    std::atomic<bool> allAcceptedLoopback{true};
    daemonMgr.setOnIncomingStream([&](std::shared_ptr<molessh::IMoleStream> s) {
        ++acceptedCount;
        if (!s->isDirect()) {
            allAcceptedDirect.store(false);
        }
        if (s->remoteAddress() != "127.0.0.1") {
            allAcceptedLoopback.store(false);
        }
        sessMgr.handleIncomingStream(std::move(s));
    });
    std::string listenErr;
    REQUIRE((daemonMgr.startDirectListener("127.0.0.1", 0, false, &listenErr)));
    const uint16_t directPort = daemonMgr.directBoundPort();
    REQUIRE((directPort != 0));

    std::thread daemonThread([&]() { daemonMgr.run(); });

    // Forwarding must remain disabled when allow_jump_host is false.
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "forward-denied");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        std::array<uint8_t, 32> seenPub{};
        auto stream = OpenDirectMencClient(cMgr, cLoop, directPort, clientKp, sig, closed, seenPub);
        molessh::HandshakeRequest req{};
        req.mode = molessh::ChannelMode::kMux;
        req.authToken = dCfg.authToken;
        std::vector<uint8_t> trailing;
        const auto response = SendHandshakeAndReadResponse(cMgr, stream, req, sig, trailing);
        REQUIRE(response.status == molessh::HandshakeStatus::kModeNotSupported);
        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    // 1. Plaintext 0x4D53 request on direct port MUST be rejected immediately
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "plain-client");
        REQUIRE((cMgr.init(false)));
        molessh::ActivitySignal sig;
        std::atomic<bool> connDone{false};
        std::shared_ptr<molessh::IMoleStream> raw;
        cMgr.setOnConnected([&](std::shared_ptr<molessh::IMoleStream> s) {
            raw = std::move(s);
            connDone = true;
            sig.notify();
        });
        std::thread cLoop([&]() { cMgr.run(); });
        REQUIRE((cMgr.invoke([&]() { return cMgr.connectDirect("127.0.0.1", directPort, 2000); })));
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!connDone && std::chrono::steady_clock::now() < dl) sig.wait(sig.generation());
        REQUIRE((connDone && raw != nullptr));

        std::atomic<bool> closed{false};
        cMgr.invoke([&]() {
            raw->setOnClosed([&]() {
                closed = true;
                sig.notify();
            });
        });
        molessh::HandshakeRequest plainReq{};
        plainReq.mode = molessh::ChannelMode::kSsh;
        auto plainBytes = plainReq.serialize();
        REQUIRE((cMgr.invoke([&]() { return raw->write(plainBytes.data(), plainBytes.size()); }) == UTP_STATUS_OK));
        while (!closed && std::chrono::steady_clock::now() < dl) sig.wait(sig.generation());
        REQUIRE((closed));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    // 2. A configured token is mandatory for SSH; a correct retry succeeds and echoes data
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "ssh-empty-tok");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        std::array<uint8_t, 32> seenPub{};
        auto stream = OpenDirectMencClient(cMgr, cLoop, directPort, clientKp, sig, closed, seenPub);
        REQUIRE((seenPub == daemonKp.publicKey));
        REQUIRE((stream->isDirect()));

        molessh::HandshakeRequest req{};
        req.mode = molessh::ChannelMode::kSsh;
        req.targetHost = "127.0.0.1";
        req.targetPort = 0;
        req.authToken = "";
        std::vector<uint8_t> trailing;
        const auto missingResp = SendHandshakeAndReadResponse(cMgr, stream, req, sig, trailing);
        REQUIRE((missingResp.status == molessh::HandshakeStatus::kAuthFailed));
        req.authToken = dCfg.authToken;
        const auto resp = SendHandshakeAndReadResponse(cMgr, stream, req, sig, trailing);
        REQUIRE((resp.status == molessh::HandshakeStatus::kSuccess));
        REQUIRE((resp.message == "Connected to SSH target; port=" + std::to_string(echo.port)));

        const std::string ping = "SSH-2.0-MoleDirectTest\r\n";
        REQUIRE((cMgr.invoke([&]() { return stream->write(ping.data(), ping.size()); }) == UTP_STATUS_OK));
        std::string echoed(trailing.begin(), trailing.end());
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (echoed.size() < ping.size() && std::chrono::steady_clock::now() < dl) {
            const auto gen = sig.generation();
            char buf[256];
            size_t n = 0;
            if (cMgr.invoke([&]() { return stream->read(buf, sizeof(buf), &n); }) == UTP_STATUS_OK && n > 0) {
                echoed.append(buf, n);
            } else {
                sig.wait(gen);
            }
        }
        REQUIRE((echoed == ping));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    // 3. MENC + kSsh with WRONG non-empty token -> rejected with kAuthFailed, retry with correct token succeeds
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "ssh-tok-mismatch");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        std::array<uint8_t, 32> seenPub{};
        auto stream = OpenDirectMencClient(cMgr, cLoop, directPort, clientKp, sig, closed, seenPub);

        molessh::HandshakeRequest badReq{};
        badReq.mode = molessh::ChannelMode::kSsh;
        badReq.targetPort = 0;
        badReq.authToken = "wrong-token";
        std::vector<uint8_t> trailing;
        const auto r1 = SendHandshakeAndReadResponse(cMgr, stream, badReq, sig, trailing);
        REQUIRE((r1.status == molessh::HandshakeStatus::kAuthFailed));

        molessh::HandshakeRequest goodReq{};
        goodReq.mode = molessh::ChannelMode::kSsh;
        goodReq.targetPort = 0;
        goodReq.authToken = dCfg.authToken;
        const auto r2 = SendHandshakeAndReadResponse(cMgr, stream, goodReq, sig, trailing);
        REQUIRE((r2.status == molessh::HandshakeStatus::kSuccess));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    // 4. MENC + kPty requires matching token (empty & wrong rejected, matching succeeds)
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "pty-tok-test");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        std::array<uint8_t, 32> seenPub{};
        auto stream = OpenDirectMencClient(cMgr, cLoop, directPort, clientKp, sig, closed, seenPub);

        molessh::HandshakeRequest emptyPty{};
        emptyPty.mode = molessh::ChannelMode::kPty;
        emptyPty.rows = 24;
        emptyPty.cols = 80;
        emptyPty.authToken = "";
        std::vector<uint8_t> trailing;
        const auto r1 = SendHandshakeAndReadResponse(cMgr, stream, emptyPty, sig, trailing);
        REQUIRE((r1.status == molessh::HandshakeStatus::kAuthFailed));

        molessh::HandshakeRequest wrongPty = emptyPty;
        wrongPty.authToken = "bad-pty-token";
        const auto r2 = SendHandshakeAndReadResponse(cMgr, stream, wrongPty, sig, trailing);
        REQUIRE((r2.status == molessh::HandshakeStatus::kAuthFailed));

        molessh::HandshakeRequest goodPty = emptyPty;
        goodPty.authToken = dCfg.authToken;
        const auto r3 = SendHandshakeAndReadResponse(cMgr, stream, goodPty, sig, trailing);
        REQUIRE((r3.status == molessh::HandshakeStatus::kSuccess));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    daemonMgr.invoke([&]() { daemonMgr.breakLoop(); });
    daemonThread.join();
    daemonMgr.stop();
    echo.stop();
    REQUIRE(acceptedCount.load() >= 4);
    REQUIRE(allAcceptedDirect.load());
    REQUIRE(allAcceptedLoopback.load());
    std::cout << "[direct_connect_test] Direct loopback MENC/SSH/PTY/token tests passed." << std::endl;
}

void TestDirectRateLimiting() {
    molessh::Ed25519KeyPair daemonKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(daemonKp)));

    molessh::DaemonConfig dCfg;
    dCfg.bindHost = "127.0.0.1";
    dCfg.bindPort = 0;
    dCfg.enableIpv6 = false;
    dCfg.p2pEnabled = false;
    dCfg.authToken = "rate-limit-tok";

    molessh::TransportManager daemonMgr(dCfg, "rate-limit-daemon");
    REQUIRE((daemonMgr.init(false)));

    molessh::SessionManager sessMgr(daemonMgr.eventLoop()->loop(), dCfg, daemonKp);
    sessMgr.setDirectSecurityLimits(/*maxPending=*/4, /*maxFailuresPerIp=*/3);
    daemonMgr.setOnIncomingStream([&](std::shared_ptr<molessh::IMoleStream> s) {
        sessMgr.handleIncomingStream(std::move(s));
    });
    REQUIRE((daemonMgr.startDirectListener("127.0.0.1", 0, false)));
    const uint16_t port = daemonMgr.directBoundPort();
    std::thread daemonThread([&]() { daemonMgr.run(); });

    // Cause 3 invalid preamble failures from 127.0.0.1
    for (int i = 0; i < 3; ++i) {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "bad-client");
        REQUIRE((cMgr.init(false)));
        molessh::ActivitySignal sig;
        std::atomic<bool> connDone{false};
        std::atomic<bool> closed{false};
        std::shared_ptr<molessh::IMoleStream> s;
        cMgr.setOnConnected([&](std::shared_ptr<molessh::IMoleStream> st) {
            s = std::move(st);
            connDone = true;
            sig.notify();
        });
        std::thread cLoop([&]() { cMgr.run(); });
        REQUIRE((cMgr.invoke([&]() { return cMgr.connectDirect("127.0.0.1", port, 2000); })));
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!connDone && std::chrono::steady_clock::now() < dl) sig.wait(sig.generation());
        REQUIRE((connDone && s != nullptr));
        cMgr.invoke([&]() {
            s->setOnClosed([&]() {
                closed = true;
                sig.notify();
            });
            s->write("XX", 2);
        });
        while (!closed && std::chrono::steady_clock::now() < dl) sig.wait(sig.generation());
        REQUIRE((closed));
        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    // 4th connection MUST be immediately closed by SessionManager without sending any bytes
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "blocked-client");
        REQUIRE((cMgr.init(false)));
        molessh::ActivitySignal sig;
        std::atomic<bool> connDone{false};
        std::atomic<bool> closed{false};
        std::shared_ptr<molessh::IMoleStream> s;
        cMgr.setOnConnected([&](std::shared_ptr<molessh::IMoleStream> st) {
            s = std::move(st);
            connDone = true;
            sig.notify();
        });
        std::thread cLoop([&]() { cMgr.run(); });
        REQUIRE((cMgr.invoke([&]() { return cMgr.connectDirect("127.0.0.1", port, 2000); })));
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!connDone && std::chrono::steady_clock::now() < dl) sig.wait(sig.generation());
        if (connDone && s != nullptr) {
            cMgr.invoke([&]() {
                s->setOnClosed([&]() {
                    closed = true;
                    sig.notify();
                });
                if (s->isClosed()) {
                    closed = true;
                    sig.notify();
                }
            });
            while (!closed && std::chrono::steady_clock::now() < dl) sig.wait(sig.generation());
            REQUIRE((closed));
        }
        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    daemonMgr.invoke([&]() { daemonMgr.breakLoop(); });
    daemonThread.join();
    daemonMgr.stop();
    std::cout << "[direct_connect_test] Direct per-IP rate limiting test passed." << std::endl;
}

void TestDirectJumpHostAndEmptyTokenPolicy() {
    EchoServer localEcho;
    EchoServer jumpEcho;
    REQUIRE((localEcho.start()));
    REQUIRE((jumpEcho.start()));

    molessh::Ed25519KeyPair daemonKp{};
    molessh::Ed25519KeyPair clientKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(daemonKp)));
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(clientKp)));

    // Part A: remote targets remain rejected even with allowJumpHost and a valid token.
    {
        molessh::DaemonConfig dCfg;
        dCfg.bindHost = "127.0.0.1";
        dCfg.bindPort = 0;
        dCfg.enableIpv6 = false;
        dCfg.p2pEnabled = false;
        dCfg.localSshPort = localEcho.port;
        dCfg.allowJumpHost = true;
        dCfg.authToken = "jump-secret";

        molessh::TransportManager daemonMgr(dCfg, "jump-auth-daemon");
        REQUIRE((daemonMgr.init(false)));
        molessh::SessionManager sessMgr(daemonMgr.eventLoop()->loop(), dCfg, daemonKp);
        daemonMgr.setOnIncomingStream([&](std::shared_ptr<molessh::IMoleStream> s) {
            sessMgr.handleIncomingStream(std::move(s));
        });
        REQUIRE((daemonMgr.startDirectListener("127.0.0.1", 0, false)));
        const uint16_t directPort = daemonMgr.directBoundPort();
        std::thread daemonThread([&]() { daemonMgr.run(); });

        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "jump-client");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        std::array<uint8_t, 32> seenPub{};
        auto stream = OpenDirectMencClient(cMgr, cLoop, directPort, clientKp, sig, closed, seenPub);

        molessh::HandshakeRequest jumpNoTok{};
        jumpNoTok.mode = molessh::ChannelMode::kSsh;
        jumpNoTok.targetHost = "0.0.0.0";
        jumpNoTok.targetPort = jumpEcho.port;
        jumpNoTok.authToken = "";
        std::vector<uint8_t> trailing;
        const auto r1 = SendHandshakeAndReadResponse(cMgr, stream, jumpNoTok, sig, trailing);
        REQUIRE((r1.status == molessh::HandshakeStatus::kAuthFailed));

        molessh::HandshakeRequest jumpOk = jumpNoTok;
        jumpOk.authToken = dCfg.authToken;
        const auto r2 = SendHandshakeAndReadResponse(cMgr, stream, jumpOk, sig, trailing);
        REQUIRE((r2.status == molessh::HandshakeStatus::kModeNotSupported));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
        daemonMgr.invoke([&]() { daemonMgr.breakLoop(); });
        daemonThread.join();
        daemonMgr.stop();
    }

    // Part B: daemon with empty authToken rejects all direct modes.
    {
        molessh::DaemonConfig dCfg;
        dCfg.bindHost = "127.0.0.1";
        dCfg.bindPort = 0;
        dCfg.enableIpv6 = false;
        dCfg.p2pEnabled = false;
        dCfg.localSshPort = localEcho.port;
        dCfg.allowJumpHost = true;
        dCfg.authToken = "";

        molessh::TransportManager daemonMgr(dCfg, "empty-tok-daemon");
        REQUIRE((daemonMgr.init(false)));
        molessh::SessionManager sessMgr(daemonMgr.eventLoop()->loop(), dCfg, daemonKp);
        sessMgr.setDirectSecurityLimits(64, 10, 16);
        daemonMgr.setOnIncomingStream([&](std::shared_ptr<molessh::IMoleStream> s) {
            sessMgr.handleIncomingStream(std::move(s));
        });
        REQUIRE((daemonMgr.startDirectListener("127.0.0.1", 0, false)));
        const uint16_t directPort = daemonMgr.directBoundPort();
        std::thread daemonThread([&]() { daemonMgr.run(); });

        auto checkSingleRequest = [&](const molessh::HandshakeRequest& req, molessh::HandshakeStatus expectedStatus) {
            molessh::ClientConfig cCfg;
            cCfg.enableIpv6 = false;
            molessh::TransportManager cMgr(cCfg, "empty-tok-cli");
            molessh::ActivitySignal sig;
            std::atomic<bool> closed{false};
            std::thread cLoop;
            std::array<uint8_t, 32> seenPub{};
            auto stream = OpenDirectMencClient(cMgr, cLoop, directPort, clientKp, sig, closed, seenPub);
            std::vector<uint8_t> trailing;
            const auto resp = SendHandshakeAndReadResponse(cMgr, stream, req, sig, trailing);
            REQUIRE((resp.status == expectedStatus));
            cMgr.invoke([&]() { cMgr.breakLoop(); });
            cLoop.join();
            cMgr.stop();
        };

        molessh::HandshakeRequest ptyReq{};
        ptyReq.mode = molessh::ChannelMode::kPty;
        ptyReq.authToken = "";
        checkSingleRequest(ptyReq, molessh::HandshakeStatus::kModeNotSupported);

        molessh::HandshakeRequest jumpReq{};
        jumpReq.mode = molessh::ChannelMode::kSsh;
        jumpReq.targetHost = "0.0.0.0";
        jumpReq.targetPort = jumpEcho.port;
        jumpReq.authToken = "";
        checkSingleRequest(jumpReq, molessh::HandshakeStatus::kModeNotSupported);

        molessh::HandshakeRequest localSshReq{};
        localSshReq.mode = molessh::ChannelMode::kSsh;
        localSshReq.targetHost = "127.0.0.1";
        localSshReq.targetPort = 0;
        localSshReq.authToken = "";
        checkSingleRequest(localSshReq, molessh::HandshakeStatus::kModeNotSupported);
        localSshReq.authToken = "client-only-token";
        checkSingleRequest(localSshReq, molessh::HandshakeStatus::kModeNotSupported);
        localSshReq.mode = molessh::ChannelMode::kAuto;
        checkSingleRequest(localSshReq, molessh::HandshakeStatus::kModeNotSupported);

        daemonMgr.invoke([&]() { daemonMgr.breakLoop(); });
        daemonThread.join();
        daemonMgr.stop();
    }

    jumpEcho.stop();
    localEcho.stop();
    std::cout << "[direct_connect_test] Direct jump-host auth & empty-token policy tests passed." << std::endl;
}

void TestDirectTwoStageKexTimeoutAndNoTofuBan() {
    EchoServer echo;
    REQUIRE((echo.start()));

    molessh::Ed25519KeyPair daemonKp{};
    molessh::Ed25519KeyPair clientKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(daemonKp)));
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(clientKp)));

    molessh::DaemonConfig dCfg;
    dCfg.bindHost = "127.0.0.1";
    dCfg.bindPort = 0;
    dCfg.enableIpv6 = false;
    dCfg.p2pEnabled = false;
    dCfg.localSshPort = echo.port;
    dCfg.authToken = "test-direct-token";

    molessh::TransportManager daemonMgr(dCfg, "two-stage-kex-daemon");
    REQUIRE((daemonMgr.init(false)));
    molessh::SessionManager sessMgr(daemonMgr.eventLoop()->loop(), dCfg, daemonKp);
    sessMgr.setDirectSecurityLimits(/*maxPending=*/8, /*maxFailuresPerIp=*/2);
    sessMgr.setDirectKexTimeouts(/*clientHelloTimeoutMs=*/150, /*clientAuthTimeoutMs=*/800);
    daemonMgr.setOnIncomingStream([&](std::shared_ptr<molessh::IMoleStream> s) {
        sessMgr.handleIncomingStream(std::move(s));
    });
    REQUIRE((daemonMgr.startDirectListener("127.0.0.1", 0, false)));
    const uint16_t directPort = daemonMgr.directBoundPort();
    std::thread daemonThread([&]() { daemonMgr.run(); });

    // Helper: connect raw direct TCP and exchange ClientHello <-> ServerHello, leaving ClientAuth unsent.
    auto exchangeUntilServerHello = [&](molessh::TransportManager& cMgr, std::thread& cLoop,
                                        molessh::ActivitySignal& sig, std::atomic<bool>& closed,
                                        molessh::SecureClientHandshake& kex,
                                        std::vector<uint8_t>& outClientAuth,
                                        molessh::SecureSessionKeys& outKeys,
                                        std::vector<uint8_t>& outTrailing) -> std::shared_ptr<molessh::IMoleStream> {
        std::atomic<bool> connDone{false};
        std::shared_ptr<molessh::IMoleStream> stream;
        cMgr.setOnConnected([&](std::shared_ptr<molessh::IMoleStream> s) {
            stream = std::move(s);
            connDone = true;
            sig.notify();
        });
        REQUIRE((cMgr.init(false)));
        cLoop = std::thread([&]() { cMgr.run(); });
        REQUIRE((cMgr.invoke([&]() { return cMgr.connectDirect("127.0.0.1", directPort, 2000); })));
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!connDone && std::chrono::steady_clock::now() < dl) sig.wait(sig.generation());
        REQUIRE((connDone && stream != nullptr));

        cMgr.invoke([&]() {
            stream->setOnReadable([&]() { sig.notify(); });
            stream->setOnClosed([&]() {
                closed = true;
                sig.notify();
            });
        });

        std::vector<uint8_t> ch;
        REQUIRE((kex.buildClientHello(ch)));
        REQUIRE((cMgr.invoke([&]() { return stream->write(ch.data(), ch.size()); }) == UTP_STATUS_OK));

        std::vector<uint8_t> shBuf;
        size_t consumed = 0;
        molessh::HandshakeStepResult res = molessh::HandshakeStepResult::kNeedMoreData;
        while (std::chrono::steady_clock::now() < dl) {
            const auto gen = sig.generation();
            uint8_t buf[512];
            size_t n = 0;
            const utp_status_t st = cMgr.invoke([&]() { return stream->read(buf, sizeof(buf), &n); });
            if (st == UTP_STATUS_OK && n > 0) {
                shBuf.insert(shBuf.end(), buf, buf + n);
                res = kex.processServerHello(shBuf.data(), shBuf.size(), consumed, outClientAuth, outKeys);
                if (res != molessh::HandshakeStepResult::kNeedMoreData) break;
            } else {
                sig.wait(gen);
            }
        }
        REQUIRE((res == molessh::HandshakeStepResult::kComplete));
        outTrailing.assign(shBuf.begin() + consumed, shBuf.end());
        return stream;
    };

    // 1. User pauses 280ms during interactive TOFU prompt (longer than 150ms ClientHello timeout, within 800ms ClientAuth timeout)
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "slow-tofu-cli");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        molessh::SecureClientHandshake kex(clientKp, [&](const std::array<uint8_t, 32>& pub) {
            std::this_thread::sleep_for(std::chrono::milliseconds(280));
            return pub == daemonKp.publicKey;
        });
        std::vector<uint8_t> ca, trailing;
        molessh::SecureSessionKeys keys{};
        auto stream = exchangeUntilServerHello(cMgr, cLoop, sig, closed, kex, ca, keys, trailing);
        REQUIRE((!closed));
        REQUIRE((cMgr.invoke([&]() { return stream->write(ca.data(), ca.size()); }) == UTP_STATUS_OK));

        const bool wrapped = cMgr.invoke([&]() {
            auto enc = molessh::EncryptedStreamWrapper::Create(stream, keys, trailing);
            if (!enc) return false;
            enc->setOnReadable([&]() { sig.notify(); });
            enc->setOnClosed([&]() {
                closed = true;
                sig.notify();
            });
            stream = std::move(enc);
            return true;
        });
        REQUIRE(wrapped);
        keys.wipe();

        molessh::HandshakeRequest sshReq{};
        sshReq.mode = molessh::ChannelMode::kSsh;
        sshReq.targetPort = 0;
        sshReq.authToken = dCfg.authToken;
        const auto resp = SendHandshakeAndReadResponse(cMgr, stream, sshReq, sig, trailing);
        REQUIRE((resp.status == molessh::HandshakeStatus::kSuccess));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    // 2. Two abandoned ClientAuth timeouts (> 800ms) MUST NOT trigger IP ban (maxFailuresPerIp = 2)
    for (int i = 0; i < 2; ++i) {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "hesitate-timeout-cli");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        molessh::SecureClientHandshake kex(clientKp, [&](const std::array<uint8_t, 32>&) { return true; });
        std::vector<uint8_t> ca, trailing;
        molessh::SecureSessionKeys keys{};
        auto stream = exchangeUntilServerHello(cMgr, cLoop, sig, closed, kex, ca, keys, trailing);
        keys.wipe();

        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!closed && std::chrono::steady_clock::now() < dl) {
            const auto generation = sig.generation();
            uint8_t data[1];
            size_t n = 0;
            const auto status = cMgr.invoke([&] { return stream->read(data, sizeof(data), &n); });
            if (status == UTP_STATUS_CLOSED) {
                closed = true;
                break;
            }
            sig.wait(generation);
        }
        REQUIRE((closed));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    // 3rd connection after 2 ClientAuth timeouts MUST still succeed (no IP ban!)
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "post-tofu-timeout-cli");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        std::array<uint8_t, 32> seenPub{};
        auto stream = OpenDirectMencClient(cMgr, cLoop, directPort, clientKp, sig, closed, seenPub);
        molessh::HandshakeRequest sshReq{};
        sshReq.mode = molessh::ChannelMode::kSsh;
        sshReq.targetPort = 0;
        sshReq.authToken = dCfg.authToken;
        std::vector<uint8_t> trailing;
        const auto resp = SendHandshakeAndReadResponse(cMgr, stream, sshReq, sig, trailing);
        REQUIRE((resp.status == molessh::HandshakeStatus::kSuccess));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    daemonMgr.invoke([&]() { daemonMgr.breakLoop(); });
    daemonThread.join();
    daemonMgr.stop();
    echo.stop();
    std::cout << "[direct_connect_test] Direct two-stage KEX timeout & no-TOFU-ban tests passed." << std::endl;
}

void TestDirectPerIpPendingHandshakeCap() {
    EchoServer echo;
    REQUIRE((echo.start()));

    molessh::Ed25519KeyPair daemonKp{};
    molessh::Ed25519KeyPair clientKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(daemonKp)));
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(clientKp)));

    molessh::DaemonConfig dCfg;
    dCfg.bindHost = "127.0.0.1";
    dCfg.listenPort = 0;
    dCfg.enableIpv6 = false;
    dCfg.p2pEnabled = false;
    dCfg.localSshPort = echo.port;
    dCfg.authToken = "test-direct-token";

    molessh::TransportManager daemonMgr(dCfg, "per-ip-cap-daemon");
    REQUIRE((daemonMgr.init(false)));
    molessh::SessionManager sessMgr(daemonMgr.eventLoop()->loop(), dCfg, daemonKp);
    sessMgr.setDirectSecurityLimits(/*maxPending=*/10, /*maxFailuresPerIp=*/10, /*maxPendingPerIp=*/2);
    sessMgr.setDirectKexTimeouts(/*clientHelloTimeoutMs=*/10000, /*clientAuthTimeoutMs=*/120000);
    daemonMgr.setOnIncomingStream([&](std::shared_ptr<molessh::IMoleStream> s) {
        sessMgr.handleIncomingStream(std::move(s));
    });
    REQUIRE((daemonMgr.startDirectListener("127.0.0.1", 0, false)));
    const uint16_t directPort = daemonMgr.directBoundPort();
    std::thread daemonThread([&]() { daemonMgr.run(); });

    struct PendingClient {
        std::unique_ptr<molessh::TransportManager> mgr;
        std::thread loop;
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::shared_ptr<molessh::IMoleStream> stream;
    };

    auto openPendingClient = [&](const std::string& name) -> std::unique_ptr<PendingClient> {
        auto pc = std::make_unique<PendingClient>();
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        pc->mgr = std::make_unique<molessh::TransportManager>(cCfg, name);
        REQUIRE((pc->mgr->init(false)));
        std::atomic<bool> connDone{false};
        pc->mgr->setOnConnected([&](std::shared_ptr<molessh::IMoleStream> s) {
            pc->stream = std::move(s);
            connDone = true;
            pc->sig.notify();
        });
        pc->loop = std::thread([ptr = pc.get()]() { ptr->mgr->run(); });
        REQUIRE((pc->mgr->invoke([&]() { return pc->mgr->connectDirect("127.0.0.1", directPort, 2000); })));
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!connDone && std::chrono::steady_clock::now() < dl) {
            pc->sig.wait(pc->sig.generation());
        }
        REQUIRE((connDone && pc->stream != nullptr));

        pc->mgr->invoke([&]() {
            pc->stream->setOnReadable([ptr = pc.get()]() { ptr->sig.notify(); });
            pc->stream->setOnClosed([ptr = pc.get()]() {
                ptr->closed = true;
                ptr->sig.notify();
            });
        });

        molessh::SecureClientHandshake kex(clientKp, [&](const std::array<uint8_t, 32>&) { return true; });
        std::vector<uint8_t> ch;
        REQUIRE((kex.buildClientHello(ch)));
        REQUIRE((pc->mgr->invoke([&]() { return pc->stream->write(ch.data(), ch.size()); }) == UTP_STATUS_OK));

        std::vector<uint8_t> shBuf, ca;
        molessh::SecureSessionKeys keys{};
        size_t consumed = 0;
        molessh::HandshakeStepResult res = molessh::HandshakeStepResult::kNeedMoreData;
        while (std::chrono::steady_clock::now() < dl) {
            const auto gen = pc->sig.generation();
            uint8_t buf[512];
            size_t n = 0;
            const utp_status_t st = pc->mgr->invoke([&]() { return pc->stream->read(buf, sizeof(buf), &n); });
            if (st == UTP_STATUS_OK && n > 0) {
                shBuf.insert(shBuf.end(), buf, buf + n);
                res = kex.processServerHello(shBuf.data(), shBuf.size(), consumed, ca, keys);
                if (res != molessh::HandshakeStepResult::kNeedMoreData) {
                    break;
                }
            } else {
                pc->sig.wait(gen);
            }
        }
        keys.wipe();
        REQUIRE((res == molessh::HandshakeStepResult::kComplete));
        REQUIRE((!pc->closed));
        return pc;
    };

    auto closePendingClient = [](std::unique_ptr<PendingClient>& pc) {
        if (!pc) return;
        pc->mgr->invoke([&]() {
            if (pc->stream) {
                pc->stream->close();
            }
            pc->mgr->breakLoop();
        });
        if (pc->loop.joinable()) {
            pc->loop.join();
        }
        pc->mgr->stop();
        pc.reset();
    };

    // Hold 2 concurrent handshakes in kSecureClientAuth from 127.0.0.1
    auto pc1 = openPendingClient("pending-1");
    auto pc2 = openPendingClient("pending-2");

    // 3rd concurrent pending connection from 127.0.0.1 MUST be rejected and closed immediately
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "pending-overflow");
        REQUIRE((cMgr.init(false)));
        molessh::ActivitySignal sig;
        std::atomic<bool> connDone{false};
        std::atomic<bool> closed{false};
        std::shared_ptr<molessh::IMoleStream> s;
        cMgr.setOnConnected([&](std::shared_ptr<molessh::IMoleStream> st) {
            s = std::move(st);
            connDone = true;
            sig.notify();
        });
        std::thread cLoop([&]() { cMgr.run(); });
        REQUIRE((cMgr.invoke([&]() { return cMgr.connectDirect("127.0.0.1", directPort, 2000); })));
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!connDone && std::chrono::steady_clock::now() < dl) {
            sig.wait(sig.generation());
        }
        if (connDone && s != nullptr) {
            cMgr.invoke([&]() {
                s->setOnClosed([&]() {
                    closed = true;
                    sig.notify();
                });
                if (s->isClosed()) {
                    closed = true;
                    sig.notify();
                }
            });
            while (!closed && std::chrono::steady_clock::now() < dl) {
                sig.wait(sig.generation());
            }
            REQUIRE((closed));
        }
        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    // Release pc1 and wait briefly for daemon event loop to process FIN and free the per-IP slot
    closePendingClient(pc1);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // A new connection from 127.0.0.1 now MUST succeed end-to-end
    {
        molessh::ClientConfig cCfg;
        cCfg.enableIpv6 = false;
        molessh::TransportManager cMgr(cCfg, "post-release-cli");
        molessh::ActivitySignal sig;
        std::atomic<bool> closed{false};
        std::thread cLoop;
        std::array<uint8_t, 32> seenPub{};
        auto stream = OpenDirectMencClient(cMgr, cLoop, directPort, clientKp, sig, closed, seenPub);
        molessh::HandshakeRequest sshReq{};
        sshReq.mode = molessh::ChannelMode::kSsh;
        sshReq.targetPort = 0;
        sshReq.authToken = dCfg.authToken;
        std::vector<uint8_t> trailing;
        const auto resp = SendHandshakeAndReadResponse(cMgr, stream, sshReq, sig, trailing);
        REQUIRE((resp.status == molessh::HandshakeStatus::kSuccess));

        cMgr.invoke([&]() { cMgr.breakLoop(); });
        cLoop.join();
        cMgr.stop();
    }

    closePendingClient(pc2);
    daemonMgr.invoke([&]() { daemonMgr.breakLoop(); });
    daemonThread.join();
    daemonMgr.stop();
    echo.stop();
    std::cout << "[direct_connect_test] Direct per-IP pending handshake cap test passed." << std::endl;
}

}  // namespace

TEST_CASE("TestEndpointParsingAndFormatting", "[regression]") {
    TestEndpointParsingAndFormatting();
}

TEST_CASE("TestConfigDefaultsAndHostsYaml", "[regression]") {
    TestConfigDefaultsAndHostsYaml();
}

TEST_CASE("TestPeerHostKeyVerifierTofu", "[regression]") {
    TestPeerHostKeyVerifierTofu();
}

TEST_CASE("TestSecureHandshakeTofuPoisoningDefense", "[regression]") {
    TestSecureHandshakeTofuPoisoningDefense();
}

TEST_CASE("TestDirectLoopbackEndToEndAndSecurity", "[regression]") {
    TestDirectLoopbackEndToEndAndSecurity();
}

TEST_CASE("TestDirectRateLimiting", "[regression]") {
    TestDirectRateLimiting();
}

TEST_CASE("TestDirectJumpHostAndEmptyTokenPolicy", "[regression]") {
    TestDirectJumpHostAndEmptyTokenPolicy();
}

TEST_CASE("TestDirectTwoStageKexTimeoutAndNoTofuBan", "[regression]") {
    TestDirectTwoStageKexTimeoutAndNoTofuBan();
}

TEST_CASE("TestDirectPerIpPendingHandshakeCap", "[regression]") {
    TestDirectPerIpPendingHandshakeCap();
}

TEST_CASE("Direct forwarding authenticates and exchanges target TCP data", "[forward]") {
    using namespace molessh;
    EchoServer echo;
    REQUIRE(echo.start());
    Ed25519KeyPair daemonKey{}, clientKey{};
    REQUIRE(CryptoUtil::GenerateEd25519KeyPair(daemonKey));
    REQUIRE(CryptoUtil::GenerateEd25519KeyPair(clientKey));
    DaemonConfig config;
    config.authToken = "forward-test-token";
    config.allowJumpHost = true;
    config.forwardAllowNetworks = {"127.0.0.1/32"};
    config.forwardAllowPorts = {std::to_string(echo.port)};
    config.enableIpv6 = false;
    TransportManager daemon(config, "forward-daemon");
    REQUIRE(daemon.init(false));
    SessionManager manager(daemon.eventLoop()->loop(), config, daemonKey);
    daemon.setOnIncomingStream([&](std::shared_ptr<IMoleStream> s) { manager.handleIncomingStream(std::move(s)); });
    REQUIRE(daemon.startDirectListener("127.0.0.1", 0, false));
    std::thread daemonLoop([&] { daemon.run(); });
    ClientConfig clientConfig;
    clientConfig.enableIpv6 = false;
    TransportManager transport(clientConfig, "forward-client");
    ActivitySignal activity;
    std::atomic<bool> closed{false};
    std::thread clientLoop;
    std::array<uint8_t, 32> seen{};
    auto stream = OpenDirectMencClient(transport, clientLoop, daemon.directBoundPort(), clientKey, activity, closed, seen);
    HandshakeRequest request{};
    request.mode = ChannelMode::kMux;
    request.authToken = "wrong";
    std::vector<uint8_t> trailing;
    auto response = SendHandshakeAndReadResponse(transport, stream, request, activity, trailing);
    REQUIRE(response.status == HandshakeStatus::kAuthFailed);
    request.authToken = config.authToken;
    response = SendHandshakeAndReadResponse(transport, stream, request, activity, trailing);
    REQUIRE(response.status == HandshakeStatus::kSuccess);
    bool open = false;
    unsigned denied = 0;
    std::string echoed;
    MuxSession mux(MuxSession::Role::kClient, [&](const MuxFrame& frame) {
        if (frame.type == MuxFrameType::kOpenOk) open = true;
        if (frame.type == MuxFrameType::kOpenError) ++denied;
        if (frame.type == MuxFrameType::kData) echoed.append(frame.payload.begin(), frame.payload.end());
        return true;
    });
    REQUIRE(mux.start());
    auto exchange = [&] {
        std::vector<uint8_t> wire;
        while (mux.nextOutput(wire)) {
            REQUIRE(transport.invoke([&] { return stream->write(wire.data(), wire.size()); }) == UTP_STATUS_OK);
            mux.outputSent();
        }
        uint8_t buffer[8192]; size_t n = 0;
        const auto status = transport.invoke([&] { return stream->read(buffer, sizeof(buffer), &n); });
        if (status == UTP_STATUS_OK && n) REQUIRE(mux.receive(buffer, n));
        else REQUIRE(status == UTP_STATUS_WOULD_BLOCK);
    };
    auto waitUntil = [&](auto predicate) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!predicate() && std::chrono::steady_clock::now() < deadline) {
            const auto generation = activity.generation();
            exchange();
            if (!predicate()) activity.wait(generation, std::chrono::milliseconds(10));
        }
        REQUIRE(predicate());
    };
    waitUntil([&] { return mux.ready(); });
    std::vector<uint8_t> openPayload{static_cast<uint8_t>(echo.port >> 8), static_cast<uint8_t>(echo.port),
                                     0, 0, 64, 0, 0, 9, '1','2','7','.','0','.','0','.','1'};
    REQUIRE(mux.open(1, openPayload));
    waitUntil([&] { return open; });
    const std::string message = "through encrypted mux";
    REQUIRE(mux.sendData(1, reinterpret_cast<const uint8_t*>(message.data()), message.size()));
    waitUntil([&] { return echoed.size() == message.size(); });
    REQUIRE(echoed == message);
    auto deniedAddress = openPayload;
    deniedAddress.back() = '2';
    REQUIRE(mux.open(3, deniedAddress));
    waitUntil([&] { return denied == 1; });
    auto deniedPort = openPayload;
    const uint16_t otherPort = echo.port == 65535 ? 65534 : echo.port + 1;
    deniedPort[0] = static_cast<uint8_t>(otherPort >> 8);
    deniedPort[1] = static_cast<uint8_t>(otherPort);
    REQUIRE(mux.open(5, deniedPort));
    waitUntil([&] { return denied == 2; });
    transport.invoke([&] { transport.breakLoop(); });
    clientLoop.join();
    transport.stop();
    {
        TransportManager client(clientConfig, "forward-listener-client");
        ActivitySignal signal;
        std::atomic<bool> isClosed{false}, ready{false}, failed{false};
        std::thread loop;
        std::array<uint8_t, 32> serverKey{};
        auto encrypted = OpenDirectMencClient(client, loop, daemon.directBoundPort(), clientKey, signal, isClosed, serverKey);
        std::vector<uint8_t> extra;
        const auto accepted = SendHandshakeAndReadResponse(client, encrypted, request, signal, extra);
        REQUIRE(accepted.status == HandshakeStatus::kSuccess);
        auto probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        REQUIRE(probe != EVUTIL_INVALID_SOCKET);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(bind(probe, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        socklen_t len = sizeof(addr);
        REQUIRE(getsockname(probe, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        evutil_closesocket(probe);
        std::shared_ptr<ForwardClient> forward;
        REQUIRE(client.invoke([&] {
            forward = std::make_shared<ForwardClient>(client.eventLoop()->loop(), encrypted,
                std::vector<ForwardSpec>{{"127.0.0.1", ntohs(addr.sin_port), "localhost", echo.port}},
                [&] { ready = true; signal.notify(); },
                [&](const std::string&) { failed = true; signal.notify(); });
            return forward->start(extra);
        }));
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!ready && !failed && std::chrono::steady_clock::now() < deadline) signal.wait(signal.generation());
        REQUIRE(ready);
        auto local = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        REQUIRE(local != EVUTIL_INVALID_SOCKET);
        REQUIRE(connect(local, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        REQUIRE(evutil_make_socket_nonblocking(local) == 0);
        auto second = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        REQUIRE(second != EVUTIL_INVALID_SOCKET);
        REQUIRE(connect(second, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        REQUIRE(evutil_make_socket_nonblocking(second) == 0);
        const std::string payload = "from listener to target";
        const std::string payload2 = "second concurrent connection";
        REQUIRE(send(local, payload.data(), static_cast<int>(payload.size()), 0) == static_cast<int>(payload.size()));
        REQUIRE(send(second, payload2.data(), static_cast<int>(payload2.size()), 0) == static_cast<int>(payload2.size()));
        std::string returned;
        std::string returned2;
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while ((returned.size() < payload.size() || returned2.size() < payload2.size()) &&
               !failed && std::chrono::steady_clock::now() < deadline) {
            char buf[128];
            int n = static_cast<int>(recv(local, buf, sizeof(buf), 0));
            if (n > 0) returned.append(buf, n);
            n = static_cast<int>(recv(second, buf, sizeof(buf), 0));
            if (n > 0) returned2.append(buf, n);
            if (returned.size() < payload.size() || returned2.size() < payload2.size())
                signal.wait(signal.generation(), std::chrono::milliseconds(10));
        }
        REQUIRE(returned == payload);
        REQUIRE(returned2 == payload2);
        const std::string bulk(128 * 1024, 'z');
        size_t sent = 0;
        std::string bulkReturned;
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while ((sent < bulk.size() || bulkReturned.size() < bulk.size()) && !failed &&
               std::chrono::steady_clock::now() < deadline) {
            if (sent < bulk.size()) {
                const auto n = send(local, bulk.data() + sent, static_cast<int>(bulk.size() - sent), 0);
                if (n > 0) sent += static_cast<size_t>(n);
            }
            char buf[8192];
            const int n = static_cast<int>(recv(local, buf, sizeof(buf), 0));
            if (n > 0) bulkReturned.append(buf, n);
            if (sent < bulk.size() || bulkReturned.size() < bulk.size())
                signal.wait(signal.generation(), std::chrono::milliseconds(5));
        }
        REQUIRE(sent == bulk.size());
        REQUIRE(bulkReturned == bulk);
        evutil_closesocket(local);
        evutil_closesocket(second);
        client.invoke([&] { forward->stop(); forward.reset(); client.breakLoop(); });
        loop.join();
        client.stop();
    }
    daemon.invoke([&] { daemon.breakLoop(); });
    daemonLoop.join();
    daemon.stop();
    echo.stop();
}
