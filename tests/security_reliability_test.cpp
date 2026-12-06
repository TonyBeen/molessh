#include <catch2/catch.hpp>
#include <event2/event.h>
#include <event2/util.h>
#include <libssh2.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <deque>
#include <filesystem>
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
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "molessh/config.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/logger.hpp"
#include "molessh/protocol.hpp"
#include "molessh/pty_session.hpp"
#include "molessh/secure_stream.hpp"
#include "molessh/ssh_hostkey.hpp"
#include "molessh/stream.hpp"
#include "session_manager.hpp"

namespace {

evutil_socket_t CreateLoopbackListener(uint16_t& outPort) {
    evutil_socket_t lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE((lfd >= 0));
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    REQUIRE((::bind(lfd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0));
    REQUIRE((::listen(lfd, 8) == 0));

    ev_socklen_t len = sizeof(addr);
    REQUIRE((::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &len) == 0));
    outPort = ntohs(addr.sin_port);
    return lfd;
}

std::pair<evutil_socket_t, evutil_socket_t> CreateLoopbackTcpPair() {
    uint16_t port = 0;
    evutil_socket_t lfd = CreateLoopbackListener(port);

    evutil_socket_t cfd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE((cfd >= 0));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    REQUIRE((::connect(cfd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0));

    evutil_socket_t sfd = ::accept(lfd, nullptr, nullptr);
    REQUIRE((sfd >= 0));
    evutil_closesocket(lfd);
    return {cfd, sfd};
}

bool SendAllSocket(evutil_socket_t fd, const uint8_t* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        const auto n = ::send(fd, reinterpret_cast<const char*>(data + off), static_cast<int>(len - off), 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool RecvExactTimeout(evutil_socket_t fd, uint8_t* dst, size_t len, int timeoutMs = 3000) {
    size_t off = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (off < len) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        const auto remUs = std::chrono::duration_cast<std::chrono::microseconds>(deadline - now).count();
        timeval tv{static_cast<long>(remUs / 1000000), static_cast<int>(remUs % 1000000)};
        const int rc = ::select(static_cast<int>(fd + 1), &rfds, nullptr, nullptr, &tv);
        if (rc <= 0) return false;
        const auto n = ::recv(fd, reinterpret_cast<char*>(dst + off), static_cast<int>(len - off), 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool RecvHandshakeResponseSocket(evutil_socket_t fd, molessh::HandshakeResponse& outResp, int timeoutMs = 3000) {
    std::vector<uint8_t> buf;
    std::vector<uint8_t> trailing;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        const auto remUs =
            std::chrono::duration_cast<std::chrono::microseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (remUs <= 0) break;
        timeval tv{static_cast<long>(remUs / 1000000), static_cast<int>(remUs % 1000000)};
        const int rc = ::select(static_cast<int>(fd + 1), &rfds, nullptr, nullptr, &tv);
        if (rc <= 0) break;
        uint8_t chunk[512];
        const auto n = ::recv(fd, reinterpret_cast<char*>(chunk), sizeof(chunk), 0);
        if (n <= 0) break;
        buf.insert(buf.end(), chunk, chunk + n);
        if (molessh::HandshakeResponse::DeserializeWithTrailing(buf, outResp, trailing)) {
            return true;
        }
    }
    return false;
}

class BlockingFdStream : public molessh::IMoleStream {
public:
    explicit BlockingFdStream(evutil_socket_t fd) : m_fd(fd) {}
    [[nodiscard]] molessh::StreamTransportType transportType() const noexcept override {
        return molessh::StreamTransportType::kTcp;
    }
    [[nodiscard]] uint32_t streamId() const noexcept override { return 1; }
    utp_status_t read(void* buf, size_t cap, size_t* outLen) override {
        if (outLen) *outLen = 0;
        if (m_closed) return UTP_STATUS_CLOSED;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(m_fd, &rfds);
        timeval tv{0, 20000};
        const int rc = ::select(static_cast<int>(m_fd + 1), &rfds, nullptr, nullptr, &tv);
        if (rc == 0) return UTP_STATUS_WOULD_BLOCK;
        if (rc < 0) return UTP_STATUS_IO;
        const auto n = ::recv(m_fd, reinterpret_cast<char*>(buf), static_cast<int>(cap), 0);
        if (n <= 0) {
            m_closed = true;
            return UTP_STATUS_CLOSED;
        }
        if (outLen) *outLen = static_cast<size_t>(n);
        return UTP_STATUS_OK;
    }
    utp_status_t write(const void* data, size_t len) override {
        if (m_closed) return UTP_STATUS_CLOSED;
        return SendAllSocket(m_fd, static_cast<const uint8_t*>(data), len) ? UTP_STATUS_OK : UTP_STATUS_IO;
    }
    void setOnReadable(std::function<void()>) override {}
    void setOnWritable(std::function<void()>) override {}
    void setOnClosed(std::function<void()>) override {}
    void shutdown(bool) override {}
    void close() override { m_closed = true; }
    [[nodiscard]] bool isClosed() const noexcept override { return m_closed; }

private:
    evutil_socket_t m_fd;
    bool m_closed{false};
};

std::shared_ptr<molessh::EncryptedStreamWrapper> EstablishEncryptedClientOverSocket(
    evutil_socket_t cfd, const molessh::Ed25519KeyPair& kp) {
    molessh::SecureClientHandshake kex(kp, molessh::MakeExpectedPeerKeyVerifier(kp.publicKey));
    std::vector<uint8_t> ch;
    REQUIRE((kex.buildClientHello(ch)));
    REQUIRE((SendAllSocket(cfd, ch.data(), ch.size())));

    std::array<uint8_t, molessh::kSecureServerHelloSize> sh{};
    REQUIRE((RecvExactTimeout(cfd, sh.data(), sh.size())));

    size_t consumed = 0;
    std::vector<uint8_t> ca;
    molessh::SecureSessionKeys keys{};
    REQUIRE((kex.processServerHello(sh.data(), sh.size(), consumed, ca, keys) ==
           molessh::HandshakeStepResult::kComplete));
    REQUIRE((SendAllSocket(cfd, ca.data(), ca.size())));

    auto raw = std::make_shared<BlockingFdStream>(cfd);
    return molessh::EncryptedStreamWrapper::Create(raw, keys);
}

bool ReadEncryptedHandshakeResponse(const std::shared_ptr<molessh::EncryptedStreamWrapper>& enc,
                                    molessh::HandshakeResponse& outResp, std::vector<uint8_t>& outTrailing) {
    std::vector<uint8_t> acc;
    const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (std::chrono::steady_clock::now() < dl) {
        uint8_t buf[512];
        size_t n = 0;
        const utp_status_t st = enc->read(buf, sizeof(buf), &n);
        if (st == UTP_STATUS_OK && n > 0) {
            acc.insert(acc.end(), buf, buf + n);
            if (molessh::HandshakeResponse::DeserializeWithTrailing(acc, outResp, outTrailing)) {
                return true;
            }
        } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
            return false;
        }
    }
    return false;
}

// Helper event-loop host for SessionManager tests (uses socketpair wakeup to avoid cross-thread libevent access)
class LoopHost {
public:
    LoopHost(molessh::DaemonConfig cfg, const molessh::Ed25519KeyPair& kp)
        : m_base(event_base_new()), m_mgr(std::make_unique<molessh::SessionManager>(m_base, std::move(cfg), kp)) {
        REQUIRE((m_base != nullptr));
        auto [tx, rx] = CreateLoopbackTcpPair();
        m_wakeTx = tx;
        m_wakeRx = rx;
        evutil_make_socket_nonblocking(m_wakeRx);
        m_wakeEv = event_new(m_base, m_wakeRx, EV_READ | EV_PERSIST, &LoopHost::OnWake, this);
        REQUIRE((m_wakeEv != nullptr));
        REQUIRE((event_add(m_wakeEv, nullptr) == 0));
        m_keepAlive = event_new(m_base, -1, EV_PERSIST, [](evutil_socket_t, short, void*) {}, nullptr);
        const timeval tv{0, 10000};
        event_add(m_keepAlive, &tv);
        m_thread = std::thread([this]() { event_base_dispatch(m_base); });
    }

    ~LoopHost() {
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_stop = true;
        }
        const char wakeByte = 'Q';
        (void)::send(m_wakeTx, &wakeByte, 1, 0);
        if (m_thread.joinable()) m_thread.join();
        m_mgr.reset();
        event_del(m_wakeEv);
        event_free(m_wakeEv);
        event_del(m_keepAlive);
        event_free(m_keepAlive);
        evutil_closesocket(m_wakeTx);
        evutil_closesocket(m_wakeRx);
        event_base_free(m_base);
    }

    void enqueueSocket(evutil_socket_t sfd) {
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_sockets.push_back(sfd);
        }
        const char wakeByte = 'W';
        (void)::send(m_wakeTx, &wakeByte, 1, 0);
    }

private:
    static void OnWake(evutil_socket_t fd, short, void* arg) {
        auto* self = static_cast<LoopHost*>(arg);
        char drain[64];
        while (::recv(fd, drain, sizeof(drain), 0) > 0) {
        }
        std::vector<evutil_socket_t> batch;
        bool shouldStop = false;
        {
            std::lock_guard<std::mutex> lock(self->m_mtx);
            batch.swap(self->m_sockets);
            shouldStop = self->m_stop;
        }
        for (evutil_socket_t sock : batch) {
            auto stream = std::make_shared<molessh::TcpStreamWrapper>(self->m_base, sock, ++self->m_nextId);
            self->m_mgr->handleIncomingStream(stream);
        }
        if (shouldStop) {
            event_base_loopbreak(self->m_base);
        }
    }

    struct event_base* m_base{nullptr};
    std::unique_ptr<molessh::SessionManager> m_mgr;
    evutil_socket_t m_wakeTx{-1};
    evutil_socket_t m_wakeRx{-1};
    struct event* m_wakeEv{nullptr};
    struct event* m_keepAlive{nullptr};
    std::mutex m_mtx;
    std::vector<evutil_socket_t> m_sockets;
    bool m_stop{false};
    uint32_t m_nextId{0};
    std::thread m_thread;
};

// Fix #6 regression: TcpStreamWrapper closes OS fd & frees bufferevent even when remote closed first
void TestTcpStreamResourceCleanupAfterRemoteEof() {
    std::cout << "[security_reliability_test] Testing Fix #6: TcpStreamWrapper FD cleanup on remote EOF...\n";
    struct event_base* base = event_base_new();
    REQUIRE((base != nullptr));

    auto [cfd, sfd] = CreateLoopbackTcpPair();
    auto serverStream = std::make_shared<molessh::TcpStreamWrapper>(base, sfd, 7);
    const evutil_socket_t trackedFd = serverStream->socket();
    REQUIRE((trackedFd >= 0));

    bool closedCbFired = false;
    serverStream->setOnClosed([&]() { closedCbFired = true; });

    // Remote peer closes TCP first, triggering OnBevEvent(BEV_EVENT_EOF) -> m_closed = true
    evutil_closesocket(cfd);
    const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!closedCbFired && std::chrono::steady_clock::now() < dl) {
        event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    REQUIRE((closedCbFired));
    REQUIRE((serverStream->isClosed()));

    // Now calling close() must STILL free bufferevent and close trackedFd
    serverStream->close();
    REQUIRE((serverStream->socket() == -1));
#if !defined(MOLESSH_OS_WINDOWS)
    errno = 0;
    REQUIRE((::fcntl(trackedFd, F_GETFD) == -1 && errno == EBADF));
#endif

    serverStream.reset();
    event_base_free(base);
    std::cout << "[security_reliability_test] Fix #6 PASSED.\n";
}

// Fix #3 regression: Default allowJumpHost=false, non-localSshPort blocked, jump host requires encrypted channel
void TestJumpHostSecurityEnforcement() {
    std::cout << "[security_reliability_test] Testing Fix #3: Jump Host default deny & encryption requirement...\n";
    molessh::DaemonConfig defaultCfg{};
    REQUIRE((defaultCfg.allowJumpHost == false));

    molessh::Ed25519KeyPair kp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kp)));

    uint16_t echoPort = 0;
    evutil_socket_t echoListener = CreateLoopbackListener(echoPort);
    std::atomic<bool> stopEcho{false};
    std::thread echoThread([&]() {
        while (!stopEcho) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(echoListener, &rfds);
            timeval tv{0, 50000};
            if (::select(static_cast<int>(echoListener + 1), &rfds, nullptr, nullptr, &tv) <= 0) continue;
            evutil_socket_t conn = ::accept(echoListener, nullptr, nullptr);
            if (conn < 0) continue;
            uint8_t buf[256];
            const auto n = ::recv(conn, reinterpret_cast<char*>(buf), sizeof(buf), 0);
            if (n > 0) SendAllSocket(conn, buf, static_cast<size_t>(n));
            evutil_closesocket(conn);
        }
    });

    uint16_t fakeLocalSshPort = 0;
    {
        evutil_socket_t tmp = CreateLoopbackListener(fakeLocalSshPort);
        evutil_closesocket(tmp);
    }

    // 3A. Ports other than localSshPort and non-local targets are denied.
    {
        molessh::DaemonConfig cfg{};
        cfg.localSshPort = fakeLocalSshPort;
        REQUIRE((!cfg.allowJumpHost));
        LoopHost host(cfg, kp);

        // Explicit loopback port other than localSshPort is rejected for both modes.
        for (const auto mode : {molessh::ChannelMode::kSsh, molessh::ChannelMode::kAuto}) {
            auto [cfd, sfd] = CreateLoopbackTcpPair();
            host.enqueueSocket(sfd);
            auto enc = EstablishEncryptedClientOverSocket(cfd, kp);
            molessh::HandshakeRequest req{};
            req.mode = mode;
            req.targetHost = "127.0.0.1";
            req.targetPort = echoPort;
            req.authToken = "client-only-token";  // No daemon token: P2P does not reject it.
            const auto bytes = req.serialize();
            REQUIRE((enc->write(bytes.data(), bytes.size()) == UTP_STATUS_OK));
            molessh::HandshakeResponse resp{};
            std::vector<uint8_t> trailing;
            REQUIRE((ReadEncryptedHandshakeResponse(enc, resp, trailing)));
            REQUIRE((resp.status == molessh::HandshakeStatus::kModeNotSupported));
            enc->close();
            evutil_closesocket(cfd);
        }

        // Non-local IP over encrypted channel -> kTargetUnreachable
        {
            auto [cfd, sfd] = CreateLoopbackTcpPair();
            host.enqueueSocket(sfd);
            auto enc = EstablishEncryptedClientOverSocket(cfd, kp);
            molessh::HandshakeRequest req{};
            req.mode = molessh::ChannelMode::kSsh;
            req.targetHost = "0.0.0.0";
            req.targetPort = fakeLocalSshPort;
            const auto bytes = req.serialize();
            REQUIRE((enc->write(bytes.data(), bytes.size()) == UTP_STATUS_OK));
            molessh::HandshakeResponse resp{};
            std::vector<uint8_t> trailing;
            REQUIRE((ReadEncryptedHandshakeResponse(enc, resp, trailing)));
            REQUIRE((resp.status == molessh::HandshakeStatus::kModeNotSupported));
            enc->close();
            evutil_closesocket(cfd);
        }
    }

    // Both an unspecified port and the explicitly configured port are accepted.
    {
        molessh::DaemonConfig cfg{};
        cfg.localSshPort = echoPort;
        LoopHost host(cfg, kp);
        for (const uint16_t requestedPort : {uint16_t{0}, echoPort}) {
            auto [cfd, sfd] = CreateLoopbackTcpPair();
            host.enqueueSocket(sfd);
            auto enc = EstablishEncryptedClientOverSocket(cfd, kp);
            molessh::HandshakeRequest req{};
            req.mode = molessh::ChannelMode::kSsh;
            req.targetPort = requestedPort;
            const auto bytes = req.serialize();
            REQUIRE(enc->write(bytes.data(), bytes.size()) == UTP_STATUS_OK);
            molessh::HandshakeResponse resp{};
            std::vector<uint8_t> trailing;
            REQUIRE(ReadEncryptedHandshakeResponse(enc, resp, trailing));
            REQUIRE(resp.status == molessh::HandshakeStatus::kSuccess);
            REQUIRE(resp.message == "Connected to SSH target; port=" + std::to_string(echoPort));
            enc->close();
            evutil_closesocket(cfd);
        }
    }

    // 3B. allowJumpHost=true does not enable legacy jump host requests.
    {
        molessh::DaemonConfig cfg{};
        cfg.localSshPort = fakeLocalSshPort;
        cfg.allowJumpHost = true;
        LoopHost host(cfg, kp);

        // Plaintext SSH to a local port is rejected even without a daemon token.
        {
            auto [cfd, sfd] = CreateLoopbackTcpPair();
            host.enqueueSocket(sfd);
            molessh::HandshakeRequest req{};
            req.mode = molessh::ChannelMode::kSsh;
            req.targetHost = "127.0.0.1";
            req.targetPort = echoPort;
            const auto bytes = req.serialize();
            REQUIRE((SendAllSocket(cfd, bytes.data(), bytes.size())));
            molessh::HandshakeResponse resp{};
            REQUIRE_FALSE((RecvHandshakeResponseSocket(cfd, resp)));
            evutil_closesocket(cfd);
        }

        // Even an encrypted request is rejected.
        {
            auto [cfd, sfd] = CreateLoopbackTcpPair();
            host.enqueueSocket(sfd);
            auto enc = EstablishEncryptedClientOverSocket(cfd, kp);
            molessh::HandshakeRequest req{};
            req.mode = molessh::ChannelMode::kSsh;
            req.targetHost = "0.0.0.0";
            req.targetPort = echoPort;
            const auto bytes = req.serialize();
            REQUIRE((enc->write(bytes.data(), bytes.size()) == UTP_STATUS_OK));
            molessh::HandshakeResponse resp{};
            std::vector<uint8_t> trailing;
            REQUIRE((ReadEncryptedHandshakeResponse(enc, resp, trailing)));
            REQUIRE((resp.status == molessh::HandshakeStatus::kModeNotSupported));
            enc->close();
            evutil_closesocket(cfd);
        }
    }

    stopEcho = true;
    echoThread.join();
    evutil_closesocket(echoListener);
    std::cout << "[security_reliability_test] Fix #3 PASSED.\n";
}

// Fix #4 regression: Async TcpSession connect failure triggers real kAuto -> PTY fallback, and kSsh -> kTargetUnreachable
void TestAsyncTcpConnectAndAutoFallback() {
    std::cout << "[security_reliability_test] Testing Fix #4: Async TcpSession connect & auto PTY fallback...\n";
    molessh::Ed25519KeyPair kp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kp)));

    uint16_t closedPort = 0;
    {
        evutil_socket_t tmp = CreateLoopbackListener(closedPort);
        evutil_closesocket(tmp);
    }

    molessh::DaemonConfig cfg{};
    cfg.localSshPort = closedPort;
    cfg.authToken = "auto_pty_secret";
    cfg.defaultShell = "/bin/sh";
    LoopHost host(cfg, kp);

    // 4A. Authenticated kSsh against a closed port reports an async failure.
    {
        auto [cfd, sfd] = CreateLoopbackTcpPair();
        host.enqueueSocket(sfd);
        auto enc = EstablishEncryptedClientOverSocket(cfd, kp);
        molessh::HandshakeRequest req{};
        req.mode = molessh::ChannelMode::kSsh;
        req.targetHost = "127.0.0.1";
        req.targetPort = closedPort;
        auto bytes = req.serialize();
        REQUIRE((enc->write(bytes.data(), bytes.size()) == UTP_STATUS_OK));
        molessh::HandshakeResponse resp{};
        std::vector<uint8_t> trailing;
        REQUIRE((ReadEncryptedHandshakeResponse(enc, resp, trailing)));
        REQUIRE((resp.status == molessh::HandshakeStatus::kAuthFailed));
        req.authToken = cfg.authToken;
        bytes = req.serialize();
        REQUIRE((enc->write(bytes.data(), bytes.size()) == UTP_STATUS_OK));
        REQUIRE((ReadEncryptedHandshakeResponse(enc, resp, trailing)));
        REQUIRE((resp.status == molessh::HandshakeStatus::kTargetUnreachable));
        enc->close();
    }

    // 4B. Encrypted kAuto against closed SSH port falls back cleanly to PTY and runs command
    {
        auto [cfd, sfd] = CreateLoopbackTcpPair();
        host.enqueueSocket(sfd);
        auto enc = EstablishEncryptedClientOverSocket(cfd, kp);

        molessh::HandshakeRequest req{};
        req.mode = molessh::ChannelMode::kAuto;
        req.targetHost = "127.0.0.1";
        req.targetPort = closedPort;
        req.authToken = cfg.authToken;
        req.rows = 24;
        req.cols = 80;
        const auto bytes = req.serialize();
        REQUIRE((enc->write(bytes.data(), bytes.size()) == UTP_STATUS_OK));

        molessh::HandshakeResponse resp{};
        std::vector<uint8_t> ptyStreamBuf;
        REQUIRE((ReadEncryptedHandshakeResponse(enc, resp, ptyStreamBuf)));
        REQUIRE((resp.status == molessh::HandshakeStatus::kSuccess));
        REQUIRE((resp.negotiatedMode == molessh::ChannelMode::kPty));

        const std::string cmd = "echo __AUTO_FALLBACK_OK__\nexit\n";
        const auto frame = molessh::PtyFrame::EncodeData(reinterpret_cast<const uint8_t*>(cmd.data()), cmd.size());
        REQUIRE((enc->write(frame.data(), frame.size()) == UTP_STATUS_OK));

        std::string ptyOut;
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (std::chrono::steady_clock::now() < dl) {
            uint8_t buf[1024];
            size_t n = 0;
            const utp_status_t st = enc->read(buf, sizeof(buf), &n);
            if (st == UTP_STATUS_OK && n > 0) {
                ptyStreamBuf.insert(ptyStreamBuf.end(), buf, buf + n);
                size_t off = 0;
                while (off < ptyStreamBuf.size()) {
                    molessh::PtyFrameType ft{};
                    std::vector<uint8_t> pl;
                    size_t c = 0;
                    if (!molessh::PtyFrame::Decode(ptyStreamBuf.data() + off, ptyStreamBuf.size() - off, ft, pl, c)) {
                        break;
                    }
                    off += c;
                    if (ft == molessh::PtyFrameType::kData) {
                        ptyOut.append(reinterpret_cast<const char*>(pl.data()), pl.size());
                    }
                }
                if (off > 0) ptyStreamBuf.erase(ptyStreamBuf.begin(), ptyStreamBuf.begin() + off);
                if (ptyOut.find("__AUTO_FALLBACK_OK__") != std::string::npos) break;
            } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
                break;
            }
        }
        REQUIRE((ptyOut.find("__AUTO_FALLBACK_OK__") != std::string::npos));
        enc->close();
        evutil_closesocket(cfd);
    }

    std::cout << "[security_reliability_test] Fix #4 PASSED.\n";
}

// Fix #7 regression: POSIX PtySession backpressure on outbound WOULD_BLOCK & inbound short-write buffering
#if !defined(MOLESSH_OS_WINDOWS)
class BackpressureMockStream : public molessh::IMoleStream {
public:
    [[nodiscard]] molessh::StreamTransportType transportType() const noexcept override {
        return molessh::StreamTransportType::kTcp;
    }
    [[nodiscard]] uint32_t streamId() const noexcept override { return 42; }
    utp_status_t read(void*, size_t, size_t* outLen) override {
        if (outLen) *outLen = 0;
        return UTP_STATUS_WOULD_BLOCK;
    }
    utp_status_t write(const void* data, size_t length) override {
        if (m_closed) return UTP_STATUS_CLOSED;
        if (m_blocked) {
            m_wouldBlockCount++;
            return UTP_STATUS_WOULD_BLOCK;
        }
        const auto* p = static_cast<const uint8_t*>(data);
        m_writtenWire.insert(m_writtenWire.end(), p, p + length);
        return UTP_STATUS_OK;
    }
    void setOnReadable(std::function<void()> cb) override { m_onReadable = std::move(cb); }
    void setOnWritable(std::function<void()> cb) override { m_onWritable = std::move(cb); }
    void setOnClosed(std::function<void()> cb) override { m_onClosed = std::move(cb); }
    void shutdown(bool) override {}
    void close() override { m_closed = true; }
    [[nodiscard]] bool isClosed() const noexcept override { return m_closed; }

    void setBlocked(bool blocked) {
        const bool was = m_blocked;
        m_blocked = blocked;
        if (was && !blocked && m_onWritable) {
            auto cb = m_onWritable;
            cb();
        }
    }

    std::string decodeAllPtyText() {
        std::string text;
        size_t off = 0;
        while (off < m_writtenWire.size()) {
            molessh::PtyFrameType ft{};
            std::vector<uint8_t> pl;
            size_t c = 0;
            if (!molessh::PtyFrame::Decode(m_writtenWire.data() + off, m_writtenWire.size() - off, ft, pl, c)) {
                break;
            }
            off += c;
            if (ft == molessh::PtyFrameType::kData) {
                text.append(reinterpret_cast<const char*>(pl.data()), pl.size());
            }
        }
        return text;
    }

    [[nodiscard]] bool blocked() const noexcept { return m_blocked; }
    [[nodiscard]] size_t wouldBlockCount() const noexcept { return m_wouldBlockCount; }

private:
    bool m_closed{false};
    bool m_blocked{false};
    size_t m_wouldBlockCount{0};
    std::vector<uint8_t> m_writtenWire;
    std::function<void()> m_onReadable;
    std::function<void()> m_onWritable;
    std::function<void()> m_onClosed;
};

void TestPtySessionBackpressureAndInputBuffering() {
    std::cout << "[security_reliability_test] Testing Fix #7: PtySession backpressure & input buffering...\n";
    struct event_base* base = event_base_new();
    REQUIRE((base != nullptr));

    auto mock = std::make_shared<BackpressureMockStream>();
    bool sessionClosed = false;
    auto pty = std::make_shared<molessh::PtySession>(
        base, mock, "/bin/sh", 24, 80, [&](molessh::Session*) { sessionClosed = true; });
    REQUIRE((pty->start()));

    // 7A. Outbound burst (~3000 numbered lines) with repeated WOULD_BLOCK toggles -> zero lost lines
    const std::string outScript =
        "stty -echo\ni=0; while [ $i -lt 3000 ]; do printf 'LINE_%04d_ABCDEFGHIJKLMNOPQRSTUVWXYZ\\n' $i; "
        "i=$((i+1)); done; printf '__PTY_OUT_%s__\\n' DONE\n";
    const auto scriptFrame =
        molessh::PtyFrame::EncodeData(reinterpret_cast<const uint8_t*>(outScript.data()), outScript.size());
    pty->handleUtpData(scriptFrame.data(), scriptFrame.size());

    const auto dl1 = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    int tick = 0;
    while (std::chrono::steady_clock::now() < dl1) {
        if ((tick % 5) == 0) {
            mock->setBlocked(true);
        } else if ((tick % 5) == 3) {
            mock->setBlocked(false);
        }
        event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK);
        if (!mock->blocked() && mock->decodeAllPtyText().find("__PTY_OUT_DONE__") != std::string::npos) {
            break;
        }
        ++tick;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    mock->setBlocked(false);
    event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK);

    const std::string outText = mock->decodeAllPtyText();
    REQUIRE((mock->wouldBlockCount() > 0));
    for (int i = 0; i < 3000; ++i) {
        char expected[64];
        std::snprintf(expected, sizeof(expected), "LINE_%04d_ABCDEFGHIJKLMNOPQRSTUVWXYZ", i);
        REQUIRE((outText.find(expected) != std::string::npos));
    }

    // 7B. Inbound burst (2000 short lines = ~60 KiB > kernel TTY buffer) -> zero dropped lines via EV_WRITE queue
    const std::string catCmd = "cat\n";
    const auto catFrame = molessh::PtyFrame::EncodeData(reinterpret_cast<const uint8_t*>(catCmd.data()), catCmd.size());
    pty->handleUtpData(catFrame.data(), catFrame.size());

    std::string bulkInput;
    bulkInput.reserve(2000 * 32);
    for (int i = 0; i < 2000; ++i) {
        char line[64];
        std::snprintf(line, sizeof(line), "IN_%04d_0123456789ABCDEF\n", i);
        bulkInput += line;
    }
    // Split across several handleUtpData calls; kernel buffer will return EAGAIN so m_writeEvent flushes the rest
    for (size_t off = 0; off < bulkInput.size(); off += 8192) {
        const size_t chunk = (std::min)(size_t{8192}, bulkInput.size() - off);
        const auto f = molessh::PtyFrame::EncodeData(reinterpret_cast<const uint8_t*>(bulkInput.data() + off), chunk);
        pty->handleUtpData(f.data(), f.size());
    }
    const std::string endMarker = "__PTY_IN_END__\n";
    const auto endFrame =
        molessh::PtyFrame::EncodeData(reinterpret_cast<const uint8_t*>(endMarker.data()), endMarker.size());
    pty->handleUtpData(endFrame.data(), endFrame.size());

    const auto dl2 = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    while (std::chrono::steady_clock::now() < dl2) {
        event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK);
        if (mock->decodeAllPtyText().find("__PTY_IN_END__") != std::string::npos) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    const std::string inEchoText = mock->decodeAllPtyText();
    for (int i = 0; i < 2000; ++i) {
        char expected[64];
        std::snprintf(expected, sizeof(expected), "IN_%04d_0123456789ABCDEF", i);
        REQUIRE((inEchoText.find(expected) != std::string::npos));
    }

    pty->stop();
    pty.reset();
    event_base_free(base);
    std::cout << "[security_reliability_test] Fix #7 PASSED.\n";
}
#endif  // !MOLESSH_OS_WINDOWS

// Fix #2 regression: SSH host key verification (TOFU, match, MITM mismatch, peer isolation, port isolation)
void TestSshHostKeyVerification() {
    std::cout << "[security_reliability_test] Testing Fix #2: SSH host key verification (known_hosts)...\n";
    libssh2_init(0);
    LIBSSH2_SESSION* session = libssh2_session_init();
    REQUIRE((session != nullptr));

    namespace fs = std::filesystem;
    const fs::path tmpDir = fs::temp_directory_path() / "molessh_hostkey_test";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    const std::string knownHostsPath = (tmpDir / "known_hosts").string();

    std::array<uint8_t, 32> key1{};
    std::array<uint8_t, 32> key2{};
    for (size_t i = 0; i < 32; ++i) {
        key1[i] = static_cast<uint8_t>(i + 1);
        key2[i] = static_cast<uint8_t>(0xA0 + i);
    }

    const std::string fp1 = molessh::SshHostKeyVerifier::FormatSha256Fingerprint(key1.data(), key1.size());
    REQUIRE((fp1.rfind("SHA256:", 0) == 0));
    REQUIRE((fp1.find('=') == std::string::npos));

    const std::string labelA = molessh::SshHostKeyVerifier::BuildHostLabel("node-a-1234", "127.0.0.1");
    const std::string labelB = molessh::SshHostKeyVerifier::BuildHostLabel("node-b-5678", "127.0.0.1");
    REQUIRE((labelA != labelB));

    // 1. Unknown key + non-interactive (reject) -> kRejected
    bool promptCalled = false;
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelA, 22, key1.data(), key1.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [&](const molessh::HostKeyPromptInfo&) {
                   promptCalled = true;
                   return false;
               }) == molessh::HostKeyVerifyStatus::kRejected));
    REQUIRE((promptCalled));
    REQUIRE((!fs::exists(knownHostsPath)));

    // 2. Unknown key + interactive trust -> kAddedAndTrusted (saved with 0600)
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelA, 22, key1.data(), key1.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [&](const molessh::HostKeyPromptInfo& info) {
                   REQUIRE(info.keyTypeName == "ED25519");
                   REQUIRE(info.sha256Fingerprint == fp1);
                   return true;
               }) == molessh::HostKeyVerifyStatus::kAddedAndTrusted));
    REQUIRE((fs::exists(knownHostsPath)));
#if !defined(MOLESSH_OS_WINDOWS)
    struct stat st{};
    REQUIRE((::stat(knownHostsPath.c_str(), &st) == 0));
    REQUIRE(((st.st_mode & 0777) == 0600));
#endif

    // 3. Subsequent verification matches silently without prompting
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelA, 22, key1.data(), key1.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [&](const molessh::HostKeyPromptInfo&) -> bool {
                   FAIL("Prompt must not fire on known matching key");
                   return false;
               }) == molessh::HostKeyVerifyStatus::kMatch));

    // 4. MITM changed key for same peer+port -> hard kMismatch without prompting
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelA, 22, key2.data(), key2.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [&](const molessh::HostKeyPromptInfo&) -> bool {
                   FAIL("Prompt must not fire on MITM mismatch");
                   return true;
               }) == molessh::HostKeyVerifyStatus::kMismatch));

    // 5. Different node with same 127.0.0.1:22 is isolated (kRejected first, NOT kMismatch)
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelB, 22, key2.data(), key2.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [](const molessh::HostKeyPromptInfo&) { return false; }) == molessh::HostKeyVerifyStatus::kRejected));
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelB, 22, key2.data(), key2.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [](const molessh::HostKeyPromptInfo&) { return true; }) ==
           molessh::HostKeyVerifyStatus::kAddedAndTrusted));
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelA, 22, key1.data(), key1.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [](const molessh::HostKeyPromptInfo&) { return false; }) == molessh::HostKeyVerifyStatus::kMatch));
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelB, 22, key2.data(), key2.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [](const molessh::HostKeyPromptInfo&) { return false; }) == molessh::HostKeyVerifyStatus::kMatch));

    // 6. Different port on same node is isolated (port 2222 does not collide with port 22)
    REQUIRE((molessh::SshHostKeyVerifier::VerifyOrTrust(
               session, knownHostsPath, labelA, 2222, key2.data(), key2.size(), LIBSSH2_HOSTKEY_TYPE_ED25519,
               [](const molessh::HostKeyPromptInfo&) { return false; }) == molessh::HostKeyVerifyStatus::kRejected));

    libssh2_session_free(session);
    fs::remove_all(tmpDir, ec);
    std::cout << "[security_reliability_test] Fix #2 PASSED.\n";
}

}  // namespace

static int run_existing_test() {
    molessh::Logger::GetInstance().init((std::filesystem::temp_directory_path() / "molessh_sec_rel_logs").string(),
                                        molessh::LogLevel::kWarn, false);

    TestTcpStreamResourceCleanupAfterRemoteEof();
    TestJumpHostSecurityEnforcement();
    TestAsyncTcpConnectAndAutoFallback();
#if !defined(MOLESSH_OS_WINDOWS)
    TestPtySessionBackpressureAndInputBuffering();
#endif
    TestSshHostKeyVerification();

    std::cout << "[security_reliability_test] All security & reliability regression tests PASSED!\n";
    return 0;
}

TEST_CASE("security_reliability_test", "[regression]") {
    REQUIRE(run_existing_test() == 0);
}

TEST_CASE("session manager tolerates a synchronous close while reading", "[regression]") {
    class ReentrantStream final : public molessh::IMoleStream {
    public:
        molessh::StreamTransportType transportType() const noexcept override { return molessh::StreamTransportType::kTcp; }
        uint32_t streamId() const noexcept override { return 42; }
        utp_status_t read(void*, size_t, size_t* n) override {
            *n = 0;
            auto callback = onClosed;
            if (callback) callback();
            return UTP_STATUS_CLOSED;
        }
        utp_status_t write(const void*, size_t) override { return UTP_STATUS_OK; }
        void setOnReadable(std::function<void()> cb) override { onReadable = std::move(cb); }
        void setOnWritable(std::function<void()>) override {}
        void setOnClosed(std::function<void()> cb) override { onClosed = std::move(cb); }
        void shutdown(bool = false) override {}
        void close() override { closed = true; }
        bool isClosed() const noexcept override { return closed; }
        std::function<void()> onReadable;
        std::function<void()> onClosed;
        bool closed{false};
    };
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    {
        molessh::DaemonConfig config;
        molessh::Ed25519KeyPair key{};
        molessh::SessionManager manager(base, config, key);
        auto stream = std::make_shared<ReentrantStream>();
        manager.handleIncomingStream(stream);
        auto readable = stream->onReadable;
        REQUIRE(readable);
        readable();
        REQUIRE(stream->closed);
    }
    event_base_free(base);
}

TEST_CASE("TCP stream reports closure once when EOF callback shuts down writing", "[regression]") {
    auto [client, server] = CreateLoopbackTcpPair();
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    auto stream = std::make_shared<molessh::TcpStreamWrapper>(base, server);
    int closed = 0;
    stream->setOnClosed([&] { ++closed; });
    stream->setOnReadable([&] {
        char byte;
        size_t n = 0;
        if (stream->read(&byte, sizeof(byte), &n) == UTP_STATUS_CLOSED) stream->shutdown(true);
    });
    REQUIRE(::shutdown(client, SHUT_WR) == 0);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (closed == 0 && std::chrono::steady_clock::now() < deadline) {
        event_base_loop(base, EVLOOP_NONBLOCK);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    REQUIRE(closed == 1);
    REQUIRE(stream->isClosed());
    stream.reset();
    evutil_closesocket(client);
    event_base_free(base);
}
