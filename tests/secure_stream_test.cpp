#include <catch2/catch.hpp>
#include <event2/event.h>
#include <event2/util.h>
#include <monocypher.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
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
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "molessh/config.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/logger.hpp"
#include "molessh/protocol.hpp"
#include "molessh/secure_stream.hpp"
#include "molessh/stream.hpp"
#include "session_manager.hpp"

namespace {

// ============================================================================
// In-memory bidirectional IMoleStream pair with wire capture & backpressure
// ============================================================================

struct MockWireEndpoint {
    std::deque<uint8_t> inbox;
    bool closed{false};
    bool writeBlocked{false};
    bool deferReadable{false};
    std::function<void()> onReadable;
    std::function<void()> onWritable;
    std::function<void()> onClosed;
    std::vector<uint8_t> sentWireCapture;
    size_t maxWriteChunk{0};  // 0 = unlimited
    std::function<void(std::vector<uint8_t>&)> outboundMutator;
};

class MockMoleStream : public molessh::IMoleStream {
public:
    MockMoleStream(molessh::StreamTransportType type, uint32_t id, std::shared_ptr<MockWireEndpoint> self,
                   std::shared_ptr<MockWireEndpoint> peer)
        : m_type(type), m_id(id), m_self(std::move(self)), m_peer(std::move(peer)) {}

    ~MockMoleStream() override { close(); }

    [[nodiscard]] molessh::StreamTransportType transportType() const noexcept override { return m_type; }
    [[nodiscard]] uint32_t streamId() const noexcept override { return m_id; }

    utp_status_t read(void* buffer, size_t capacity, size_t* outLength) override {
        if (outLength != nullptr) *outLength = 0;
        if (m_self->inbox.empty()) {
            return m_self->closed ? UTP_STATUS_CLOSED : UTP_STATUS_WOULD_BLOCK;
        }
        const size_t n = (std::min)(capacity, m_self->inbox.size());
        auto* dst = static_cast<uint8_t*>(buffer);
        for (size_t i = 0; i < n; ++i) {
            dst[i] = m_self->inbox.front();
            m_self->inbox.pop_front();
        }
        if (outLength != nullptr) *outLength = n;
        return UTP_STATUS_OK;
    }

    utp_status_t write(const void* data, size_t length) override {
        if (m_self->closed || m_peer->closed) {
            return UTP_STATUS_CLOSED;
        }
        if (m_self->writeBlocked) {
            return UTP_STATUS_WOULD_BLOCK;
        }
        if (length == 0) {
            return UTP_STATUS_OK;
        }
        const size_t sendLen =
            (m_self->maxWriteChunk > 0) ? (std::min)(length, m_self->maxWriteChunk) : length;
        const auto* src = static_cast<const uint8_t*>(data);
        std::vector<uint8_t> packet(src, src + sendLen);
        if (m_self->outboundMutator) {
            m_self->outboundMutator(packet);
        }
        m_self->sentWireCapture.insert(m_self->sentWireCapture.end(), packet.begin(), packet.end());
        m_peer->inbox.insert(m_peer->inbox.end(), packet.begin(), packet.end());
        if (sendLen < length) {
            // Note: IMoleStream callers expect atomic acceptance or WOULD_BLOCK, so keep maxWriteChunk unused
            // when mocking IMoleStream::write semantics; backpressure is tested via writeBlocked toggle.
        }
        if (!m_peer->deferReadable && m_peer->onReadable) {
            auto cb = m_peer->onReadable;
            cb();
        }
        return UTP_STATUS_OK;
    }

    void setOnReadable(std::function<void()> cb) override { m_self->onReadable = std::move(cb); }
    void setOnWritable(std::function<void()> cb) override { m_self->onWritable = std::move(cb); }
    void setOnClosed(std::function<void()> cb) override { m_self->onClosed = std::move(cb); }

    void shutdown(bool writeOnly) override {
        if (!writeOnly) {
            close();
        }
    }

    void close() override {
        if (!m_self->closed) {
            m_self->closed = true;
            m_peer->closed = true;
            if (m_peer->onClosed) {
                auto cb = m_peer->onClosed;
                cb();
            }
        }
    }

    [[nodiscard]] bool isClosed() const noexcept override { return m_self->closed; }

    void setWriteBlocked(bool blocked) {
        const bool wasBlocked = m_self->writeBlocked;
        m_self->writeBlocked = blocked;
        if (wasBlocked && !blocked && m_self->onWritable) {
            auto cb = m_self->onWritable;
            cb();
        }
    }

    void injectInbound(const std::vector<uint8_t>& bytes, bool fireReadable = true) {
        m_self->inbox.insert(m_self->inbox.end(), bytes.begin(), bytes.end());
        if (fireReadable && m_self->onReadable) {
            auto cb = m_self->onReadable;
            cb();
        }
    }

    [[nodiscard]] const std::vector<uint8_t>& sentWireCapture() const noexcept { return m_self->sentWireCapture; }
    [[nodiscard]] const std::deque<uint8_t>& peerInbox() const noexcept { return m_peer->inbox; }

private:
    molessh::StreamTransportType m_type;
    uint32_t m_id;
    std::shared_ptr<MockWireEndpoint> m_self;
    std::shared_ptr<MockWireEndpoint> m_peer;
};

struct MockPair {
    std::shared_ptr<MockWireEndpoint> aEp{std::make_shared<MockWireEndpoint>()};
    std::shared_ptr<MockWireEndpoint> bEp{std::make_shared<MockWireEndpoint>()};
    std::shared_ptr<MockMoleStream> a;
    std::shared_ptr<MockMoleStream> b;

    explicit MockPair(molessh::StreamTransportType type = molessh::StreamTransportType::kUtp)
        : a(std::make_shared<MockMoleStream>(type, 1, aEp, bEp)),
          b(std::make_shared<MockMoleStream>(type, 1, bEp, aEp)) {}
};

bool ContainsBytes(const std::vector<uint8_t>& haystack, std::string_view needle) {
    if (needle.empty() || haystack.size() < needle.size()) {
        return false;
    }
    const auto* nBegin = reinterpret_cast<const uint8_t*>(needle.data());
    return std::search(haystack.begin(), haystack.end(), nBegin, nBegin + needle.size()) != haystack.end();
}

void ReadAllPlain(const std::shared_ptr<molessh::IMoleStream>& s, std::vector<uint8_t>& out) {
    uint8_t buf[4096];
    for (;;) {
        size_t n = 0;
        const utp_status_t st = s->read(buf, sizeof(buf), &n);
        if (st == UTP_STATUS_OK && n > 0) {
            out.insert(out.end(), buf, buf + n);
        } else {
            break;
        }
    }
}

void CompleteHandshake(const molessh::Ed25519KeyPair& clientKp, const molessh::Ed25519KeyPair& serverKp,
                       molessh::SecureSessionKeys& outClientKeys, molessh::SecureSessionKeys& outServerKeys) {
    molessh::SecureClientHandshake clientKex(clientKp, molessh::MakeExpectedPeerKeyVerifier(serverKp.publicKey));
    molessh::SecureServerHandshake serverKex(serverKp, molessh::MakeExpectedPeerKeyVerifier(clientKp.publicKey));

    std::vector<uint8_t> clientHello;
    std::string err;
    REQUIRE((clientKex.buildClientHello(clientHello, &err)));

    size_t consumed = 0;
    std::vector<uint8_t> serverHello;
    REQUIRE((serverKex.processClientHello(clientHello.data(), clientHello.size(), consumed, serverHello, &err) ==
           molessh::HandshakeStepResult::kComplete));
    REQUIRE((consumed == clientHello.size()));

    std::vector<uint8_t> clientAuth;
    REQUIRE((clientKex.processServerHello(serverHello.data(), serverHello.size(), consumed, clientAuth, outClientKeys,
                                          &err) == molessh::HandshakeStepResult::kComplete));
    REQUIRE((consumed == serverHello.size()));

    REQUIRE((serverKex.processClientAuth(clientAuth.data(), clientAuth.size(), consumed, outServerKeys, &err) ==
           molessh::HandshakeStepResult::kComplete));
    REQUIRE((consumed == clientAuth.size()));
}

// ============================================================================
// Loopback TCP helpers (POSIX / Winsock)
// ============================================================================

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

// ============================================================================
// Tests
// ============================================================================

void TestMockStreamRoundTripChunkingAndBackpressure() {
    std::cout << "[secure_stream_test] Running mock stream round-trip, chunking & backpressure tests...\n";
    molessh::Ed25519KeyPair sharedKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(sharedKp)));

    molessh::SecureSessionKeys clientKeys{};
    molessh::SecureSessionKeys serverKeys{};
    CompleteHandshake(sharedKp, sharedKp, clientKeys, serverKeys);

    MockPair wire(molessh::StreamTransportType::kUtp);
    auto clientEnc = molessh::EncryptedStreamWrapper::Create(wire.a, clientKeys);
    auto serverEnc = molessh::EncryptedStreamWrapper::Create(wire.b, serverKeys);
    REQUIRE((clientEnc != nullptr && serverEnc != nullptr));
    REQUIRE((clientEnc->transportType() == molessh::StreamTransportType::kUtp));

    std::atomic<bool> serverWritableNotified{false};
    clientEnc->setOnWritable([&]() { serverWritableNotified = true; });

    // Large payload (>64 KiB) spanning multiple 16 KiB records, plus backpressure WOULD_BLOCK
    std::vector<uint8_t> bigMsg(70000);
    for (size_t i = 0; i < bigMsg.size(); ++i) {
        bigMsg[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFF);
    }

    wire.a->setWriteBlocked(true);
    REQUIRE((clientEnc->write(bigMsg.data(), bigMsg.size()) == UTP_STATUS_OK));
    // Nothing reached wire yet while blocked; verify release + onWritable flushes cleanly
    REQUIRE((wire.a->sentWireCapture().empty()));
    wire.a->setWriteBlocked(false);
    REQUIRE((serverWritableNotified.load()));

    std::vector<uint8_t> serverPlain;
    ReadAllPlain(serverEnc, serverPlain);
    REQUIRE((serverPlain == bigMsg));

    // Reverse direction S->C with sensitive token string
    const std::string reply = "SECRET_REPLY_PAYLOAD_987654321";
    REQUIRE((serverEnc->write(reply.data(), reply.size()) == UTP_STATUS_OK));
    REQUIRE((!ContainsBytes(wire.b->sentWireCapture(), reply)));

    std::vector<uint8_t> clientPlain;
    ReadAllPlain(clientEnc, clientPlain);
    REQUIRE((std::string(clientPlain.begin(), clientPlain.end()) == reply));
    std::cout << "[secure_stream_test] Mock stream round-trip & backpressure PASSED.\n";
}

void TestPipelinedClientAuthAndEncryptedData() {
    std::cout << "[secure_stream_test] Running pipelined ClientAuth + initial ciphertext test...\n";
    molessh::Ed25519KeyPair kp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kp)));

    molessh::SecureClientHandshake clientKex(kp, molessh::MakeExpectedPeerKeyVerifier(kp.publicKey));
    molessh::SecureServerHandshake serverKex(kp, molessh::MakeExpectedPeerKeyVerifier(kp.publicKey));

    std::vector<uint8_t> clientHello;
    REQUIRE((clientKex.buildClientHello(clientHello)));

    size_t consumed = 0;
    std::vector<uint8_t> serverHello;
    REQUIRE((serverKex.processClientHello(clientHello.data(), clientHello.size(), consumed, serverHello) ==
           molessh::HandshakeStepResult::kComplete));

    std::vector<uint8_t> clientAuth;
    molessh::SecureSessionKeys clientKeys{};
    REQUIRE((clientKex.processServerHello(serverHello.data(), serverHello.size(), consumed, clientAuth, clientKeys) ==
           molessh::HandshakeStepResult::kComplete));

    MockPair wire(molessh::StreamTransportType::kTcp);
    auto clientEnc = molessh::EncryptedStreamWrapper::Create(wire.a, clientKeys);
    REQUIRE((clientEnc->transportType() == molessh::StreamTransportType::kTcp));
    const std::string earlySecret = "PIPELINED_TOKEN_EARLY_DATA";
    REQUIRE((clientEnc->write(earlySecret.data(), earlySecret.size()) == UTP_STATUS_OK));

    // Combine ClientAuth + encrypted record into a single buffer received by server
    std::vector<uint8_t> combined = clientAuth;
    while (!wire.bEp->inbox.empty()) {
        combined.push_back(wire.bEp->inbox.front());
        wire.bEp->inbox.pop_front();
    }
    REQUIRE((!ContainsBytes(combined, earlySecret)));

    molessh::SecureSessionKeys serverKeys{};
    REQUIRE((serverKex.processClientAuth(combined.data(), combined.size(), consumed, serverKeys) ==
           molessh::HandshakeStepResult::kComplete));
    REQUIRE((consumed == molessh::kSecureClientAuthSize));
    std::vector<uint8_t> trailing(combined.begin() + consumed, combined.end());
    REQUIRE((!trailing.empty()));

    auto serverEnc = molessh::EncryptedStreamWrapper::Create(wire.b, serverKeys, trailing);
    std::vector<uint8_t> decrypted;
    ReadAllPlain(serverEnc, decrypted);
    REQUIRE((std::string(decrypted.begin(), decrypted.end()) == earlySecret));
    std::cout << "[secure_stream_test] Pipelined ClientAuth + ciphertext PASSED.\n";
}

void TestHandshakeSecurityRejections() {
    std::cout << "[secure_stream_test] Running handshake security rejection tests...\n";
    molessh::Ed25519KeyPair kpA{};
    molessh::Ed25519KeyPair kpB{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kpA)));
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kpB)));

    // 1. Wrong server identity key rejected by client
    {
        molessh::SecureClientHandshake clientKex(kpA, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        molessh::SecureServerHandshake serverKex(kpB, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        std::vector<uint8_t> ch;
        REQUIRE((clientKex.buildClientHello(ch)));
        size_t consumed = 0;
        std::vector<uint8_t> sh;
        REQUIRE((serverKex.processClientHello(ch.data(), ch.size(), consumed, sh) ==
               molessh::HandshakeStepResult::kComplete));
        std::vector<uint8_t> ca;
        molessh::SecureSessionKeys ck{};
        REQUIRE((clientKex.processServerHello(sh.data(), sh.size(), consumed, ca, ck) ==
               molessh::HandshakeStepResult::kFailed));
    }

    // 2. Wrong client identity key rejected by server
    {
        molessh::SecureClientHandshake clientKex(kpB, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        molessh::SecureServerHandshake serverKex(kpA, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        std::vector<uint8_t> ch;
        REQUIRE((clientKex.buildClientHello(ch)));
        size_t consumed = 0;
        std::vector<uint8_t> sh;
        REQUIRE((serverKex.processClientHello(ch.data(), ch.size(), consumed, sh) ==
               molessh::HandshakeStepResult::kComplete));
        std::vector<uint8_t> ca;
        molessh::SecureSessionKeys ck{};
        REQUIRE((clientKex.processServerHello(sh.data(), sh.size(), consumed, ca, ck) ==
               molessh::HandshakeStepResult::kComplete));
        molessh::SecureSessionKeys sk{};
        REQUIRE((serverKex.processClientAuth(ca.data(), ca.size(), consumed, sk) ==
               molessh::HandshakeStepResult::kFailed));
    }

    // 3. MITM tampering serverEphPub breaks ServerHello signature
    {
        molessh::SecureClientHandshake clientKex(kpA, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        molessh::SecureServerHandshake serverKex(kpA, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        std::vector<uint8_t> ch;
        REQUIRE((clientKex.buildClientHello(ch)));
        size_t consumed = 0;
        std::vector<uint8_t> sh;
        REQUIRE((serverKex.processClientHello(ch.data(), ch.size(), consumed, sh) ==
               molessh::HandshakeStepResult::kComplete));
        sh[6] ^= 0x01;  // flip bit in serverEphPub
        std::vector<uint8_t> ca;
        molessh::SecureSessionKeys ck{};
        REQUIRE((clientKex.processServerHello(sh.data(), sh.size(), consumed, ca, ck) ==
               molessh::HandshakeStepResult::kFailed));
    }

    // 4. Same-key reflection attack: copy ServerHello's signature into ClientAuth
    {
        molessh::SecureClientHandshake clientKex(kpA, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        molessh::SecureServerHandshake serverKex(kpA, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        std::vector<uint8_t> ch;
        REQUIRE((clientKex.buildClientHello(ch)));
        size_t consumed = 0;
        std::vector<uint8_t> sh;
        REQUIRE((serverKex.processClientHello(ch.data(), ch.size(), consumed, sh) ==
               molessh::HandshakeStepResult::kComplete));
        // Build forged ClientAuth using serverIdPub and serverSig from ServerHello
        std::vector<uint8_t> forgedCa;
        forgedCa.insert(forgedCa.end(), molessh::kSecureMagic.begin(), molessh::kSecureMagic.end());
        forgedCa.push_back(molessh::kSecureVersion);
        forgedCa.push_back(molessh::kSecureMsgClientAuth);
        forgedCa.insert(forgedCa.end(), kpA.publicKey.begin(), kpA.publicKey.end());
        forgedCa.insert(forgedCa.end(), sh.end() - 64, sh.end());
        molessh::SecureSessionKeys sk{};
        REQUIRE((serverKex.processClientAuth(forgedCa.data(), forgedCa.size(), consumed, sk) ==
               molessh::HandshakeStepResult::kFailed));
    }

    // 5. Low-order all-zero X25519 clientEphPub rejected by server
    {
        molessh::SecureServerHandshake serverKex(kpA, molessh::MakeExpectedPeerKeyVerifier(kpA.publicKey));
        std::vector<uint8_t> badCh;
        badCh.insert(badCh.end(), molessh::kSecureMagic.begin(), molessh::kSecureMagic.end());
        badCh.push_back(molessh::kSecureVersion);
        badCh.push_back(molessh::kSecureMsgClientHello);
        badCh.insert(badCh.end(), 32, 0x00);  // all-zero low-order X25519 pubkey
        badCh.insert(badCh.end(), 32, 0xAA);  // nonce
        size_t consumed = 0;
        std::vector<uint8_t> sh;
        REQUIRE((serverKex.processClientHello(badCh.data(), badCh.size(), consumed, sh) ==
               molessh::HandshakeStepResult::kFailed));
    }
    std::cout << "[secure_stream_test] Handshake security rejection tests PASSED.\n";
}

void TestRecordIntegrityReplayAndReordering() {
    std::cout << "[secure_stream_test] Running AEAD integrity, replay & reordering tests...\n";
    molessh::Ed25519KeyPair kp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(kp)));

    auto makeConnectedPair = [&](MockPair& wire, std::shared_ptr<molessh::EncryptedStreamWrapper>& c,
                                 std::shared_ptr<molessh::EncryptedStreamWrapper>& s) {
        molessh::SecureSessionKeys ck{}, sk{};
        CompleteHandshake(kp, kp, ck, sk);
        wire.bEp->deferReadable = true;
        c = molessh::EncryptedStreamWrapper::Create(wire.a, ck);
        s = molessh::EncryptedStreamWrapper::Create(wire.b, sk);
    };

    // 1. Single-bit flip in ciphertext -> fail-closed
    {
        MockPair wire;
        std::shared_ptr<molessh::EncryptedStreamWrapper> c, s;
        makeConnectedPair(wire, c, s);
        std::atomic<bool> closedNotified{false};
        s->setOnClosed([&]() { closedNotified = true; });
        REQUIRE((c->write("hello", 5) == UTP_STATUS_OK));
        REQUIRE((!wire.bEp->inbox.empty()));
        wire.bEp->inbox[molessh::kSecureRecordHeaderSize] ^= 0x80;
        uint8_t buf[64];
        size_t n = 0;
        REQUIRE((s->read(buf, sizeof(buf), &n) == UTP_STATUS_IO));
        REQUIRE((s->isClosed() && s->hasFailed() && closedNotified.load()));
    }

    // 2. Flip in Poly1305 MAC -> fail-closed
    {
        MockPair wire;
        std::shared_ptr<molessh::EncryptedStreamWrapper> c, s;
        makeConnectedPair(wire, c, s);
        REQUIRE((c->write("hello", 5) == UTP_STATUS_OK));
        wire.bEp->inbox.back() ^= 0x01;
        uint8_t buf[64];
        size_t n = 0;
        REQUIRE((s->read(buf, sizeof(buf), &n) == UTP_STATUS_IO));
        REQUIRE((s->hasFailed()));
    }

    // 3. Flip in record type (AAD) -> fail-closed immediately
    {
        MockPair wire;
        std::shared_ptr<molessh::EncryptedStreamWrapper> c, s;
        makeConnectedPair(wire, c, s);
        REQUIRE((c->write("hello", 5) == UTP_STATUS_OK));
        wire.bEp->inbox[0] = 0x02;
        uint8_t buf[64];
        size_t n = 0;
        REQUIRE((s->read(buf, sizeof(buf), &n) == UTP_STATUS_IO));
        REQUIRE((s->hasFailed()));
    }

    // 4. Oversized record length header (> 16384) -> immediate fail-closed
    {
        MockPair wire;
        std::shared_ptr<molessh::EncryptedStreamWrapper> c, s;
        makeConnectedPair(wire, c, s);
        std::vector<uint8_t> badRec = {molessh::kSecureRecordTypeData, 0x00, 0x01, 0x00, 0x00};  // len = 65536
        wire.b->injectInbound(badRec, false);
        uint8_t buf[64];
        size_t n = 0;
        REQUIRE((s->read(buf, sizeof(buf), &n) == UTP_STATUS_IO));
        REQUIRE((s->hasFailed()));
    }

    // 5. Record replay (re-sending record 0 after record 0) -> fail-closed
    {
        MockPair wire;
        std::shared_ptr<molessh::EncryptedStreamWrapper> c, s;
        makeConnectedPair(wire, c, s);
        REQUIRE((c->write("rec0", 4) == UTP_STATUS_OK));
        std::vector<uint8_t> rec0Bytes(wire.bEp->inbox.begin(), wire.bEp->inbox.end());
        uint8_t buf[64];
        size_t n = 0;
        REQUIRE((s->read(buf, sizeof(buf), &n) == UTP_STATUS_OK && n == 4));
        wire.b->injectInbound(rec0Bytes, false);  // replay record 0 where seq=1 is expected
        REQUIRE((s->read(buf, sizeof(buf), &n) == UTP_STATUS_IO));
        REQUIRE((s->hasFailed()));
    }

    // 6. Record reordering (swapping record 0 and record 1) -> fail-closed
    {
        MockPair wire;
        std::shared_ptr<molessh::EncryptedStreamWrapper> c, s;
        makeConnectedPair(wire, c, s);
        REQUIRE((c->write("first", 5) == UTP_STATUS_OK));
        const size_t rec0Len = wire.bEp->inbox.size();
        REQUIRE((c->write("second", 6) == UTP_STATUS_OK));
        std::vector<uint8_t> all(wire.bEp->inbox.begin(), wire.bEp->inbox.end());
        wire.bEp->inbox.clear();
        std::vector<uint8_t> swapped;
        swapped.insert(swapped.end(), all.begin() + rec0Len, all.end());
        swapped.insert(swapped.end(), all.begin(), all.begin() + rec0Len);
        wire.b->injectInbound(swapped, false);
        uint8_t buf[64];
        size_t n = 0;
        REQUIRE((s->read(buf, sizeof(buf), &n) == UTP_STATUS_IO));
        REQUIRE((s->hasFailed()));
    }
    std::cout << "[secure_stream_test] AEAD integrity, replay & reordering tests PASSED.\n";
}

void TestLoopbackTcpSessionManagerEnforcement() {
    std::cout << "[secure_stream_test] Running loopback TCP SessionManager E2E tests...\n";
    molessh::Ed25519KeyPair identityKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(identityKp)));

    // Spin up a trivial loopback TCP echo server representing local SSHd for the plaintext kSsh test
    uint16_t echoPort = 0;
    evutil_socket_t echoListener = CreateLoopbackListener(echoPort);
    std::atomic<bool> stopEcho{false};
    std::thread echoThread([&]() {
        while (!stopEcho) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(echoListener, &rfds);
            timeval tv{0, 50000};
            if (::select(static_cast<int>(echoListener + 1), &rfds, nullptr, nullptr, &tv) <= 0) {
                continue;
            }
            evutil_socket_t conn = ::accept(echoListener, nullptr, nullptr);
            if (conn < 0) continue;
            uint8_t buf[256];
            const auto n = ::recv(conn, reinterpret_cast<char*>(buf), sizeof(buf), 0);
            if (n > 0) {
                SendAllSocket(conn, buf, static_cast<size_t>(n));
            }
            evutil_closesocket(conn);
        }
    });

    // Reserve an unused loopback port so kAuto unreachable SSH check is deterministic
    uint16_t closedPort = 0;
    {
        evutil_socket_t tmp = CreateLoopbackListener(closedPort);
        evutil_closesocket(tmp);
    }

    struct event_base* base = event_base_new();
    REQUIRE((base != nullptr));

    molessh::DaemonConfig cfg{};
    cfg.authToken = "secret_pty_token_42";
    cfg.defaultShell = "/bin/sh";
    cfg.localSshPort = echoPort;

    molessh::SessionManager mgr(base, cfg, identityKp);

    const auto wakePair = CreateLoopbackTcpPair();
    const evutil_socket_t wakeTx = wakePair.first;
    const evutil_socket_t wakeRx = wakePair.second;
    evutil_make_socket_nonblocking(wakeRx);

    struct LoopQueue {
        struct event_base* base{nullptr};
        molessh::SessionManager* mgr{nullptr};
        std::mutex mtx;
        std::vector<evutil_socket_t> incoming;
        bool stop{false};
        uint32_t nextId{0};
    } lq{base, &mgr, {}, {}, false, 0};

    struct event* wakeEv = event_new(base, wakeRx, EV_READ | EV_PERSIST,
        [](evutil_socket_t fd, short, void* arg) {
            auto* q = static_cast<LoopQueue*>(arg);
            char drain[64];
            while (::recv(fd, drain, sizeof(drain), 0) > 0) {
            }
            std::vector<evutil_socket_t> batch;
            bool shouldStop = false;
            {
                std::lock_guard<std::mutex> lock(q->mtx);
                batch.swap(q->incoming);
                shouldStop = q->stop;
            }
            for (evutil_socket_t sock : batch) {
                auto stream = std::make_shared<molessh::TcpStreamWrapper>(q->base, sock, ++q->nextId);
                q->mgr->handleIncomingStream(stream);
            }
            if (shouldStop) {
                event_base_loopbreak(q->base);
            }
        },
        &lq);
    REQUIRE((wakeEv != nullptr));
    REQUIRE((event_add(wakeEv, nullptr) == 0));

    // Keep event_base alive with a periodic timer
    struct event* keepAlive = event_new(base, -1, EV_PERSIST, [](evutil_socket_t, short, void*) {}, nullptr);
    const timeval tick{0, 20000};
    event_add(keepAlive, &tick);

    std::thread loopThread([&]() { event_base_dispatch(base); });

    auto enqueueServerSocket = [&](evutil_socket_t sfd) {
        {
            std::lock_guard<std::mutex> lock(lq.mtx);
            lq.incoming.push_back(sfd);
        }
        const char wakeByte = 'W';
        (void)::send(wakeTx, &wakeByte, 1, 0);
    };

    // Case 1: Plaintext kPty rejected with kModeNotSupported
    {
        auto [cfd, sfd] = CreateLoopbackTcpPair();
        enqueueServerSocket(sfd);

        molessh::HandshakeRequest req{};
        req.mode = molessh::ChannelMode::kPty;
        req.authToken = cfg.authToken;
        req.rows = 24;
        req.cols = 80;
        const auto bytes = req.serialize();
        REQUIRE((SendAllSocket(cfd, bytes.data(), bytes.size())));

        molessh::HandshakeResponse resp{};
        REQUIRE((RecvHandshakeResponseSocket(cfd, resp)));
        REQUIRE((resp.status == molessh::HandshakeStatus::kModeNotSupported));
        REQUIRE((resp.message.find("encrypted") != std::string::npos));
        evutil_closesocket(cfd);
    }

    // Case 2: Plaintext kAuto when SSH port is closed -> kModeNotSupported (NO PTY fallback!)
    {
        auto [cfd, sfd] = CreateLoopbackTcpPair();
        enqueueServerSocket(sfd);

        molessh::HandshakeRequest req{};
        req.mode = molessh::ChannelMode::kAuto;
        req.authToken = cfg.authToken;
        req.targetHost = "127.0.0.1";
        req.targetPort = closedPort;
        const auto bytes = req.serialize();
        REQUIRE((SendAllSocket(cfd, bytes.data(), bytes.size())));

        molessh::HandshakeResponse resp{};
        REQUIRE((RecvHandshakeResponseSocket(cfd, resp)));
        REQUIRE((resp.status == molessh::HandshakeStatus::kModeNotSupported));
        evutil_closesocket(cfd);
    }

    // Case 3: Plaintext kSsh continues working cleanly over TCP bridge
    {
        auto [cfd, sfd] = CreateLoopbackTcpPair();
        enqueueServerSocket(sfd);

        molessh::HandshakeRequest req{};
        req.mode = molessh::ChannelMode::kSsh;
        req.targetHost = "127.0.0.1";
        req.targetPort = echoPort;
        const auto bytes = req.serialize();
        REQUIRE((SendAllSocket(cfd, bytes.data(), bytes.size())));

        molessh::HandshakeResponse resp{};
        REQUIRE((RecvHandshakeResponseSocket(cfd, resp)));
        REQUIRE((resp.status == molessh::HandshakeStatus::kSuccess));
        REQUIRE((resp.negotiatedMode == molessh::ChannelMode::kSsh));

        const std::string sshProbe = "SSH-2.0-MOLE-TEST";
        REQUIRE((SendAllSocket(cfd, reinterpret_cast<const uint8_t*>(sshProbe.data()), sshProbe.size())));
        uint8_t echoed[64]{};
        REQUIRE((RecvExactTimeout(cfd, echoed, sshProbe.size())));
        REQUIRE((std::memcmp(echoed, sshProbe.data(), sshProbe.size()) == 0));
        evutil_closesocket(cfd);
    }

    // Case 4: Real loopback TCP encrypted handshake + PTY auth over TcpStreamWrapper + SessionManager
    {
        auto [cfd, sfd] = CreateLoopbackTcpPair();
        enqueueServerSocket(sfd);

        molessh::SecureClientHandshake clientKex(identityKp,
                                                 molessh::MakeExpectedPeerKeyVerifier(identityKp.publicKey));
        std::vector<uint8_t> clientHello;
        REQUIRE((clientKex.buildClientHello(clientHello)));
        REQUIRE((SendAllSocket(cfd, clientHello.data(), clientHello.size())));

        std::array<uint8_t, molessh::kSecureServerHelloSize> shBuf{};
        REQUIRE((RecvExactTimeout(cfd, shBuf.data(), shBuf.size())));

        size_t consumed = 0;
        std::vector<uint8_t> clientAuth;
        molessh::SecureSessionKeys clientKeys{};
        REQUIRE((clientKex.processServerHello(shBuf.data(), shBuf.size(), consumed, clientAuth, clientKeys) ==
               molessh::HandshakeStepResult::kComplete));
        REQUIRE((SendAllSocket(cfd, clientAuth.data(), clientAuth.size())));

        // Drive client EncryptedStreamWrapper over an in-process helper buffer using the loopback fd
        class BlockingFdStream : public molessh::IMoleStream {
        public:
            explicit BlockingFdStream(evutil_socket_t fd) : m_fd(fd) {}
            [[nodiscard]] molessh::StreamTransportType transportType() const noexcept override {
                return molessh::StreamTransportType::kTcp;
            }
            [[nodiscard]] uint32_t streamId() const noexcept override { return 999; }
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

        auto rawClient = std::make_shared<BlockingFdStream>(cfd);
        auto encClient = molessh::EncryptedStreamWrapper::Create(rawClient, clientKeys);

        // Wrong token -> kAuthFailed inside encrypted channel, retry with correct token -> kSuccess
        molessh::HandshakeRequest badReq{};
        badReq.mode = molessh::ChannelMode::kPty;
        badReq.authToken = "wrong_pty_token";
        badReq.rows = 24;
        badReq.cols = 80;
        const auto badBytes = badReq.serialize();
        REQUIRE((encClient->write(badBytes.data(), badBytes.size()) == UTP_STATUS_OK));

        auto readEncResponse = [&](molessh::HandshakeResponse& outResp, std::vector<uint8_t>& trailing) {
            std::vector<uint8_t> acc;
            const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (std::chrono::steady_clock::now() < dl) {
                uint8_t tmp[512];
                size_t n = 0;
                const utp_status_t st = encClient->read(tmp, sizeof(tmp), &n);
                if (st == UTP_STATUS_OK && n > 0) {
                    acc.insert(acc.end(), tmp, tmp + n);
                    if (molessh::HandshakeResponse::DeserializeWithTrailing(acc, outResp, trailing)) {
                        return true;
                    }
                } else {
                    REQUIRE((st == UTP_STATUS_OK || st == UTP_STATUS_WOULD_BLOCK));
                }
            }
            return false;
        };

        molessh::HandshakeResponse r1{};
        std::vector<uint8_t> trail1;
        REQUIRE((readEncResponse(r1, trail1)));
        REQUIRE((r1.status == molessh::HandshakeStatus::kAuthFailed));

        molessh::HandshakeRequest goodReq = badReq;
        goodReq.authToken = cfg.authToken;
        const auto goodBytes = goodReq.serialize();
        REQUIRE((encClient->write(goodBytes.data(), goodBytes.size()) == UTP_STATUS_OK));

        molessh::HandshakeResponse r2{};
        std::vector<uint8_t> ptyStreamBuf;
        REQUIRE((readEncResponse(r2, ptyStreamBuf)));
        REQUIRE((r2.status == molessh::HandshakeStatus::kSuccess));
        REQUIRE((r2.negotiatedMode == molessh::ChannelMode::kPty));

        // Send a PTY command and verify encrypted round-trip from real shell
        const std::string cmd = "echo __MOLE_ENC_LOOPBACK__\nexit\n";
        const auto ptyCmdFrame =
            molessh::PtyFrame::EncodeData(reinterpret_cast<const uint8_t*>(cmd.data()), cmd.size());
        REQUIRE((encClient->write(ptyCmdFrame.data(), ptyCmdFrame.size()) == UTP_STATUS_OK));

        std::string ptyOutput;
        const auto ptyDl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (std::chrono::steady_clock::now() < ptyDl) {
            uint8_t tmp[1024];
            size_t n = 0;
            const utp_status_t st = encClient->read(tmp, sizeof(tmp), &n);
            if (st == UTP_STATUS_OK && n > 0) {
                ptyStreamBuf.insert(ptyStreamBuf.end(), tmp, tmp + n);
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
                        ptyOutput.append(reinterpret_cast<const char*>(pl.data()), pl.size());
                    }
                }
                if (off > 0) {
                    ptyStreamBuf.erase(ptyStreamBuf.begin(), ptyStreamBuf.begin() + off);
                }
                if (ptyOutput.find("__MOLE_ENC_LOOPBACK__") != std::string::npos) {
                    break;
                }
            } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
                break;
            }
        }
        REQUIRE((ptyOutput.find("__MOLE_ENC_LOOPBACK__") != std::string::npos));

        encClient->close();
        evutil_closesocket(cfd);
    }

    // Stop reactor cleanly from loop thread
    {
        std::lock_guard<std::mutex> lock(lq.mtx);
        lq.stop = true;
    }
    const char stopByte = 'Q';
    (void)::send(wakeTx, &stopByte, 1, 0);
    loopThread.join();
    event_del(wakeEv);
    event_free(wakeEv);
    event_del(keepAlive);
    event_free(keepAlive);
    evutil_closesocket(wakeTx);
    evutil_closesocket(wakeRx);

    stopEcho = true;
    echoThread.join();
    evutil_closesocket(echoListener);
    event_base_free(base);

    std::cout << "[secure_stream_test] Loopback TCP SessionManager E2E tests PASSED.\n";
}

void TestWireTapZeroPlaintextLeakWithSessionManager() {
    std::cout << "[secure_stream_test] Running wire-tap zero plaintext leak test...\n";
    molessh::Ed25519KeyPair identityKp{};
    REQUIRE((molessh::CryptoUtil::GenerateEd25519KeyPair(identityKp)));

    struct event_base* base = event_base_new();
    REQUIRE((base != nullptr));

    molessh::DaemonConfig cfg{};
    cfg.authToken = "super_secret_token_never_cleartext";
    cfg.defaultShell = "/bin/sh";

    molessh::SessionManager mgr(base, cfg, identityKp);
    MockPair wire(molessh::StreamTransportType::kUtp);
    mgr.handleIncomingStream(wire.b);

    molessh::SecureClientHandshake clientKex(identityKp, molessh::MakeExpectedPeerKeyVerifier(identityKp.publicKey));
    std::vector<uint8_t> clientHello;
    REQUIRE((clientKex.buildClientHello(clientHello)));
    REQUIRE((wire.a->write(clientHello.data(), clientHello.size()) == UTP_STATUS_OK));

    // ServerHello is now in wire.a->self inbox
    std::vector<uint8_t> shBuf;
    while (!wire.aEp->inbox.empty()) {
        shBuf.push_back(wire.aEp->inbox.front());
        wire.aEp->inbox.pop_front();
    }
    size_t consumed = 0;
    std::vector<uint8_t> clientAuth;
    molessh::SecureSessionKeys clientKeys{};
    REQUIRE((clientKex.processServerHello(shBuf.data(), shBuf.size(), consumed, clientAuth, clientKeys) ==
           molessh::HandshakeStepResult::kComplete));
    REQUIRE((wire.a->write(clientAuth.data(), clientAuth.size()) == UTP_STATUS_OK));

    auto clientEnc = molessh::EncryptedStreamWrapper::Create(wire.a, clientKeys);

    // Send wrong token then right token, then PTY command, driving event_base briefly
    molessh::HandshakeRequest badReq{};
    badReq.mode = molessh::ChannelMode::kPty;
    badReq.authToken = "wrong_guess_never_cleartext";
    badReq.rows = 24;
    badReq.cols = 80;
    const auto badBytes = badReq.serialize();
    REQUIRE((clientEnc->write(badBytes.data(), badBytes.size()) == UTP_STATUS_OK));

    event_base_loop(base, EVLOOP_NONBLOCK);
    std::vector<uint8_t> r1Buf;
    ReadAllPlain(clientEnc, r1Buf);
    molessh::HandshakeResponse r1{};
    std::vector<uint8_t> t1;
    REQUIRE((molessh::HandshakeResponse::DeserializeWithTrailing(r1Buf, r1, t1)));
    REQUIRE((r1.status == molessh::HandshakeStatus::kAuthFailed));

    molessh::HandshakeRequest goodReq = badReq;
    goodReq.authToken = cfg.authToken;
    const auto goodBytes = goodReq.serialize();
    REQUIRE((clientEnc->write(goodBytes.data(), goodBytes.size()) == UTP_STATUS_OK));

    event_base_loop(base, EVLOOP_NONBLOCK);
    std::vector<uint8_t> r2Buf = t1;
    ReadAllPlain(clientEnc, r2Buf);
    molessh::HandshakeResponse r2{};
    std::vector<uint8_t> ptyBuf;
    REQUIRE((molessh::HandshakeResponse::DeserializeWithTrailing(r2Buf, r2, ptyBuf)));
    REQUIRE((r2.status == molessh::HandshakeStatus::kSuccess));

    const std::string ptySecret = "WIRETAP_SECRET_MARKER_777";
    const std::string cmd = "echo " + ptySecret + "\nexit\n";
    const auto cmdFrame = molessh::PtyFrame::EncodeData(reinterpret_cast<const uint8_t*>(cmd.data()), cmd.size());
    REQUIRE((clientEnc->write(cmdFrame.data(), cmdFrame.size()) == UTP_STATUS_OK));

    std::string ptyOutput;
    const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (std::chrono::steady_clock::now() < dl) {
        event_base_loop(base, EVLOOP_NONBLOCK);
        std::vector<uint8_t> more;
        ReadAllPlain(clientEnc, more);
        ptyBuf.insert(ptyBuf.end(), more.begin(), more.end());
        size_t off = 0;
        while (off < ptyBuf.size()) {
            molessh::PtyFrameType ft{};
            std::vector<uint8_t> pl;
            size_t c = 0;
            if (!molessh::PtyFrame::Decode(ptyBuf.data() + off, ptyBuf.size() - off, ft, pl, c)) {
                break;
            }
            off += c;
            if (ft == molessh::PtyFrameType::kData) {
                ptyOutput.append(reinterpret_cast<const char*>(pl.data()), pl.size());
            }
        }
        if (off > 0) {
            ptyBuf.erase(ptyBuf.begin(), ptyBuf.begin() + off);
        }
        if (ptyOutput.find(ptySecret) != std::string::npos) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    REQUIRE((ptyOutput.find(ptySecret) != std::string::npos));

    // Assert zero plaintext exposure across BOTH directions on raw wire captures!
    REQUIRE((!ContainsBytes(wire.a->sentWireCapture(), badReq.authToken)));
    REQUIRE((!ContainsBytes(wire.a->sentWireCapture(), cfg.authToken)));
    REQUIRE((!ContainsBytes(wire.a->sentWireCapture(), ptySecret)));
    REQUIRE((!ContainsBytes(wire.b->sentWireCapture(), ptySecret)));
    REQUIRE((!ContainsBytes(wire.b->sentWireCapture(), "PTY shell spawned")));

    clientEnc->close();
    mgr.removeStream(wire.b.get());
    event_base_free(base);
    std::cout << "[secure_stream_test] Wire-tap zero plaintext leak test PASSED.\n";
}

}  // namespace

static int run_existing_test() {
    molessh::Logger::GetInstance().init((std::filesystem::temp_directory_path() / "molessh_secure_logs").string(),
                                        molessh::LogLevel::kWarn, false);

    TestMockStreamRoundTripChunkingAndBackpressure();
    TestPipelinedClientAuthAndEncryptedData();
    TestHandshakeSecurityRejections();
    TestRecordIntegrityReplayAndReordering();
    TestLoopbackTcpSessionManagerEnforcement();
    TestWireTapZeroPlaintextLeakWithSessionManager();

    std::cout << "[secure_stream_test] All Secure Stream tests PASSED successfully!\n";
    return 0;
}

TEST_CASE("secure_stream_test", "[regression]") {
    REQUIRE(run_existing_test() == 0);
}
