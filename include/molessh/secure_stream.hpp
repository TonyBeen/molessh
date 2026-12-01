#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "molessh/crypto_util.hpp"
#include "molessh/stream.hpp"

namespace molessh {

// P2P authenticated encryption wire constants (distinct from plaintext 0x4D53 "MS")
inline constexpr std::array<uint8_t, 4> kSecureMagic = {'M', 'E', 'N', 'C'};
inline constexpr uint8_t kSecureVersion = 0x01;

inline constexpr uint8_t kSecureMsgClientHello = 0x01;
inline constexpr uint8_t kSecureMsgServerHello = 0x02;
inline constexpr uint8_t kSecureMsgClientAuth = 0x03;

inline constexpr size_t kSecureClientHelloSize = 4 + 1 + 1 + 32 + 32;            // 70 bytes
inline constexpr size_t kSecureServerHelloSize = 4 + 1 + 1 + 32 + 32 + 32 + 64;  // 166 bytes
inline constexpr size_t kSecureClientAuthSize = 4 + 1 + 1 + 32 + 64;             // 102 bytes

inline constexpr uint8_t kSecureRecordTypeData = 0x01;
inline constexpr size_t kSecureRecordHeaderSize = 5;  // type(1) + ciphertext_len(4)
inline constexpr size_t kSecureAeadTagSize = 16;
inline constexpr size_t kSecureMaxRecordPlaintext = 16384;

inline constexpr uint8_t kSecureDirectionC2S = 0x01;
inline constexpr uint8_t kSecureDirectionS2C = 0x02;

using PeerKeyVerifier = std::function<bool(const std::array<uint8_t, 32>& peerPubKey)>;

[[nodiscard]] PeerKeyVerifier MakeExpectedPeerKeyVerifier(const std::array<uint8_t, 32>& expectedPub);

[[nodiscard]] bool ConstantTimeEquals(std::string_view a, std::string_view b) noexcept;

enum class HandshakeStepResult {
    kNeedMoreData = 0,
    kComplete = 1,
    kFailed = 2
};

struct SecureSessionKeys {
    std::array<uint8_t, 32> txKey{};
    std::array<uint8_t, 32> rxKey{};
    std::array<uint8_t, 16> txNoncePrefix{};
    std::array<uint8_t, 16> rxNoncePrefix{};
    uint8_t txDir{0};
    uint8_t rxDir{0};
    std::array<uint8_t, 32> peerPublicKey{};

    SecureSessionKeys() = default;
    SecureSessionKeys(const SecureSessionKeys&) = default;
    SecureSessionKeys& operator=(const SecureSessionKeys&) = default;
    SecureSessionKeys(SecureSessionKeys&& other) noexcept;
    SecureSessionKeys& operator=(SecureSessionKeys&& other) noexcept;
    ~SecureSessionKeys();

    void wipe() noexcept;
};

class SecureClientHandshake {
public:
    SecureClientHandshake(Ed25519KeyPair localIdentity, PeerKeyVerifier peerVerifier);
    ~SecureClientHandshake();

    SecureClientHandshake(const SecureClientHandshake&) = delete;
    SecureClientHandshake& operator=(const SecureClientHandshake&) = delete;

    bool buildClientHello(std::vector<uint8_t>& outMsg, std::string* errOut = nullptr);

    HandshakeStepResult processServerHello(const uint8_t* data, size_t len, size_t& outConsumed,
                                           std::vector<uint8_t>& outClientAuth, SecureSessionKeys& outKeys,
                                           std::string* errOut = nullptr);

private:
    enum class State {
        kInitial = 0,
        kClientHelloSent = 1,
        kComplete = 2,
        kFailed = 3
    };

    void wipeSecrets() noexcept;

    Ed25519KeyPair m_localIdentity{};
    PeerKeyVerifier m_peerVerifier;
    State m_state{State::kInitial};
    std::array<uint8_t, 32> m_clientEphPriv{};
    std::array<uint8_t, 32> m_clientEphPub{};
    std::array<uint8_t, 32> m_clientNonce{};
};

class SecureServerHandshake {
public:
    SecureServerHandshake(Ed25519KeyPair localIdentity, PeerKeyVerifier peerVerifier);
    ~SecureServerHandshake();

    SecureServerHandshake(const SecureServerHandshake&) = delete;
    SecureServerHandshake& operator=(const SecureServerHandshake&) = delete;

    HandshakeStepResult processClientHello(const uint8_t* data, size_t len, size_t& outConsumed,
                                           std::vector<uint8_t>& outServerHello, std::string* errOut = nullptr);

    HandshakeStepResult processClientAuth(const uint8_t* data, size_t len, size_t& outConsumed,
                                          SecureSessionKeys& outKeys, std::string* errOut = nullptr);

private:
    enum class State {
        kExpectClientHello = 0,
        kExpectClientAuth = 1,
        kComplete = 2,
        kFailed = 3
    };

    void wipeSecrets() noexcept;

    Ed25519KeyPair m_localIdentity{};
    PeerKeyVerifier m_peerVerifier;
    State m_state{State::kExpectClientHello};
    std::array<uint8_t, 32> m_serverEphPriv{};
    std::array<uint8_t, 32> m_serverEphPub{};
    std::array<uint8_t, 32> m_serverNonce{};
    std::array<uint8_t, 32> m_sharedSecret{};
    std::array<uint8_t, 32> m_transcript1{};
};

class EncryptedStreamWrapper : public IMoleStream, public std::enable_shared_from_this<EncryptedStreamWrapper> {
public:
    static std::shared_ptr<EncryptedStreamWrapper> Create(std::shared_ptr<IMoleStream> inner,
                                                          const SecureSessionKeys& keys,
                                                          const std::vector<uint8_t>& initialCipherIn = {});

    ~EncryptedStreamWrapper() override;

    EncryptedStreamWrapper(const EncryptedStreamWrapper&) = delete;
    EncryptedStreamWrapper& operator=(const EncryptedStreamWrapper&) = delete;

    [[nodiscard]] StreamTransportType transportType() const noexcept override;
    [[nodiscard]] uint32_t streamId() const noexcept override;

    utp_status_t read(void* buffer, size_t capacity, size_t* outLength) override;
    utp_status_t write(const void* data, size_t length) override;

    void setOnReadable(std::function<void()> cb) override;
    void setOnWritable(std::function<void()> cb) override;
    void setOnClosed(std::function<void()> cb) override;

    void shutdown(bool writeOnly = false) override;
    void close() override;
    [[nodiscard]] bool isClosed() const noexcept override;
    [[nodiscard]] bool isDirect() const noexcept override;
    [[nodiscard]] std::string remoteAddress() const override;
    [[nodiscard]] uint16_t remotePort() const noexcept override;

    [[nodiscard]] const std::array<uint8_t, 32>& peerPublicKey() const noexcept { return m_peerPublicKey; }
    [[nodiscard]] bool hasFailed() const noexcept { return m_failed; }

private:
    EncryptedStreamWrapper(std::shared_ptr<IMoleStream> inner, const SecureSessionKeys& keys,
                           const std::vector<uint8_t>& initialCipherIn);

    void installInnerCallbacks();
    utp_status_t flushCipherOut();
    utp_status_t pumpAndDecrypt(bool* outProducedPlaintext = nullptr);
    utp_status_t decryptAvailableRecords(bool* outProducedPlaintext = nullptr);

    void onInnerReadable();
    void onInnerWritable();
    void onInnerClosed();
    void failClosed();
    void notifyClosedOnce();
    void wipeSecrets() noexcept;

    std::shared_ptr<IMoleStream> m_inner;
    std::array<uint8_t, 32> m_txKey{};
    std::array<uint8_t, 32> m_rxKey{};
    std::array<uint8_t, 16> m_txNoncePrefix{};
    std::array<uint8_t, 16> m_rxNoncePrefix{};
    uint8_t m_txDir{0};
    uint8_t m_rxDir{0};
    std::array<uint8_t, 32> m_peerPublicKey{};

    uint64_t m_sendSeq{0};
    uint64_t m_recvSeq{0};

    std::vector<uint8_t> m_cipherOutBuf;
    size_t m_cipherOutOffset{0};
    std::vector<uint8_t> m_cipherInBuf;
    size_t m_cipherInOffset{0};
    std::vector<uint8_t> m_plainInBuf;
    size_t m_plainInOffset{0};

    bool m_closed{false};
    bool m_failed{false};
    bool m_innerClosed{false};
    bool m_innerEofNotified{false};
    bool m_closedNotified{false};
    bool m_pendingShutdownWrite{false};

    std::function<void()> m_onReadable;
    std::function<void()> m_onWritable;
    std::function<void()> m_onClosed;
};

}  // namespace molessh
