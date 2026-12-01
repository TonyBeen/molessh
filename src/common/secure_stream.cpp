#include "molessh/secure_stream.hpp"
#include "molessh/obfuscation.hpp"

#include <monocypher.h>

#include <algorithm>
#include <cstring>
#include <limits>

#include "molessh/logger.hpp"

namespace molessh {

namespace {

constexpr char kDomainTranscript1[] = "molessh/p2p-kex/v1/transcript1";
constexpr char kDomainServerAuth[] = "molessh/p2p-kex/v1/server-auth";
constexpr char kDomainTranscript2[] = "molessh/p2p-kex/v1/transcript2";
constexpr char kDomainClientAuth[] = "molessh/p2p-kex/v1/client-auth";
constexpr char kDomainPrk[] = "molessh/p2p-kex/v1/prk";
constexpr char kDomainC2SKey[] = "molessh/p2p-kex/v1/c2s-key";
constexpr char kDomainS2CKey[] = "molessh/p2p-kex/v1/s2c-key";
constexpr char kDomainC2SNonce[] = "molessh/p2p-kex/v1/c2s-nonce";
constexpr char kDomainS2CNonce[] = "molessh/p2p-kex/v1/s2c-nonce";

constexpr size_t kCipherOutHighWater = 1024 * 1024;
constexpr size_t kPlainInSoftCap = 65536;
constexpr size_t kWriteChunkBytes = 32768;

void SetErr(std::string* errOut, const std::string& msg) {
    if (errOut != nullptr) {
        *errOut = msg;
    }
}

void AppendDomainNull(std::vector<uint8_t>& dst, const char* domain) {
    const size_t len = std::strlen(domain);
    dst.insert(dst.end(), reinterpret_cast<const uint8_t*>(domain), reinterpret_cast<const uint8_t*>(domain) + len);
    dst.push_back(0x00);
}

void WriteBe32(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[3] = static_cast<uint8_t>(v & 0xFF);
}

uint32_t ReadBe32(const uint8_t* src) noexcept {
    return (static_cast<uint32_t>(src[0]) << 24) | (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) | static_cast<uint32_t>(src[3]);
}

void WriteBe64(uint8_t* dst, uint64_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 56) & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 48) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 40) & 0xFF);
    dst[3] = static_cast<uint8_t>((v >> 32) & 0xFF);
    dst[4] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[5] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[6] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[7] = static_cast<uint8_t>(v & 0xFF);
}

bool IsAllZero32(const std::array<uint8_t, 32>& buf) noexcept {
    uint8_t acc = 0;
    for (uint8_t b : buf) {
        acc |= b;
    }
    return acc == 0;
}

std::array<uint8_t, 32> ComputeTranscript1(const std::array<uint8_t, 32>& clientEphPub,
                                           const std::array<uint8_t, 32>& clientNonce,
                                           const std::array<uint8_t, 32>& serverEphPub,
                                           const std::array<uint8_t, 32>& serverNonce,
                                           const std::array<uint8_t, 32>& serverIdPub) {
    std::vector<uint8_t> buf;
    buf.reserve(sizeof(kDomainTranscript1) + 1 + 32 * 5);
    AppendDomainNull(buf, kDomainTranscript1);
    buf.push_back(kSecureVersion);
    buf.insert(buf.end(), clientEphPub.begin(), clientEphPub.end());
    buf.insert(buf.end(), clientNonce.begin(), clientNonce.end());
    buf.insert(buf.end(), serverEphPub.begin(), serverEphPub.end());
    buf.insert(buf.end(), serverNonce.begin(), serverNonce.end());
    buf.insert(buf.end(), serverIdPub.begin(), serverIdPub.end());
    return CryptoUtil::Sha256(buf.data(), buf.size());
}

std::array<uint8_t, 32> ComputeTranscript2(const std::array<uint8_t, 32>& transcript1,
                                           const std::array<uint8_t, 32>& clientIdPub) {
    std::vector<uint8_t> buf;
    buf.reserve(sizeof(kDomainTranscript2) + 64);
    AppendDomainNull(buf, kDomainTranscript2);
    buf.insert(buf.end(), transcript1.begin(), transcript1.end());
    buf.insert(buf.end(), clientIdPub.begin(), clientIdPub.end());
    return CryptoUtil::Sha256(buf.data(), buf.size());
}

std::vector<uint8_t> BuildRoleAuthInput(const char* domain, const std::array<uint8_t, 32>& transcript) {
    std::vector<uint8_t> msg;
    msg.reserve(std::strlen(domain) + 1 + 32);
    AppendDomainNull(msg, domain);
    msg.insert(msg.end(), transcript.begin(), transcript.end());
    return msg;
}

void KdfExpand(uint8_t* out, size_t outLen, const uint8_t* key, size_t keyLen, const char* domain,
               const std::array<uint8_t, 32>& transcript2) {
    std::vector<uint8_t> msg;
    msg.reserve(std::strlen(domain) + 1 + 32);
    AppendDomainNull(msg, domain);
    msg.insert(msg.end(), transcript2.begin(), transcript2.end());
    crypto_blake2b_keyed(out, outLen, key, keyLen, msg.data(), msg.size());
}

void DeriveSessionKeys(const std::array<uint8_t, 32>& sharedSecret, const std::array<uint8_t, 32>& transcript2,
                       const std::array<uint8_t, 32>& peerPub, bool isClient, SecureSessionKeys& outKeys) {
    std::array<uint8_t, 64> prk{};
    KdfExpand(prk.data(), prk.size(), sharedSecret.data(), sharedSecret.size(), kDomainPrk, transcript2);

    std::array<uint8_t, 32> c2sKey{};
    std::array<uint8_t, 32> s2cKey{};
    std::array<uint8_t, 16> c2sNonce{};
    std::array<uint8_t, 16> s2cNonce{};

    KdfExpand(c2sKey.data(), c2sKey.size(), prk.data(), prk.size(), kDomainC2SKey, transcript2);
    KdfExpand(s2cKey.data(), s2cKey.size(), prk.data(), prk.size(), kDomainS2CKey, transcript2);
    KdfExpand(c2sNonce.data(), c2sNonce.size(), prk.data(), prk.size(), kDomainC2SNonce, transcript2);
    KdfExpand(s2cNonce.data(), s2cNonce.size(), prk.data(), prk.size(), kDomainS2CNonce, transcript2);

    if (isClient) {
        outKeys.txKey = c2sKey;
        outKeys.rxKey = s2cKey;
        outKeys.txNoncePrefix = c2sNonce;
        outKeys.rxNoncePrefix = s2cNonce;
        outKeys.txDir = kSecureDirectionC2S;
        outKeys.rxDir = kSecureDirectionS2C;
    } else {
        outKeys.txKey = s2cKey;
        outKeys.rxKey = c2sKey;
        outKeys.txNoncePrefix = s2cNonce;
        outKeys.rxNoncePrefix = c2sNonce;
        outKeys.txDir = kSecureDirectionS2C;
        outKeys.rxDir = kSecureDirectionC2S;
    }
    outKeys.peerPublicKey = peerPub;

    crypto_wipe(prk.data(), prk.size());
    crypto_wipe(c2sKey.data(), c2sKey.size());
    crypto_wipe(s2cKey.data(), s2cKey.size());
    crypto_wipe(c2sNonce.data(), c2sNonce.size());
    crypto_wipe(s2cNonce.data(), s2cNonce.size());
}

void BuildRecordNonce(const std::array<uint8_t, 16>& prefix, uint64_t seq, uint8_t nonce[24]) noexcept {
    std::memcpy(nonce, prefix.data(), 16);
    WriteBe64(nonce + 16, seq);
}

void BuildRecordAad(uint8_t dir, uint8_t recordType, uint64_t seq, uint32_t cipherLen, uint8_t aad[15]) noexcept {
    aad[0] = kSecureVersion;
    aad[1] = dir;
    aad[2] = recordType;
    WriteBe64(aad + 3, seq);
    WriteBe32(aad + 11, cipherLen);
}

void CompactBuffer(std::vector<uint8_t>& buf, size_t& offset) {
    if (offset == 0) {
        return;
    }
    if (offset >= buf.size()) {
        if (!buf.empty()) {
            crypto_wipe(buf.data(), buf.size());
        }
        buf.clear();
        offset = 0;
        return;
    }
    if (offset >= 4096 || offset * 2 >= buf.size()) {
        const size_t remaining = buf.size() - offset;
        std::memmove(buf.data(), buf.data() + offset, remaining);
        crypto_wipe(buf.data() + remaining, offset);
        buf.resize(remaining);
        offset = 0;
    }
}

void WipeEd25519KeyPair(Ed25519KeyPair& kp) noexcept {
    crypto_wipe(kp.seed.data(), kp.seed.size());
    crypto_wipe(kp.secretKey.data(), kp.secretKey.size());
    crypto_wipe(kp.publicKey.data(), kp.publicKey.size());
}

}  // namespace

PeerKeyVerifier MakeExpectedPeerKeyVerifier(const std::array<uint8_t, 32>& expectedPub) {
    return [expectedPub](const std::array<uint8_t, 32>& peerPub) -> bool {
        return crypto_verify32(peerPub.data(), expectedPub.data()) == 0;
    };
}

bool ConstantTimeEquals(std::string_view a, std::string_view b) noexcept {
    const size_t maxLen = (std::max)(a.size(), b.size());
    volatile uint8_t diff = static_cast<uint8_t>(a.size() != b.size());
    for (size_t i = 0; i < maxLen; ++i) {
        const uint8_t ba = i < a.size() ? static_cast<uint8_t>(a[i]) : 0;
        const uint8_t bb = i < b.size() ? static_cast<uint8_t>(b[i]) : 0;
        diff |= static_cast<uint8_t>(ba ^ bb);
    }
    return diff == 0;
}

SecureSessionKeys::SecureSessionKeys(SecureSessionKeys&& other) noexcept
    : txKey(other.txKey),
      rxKey(other.rxKey),
      txNoncePrefix(other.txNoncePrefix),
      rxNoncePrefix(other.rxNoncePrefix),
      txDir(other.txDir),
      rxDir(other.rxDir),
      peerPublicKey(other.peerPublicKey) {
    other.wipe();
}

SecureSessionKeys& SecureSessionKeys::operator=(SecureSessionKeys&& other) noexcept {
    if (this != &other) {
        wipe();
        txKey = other.txKey;
        rxKey = other.rxKey;
        txNoncePrefix = other.txNoncePrefix;
        rxNoncePrefix = other.rxNoncePrefix;
        txDir = other.txDir;
        rxDir = other.rxDir;
        peerPublicKey = other.peerPublicKey;
        other.wipe();
    }
    return *this;
}

SecureSessionKeys::~SecureSessionKeys() {
    wipe();
}

void SecureSessionKeys::wipe() noexcept {
    crypto_wipe(txKey.data(), txKey.size());
    crypto_wipe(rxKey.data(), rxKey.size());
    crypto_wipe(txNoncePrefix.data(), txNoncePrefix.size());
    crypto_wipe(rxNoncePrefix.data(), rxNoncePrefix.size());
    crypto_wipe(peerPublicKey.data(), peerPublicKey.size());
    txDir = 0;
    rxDir = 0;
}

// ============================================================================
// SecureClientHandshake
// ============================================================================

SecureClientHandshake::SecureClientHandshake(Ed25519KeyPair localIdentity, PeerKeyVerifier peerVerifier)
    : m_localIdentity(localIdentity), m_peerVerifier(std::move(peerVerifier)) {}

SecureClientHandshake::~SecureClientHandshake() {
    wipeSecrets();
}

void SecureClientHandshake::wipeSecrets() noexcept {
    crypto_wipe(m_clientEphPriv.data(), m_clientEphPriv.size());
    crypto_wipe(m_clientEphPub.data(), m_clientEphPub.size());
    crypto_wipe(m_clientNonce.data(), m_clientNonce.size());
    WipeEd25519KeyPair(m_localIdentity);
}

bool SecureClientHandshake::buildClientHello(std::vector<uint8_t>& outMsg, std::string* errOut) {
    outMsg.clear();
    if (m_state != State::kInitial) {
        SetErr(errOut, "Invalid client handshake state");
        m_state = State::kFailed;
        return false;
    }

    if (!CryptoUtil::RandomBytes(m_clientEphPriv.data(), m_clientEphPriv.size()) ||
        !CryptoUtil::RandomBytes(m_clientNonce.data(), m_clientNonce.size())) {
        SetErr(errOut, "OS CSPRNG failed while generating client ephemeral keys");
        m_state = State::kFailed;
        wipeSecrets();
        return false;
    }

    crypto_x25519_public_key(m_clientEphPub.data(), m_clientEphPriv.data());
    if (IsAllZero32(m_clientEphPub)) {
        SetErr(errOut, "Generated degenerate client X25519 public key");
        m_state = State::kFailed;
        wipeSecrets();
        return false;
    }

    outMsg.reserve(kSecureClientHelloSize);
    outMsg.insert(outMsg.end(), kSecureMagic.begin(), kSecureMagic.end());
    outMsg.push_back(kSecureVersion);
    outMsg.push_back(kSecureMsgClientHello);
    outMsg.insert(outMsg.end(), m_clientEphPub.begin(), m_clientEphPub.end());
    outMsg.insert(outMsg.end(), m_clientNonce.begin(), m_clientNonce.end());

    m_state = State::kClientHelloSent;
    return true;
}

MOLESSH_PROTECTED HandshakeStepResult SecureClientHandshake::processServerHello(const uint8_t* data, size_t len, size_t& outConsumed,
                                                                std::vector<uint8_t>& outClientAuth,
                                                                SecureSessionKeys& outKeys, std::string* errOut) {
    outConsumed = 0;
    outClientAuth.clear();
    outKeys.wipe();

    if (m_state != State::kClientHelloSent || data == nullptr) {
        SetErr(errOut, "Invalid client state for ServerHello");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    if (len >= 4 && std::memcmp(data, kSecureMagic.data(), 4) != 0) {
        SetErr(errOut, "Unexpected protocol magic in ServerHello");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len >= 5 && data[4] != kSecureVersion) {
        SetErr(errOut, "Unsupported secure channel version");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len >= 6 && data[5] != kSecureMsgServerHello) {
        SetErr(errOut, "Unexpected handshake message type (expected ServerHello)");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len < kSecureServerHelloSize) {
        return HandshakeStepResult::kNeedMoreData;
    }

    size_t pos = 6;
    std::array<uint8_t, 32> serverEphPub{};
    std::array<uint8_t, 32> serverNonce{};
    std::array<uint8_t, 32> serverIdPub{};
    std::array<uint8_t, 64> serverSig{};

    std::memcpy(serverEphPub.data(), data + pos, 32);
    pos += 32;
    std::memcpy(serverNonce.data(), data + pos, 32);
    pos += 32;
    std::memcpy(serverIdPub.data(), data + pos, 32);
    pos += 32;
    std::memcpy(serverSig.data(), data + pos, 64);
    pos += 64;

    const std::array<uint8_t, 32> transcript1 =
        ComputeTranscript1(m_clientEphPub, m_clientNonce, serverEphPub, serverNonce, serverIdPub);
    const std::vector<uint8_t> serverAuthInput = BuildRoleAuthInput(kDomainServerAuth, transcript1);
    if (!CryptoUtil::Ed25519Verify(serverIdPub, serverAuthInput.data(), serverAuthInput.size(), serverSig)) {
        SetErr(errOut, "ServerHello Ed25519 signature verification failed");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    std::array<uint8_t, 32> sharedSecret{};
    crypto_x25519(sharedSecret.data(), m_clientEphPriv.data(), serverEphPub.data());
    if (IsAllZero32(sharedSecret)) {
        crypto_wipe(sharedSecret.data(), sharedSecret.size());
        SetErr(errOut, "Rejected low-order server X25519 public key");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    if (!m_peerVerifier || !m_peerVerifier(serverIdPub)) {
        crypto_wipe(sharedSecret.data(), sharedSecret.size());
        SetErr(errOut, "Server identity key rejected by verifier");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    const std::array<uint8_t, 32> transcript2 = ComputeTranscript2(transcript1, m_localIdentity.publicKey);
    const std::vector<uint8_t> clientAuthInput = BuildRoleAuthInput(kDomainClientAuth, transcript2);
    const std::array<uint8_t, 64> clientSig =
        CryptoUtil::Ed25519Sign(m_localIdentity, clientAuthInput.data(), clientAuthInput.size());

    outClientAuth.reserve(kSecureClientAuthSize);
    outClientAuth.insert(outClientAuth.end(), kSecureMagic.begin(), kSecureMagic.end());
    outClientAuth.push_back(kSecureVersion);
    outClientAuth.push_back(kSecureMsgClientAuth);
    outClientAuth.insert(outClientAuth.end(), m_localIdentity.publicKey.begin(), m_localIdentity.publicKey.end());
    outClientAuth.insert(outClientAuth.end(), clientSig.begin(), clientSig.end());

    DeriveSessionKeys(sharedSecret, transcript2, serverIdPub, true, outKeys);
    crypto_wipe(sharedSecret.data(), sharedSecret.size());
    wipeSecrets();

    m_state = State::kComplete;
    outConsumed = pos;
    return HandshakeStepResult::kComplete;
}

// ============================================================================
// SecureServerHandshake
// ============================================================================

SecureServerHandshake::SecureServerHandshake(Ed25519KeyPair localIdentity, PeerKeyVerifier peerVerifier)
    : m_localIdentity(localIdentity), m_peerVerifier(std::move(peerVerifier)) {}

SecureServerHandshake::~SecureServerHandshake() {
    wipeSecrets();
}

void SecureServerHandshake::wipeSecrets() noexcept {
    crypto_wipe(m_serverEphPriv.data(), m_serverEphPriv.size());
    crypto_wipe(m_serverEphPub.data(), m_serverEphPub.size());
    crypto_wipe(m_serverNonce.data(), m_serverNonce.size());
    crypto_wipe(m_sharedSecret.data(), m_sharedSecret.size());
    crypto_wipe(m_transcript1.data(), m_transcript1.size());
    WipeEd25519KeyPair(m_localIdentity);
}

MOLESSH_PROTECTED HandshakeStepResult SecureServerHandshake::processClientHello(const uint8_t* data, size_t len, size_t& outConsumed,
                                                                std::vector<uint8_t>& outServerHello,
                                                                std::string* errOut) {
    outConsumed = 0;
    outServerHello.clear();

    if (m_state != State::kExpectClientHello || data == nullptr) {
        SetErr(errOut, "Invalid server state for ClientHello");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    if (len >= 4 && std::memcmp(data, kSecureMagic.data(), 4) != 0) {
        SetErr(errOut, "Unexpected protocol magic in ClientHello");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len >= 5 && data[4] != kSecureVersion) {
        SetErr(errOut, "Unsupported secure channel version");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len >= 6 && data[5] != kSecureMsgClientHello) {
        SetErr(errOut, "Unexpected handshake message type (expected ClientHello)");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len < kSecureClientHelloSize) {
        return HandshakeStepResult::kNeedMoreData;
    }

    std::array<uint8_t, 32> clientEphPub{};
    std::array<uint8_t, 32> clientNonce{};
    std::memcpy(clientEphPub.data(), data + 6, 32);
    std::memcpy(clientNonce.data(), data + 6 + 32, 32);

    if (!CryptoUtil::RandomBytes(m_serverEphPriv.data(), m_serverEphPriv.size()) ||
        !CryptoUtil::RandomBytes(m_serverNonce.data(), m_serverNonce.size())) {
        SetErr(errOut, "OS CSPRNG failed while generating server ephemeral keys");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    crypto_x25519_public_key(m_serverEphPub.data(), m_serverEphPriv.data());
    if (IsAllZero32(m_serverEphPub)) {
        SetErr(errOut, "Generated degenerate server X25519 public key");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    crypto_x25519(m_sharedSecret.data(), m_serverEphPriv.data(), clientEphPub.data());
    if (IsAllZero32(m_sharedSecret)) {
        SetErr(errOut, "Rejected low-order client X25519 public key");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    crypto_wipe(m_serverEphPriv.data(), m_serverEphPriv.size());

    m_transcript1 =
        ComputeTranscript1(clientEphPub, clientNonce, m_serverEphPub, m_serverNonce, m_localIdentity.publicKey);
    const std::vector<uint8_t> serverAuthInput = BuildRoleAuthInput(kDomainServerAuth, m_transcript1);
    const std::array<uint8_t, 64> serverSig =
        CryptoUtil::Ed25519Sign(m_localIdentity, serverAuthInput.data(), serverAuthInput.size());

    outServerHello.reserve(kSecureServerHelloSize);
    outServerHello.insert(outServerHello.end(), kSecureMagic.begin(), kSecureMagic.end());
    outServerHello.push_back(kSecureVersion);
    outServerHello.push_back(kSecureMsgServerHello);
    outServerHello.insert(outServerHello.end(), m_serverEphPub.begin(), m_serverEphPub.end());
    outServerHello.insert(outServerHello.end(), m_serverNonce.begin(), m_serverNonce.end());
    outServerHello.insert(outServerHello.end(), m_localIdentity.publicKey.begin(), m_localIdentity.publicKey.end());
    outServerHello.insert(outServerHello.end(), serverSig.begin(), serverSig.end());

    m_state = State::kExpectClientAuth;
    outConsumed = kSecureClientHelloSize;
    return HandshakeStepResult::kComplete;
}

MOLESSH_PROTECTED HandshakeStepResult SecureServerHandshake::processClientAuth(const uint8_t* data, size_t len, size_t& outConsumed,
                                                               SecureSessionKeys& outKeys, std::string* errOut) {
    outConsumed = 0;
    outKeys.wipe();

    if (m_state != State::kExpectClientAuth || data == nullptr) {
        SetErr(errOut, "Invalid server state for ClientAuth");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    if (len >= 4 && std::memcmp(data, kSecureMagic.data(), 4) != 0) {
        SetErr(errOut, "Unexpected protocol magic in ClientAuth");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len >= 5 && data[4] != kSecureVersion) {
        SetErr(errOut, "Unsupported secure channel version");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len >= 6 && data[5] != kSecureMsgClientAuth) {
        SetErr(errOut, "Unexpected handshake message type (expected ClientAuth)");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }
    if (len < kSecureClientAuthSize) {
        return HandshakeStepResult::kNeedMoreData;
    }

    std::array<uint8_t, 32> clientIdPub{};
    std::array<uint8_t, 64> clientSig{};
    std::memcpy(clientIdPub.data(), data + 6, 32);
    std::memcpy(clientSig.data(), data + 6 + 32, 64);

    const std::array<uint8_t, 32> transcript2 = ComputeTranscript2(m_transcript1, clientIdPub);
    const std::vector<uint8_t> clientAuthInput = BuildRoleAuthInput(kDomainClientAuth, transcript2);
    if (!CryptoUtil::Ed25519Verify(clientIdPub, clientAuthInput.data(), clientAuthInput.size(), clientSig)) {
        SetErr(errOut, "ClientAuth Ed25519 signature verification failed");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    if (!m_peerVerifier || !m_peerVerifier(clientIdPub)) {
        SetErr(errOut, "Client identity key rejected by verifier");
        m_state = State::kFailed;
        wipeSecrets();
        return HandshakeStepResult::kFailed;
    }

    DeriveSessionKeys(m_sharedSecret, transcript2, clientIdPub, false, outKeys);
    wipeSecrets();

    m_state = State::kComplete;
    outConsumed = kSecureClientAuthSize;
    return HandshakeStepResult::kComplete;
}

// ============================================================================
// EncryptedStreamWrapper
// ============================================================================

std::shared_ptr<EncryptedStreamWrapper> EncryptedStreamWrapper::Create(std::shared_ptr<IMoleStream> inner,
                                                                       const SecureSessionKeys& keys,
                                                                       const std::vector<uint8_t>& initialCipherIn) {
    if (inner == nullptr || initialCipherIn.size() > 2 * 1024 * 1024) {
        return nullptr;
    }
    auto wrapper = std::shared_ptr<EncryptedStreamWrapper>(new EncryptedStreamWrapper(std::move(inner), keys, initialCipherIn));
    wrapper->installInnerCallbacks();
    if (!wrapper->m_cipherInBuf.empty()) {
        wrapper->decryptAvailableRecords(nullptr);
    }
    return wrapper;
}

EncryptedStreamWrapper::EncryptedStreamWrapper(std::shared_ptr<IMoleStream> inner, const SecureSessionKeys& keys,
                                               const std::vector<uint8_t>& initialCipherIn)
    : m_inner(std::move(inner)),
      m_txKey(keys.txKey),
      m_rxKey(keys.rxKey),
      m_txNoncePrefix(keys.txNoncePrefix),
      m_rxNoncePrefix(keys.rxNoncePrefix),
      m_txDir(keys.txDir),
      m_rxDir(keys.rxDir),
      m_peerPublicKey(keys.peerPublicKey),
      m_cipherInBuf(initialCipherIn) {
    m_innerEofNotified = m_inner->isClosed();
}

EncryptedStreamWrapper::~EncryptedStreamWrapper() {
    close();
    wipeSecrets();
}

void EncryptedStreamWrapper::wipeSecrets() noexcept {
    crypto_wipe(m_txKey.data(), m_txKey.size());
    crypto_wipe(m_rxKey.data(), m_rxKey.size());
    crypto_wipe(m_txNoncePrefix.data(), m_txNoncePrefix.size());
    crypto_wipe(m_rxNoncePrefix.data(), m_rxNoncePrefix.size());
    if (!m_plainInBuf.empty()) {
        crypto_wipe(m_plainInBuf.data(), m_plainInBuf.size());
        m_plainInBuf.clear();
    }
    m_plainInOffset = 0;
}

void EncryptedStreamWrapper::installInnerCallbacks() {
    if (m_inner == nullptr) {
        return;
    }
    std::weak_ptr<EncryptedStreamWrapper> weakSelf = weak_from_this();
    m_inner->setOnReadable([weakSelf]() {
        if (auto self = weakSelf.lock()) {
            self->onInnerReadable();
        }
    });
    m_inner->setOnWritable([weakSelf]() {
        if (auto self = weakSelf.lock()) {
            self->onInnerWritable();
        }
    });
    m_inner->setOnClosed([weakSelf]() {
        if (auto self = weakSelf.lock()) {
            self->onInnerClosed();
        }
    });
}

StreamTransportType EncryptedStreamWrapper::transportType() const noexcept {
    return m_inner != nullptr ? m_inner->transportType() : StreamTransportType::kUtp;
}

uint32_t EncryptedStreamWrapper::streamId() const noexcept {
    return m_inner != nullptr ? m_inner->streamId() : 0;
}

bool EncryptedStreamWrapper::isDirect() const noexcept {
    return m_inner != nullptr && m_inner->isDirect();
}

std::string EncryptedStreamWrapper::remoteAddress() const {
    return m_inner != nullptr ? m_inner->remoteAddress() : std::string{};
}

uint16_t EncryptedStreamWrapper::remotePort() const noexcept {
    return m_inner != nullptr ? m_inner->remotePort() : 0;
}

utp_status_t EncryptedStreamWrapper::flushCipherOut() {
    if (m_failed) {
        return UTP_STATUS_IO;
    }
    if (m_closed || m_inner == nullptr) {
        return UTP_STATUS_CLOSED;
    }
    while (m_cipherOutOffset < m_cipherOutBuf.size()) {
        const size_t remaining = m_cipherOutBuf.size() - m_cipherOutOffset;
        const size_t chunk = (std::min)(remaining, kWriteChunkBytes);
        const utp_status_t st = m_inner->write(m_cipherOutBuf.data() + m_cipherOutOffset, chunk);
        if (st == UTP_STATUS_OK) {
            m_cipherOutOffset += chunk;
            continue;
        }
        if (st == UTP_STATUS_WOULD_BLOCK) {
            CompactBuffer(m_cipherOutBuf, m_cipherOutOffset);
            return UTP_STATUS_WOULD_BLOCK;
        }
        failClosed();
        return st;
    }
    CompactBuffer(m_cipherOutBuf, m_cipherOutOffset);
    if (m_pendingShutdownWrite && m_inner != nullptr && !m_inner->isClosed()) {
        m_pendingShutdownWrite = false;
        m_inner->shutdown(true);
    }
    return UTP_STATUS_OK;
}

utp_status_t EncryptedStreamWrapper::write(const void* data, size_t length) {
    if (m_failed) {
        return UTP_STATUS_IO;
    }
    if (m_closed || m_inner == nullptr) {
        return UTP_STATUS_CLOSED;
    }

    const utp_status_t preFlush = flushCipherOut();
    if (preFlush != UTP_STATUS_OK && preFlush != UTP_STATUS_WOULD_BLOCK) {
        return preFlush;
    }

    if (length == 0) {
        return UTP_STATUS_OK;
    }
    if (data == nullptr) {
        return UTP_STATUS_INVALID_ARGUMENT;
    }

    const size_t pendingOut = m_cipherOutBuf.size() - m_cipherOutOffset;
    if (pendingOut >= kCipherOutHighWater) {
        return UTP_STATUS_WOULD_BLOCK;
    }

    const auto* src = static_cast<const uint8_t*>(data);
    size_t offset = 0;
    while (offset < length) {
        if (m_sendSeq == (std::numeric_limits<uint64_t>::max)()) {
            MOLE_LOG_ERROR("SECURE_STREAM", "Send sequence counter exhausted; failing closed");
            failClosed();
            return UTP_STATUS_IO;
        }

        const size_t chunkLen = (std::min)(length - offset, kSecureMaxRecordPlaintext);
        const uint32_t cipherLen = static_cast<uint32_t>(chunkLen);
        const size_t recordOffset = m_cipherOutBuf.size();
        m_cipherOutBuf.resize(recordOffset + kSecureRecordHeaderSize + chunkLen + kSecureAeadTagSize);

        uint8_t* rec = m_cipherOutBuf.data() + recordOffset;
        rec[0] = kSecureRecordTypeData;
        WriteBe32(rec + 1, cipherLen);

        uint8_t nonce[24];
        BuildRecordNonce(m_txNoncePrefix, m_sendSeq, nonce);
        uint8_t aad[15];
        BuildRecordAad(m_txDir, kSecureRecordTypeData, m_sendSeq, cipherLen, aad);

        uint8_t* ctPtr = rec + kSecureRecordHeaderSize;
        uint8_t* macPtr = ctPtr + chunkLen;
        crypto_aead_lock(ctPtr, macPtr, m_txKey.data(), nonce, aad, sizeof(aad), src + offset, chunkLen);
        crypto_wipe(nonce, sizeof(nonce));

        m_sendSeq++;
        offset += chunkLen;
    }

    const utp_status_t postFlush = flushCipherOut();
    if (postFlush != UTP_STATUS_OK && postFlush != UTP_STATUS_WOULD_BLOCK) {
        return postFlush;
    }
    // Plaintext has been authenticated, encrypted, and queued (or flushed) as complete records.
    return UTP_STATUS_OK;
}

utp_status_t EncryptedStreamWrapper::decryptAvailableRecords(bool* outProducedPlaintext) {
    if (outProducedPlaintext != nullptr) {
        *outProducedPlaintext = false;
    }
    if (m_failed) {
        return UTP_STATUS_IO;
    }

    while ((m_cipherInBuf.size() - m_cipherInOffset) >= kSecureRecordHeaderSize) {
        const uint8_t* ptr = m_cipherInBuf.data() + m_cipherInOffset;
        const size_t avail = m_cipherInBuf.size() - m_cipherInOffset;

        const uint8_t recType = ptr[0];
        const uint32_t cipherLen = ReadBe32(ptr + 1);
        if (recType != kSecureRecordTypeData || cipherLen == 0 || cipherLen > kSecureMaxRecordPlaintext) {
            MOLE_LOG_WARN("SECURE_STREAM", "Malformed encrypted record header (type=", static_cast<int>(recType),
                          ", len=", cipherLen, ")");
            failClosed();
            return UTP_STATUS_IO;
        }

        const size_t totalRecordBytes = kSecureRecordHeaderSize + static_cast<size_t>(cipherLen) + kSecureAeadTagSize;
        if (avail < totalRecordBytes) {
            break;
        }

        if (m_recvSeq == (std::numeric_limits<uint64_t>::max)()) {
            MOLE_LOG_ERROR("SECURE_STREAM", "Receive sequence counter exhausted; failing closed");
            failClosed();
            return UTP_STATUS_IO;
        }

        uint8_t nonce[24];
        BuildRecordNonce(m_rxNoncePrefix, m_recvSeq, nonce);
        uint8_t aad[15];
        BuildRecordAad(m_rxDir, recType, m_recvSeq, cipherLen, aad);

        const uint8_t* ctPtr = ptr + kSecureRecordHeaderSize;
        const uint8_t* macPtr = ctPtr + cipherLen;

        const size_t plainStart = m_plainInBuf.size();
        m_plainInBuf.resize(plainStart + cipherLen);

        const int rc = crypto_aead_unlock(m_plainInBuf.data() + plainStart, macPtr, m_rxKey.data(), nonce, aad,
                                          sizeof(aad), ctPtr, cipherLen);
        crypto_wipe(nonce, sizeof(nonce));

        if (rc != 0) {
            crypto_wipe(m_plainInBuf.data() + plainStart, cipherLen);
            m_plainInBuf.resize(plainStart);
            MOLE_LOG_WARN("SECURE_STREAM", "AEAD authentication/integrity verification failed at recvSeq=", m_recvSeq);
            failClosed();
            return UTP_STATUS_IO;
        }

        m_recvSeq++;
        m_cipherInOffset += totalRecordBytes;
        if (outProducedPlaintext != nullptr) {
            *outProducedPlaintext = true;
        }
    }

    CompactBuffer(m_cipherInBuf, m_cipherInOffset);
    return UTP_STATUS_OK;
}

utp_status_t EncryptedStreamWrapper::pumpAndDecrypt(bool* outProducedPlaintext) {
    if (outProducedPlaintext != nullptr) {
        *outProducedPlaintext = false;
    }
    if (m_failed) {
        return UTP_STATUS_IO;
    }

    bool produced = false;
    if (decryptAvailableRecords(&produced) != UTP_STATUS_OK) return UTP_STATUS_IO;
    if (outProducedPlaintext != nullptr) *outProducedPlaintext = produced;
    if (m_inner != nullptr && !m_innerClosed) {
        uint8_t tmp[8192];
        while ((m_plainInBuf.size() - m_plainInOffset) < kPlainInSoftCap) {
            size_t n = 0;
            const utp_status_t st = m_inner->read(tmp, sizeof(tmp), &n);
            if (st == UTP_STATUS_OK && n > 0) {
                m_cipherInBuf.insert(m_cipherInBuf.end(), tmp, tmp + n);
                bool justProduced = false;
                if (decryptAvailableRecords(&justProduced) != UTP_STATUS_OK) {
                    crypto_wipe(tmp, sizeof(tmp));
                    return UTP_STATUS_IO;
                }
                if (outProducedPlaintext != nullptr && justProduced) *outProducedPlaintext = true;
            } else {
                if (st == UTP_STATUS_CLOSED) {
                    m_innerClosed = true;
                } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
                    m_innerClosed = true;
                }
                break;
            }
        }
        crypto_wipe(tmp, sizeof(tmp));
    }

    return UTP_STATUS_OK;
}

utp_status_t EncryptedStreamWrapper::read(void* buffer, size_t capacity, size_t* outLength) {
    if (outLength != nullptr) {
        *outLength = 0;
    }
    if (m_failed) {
        return UTP_STATUS_IO;
    }

    if ((m_plainInBuf.size() - m_plainInOffset) == 0 && !m_closed) {
        const utp_status_t decSt = pumpAndDecrypt(nullptr);
        if (decSt == UTP_STATUS_IO) {
            return UTP_STATUS_IO;
        }
    }

    const size_t availPlain = m_plainInBuf.size() - m_plainInOffset;
    if (availPlain > 0) {
        if (capacity == 0 || buffer == nullptr) {
            return UTP_STATUS_OK;
        }
        const size_t toCopy = (std::min)(capacity, availPlain);
        std::memcpy(buffer, m_plainInBuf.data() + m_plainInOffset, toCopy);
        m_plainInOffset += toCopy;
        CompactBuffer(m_plainInBuf, m_plainInOffset);
        if (outLength != nullptr) {
            *outLength = toCopy;
        }
        return UTP_STATUS_OK;
    }

    if (m_failed) {
        return UTP_STATUS_IO;
    }
    if (m_closed || m_innerClosed || m_inner == nullptr) {
        if (m_cipherInOffset < m_cipherInBuf.size()) {
            MOLE_LOG_WARN("SECURE_STREAM", "Truncated encrypted record at end of stream");
            failClosed();
            return UTP_STATUS_IO;
        }
        if (m_innerEofNotified) {
            m_closed = true;
            notifyClosedOnce();
        }
        return UTP_STATUS_CLOSED;
    }
    return UTP_STATUS_WOULD_BLOCK;
}

void EncryptedStreamWrapper::onInnerReadable() {
    if (m_closed || m_failed) {
        return;
    }
    std::shared_ptr<EncryptedStreamWrapper> pin = shared_from_this();
    bool produced = false;
    const utp_status_t st = pumpAndDecrypt(&produced);
    if (st == UTP_STATUS_IO) {
        return;
    }
    if ((produced || (m_plainInBuf.size() - m_plainInOffset) > 0 || m_innerClosed) && m_onReadable) {
        auto cb = m_onReadable;
        cb();
    }
}

void EncryptedStreamWrapper::onInnerWritable() {
    if (m_closed || m_failed) {
        return;
    }
    std::shared_ptr<EncryptedStreamWrapper> pin = shared_from_this();
    const utp_status_t st = flushCipherOut();
    if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
        return;
    }
    if ((m_cipherOutBuf.size() - m_cipherOutOffset) < kCipherOutHighWater && m_onWritable) {
        auto cb = m_onWritable;
        cb();
    }
}

void EncryptedStreamWrapper::onInnerClosed() {
    std::shared_ptr<EncryptedStreamWrapper> pin = shared_from_this();
    m_innerEofNotified = true;
    if (m_failed || m_closed) return;
    bool produced = false;
    if (pumpAndDecrypt(&produced) != UTP_STATUS_OK) return;
    if ((produced || m_plainInBuf.size() > m_plainInOffset) && m_onReadable) {
        auto cb = m_onReadable;
        cb();
    }
    if (!m_closed && m_innerClosed && m_plainInBuf.size() == m_plainInOffset) {
        if (m_cipherInOffset < m_cipherInBuf.size()) {
            failClosed();
        } else {
            m_closed = true;
            notifyClosedOnce();
        }
    }
}

void EncryptedStreamWrapper::failClosed() {
    m_failed = true;
    m_closed = true;
    m_pendingShutdownWrite = false;
    if (m_inner != nullptr) {
        m_inner->setOnReadable(nullptr);
        m_inner->setOnWritable(nullptr);
        m_inner->setOnClosed(nullptr);
        m_inner->close();
    }
    wipeSecrets();
    notifyClosedOnce();
}

void EncryptedStreamWrapper::notifyClosedOnce() {
    if (m_closedNotified) {
        return;
    }
    m_closedNotified = true;
    if (m_onClosed) {
        auto cb = m_onClosed;
        cb();
    }
}

void EncryptedStreamWrapper::setOnReadable(std::function<void()> cb) {
    m_onReadable = std::move(cb);
}

void EncryptedStreamWrapper::setOnWritable(std::function<void()> cb) {
    m_onWritable = std::move(cb);
}

void EncryptedStreamWrapper::setOnClosed(std::function<void()> cb) {
    m_onClosed = std::move(cb);
}

void EncryptedStreamWrapper::shutdown(bool writeOnly) {
    if (m_closed || m_inner == nullptr) {
        return;
    }
    flushCipherOut();
    if (writeOnly && (m_cipherOutOffset < m_cipherOutBuf.size())) {
        m_pendingShutdownWrite = true;
        return;
    }
    if (!m_inner->isClosed()) {
        m_inner->shutdown(writeOnly);
    }
}

void EncryptedStreamWrapper::close() {
    m_closed = true;
    m_pendingShutdownWrite = false;
    if (m_inner != nullptr) {
        m_inner->setOnReadable(nullptr);
        m_inner->setOnWritable(nullptr);
        m_inner->setOnClosed(nullptr);
        m_inner->close();
    }
    wipeSecrets();
}

bool EncryptedStreamWrapper::isClosed() const noexcept {
    return m_closed || m_failed;
}

}  // namespace molessh
