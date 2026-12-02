#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace molessh {

struct Ed25519KeyPair {
    std::array<uint8_t, 32> seed{};
    std::array<uint8_t, 64> secretKey{};
    std::array<uint8_t, 32> publicKey{};
};

class CryptoUtil {
public:
    static constexpr size_t kNodeFingerprintLength = 26;
    static constexpr size_t kMaxNodePrefixLength = 32;
    static constexpr std::string_view kIdentityKeyHeader = "molessh-ed25519-v1:";

    // OS CSPRNG
    [[nodiscard]] static bool RandomBytes(uint8_t* out, size_t len) noexcept;
    [[nodiscard]] static std::string RandomHex(size_t numBytes);

    // SHA-256 (Mbed TLS)
    [[nodiscard]] static std::array<uint8_t, 32> Sha256(const uint8_t* data, size_t len) noexcept;
    [[nodiscard]] static std::array<uint8_t, 32> Sha256(std::string_view data) noexcept;
    [[nodiscard]] static std::string Sha256Hex(const uint8_t* data, size_t len);
    [[nodiscard]] static std::string Sha256Hex(std::string_view data);

    // Encodings
    [[nodiscard]] static std::string HexEncodeLower(const uint8_t* data, size_t len);
    [[nodiscard]] static bool HexDecode(std::string_view hex, std::vector<uint8_t>& out);

    [[nodiscard]] static std::string Base64UrlEncode(const uint8_t* data, size_t len);
    [[nodiscard]] static bool Base64UrlDecode(std::string_view encoded, std::vector<uint8_t>& out);

    [[nodiscard]] static std::string CrockfordBase32EncodeLower(const uint8_t* data, size_t len);
    [[nodiscard]] static bool IsValidCrockfordBase32Fingerprint(std::string_view s) noexcept;

    // RFC 8032 Ed25519 (SHA-512)
    [[nodiscard]] static bool GenerateEd25519KeyPair(Ed25519KeyPair& out) noexcept;
    static void Ed25519KeyPairFromSeed(const std::array<uint8_t, 32>& seed, Ed25519KeyPair& out) noexcept;
    [[nodiscard]] static std::array<uint8_t, 64> Ed25519Sign(const Ed25519KeyPair& kp, const uint8_t* msg,
                                                             size_t len) noexcept;
    [[nodiscard]] static std::array<uint8_t, 64> Ed25519Sign(const Ed25519KeyPair& kp, std::string_view msg) noexcept;
    [[nodiscard]] static bool Ed25519Verify(const std::array<uint8_t, 32>& publicKey, const uint8_t* msg, size_t len,
                                            const std::array<uint8_t, 64>& signature) noexcept;
    [[nodiscard]] static bool Ed25519Verify(const std::array<uint8_t, 32>& publicKey, std::string_view msg,
                                            const std::array<uint8_t, 64>& signature) noexcept;

    // identity.key persistence (format: "molessh-ed25519-v1:<base64url_32B_seed>")
    [[nodiscard]] static bool SaveIdentityKeyFile(const std::string& path, const Ed25519KeyPair& kp,
                                                  std::string* errOut = nullptr);
    [[nodiscard]] static bool LoadIdentityKeyFile(const std::string& path, Ed25519KeyPair& out,
                                                  std::string* errOut = nullptr);
    [[nodiscard]] static bool LoadOrCreateIdentityKeyFile(const std::string& path, Ed25519KeyPair& out,
                                                          bool& outCreated, std::string* errOut = nullptr);

    // Node ID & Peer ID deterministic derivation
    [[nodiscard]] static std::string DeriveNodeFingerprint(const std::array<uint8_t, 32>& publicKey);
    [[nodiscard]] static std::string SanitizeNodePrefix(std::string_view raw);
    [[nodiscard]] static bool BuildFullNodeId(std::string_view input, const std::array<uint8_t, 32>& localPublicKey,
                                              bool trackerStrictMode, std::string& outFullNodeId,
                                              std::string* errOut = nullptr);
    [[nodiscard]] static std::string DerivePeerId(std::string_view fullNodeId);
    [[nodiscard]] static std::string GenerateEphemeralClientPeerId(std::string_view nodeId,
                                                                    const std::array<uint8_t, 32>& publicKey);

    // libtracker request canonical signing input ("libtracker/request/v1\0" || ...)
    [[nodiscard]] static std::vector<uint8_t> BuildTrackerRequestSignInput(
        std::string_view method, std::string_view requestUri, int64_t issuedAtUnixMs,
        const std::array<uint8_t, 16>& nonceRaw, const std::array<uint8_t, 32>& bodySha256);
};

}  // namespace molessh
