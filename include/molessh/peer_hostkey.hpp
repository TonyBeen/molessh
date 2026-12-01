#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

#include "molessh/common.hpp"

namespace molessh {

enum class PeerHostKeyStatus {
    kMatch = 0,
    kAddedAndTrusted = 1,
    kMismatch = 2,
    kRejected = 3,
    kError = 4
};

struct PeerHostKeyPromptInfo {
    std::string endpointKey;
    std::string host;
    uint16_t port{kDefaultDirectPort};
    std::string sha256Fingerprint;
};

using PeerHostKeyPromptCallback = std::function<bool(const PeerHostKeyPromptInfo& info)>;

class PeerHostKeyVerifier {
public:
    [[nodiscard]] static std::string GetDefaultKnownPeersFile();
    [[nodiscard]] static std::string FormatEndpointKey(std::string_view host, uint16_t port);
    [[nodiscard]] static std::string FormatSha256Fingerprint(const std::array<uint8_t, 32>& pubKey);

    [[nodiscard]] static PeerHostKeyStatus VerifyOrTrust(const std::string& knownPeersPath, std::string_view host,
                                                         uint16_t port, const std::array<uint8_t, 32>& peerPubKey,
                                                         const PeerHostKeyPromptCallback& promptCallback,
                                                         std::string* errOut = nullptr);
};

}  // namespace molessh
