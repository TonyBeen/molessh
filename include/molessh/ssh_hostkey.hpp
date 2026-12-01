#pragma once

#include <libssh2.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace molessh {

enum class HostKeyVerifyStatus {
    kMatch = 0,
    kAddedAndTrusted = 1,
    kMismatch = 2,
    kRejected = 3,
    kError = 4
};

struct HostKeyPromptInfo {
    std::string hostLabel;
    uint16_t port{22};
    std::string keyTypeName;
    std::string sha256Fingerprint;
};

using HostKeyPromptCallback = std::function<bool(const HostKeyPromptInfo& info)>;

class SshHostKeyVerifier {
public:
    [[nodiscard]] static std::string GetDefaultKnownHostsFile();
    [[nodiscard]] static std::string BuildHostLabel(std::string_view peerId, std::string_view targetHost);
    [[nodiscard]] static std::string FormatScopedHostEntry(std::string_view hostLabel, uint16_t port);
    [[nodiscard]] static std::string FormatSha256Fingerprint(const uint8_t* rawKey, size_t keyLen);
    [[nodiscard]] static std::string KeyTypeName(int libssh2HostKeyType);

    [[nodiscard]] static HostKeyVerifyStatus VerifyOrTrust(LIBSSH2_SESSION* session, const std::string& knownHostsPath,
                                                           const std::string& hostLabel, uint16_t port,
                                                           const uint8_t* rawKey, size_t keyLen, int libssh2HostKeyType,
                                                           const HostKeyPromptCallback& promptCallback,
                                                           std::string* errOut = nullptr,
                                                           std::string_view comment = {});
};

}  // namespace molessh
