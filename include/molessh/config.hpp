#pragma once

#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "molessh/common.hpp"
#include "molessh/logger.hpp"

namespace molessh {

struct CommonConfig {
    TransportPreference transport{TransportPreference::kAuto};
    std::string ntrsHost{DefaultNtrsHost()};
    uint16_t ntrsPort{kDefaultNtrsPort};
    std::string ntrsTcpHost;  // Empty means default to ntrsHost
    uint16_t ntrsTcpPort{kDefaultNtrsTcpPort};
    std::string natHost{DefaultNatHost()};
    uint16_t natPort{kDefaultNatPort};
    bool upnpEnabled{true};
    uint32_t upnpLeaseSeconds{3600};  // UPnP mapping lease, in seconds
    uint32_t upnpCheckIntervalSeconds{10};  // Check for removed mappings, in seconds
    bool enableIpv6{true};
    std::string bindHost;  // Empty = bind all interfaces (0.0.0.0 + :: when IPv6 enabled)
    uint16_t bindPort{0};  // 0 = ephemeral P2P UDP port
    LogLevel logLevel{LogLevel::kInfo};

    // Directory identity & Tracker settings
    std::string identityKeyPath;
    std::string trackerUrl{DefaultTrackerUrl()};
    std::vector<std::string> trackerFallbackUrls;
    std::string trackerCaPath;
    bool trackerAllowHttp{false};

    // Staggered Racing (Happy Eyeballs) Timers
    uint32_t connectTimeoutMs{15000};  // Overall connection timeout (ms)
    uint32_t tcpV6DelayMs{150};        // Stagger delay before attempting TCP IPv6 in dual-stack mode (ms)
    uint32_t utpDelayMs{300};          // Stagger delay before attempting uTP in single-stack mode (ms)
    uint32_t tcpTimeoutMs{2500};       // Timeout for TCP attempts before uTP fallback in dual-stack mode (ms)

    [[nodiscard]] std::string getNtrsTcpHost() const {
        return ntrsTcpHost.empty() ? ntrsHost : ntrsTcpHost;
    }
};

struct HostConfig {
    std::string transport;
    std::string address;      // Direct IP/domain[:port] (empty => P2P mode)
    std::string nodeId;       // Optional P2P node_id override (defaults to map key)
    std::string user;         // Optional SSH username
    std::string sshKeyPath;   // Optional SSH private key path
    std::string authToken;    // Optional token
    std::string identityKey;  // Optional P2P identity_key path
    std::string mode;         // Optional: "auto", "ssh", "pty"
};

struct ClientConfig : public CommonConfig {
    std::string nodeId;  // Empty generates a random eight-character name per invocation.
    std::string peerId;
    ChannelMode mode{ChannelMode::kAuto};
    std::string targetHost{"127.0.0.1"};  // Internal SSH host-key label
    uint16_t targetPort{0};  // Actual SSH port reported by the daemon
    std::string sshUser;
    std::string sshKeyPath;
    std::string sshPassword;
    std::string authToken;
    std::string downloadDir;
    std::unordered_map<std::string, HostConfig> hosts;
    std::unordered_map<std::string, std::string> aliases;
    std::unordered_map<std::string, std::string> tokens;
    std::unordered_map<std::string, std::string> identityKeys;

    [[nodiscard]] const HostConfig* findHost(const std::string& name) const {
        auto it = hosts.find(name);
        return (it != hosts.end()) ? &it->second : nullptr;
    }

    [[nodiscard]] std::string resolvePeer(const std::string& input) const {
        auto hostIt = hosts.find(input);
        if (hostIt != hosts.end() && !hostIt->second.nodeId.empty()) {
            return hostIt->second.nodeId;
        }
        auto it = aliases.find(input);
        if (it != aliases.end()) {
            return it->second;
        }
        return input;
    }

    [[nodiscard]] std::string resolveToken(const std::string& input, const std::string& resolvedPeerId) const {
        const char* envToken = std::getenv("MOLESSH_TOKEN");
        if (envToken != nullptr && *envToken != '\0') {
            return std::string(envToken);
        }
        auto hostIt = hosts.find(input);
        if (hostIt != hosts.end() && !hostIt->second.authToken.empty()) {
            return hostIt->second.authToken;
        }
        hostIt = hosts.find(resolvedPeerId);
        if (hostIt != hosts.end() && !hostIt->second.authToken.empty()) {
            return hostIt->second.authToken;
        }
        auto it = tokens.find(input);
        if (it != tokens.end() && !it->second.empty()) {
            return it->second;
        }
        it = tokens.find(resolvedPeerId);
        if (it != tokens.end() && !it->second.empty()) {
            return it->second;
        }
        return authToken;
    }

    [[nodiscard]] std::string resolveIdentityKey(const std::string& rawTarget, const std::string& resolvedTarget,
                                                 const std::string& cliOverride = {}) const {
        if (!cliOverride.empty()) {
            return cliOverride;
        }
        auto hostIt = hosts.find(rawTarget);
        if (hostIt != hosts.end() && !hostIt->second.identityKey.empty()) {
            return hostIt->second.identityKey;
        }
        hostIt = hosts.find(resolvedTarget);
        if (hostIt != hosts.end() && !hostIt->second.identityKey.empty()) {
            return hostIt->second.identityKey;
        }
        auto it = identityKeys.find(rawTarget);
        if (it != identityKeys.end() && !it->second.empty()) {
            return it->second;
        }
        it = identityKeys.find(resolvedTarget);
        if (it != identityKeys.end() && !it->second.empty()) {
            return it->second;
        }
        return identityKeyPath;
    }
};

struct DaemonConfig : public CommonConfig {
    std::string nodeId;
    std::string authToken;
    uint16_t listenPort{kDefaultDirectPort};
    uint16_t localSshPort{kDefaultSshPort};
    bool allowJumpHost{false};
    std::vector<std::string> forwardAllowNetworks;
    std::vector<std::string> forwardAllowPorts;
    bool p2pEnabled{true};
    std::string defaultShell{"auto"};  // auto, bash, sh, powershell, cmd, pwsh
    std::string auditLogPath;          // Empty => <log_dir>/auth.log; "none"/"off" => disable separate file
    std::string configPath;
};

class ConfigManager {
public:
    static std::string GetDefaultConfigDir();
    static std::string GetDefaultConfigFile();
    static std::string GetDefaultClientConfigFile();
    static std::string GetDefaultIdentityKeyFile();
    static std::string ExpandUserPath(const std::string& path);
    // Resolve a path read from a configuration file against its directory.
    static std::string ResolveConfigPath(const std::string& configPath, const std::string& path);
    static std::string GenerateRandomNodeId();
    static std::string GenerateRandomToken(size_t length = 16);

    static bool LoadDaemonConfig(const std::string& path, DaemonConfig& outConfig);
    static bool SaveDaemonConfig(const std::string& path, const DaemonConfig& config);

    static bool LoadClientConfig(const std::string& path, ClientConfig& outConfig);
    static bool SaveClientConfig(const std::string& path, const ClientConfig& config);
};

}  // namespace molessh
