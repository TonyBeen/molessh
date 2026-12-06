#include "molessh/config.hpp"
#include "molessh/forward_acl.hpp"

#include <c4core.hpp>
#include <sys/stat.h>
#include <yaml.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>

#include "molessh/crypto_util.hpp"
#include "molessh/utf8_path.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <shlobj.h>
#include <windows.h>
#else
#include <pwd.h>
#include <unistd.h>
#endif

namespace molessh {

namespace {

std::string Trim(std::string_view s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        start++;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        end--;
    }
    return std::string(s.substr(start, end - start));
}

void EnsureDirectoryExists(const std::string& path) {
    std::error_code ec;
    std::filesystem::create_directories(PathFromUtf8(path), ec);
}

bool StringToBool(const std::string& val, bool defaultVal = false) {
    std::string s = Trim(val);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (s == "true" || s == "1" || s == "yes" || s == "on") {
        return true;
    }
    if (s == "false" || s == "0" || s == "no" || s == "off") {
        return false;
    }
    return defaultVal;
}

bool ParseStrictDecimalUInt64(std::string_view raw, uint64_t& out) noexcept {
    if (raw.empty()) {
        return false;
    }
    for (char ch : raw) {
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    const c4::csubstr cs(raw.data(), raw.size());
    if (c4::overflows<uint64_t>(cs)) {
        return false;
    }
    return c4::atou(cs, &out);
}

uint16_t AsUint16(const std::string& val, uint16_t defaultVal = 0) noexcept {
    const std::string trimmed = Trim(val);
    uint64_t parsed = 0;
    if (ParseStrictDecimalUInt64(trimmed, parsed) && parsed <= 65535ULL) {
        return static_cast<uint16_t>(parsed);
    }
    return defaultVal;
}

uint32_t AsUint32(const std::string& val, uint32_t defaultVal = 0) noexcept {
    const std::string trimmed = Trim(val);
    uint64_t parsed = 0;
    if (ParseStrictDecimalUInt64(trimmed, parsed) && parsed <= 0xFFFFFFFFULL) {
        return static_cast<uint32_t>(parsed);
    }
    return defaultVal;
}

LogLevel ParseLogLevel(const std::string& val) {
    std::string s = Trim(val);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (s == "debug" || s == "trace") return LogLevel::kDebug;
    if (s == "warn" || s == "warning") return LogLevel::kWarn;
    if (s == "error") return LogLevel::kError;
    if (s == "off") return LogLevel::kOff;
    return LogLevel::kInfo;
}

const char* LogLevelToString(LogLevel level) {
    switch (level) {
        case LogLevel::kDebug: return "debug";
        case LogLevel::kWarn: return "warn";
        case LogLevel::kError: return "error";
        case LogLevel::kOff: return "off";
        default: return "info";
    }
}

std::string NodeScalar(yaml_node_t* node) {
    if (node != nullptr && node->type == YAML_SCALAR_NODE && node->data.scalar.value != nullptr) {
        return std::string(reinterpret_cast<const char*>(node->data.scalar.value), node->data.scalar.length);
    }
    return "";
}

std::vector<std::string> NodeSequence(yaml_document_t* doc, yaml_node_t* node) {
    std::vector<std::string> items;
    if (doc == nullptr || node == nullptr || node->type != YAML_SEQUENCE_NODE) {
        return items;
    }
    for (yaml_node_item_t* item = node->data.sequence.items.start; item < node->data.sequence.items.top; ++item) {
        yaml_node_t* elem = yaml_document_get_node(doc, *item);
        std::string val = Trim(NodeScalar(elem));
        if (!val.empty()) {
            items.push_back(std::move(val));
        }
    }
    return items;
}

bool ParseYamlDocument(const std::string& path,
                       const std::function<void(yaml_document_t*, yaml_node_t*)>& rootHandler) {
#if defined(MOLESSH_OS_WINDOWS)
    FILE* fp = _wfopen(PathFromUtf8(path).wstring().c_str(), L"rb");
#else
    FILE* fp = fopen(path.c_str(), "rb");
#endif
    if (fp == nullptr) {
        return false;
    }

    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser)) {
        fclose(fp);
        return false;
    }
    yaml_parser_set_input_file(&parser, fp);

    yaml_document_t doc;
    if (!yaml_parser_load(&parser, &doc)) {
        yaml_parser_delete(&parser);
        fclose(fp);
        return false;
    }

    yaml_node_t* root = yaml_document_get_root_node(&doc);
    if (root != nullptr) {
        rootHandler(&doc, root);
    }

    yaml_document_delete(&doc);
    yaml_parser_delete(&parser);
    fclose(fp);
    return true;
}

bool ApplyCommonOption(CommonConfig& config, const std::string& key, const std::string& val) {
    if (key == "transport") {
        if (!ParseTransportPreference(val, config.transport)) config.transport = static_cast<TransportPreference>(255);
    } else if (key == "identity_key") {
        config.identityKeyPath = val;
    } else if (key == "tracker_url") {
        config.trackerUrl = val;
    } else if (key == "tracker_ca") {
        config.trackerCaPath = val;
    } else if (key == "tracker_allow_http") {
        config.trackerAllowHttp = StringToBool(val, false);
    } else if (key == "tracker_fallback_urls") {
        std::string trimmed = Trim(val);
        if (!trimmed.empty()) {
            config.trackerFallbackUrls.push_back(std::move(trimmed));
        }
    } else if (key == "ntrs_host") {
        config.ntrsHost = val;
    } else if (key == "ntrs_port") {
        config.ntrsPort = AsUint16(val, config.ntrsPort);
    } else if (key == "ntrs_tcp_host") {
        config.ntrsTcpHost = val;
    } else if (key == "ntrs_tcp_port") {
        config.ntrsTcpPort = AsUint16(val, config.ntrsTcpPort);
    } else if (key == "nat_host") {
        config.natHost = val;
    } else if (key == "nat_port") {
        config.natPort = AsUint16(val, config.natPort);
    } else if (key == "upnp_enabled") {
        config.upnpEnabled = StringToBool(val, true);
    } else if (key == "upnp_lease_seconds") {
        config.upnpLeaseSeconds = AsUint32(val);
    } else if (key == "upnp_check_interval_seconds") {
        config.upnpCheckIntervalSeconds = AsUint32(val);
    } else if (key == "enable_ipv6" || key == "ipv6") {
        config.enableIpv6 = StringToBool(val, true);
    } else if (key == "bind_host" || key == "listen_host") {
        config.bindHost = Trim(val);
    } else if (key == "bind_port") {
        config.bindPort = AsUint16(val, config.bindPort);
    } else if (key == "log_level" || key == "level") {
        config.logLevel = ParseLogLevel(val);
    } else if (key == "timeout_ms" || key == "connect_timeout_ms" || key == "timeout") {
        config.connectTimeoutMs = AsUint32(val, config.connectTimeoutMs);
    } else if (key == "tcp_v6_delay_ms" || key == "tcp_v6_delay") {
        config.tcpV6DelayMs = AsUint32(val, config.tcpV6DelayMs);
    } else if (key == "utp_delay_ms" || key == "utp_delay") {
        config.utpDelayMs = AsUint32(val, config.utpDelayMs);
    } else if (key == "tcp_timeout_ms" || key == "tcp_timeout") {
        config.tcpTimeoutMs = AsUint32(val);
    } else {
        return false;
    }
    return true;
}

void ApplyCommonSequenceOption(CommonConfig& config, const std::string& key, std::vector<std::string> items) {
    if (key == "tracker_fallback_urls") {
        config.trackerFallbackUrls = std::move(items);
    }
}

void ApplyDaemonOption(DaemonConfig& config, const std::string& key, const std::string& val) {
    if (key == "node_id") {
        config.nodeId = val;
    } else if (key == "auth_token" || key == "token") {
        config.authToken = val;
    } else if (key == "local_ssh_port" || key == "ssh_port") {
        config.localSshPort = AsUint16(val, config.localSshPort);
    } else if (key == "listen_port" || key == "direct_listen_port") {
        config.listenPort = AsUint16(val, config.listenPort);
    } else if (key == "allow_jump_host") {
        config.allowJumpHost = StringToBool(val, false);
    } else if (key == "p2p_enabled") {
        config.p2pEnabled = StringToBool(val, true);
    } else if (key == "default_shell" || key == "shell") {
        config.defaultShell = val;
    } else if (key == "audit_log" || key == "audit_log_path") {
        config.auditLogPath = Trim(val);
    } else {
        ApplyCommonOption(config, key, val);
    }
}

void ApplyClientOption(ClientConfig& config, const std::string& key, const std::string& val) {
    if (key == "node_id") {
        config.nodeId = val;
    } else if (key == "peer_id" || key == "peer") {
        config.peerId = val;
    } else if (key == "auth_token" || key == "token") {
        config.authToken = val;
    } else if (key == "ssh_user" || key == "user") {
        config.sshUser = val;
    } else if (key == "ssh_key_path" || key == "identity" || key == "key_path") {
        config.sshKeyPath = val;
    } else if (key == "ssh_password" || key == "password") {
        config.sshPassword = val;
    } else if (key == "download_dir" || key == "zmodem_download_dir") {
        config.downloadDir = Trim(val);
    } else if (key == "mode") {
        if (val == "ssh") {
            config.mode = ChannelMode::kSsh;
        } else if (val == "pty") {
            config.mode = ChannelMode::kPty;
        } else {
            config.mode = ChannelMode::kAuto;
        }
    } else {
        ApplyCommonOption(config, key, val);
    }
}

std::string YamlEscapeDoubleQuoted(std::string_view s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\\':
                out.append("\\\\");
                break;
            case '"':
                out.append("\\\"");
                break;
            case '\n':
                out.append("\\n");
                break;
            case '\r':
                out.append("\\r");
                break;
            case '\t':
                out.append("\\t");
                break;
            default:
                if (c < 0x20 || c == 0x7F) {
                    out.append("\\x");
                    out.push_back(kHex[(c >> 4) & 0x0F]);
                    out.push_back(kHex[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

void WriteCommonNetworkConfig(std::ofstream& file, const CommonConfig& config, bool isDaemon, bool p2pEnabled = true,
                              uint16_t listenPort = kDefaultDirectPort) {
    file << "network:\n";
    if (config.transport != TransportPreference::kAuto) file << "  transport: \"" << TransportPreferenceToString(config.transport) << "\"\n";
    if (!config.bindHost.empty()) {
        file << "  " << (isDaemon ? "listen_host" : "bind_host") << ": \""
             << YamlEscapeDoubleQuoted(config.bindHost) << "\"\n";
    }
    if (isDaemon) {
        file << "  listen_port: " << listenPort << "\n";
    }
    if (config.bindPort != 0) {
        file << "  bind_port: " << config.bindPort << "\n";
    }
    file << "  enable_ipv6: " << (config.enableIpv6 ? "true" : "false") << "\n";
    if (isDaemon) {
        file << "  p2p_enabled: " << (p2pEnabled ? "true" : "false") << "\n";
    }
    if (!isDaemon || p2pEnabled) {
        file << "  upnp_enabled: " << (config.upnpEnabled ? "true" : "false") << "\n";
        if (config.upnpLeaseSeconds != 3600) file << "  upnp_lease_seconds: " << config.upnpLeaseSeconds << "\n";
        if (config.upnpCheckIntervalSeconds != 10) file << "  upnp_check_interval_seconds: " << config.upnpCheckIntervalSeconds << "\n";
    }
    if (config.trackerUrl != DefaultTrackerUrl()) {
        file << "  tracker_url: \"" << YamlEscapeDoubleQuoted(config.trackerUrl) << "\"\n";
    }
    if (!config.trackerFallbackUrls.empty()) {
        file << "  tracker_fallback_urls:\n";
        for (const auto& url : config.trackerFallbackUrls) {
            file << "    - \"" << YamlEscapeDoubleQuoted(url) << "\"\n";
        }
    }
    if (!config.trackerCaPath.empty()) {
        file << "  tracker_ca: \"" << YamlEscapeDoubleQuoted(config.trackerCaPath) << "\"\n";
    }
    if (config.trackerAllowHttp) {
        file << "  tracker_allow_http: true\n";
    }
    if (config.ntrsHost != DefaultNtrsHost()) {
        file << "  ntrs_host: \"" << YamlEscapeDoubleQuoted(config.ntrsHost) << "\"\n";
    }
    if (config.ntrsPort != kDefaultNtrsPort) {
        file << "  ntrs_port: " << config.ntrsPort << "\n";
    }
    if (!config.ntrsTcpHost.empty()) {
        file << "  ntrs_tcp_host: \"" << YamlEscapeDoubleQuoted(config.ntrsTcpHost) << "\"\n";
    }
    if (config.ntrsTcpPort != kDefaultNtrsTcpPort) {
        file << "  ntrs_tcp_port: " << config.ntrsTcpPort << "\n";
    }
    if (config.natHost != DefaultNatHost()) {
        file << "  nat_host: \"" << YamlEscapeDoubleQuoted(config.natHost) << "\"\n";
    }
    if (config.natPort != kDefaultNatPort) {
        file << "  nat_port: " << config.natPort << "\n";
    }
    if (!isDaemon) {
        file << "  connect_timeout_ms: " << config.connectTimeoutMs << "\n";
        file << "  tcp_v6_delay_ms: " << config.tcpV6DelayMs << "\n";
        file << "  utp_delay_ms: " << config.utpDelayMs << "\n";
        file << "  tcp_timeout_ms: " << config.tcpTimeoutMs << "\n";
    } else {
        if (config.connectTimeoutMs != 15000) file << "  connect_timeout_ms: " << config.connectTimeoutMs << "\n";
        if (config.tcpV6DelayMs != 150) file << "  tcp_v6_delay_ms: " << config.tcpV6DelayMs << "\n";
        if (config.utpDelayMs != 300) file << "  utp_delay_ms: " << config.utpDelayMs << "\n";
        if (config.tcpTimeoutMs != 2500) file << "  tcp_timeout_ms: " << config.tcpTimeoutMs << "\n";
    }
    file << "\n";
}

void ParseHostsMap(yaml_document_t* doc, yaml_node_t* mapNode, std::unordered_map<std::string, HostConfig>& outHosts) {
    for (yaml_node_pair_t* pair = mapNode->data.mapping.pairs.start;
         pair < mapNode->data.mapping.pairs.top; ++pair) {
        yaml_node_t* keyNode = yaml_document_get_node(doc, pair->key);
        yaml_node_t* valNode = yaml_document_get_node(doc, pair->value);
        if (keyNode == nullptr || valNode == nullptr) {
            continue;
        }
        std::string hostName = Trim(NodeScalar(keyNode));
        if (hostName.empty()) {
            continue;
        }
        HostConfig hc{};
        if (valNode->type == YAML_SCALAR_NODE) {
            hc.address = Trim(NodeScalar(valNode));
            if (!hc.address.empty()) {
                outHosts[hostName] = std::move(hc);
            }
        } else if (valNode->type == YAML_MAPPING_NODE) {
            for (yaml_node_pair_t* subPair = valNode->data.mapping.pairs.start;
                 subPair < valNode->data.mapping.pairs.top; ++subPair) {
                yaml_node_t* subKeyNode = yaml_document_get_node(doc, subPair->key);
                yaml_node_t* subValNode = yaml_document_get_node(doc, subPair->value);
                if (subKeyNode == nullptr || subValNode == nullptr || subValNode->type != YAML_SCALAR_NODE) {
                    continue;
                }
                const std::string sk = Trim(NodeScalar(subKeyNode));
                const std::string sv = Trim(NodeScalar(subValNode));
                if (sk == "transport") {
                    hc.transport = sv;
                } else if (sk == "address" || sk == "addr" || sk == "hostname") {
                    hc.address = sv;
                } else if (sk == "node_id" || sk == "peer" || sk == "peer_id") {
                    hc.nodeId = sv;
                } else if (sk == "user" || sk == "ssh_user") {
                    hc.user = sv;
                } else if (sk == "ssh_key_path" || sk == "identity_file" || sk == "identity" || sk == "key_path") {
                    hc.sshKeyPath = sv;
                } else if (sk == "token" || sk == "auth_token") {
                    hc.authToken = sv;
                } else if (sk == "identity_key") {
                    hc.identityKey = sv;
                } else if (sk == "mode") {
                    hc.mode = sv;
                }
            }
            outHosts[hostName] = std::move(hc);
        }
    }
}

void ParseStringMap(yaml_document_t* doc, yaml_node_t* mapNode, std::unordered_map<std::string, std::string>& outMap) {
    for (yaml_node_pair_t* subPair = mapNode->data.mapping.pairs.start;
         subPair < mapNode->data.mapping.pairs.top; ++subPair) {
        yaml_node_t* subKeyNode = yaml_document_get_node(doc, subPair->key);
        yaml_node_t* subValNode = yaml_document_get_node(doc, subPair->value);
        if (subKeyNode == nullptr || subValNode == nullptr) {
            continue;
        }
        std::string k = NodeScalar(subKeyNode);
        std::string v = NodeScalar(subValNode);
        if (!k.empty() && !v.empty()) {
            outMap[k] = v;
        }
    }
}

#if defined(MOLESSH_OS_WINDOWS)
std::string GetWindowsEnvUtf8(const wchar_t* name) {
    const DWORD size = GetEnvironmentVariableW(name, nullptr, 0);
    if (size == 0) {
        return {};
    }
    std::wstring value(size, L'\0');
    const DWORD written = GetEnvironmentVariableW(name, value.data(), size);
    if (written == 0 || written >= size) {
        return {};
    }
    value.resize(written);
    std::string utf8;
    if (WideToUtf8(value, utf8)) {
        return utf8;
    }
    return {};
}
#endif

}  // namespace

std::string ConfigManager::GetDefaultConfigDir() {
#if defined(MOLESSH_OS_WINDOWS)
    wchar_t appData[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, appData))) {
        std::string utf8;
        if (WideToUtf8(appData, utf8) && !utf8.empty()) {
            return utf8 + "\\molessh";
        }
    }
    const std::string userProfile = GetWindowsEnvUtf8(L"USERPROFILE");
    if (!userProfile.empty()) {
        return userProfile + "\\AppData\\Roaming\\molessh";
    }
    return ".\\molessh";
#else
    const char* xdgConfig = std::getenv("XDG_CONFIG_HOME");
    if (xdgConfig != nullptr && *xdgConfig != '\0') {
        return std::string(xdgConfig) + "/molessh";
    }
    const char* home = std::getenv("HOME");
    if (home == nullptr) {
        struct passwd* pw = getpwuid(getuid());
        if (pw != nullptr) {
            home = pw->pw_dir;
        }
    }
    if (home != nullptr) {
        return std::string(home) + "/.config/molessh";
    }
    return "./.molessh";
#endif
}

std::string ConfigManager::GetDefaultConfigFile() {
    return GetDefaultConfigDir() +
#if defined(MOLESSH_OS_WINDOWS)
           "\\config.yaml";
#else
           "/config.yaml";
#endif
}

std::string ConfigManager::GetDefaultClientConfigFile() {
    return GetDefaultConfigDir() +
#if defined(MOLESSH_OS_WINDOWS)
           "\\client.yaml";
#else
           "/client.yaml";
#endif
}

std::string ConfigManager::GetDefaultIdentityKeyFile() {
    return GetDefaultConfigDir() +
#if defined(MOLESSH_OS_WINDOWS)
           "\\identity.key";
#else
           "/identity.key";
#endif
}

std::string ConfigManager::ExpandUserPath(const std::string& path) {
    if (path.empty() || path[0] != '~') {
        return path;
    }
    if (path.size() > 1 && path[1] != '/' && path[1] != '\\') {
        return path;
    }
    std::string homeDir;
#if defined(MOLESSH_OS_WINDOWS)
    homeDir = GetWindowsEnvUtf8(L"USERPROFILE");
    if (homeDir.empty()) {
        const std::string homeDrive = GetWindowsEnvUtf8(L"HOMEDRIVE");
        const std::string homePath = GetWindowsEnvUtf8(L"HOMEPATH");
        if (!homeDrive.empty() && !homePath.empty()) {
            homeDir = homeDrive + homePath;
        }
    }
#else
    const char* home = std::getenv("HOME");
    if (home != nullptr && *home != '\0') {
        homeDir = home;
    } else {
        struct passwd* pw = getpwuid(getuid());
        if (pw != nullptr && pw->pw_dir != nullptr) {
            homeDir = pw->pw_dir;
        }
    }
#endif
    if (homeDir.empty()) {
        return path;
    }
    return homeDir + path.substr(1);
}

std::string ConfigManager::ResolveConfigPath(const std::string& configPath, const std::string& path) {
    if (path.empty() || path[0] == '~') return ExpandUserPath(path);
    const auto value = PathFromUtf8(path);
    if (value.is_absolute()) return path;
    std::error_code ec;
    const auto absoluteConfig = std::filesystem::absolute(PathFromUtf8(configPath), ec);
    if (ec) return path;
    return PathToUtf8((absoluteConfig.parent_path() / value).lexically_normal());
}

std::string ConfigManager::GenerateRandomNodeId() {
    const std::string hex = CryptoUtil::RandomHex(6);
    if (hex.empty()) {
        return "mole-000000000000";
    }
    return "mole-" + hex;
}

std::string ConfigManager::GenerateRandomToken(size_t length) {
    static constexpr char kChars[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static constexpr size_t kCharCount = sizeof(kChars) - 1;  // 62
    static constexpr uint8_t kMaxUnbiased = static_cast<uint8_t>((256U / kCharCount) * kCharCount);

    std::string token;
    token.reserve(length);
    uint8_t pool[64]{};
    while (token.size() < length) {
        if (!CryptoUtil::RandomBytes(pool, sizeof(pool))) {
            break;
        }
        for (uint8_t byte : pool) {
            if (byte < kMaxUnbiased) {
                token.push_back(kChars[byte % kCharCount]);
                if (token.size() == length) {
                    break;
                }
            }
        }
    }
    return token;
}

bool ConfigManager::LoadDaemonConfig(const std::string& path, DaemonConfig& outConfig) {
    bool validForwardConfig = true;
    auto applyForwardList = [&](yaml_document_t* doc, const std::string& key, yaml_node_t* node) {
        if (key != "forward_allow_networks" && key != "forward_allow_ports") return false;
        if (!node || node->type != YAML_SEQUENCE_NODE) { validForwardConfig = false; return true; }
        auto items = NodeSequence(doc, node);
        size_t count = 0;
        for (auto* item = node->data.sequence.items.start; item != node->data.sequence.items.top; ++item) ++count;
        if (items.size() != count) validForwardConfig = false;
        if (key == "forward_allow_networks") outConfig.forwardAllowNetworks = std::move(items);
        else outConfig.forwardAllowPorts = std::move(items);
        return true;
    };
    bool parsed = ParseYamlDocument(path, [&](yaml_document_t* doc, yaml_node_t* root) {
        if (root->type != YAML_MAPPING_NODE) {
            return;
        }

        for (yaml_node_pair_t* pair = root->data.mapping.pairs.start; pair < root->data.mapping.pairs.top; ++pair) {
            yaml_node_t* keyNode = yaml_document_get_node(doc, pair->key);
            yaml_node_t* valNode = yaml_document_get_node(doc, pair->value);
            if (keyNode == nullptr || valNode == nullptr) {
                continue;
            }
            std::string key = NodeScalar(keyNode);

            if (applyForwardList(doc, key, valNode)) {
                continue;
            } else if (valNode->type == YAML_MAPPING_NODE) {
                for (yaml_node_pair_t* subPair = valNode->data.mapping.pairs.start;
                     subPair < valNode->data.mapping.pairs.top; ++subPair) {
                    yaml_node_t* subKeyNode = yaml_document_get_node(doc, subPair->key);
                    yaml_node_t* subValNode = yaml_document_get_node(doc, subPair->value);
                    if (subKeyNode == nullptr || subValNode == nullptr) {
                        continue;
                    }
                    std::string subKey = NodeScalar(subKeyNode);
                    if (applyForwardList(doc, subKey, subValNode)) {
                        continue;
                    } else if (subValNode->type == YAML_SEQUENCE_NODE) {
                        ApplyCommonSequenceOption(outConfig, subKey, NodeSequence(doc, subValNode));
                    } else if (subValNode->type == YAML_SCALAR_NODE) {
                        ApplyDaemonOption(outConfig, subKey, NodeScalar(subValNode));
                    }
                }
            } else if (valNode->type == YAML_SEQUENCE_NODE) {
                ApplyCommonSequenceOption(outConfig, key, NodeSequence(doc, valNode));
            } else if (valNode->type == YAML_SCALAR_NODE) {
                ApplyDaemonOption(outConfig, key, NodeScalar(valNode));
            }
        }
    });

    ForwardAcl forwardAcl;
    std::string forwardError;
    if (!parsed || !validForwardConfig || !forwardAcl.configure(outConfig.forwardAllowNetworks, outConfig.forwardAllowPorts, forwardError) ||
        static_cast<uint8_t>(outConfig.transport) == 255 || outConfig.tcpTimeoutMs == 0 ||
        outConfig.upnpLeaseSeconds < 10 || outConfig.upnpLeaseSeconds > 86400 ||
        outConfig.upnpCheckIntervalSeconds == 0 || outConfig.upnpCheckIntervalSeconds > outConfig.upnpLeaseSeconds / 2) {
        return false;
    }

    outConfig.configPath = path;
    return true;
}

bool ConfigManager::SaveDaemonConfig(const std::string& path, const DaemonConfig& config) {
    const std::filesystem::path fsPath = PathFromUtf8(path);
    std::error_code ec;
    if (fsPath.has_parent_path()) {
        std::filesystem::create_directories(fsPath.parent_path(), ec);
    }

    std::ofstream file(fsPath);
    if (!file.is_open()) {
        return false;
    }

    file << "# MoleSSH Daemon Configuration\n\n";
    file << "daemon:\n";
    file << "  node_id: \"" << YamlEscapeDoubleQuoted(config.nodeId) << "\"\n";
    if (!config.identityKeyPath.empty()) {
        file << "  identity_key: \"" << YamlEscapeDoubleQuoted(config.identityKeyPath) << "\"\n";
    }
    if (!config.authToken.empty()) {
        file << "  auth_token: \"" << YamlEscapeDoubleQuoted(config.authToken) << "\"\n";
    }
    file << "  local_ssh_port: " << config.localSshPort << "\n";
    file << "  allow_jump_host: " << (config.allowJumpHost ? "true" : "false") << "\n";
    for (const auto& pair : {std::make_pair("forward_allow_networks", &config.forwardAllowNetworks),
                             std::make_pair("forward_allow_ports", &config.forwardAllowPorts)}) {
        if (!pair.second->empty()) {
            file << "  " << pair.first << ":\n";
            for (const auto& value : *pair.second) file << "    - \"" << YamlEscapeDoubleQuoted(value) << "\"\n";
        }
    }
    file << "  default_shell: \"" << YamlEscapeDoubleQuoted(config.defaultShell) << "\"\n\n";

    WriteCommonNetworkConfig(file, config, /*isDaemon=*/true, config.p2pEnabled, config.listenPort);

    file << "logging:\n";
    file << "  level: \"" << YamlEscapeDoubleQuoted(LogLevelToString(config.logLevel)) << "\"\n";
    if (!config.auditLogPath.empty()) {
        file << "  audit_log: \"" << YamlEscapeDoubleQuoted(config.auditLogPath) << "\"\n";
    }

    return true;
}

bool ConfigManager::LoadClientConfig(const std::string& path, ClientConfig& outConfig) {
    bool parsed = ParseYamlDocument(path, [&](yaml_document_t* doc, yaml_node_t* root) {
        if (root->type != YAML_MAPPING_NODE) {
            return;
        }

        for (yaml_node_pair_t* pair = root->data.mapping.pairs.start; pair < root->data.mapping.pairs.top; ++pair) {
            yaml_node_t* keyNode = yaml_document_get_node(doc, pair->key);
            yaml_node_t* valNode = yaml_document_get_node(doc, pair->value);
            if (keyNode == nullptr || valNode == nullptr) {
                continue;
            }
            std::string key = NodeScalar(keyNode);

            if (key == "hosts" && valNode->type == YAML_MAPPING_NODE) {
                ParseHostsMap(doc, valNode, outConfig.hosts);
            } else if (key == "aliases" && valNode->type == YAML_MAPPING_NODE) {
                ParseStringMap(doc, valNode, outConfig.aliases);
            } else if (key == "tokens" && valNode->type == YAML_MAPPING_NODE) {
                ParseStringMap(doc, valNode, outConfig.tokens);
            } else if (key == "identity_keys" && valNode->type == YAML_MAPPING_NODE) {
                ParseStringMap(doc, valNode, outConfig.identityKeys);
            } else if (valNode->type == YAML_MAPPING_NODE) {
                for (yaml_node_pair_t* subPair = valNode->data.mapping.pairs.start;
                     subPair < valNode->data.mapping.pairs.top; ++subPair) {
                    yaml_node_t* subKeyNode = yaml_document_get_node(doc, subPair->key);
                    yaml_node_t* subValNode = yaml_document_get_node(doc, subPair->value);
                    if (subKeyNode == nullptr || subValNode == nullptr) {
                        continue;
                    }
                    std::string subKey = NodeScalar(subKeyNode);
                    if (subValNode->type == YAML_SEQUENCE_NODE) {
                        ApplyCommonSequenceOption(outConfig, subKey, NodeSequence(doc, subValNode));
                    } else if (subValNode->type == YAML_SCALAR_NODE) {
                        ApplyClientOption(outConfig, subKey, NodeScalar(subValNode));
                    }
                }
            } else if (valNode->type == YAML_SEQUENCE_NODE) {
                ApplyCommonSequenceOption(outConfig, key, NodeSequence(doc, valNode));
            } else if (valNode->type == YAML_SCALAR_NODE) {
                ApplyClientOption(outConfig, key, NodeScalar(valNode));
            }
        }
    });

    return parsed && static_cast<uint8_t>(outConfig.transport) != 255 && outConfig.tcpTimeoutMs != 0 &&
           outConfig.upnpLeaseSeconds >= 10 && outConfig.upnpLeaseSeconds <= 86400 &&
           outConfig.upnpCheckIntervalSeconds > 0 && outConfig.upnpCheckIntervalSeconds <= outConfig.upnpLeaseSeconds / 2;
}

bool ConfigManager::SaveClientConfig(const std::string& path, const ClientConfig& config) {
    const std::filesystem::path fsPath = PathFromUtf8(path);
    std::error_code ec;
    if (fsPath.has_parent_path()) {
        std::filesystem::create_directories(fsPath.parent_path(), ec);
    }

    std::ofstream file(fsPath);
    if (!file.is_open()) {
        return false;
    }

    file << "# MoleSSH Client Configuration\n\n";
    if (!config.nodeId.empty()) {
        file << "node_id: \"" << YamlEscapeDoubleQuoted(config.nodeId) << "\"\n";
    }
    if (!config.identityKeyPath.empty()) {
        file << "identity_key: \"" << YamlEscapeDoubleQuoted(config.identityKeyPath) << "\"\n";
    }
    if (!config.authToken.empty()) {
        file << "auth_token: \"" << YamlEscapeDoubleQuoted(config.authToken) << "\"\n";
    }
    if (!config.peerId.empty()) {
        file << "peer_id: \"" << YamlEscapeDoubleQuoted(config.peerId) << "\"\n";
    }
    if (!config.sshUser.empty()) {
        file << "ssh_user: \"" << YamlEscapeDoubleQuoted(config.sshUser) << "\"\n";
    }
    if (!config.sshKeyPath.empty()) {
        file << "ssh_key_path: \"" << YamlEscapeDoubleQuoted(config.sshKeyPath) << "\"\n";
    }
    if (!config.downloadDir.empty()) {
        file << "download_dir: \"" << YamlEscapeDoubleQuoted(config.downloadDir) << "\"\n";
    }

    WriteCommonNetworkConfig(file, config, /*isDaemon=*/false);

    file << "logging:\n";
    file << "  level: \"" << YamlEscapeDoubleQuoted(LogLevelToString(config.logLevel)) << "\"\n\n";

    if (!config.hosts.empty()) {
        file << "hosts:\n";
        for (const auto& [name, hc] : config.hosts) {
            const bool onlyAddr = !hc.address.empty() && hc.nodeId.empty() && hc.user.empty() &&
                                  hc.sshKeyPath.empty() && hc.authToken.empty() && hc.identityKey.empty() &&
                                  hc.mode.empty() && hc.transport.empty();
            if (onlyAddr) {
                file << "  \"" << YamlEscapeDoubleQuoted(name) << "\": \"" << YamlEscapeDoubleQuoted(hc.address)
                     << "\"\n";
            } else {
                file << "  \"" << YamlEscapeDoubleQuoted(name) << "\":\n";
                if (!hc.transport.empty()) file << "    transport: \"" << YamlEscapeDoubleQuoted(hc.transport) << "\"\n";
                if (!hc.address.empty()) {
                    file << "    address: \"" << YamlEscapeDoubleQuoted(hc.address) << "\"\n";
                }
                if (!hc.nodeId.empty()) {
                    file << "    node_id: \"" << YamlEscapeDoubleQuoted(hc.nodeId) << "\"\n";
                }
                if (!hc.user.empty()) {
                    file << "    user: \"" << YamlEscapeDoubleQuoted(hc.user) << "\"\n";
                }
                if (!hc.sshKeyPath.empty()) {
                    file << "    ssh_key_path: \"" << YamlEscapeDoubleQuoted(hc.sshKeyPath) << "\"\n";
                }
                if (!hc.authToken.empty()) {
                    file << "    token: \"" << YamlEscapeDoubleQuoted(hc.authToken) << "\"\n";
                }
                if (!hc.identityKey.empty()) {
                    file << "    identity_key: \"" << YamlEscapeDoubleQuoted(hc.identityKey) << "\"\n";
                }
                if (!hc.mode.empty()) {
                    file << "    mode: \"" << YamlEscapeDoubleQuoted(hc.mode) << "\"\n";
                }
            }
        }
        file << "\n";
    }

    if (!config.aliases.empty()) {
        file << "aliases:\n";
        for (const auto& [alias, target] : config.aliases) {
            file << "  \"" << YamlEscapeDoubleQuoted(alias) << "\": \"" << YamlEscapeDoubleQuoted(target) << "\"\n";
        }
        file << "\n";
    }

    if (!config.identityKeys.empty()) {
        file << "identity_keys:\n";
        for (const auto& [peer, keyPath] : config.identityKeys) {
            file << "  \"" << YamlEscapeDoubleQuoted(peer) << "\": \"" << YamlEscapeDoubleQuoted(keyPath) << "\"\n";
        }
        file << "\n";
    }

    if (!config.tokens.empty()) {
        file << "tokens:\n";
        for (const auto& [peer, tok] : config.tokens) {
            file << "  \"" << YamlEscapeDoubleQuoted(peer) << "\": \"" << YamlEscapeDoubleQuoted(tok) << "\"\n";
        }
    }

    return true;
}

}  // namespace molessh
