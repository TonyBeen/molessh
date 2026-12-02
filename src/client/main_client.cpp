#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <unordered_map>
#include <vector>
#include <utils/CLI11.hpp>

#include "molessh/activity_signal.hpp"
#include "molessh/common.hpp"
#include "molessh/config.hpp"
#include "molessh/console_input.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/direct_transport.hpp"
#include "molessh/logger.hpp"
#include "molessh/peer_hostkey.hpp"
#include "molessh/protocol.hpp"
#include "molessh/secure_stream.hpp"
#include "molessh/socket_runtime.hpp"
#include "molessh/sftp_client.hpp"
#include "molessh/ssh_client.hpp"
#include "molessh/terminal_guard.hpp"
#include "molessh/tracker_client.hpp"
#include "molessh/tracker_coordinator.hpp"
#include "molessh/transport.hpp"
#include "molessh/utf8_path.hpp"
#include "molessh/zmodem_handler.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <fcntl.h>
#include <io.h>
#include <ws2tcpip.h>
#ifndef STDIN_FILENO
#define STDIN_FILENO 0
#endif
#ifndef STDOUT_FILENO
#define STDOUT_FILENO 1
#endif
#define read_cross(fd, buf, sz) molessh::ReadConsoleInputUtf8(fd, buf, sz)
#define write_cross(fd, buf, sz) _write(fd, buf, sz)
#else
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>
#define read_cross(fd, buf, sz) read(fd, buf, sz)
#define write_cross(fd, buf, sz) write(fd, buf, sz)
#endif

namespace {

std::atomic<bool> g_clientRunning{true};

void SignalHandler(int signum) {
    (void)signum;
    g_clientRunning = false;
}

int RunKeygenSubcommand(const std::string& outputPathArg, bool forceOverwrite) {
    const std::string rawPath =
        outputPathArg.empty() ? molessh::ConfigManager::GetDefaultIdentityKeyFile() : outputPathArg;
    const std::string outPath = molessh::ConfigManager::ExpandUserPath(rawPath);

    std::error_code ec;
    if (std::filesystem::exists(molessh::PathFromUtf8(outPath), ec) && !forceOverwrite) {
        std::cerr << "[molessh] Identity key already exists at: " << outPath
                  << " (pass --force to overwrite)\n";
        return 1;
    }

    molessh::Ed25519KeyPair kp{};
    if (!molessh::CryptoUtil::GenerateEd25519KeyPair(kp)) {
        std::cerr << "[molessh] Failed to generate Ed25519 identity key via OS CSPRNG\n";
        return 1;
    }

    std::string err;
    if (!molessh::CryptoUtil::SaveIdentityKeyFile(outPath, kp, &err)) {
        std::cerr << "[molessh] Failed to save identity key to '" << outPath << "': " << err << "\n";
        return 1;
    }

    const std::string fingerprint = molessh::CryptoUtil::DeriveNodeFingerprint(kp.publicKey);
    std::cout << "[molessh] Generated directory identity key (0600): " << outPath << "\n";
    std::cout << "[molessh] Public key fingerprint: " << fingerprint << "\n";
    return 0;
}

std::string StripOpenSshSuffix(const std::string& host) {
    for (const std::string& suffix : {".mole", ".p2p"}) {
        if (host.size() > suffix.size() && host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0) {
            return host.substr(0, host.size() - suffix.size());
        }
    }
    return host;
}

bool HasTrailingFingerprintSuffix(std::string_view input) {
    if (input.size() < 1 + molessh::CryptoUtil::kNodeFingerprintLength) {
        return false;
    }
    const size_t sep = input.size() - molessh::CryptoUtil::kNodeFingerprintLength - 1;
    if (input[sep] != '-') {
        return false;
    }
    char lower[molessh::CryptoUtil::kNodeFingerprintLength]{};
    const std::string_view cand = input.substr(sep + 1);
    for (size_t i = 0; i < molessh::CryptoUtil::kNodeFingerprintLength; ++i) {
        const char ch = cand[i];
        lower[i] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
    }
    return molessh::CryptoUtil::IsValidCrockfordBase32Fingerprint(
        std::string_view(lower, molessh::CryptoUtil::kNodeFingerprintLength));
}

int RunLsSubcommand(const molessh::ClientConfig& config, const std::string& cliIdentityKey, int limit) {
    if (config.trackerUrl.empty()) {
        std::cerr << "[molessh] 'ls' requires tracker_url (set in client.yaml or pass --tracker)\n";
        return 1;
    }

    std::vector<std::string> candidateKeyPaths;
    std::set<std::string> seenPaths;
    const auto addKeyPath = [&](const std::string& raw) {
        if (raw.empty()) {
            return;
        }
        const std::string expanded = molessh::ConfigManager::ExpandUserPath(raw);
        if (seenPaths.insert(expanded).second) {
            candidateKeyPaths.push_back(expanded);
        }
    };

    if (!cliIdentityKey.empty()) {
        addKeyPath(cliIdentityKey);
    } else {
        addKeyPath(config.identityKeyPath.empty() ? molessh::ConfigManager::GetDefaultIdentityKeyFile()
                                                  : config.identityKeyPath);
        for (const auto& [k, path] : config.identityKeys) {
            (void)k;
            addKeyPath(path);
        }
    }

    molessh::TrackerClientConfig trackerCfg;
    trackerCfg.primaryUrl = config.trackerUrl;
    trackerCfg.fallbackUrls = config.trackerFallbackUrls;
    trackerCfg.caPath = molessh::ConfigManager::ExpandUserPath(config.trackerCaPath);
    trackerCfg.allowHttp = config.trackerAllowHttp;
    trackerCfg.cacheDir = molessh::ConfigManager::GetDefaultConfigDir();

    molessh::TrackerClient tracker(trackerCfg);
    size_t loadedKeys = 0;
    size_t totalOnline = 0;

    for (const auto& keyPath : candidateKeyPaths) {
        molessh::Ed25519KeyPair kp{};
        std::string keyErr;
        if (!molessh::CryptoUtil::LoadIdentityKeyFile(keyPath, kp, &keyErr)) {
            std::error_code ec;
            if (cliIdentityKey.empty() && !std::filesystem::exists(molessh::PathFromUtf8(keyPath), ec)) {
                std::cerr << "[molessh] Skipping identity key '" << keyPath << "': " << keyErr << "\n";
            } else {
                std::cerr << "[molessh] Failed to load identity key '" << keyPath << "': " << keyErr << "\n";
                return 1;
            }
            continue;
        }
        loadedKeys++;
        const std::string fp = molessh::CryptoUtil::DeriveNodeFingerprint(kp.publicKey);

        // Precompute peer_id -> friendly alias/node_id reverse map from local config.aliases
        std::unordered_map<std::string, std::string> peerToDisplay;
        for (const auto& [aliasName, targetNode] : config.aliases) {
            const std::string cleanTarget = StripOpenSshSuffix(targetNode);
            std::string fullId;
            if (molessh::CryptoUtil::BuildFullNodeId(cleanTarget, kp.publicKey, true, fullId)) {
                const std::string derived = molessh::CryptoUtil::DerivePeerId(fullId);
                peerToDisplay[derived] = aliasName + " (" + cleanTarget + ")";
            }
        }

        std::cout << "Identity: " << keyPath << " (fingerprint: " << fp << ")\n";

        std::string cursor;
        int keyNodes = 0;
        do {
            molessh::OwnedPage page{};
            molessh::TrackerError err{};
            bool ok = false;
            for (int attempt = 0; attempt < 3; ++attempt) {
                if (tracker.listOwned(kp, limit, cursor, page, err)) {
                    ok = true;
                    break;
                }
                if (!err.isRetryable() || attempt == 2) {
                    break;
                }
                const int waitMs = err.retryAfterSec > 0 ? err.retryAfterSec * 1000 : (300 << attempt);
                std::this_thread::sleep_for(std::chrono::milliseconds(waitMs));
            }
            if (!ok) {
                std::cerr << "[molessh] Failed to query owned routes: code=" << err.code << " ("
                          << (err.key.empty() ? err.message : err.key + ": " + err.message) << ")\n";
                return 1;
            }

            for (const auto& item : page.items) {
                if (item.routes.empty()) {
                    continue;
                }
                keyNodes++;
                totalOnline++;
                auto it = peerToDisplay.find(item.nodeId);
                const std::string label = (it != peerToDisplay.end()) ? it->second : "(unmapped alias)";
                std::cout << "  - " << label << "  [" << item.nodeId << "]\n";
                for (const auto& r : item.routes) {
                    std::cout << "      route=" << r.routeId << " (" << r.transport << "/" << r.addressFamily
                              << " via " << r.ntrsEndpoint << ")\n";
                }
            }
            cursor = page.nextCursor;
        } while (!cursor.empty());

        if (keyNodes == 0) {
            std::cout << "  (no online nodes)\n";
        }
    }

    if (loadedKeys == 0) {
        std::cerr << "[molessh] No readable identity_key found. Run 'molessh keygen' or copy your daemon's "
                     "identity.key.\n";
        return 1;
    }

    std::cout << "Total online nodes: " << totalOnline << "\n";
    return 0;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (const int err = molessh::InitializeSocketRuntime(); err != 0) {
        std::cerr << "[molessh] Failed to initialize Winsock: " << err << "\n";
        return 1;
    }
#if defined(MOLESSH_OS_WINDOWS)
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#else
    std::signal(SIGPIPE, SIG_IGN);
#endif

    CLI::App app{"MoleSSH Client CLI Tool (molessh)"};
    app.set_version_flag("--version", "molessh " MOLESSH_VERSION);
    app.require_subcommand(0, 1);

    std::string configPath = molessh::ConfigManager::GetDefaultClientConfigFile();

    std::string destination;
    std::string peerId;
    uint16_t proxyPositionalPort = 0;

    std::string cliNtrsHost;
    std::string cliTransport;
    uint16_t cliNtrsPort = 0;
    std::string cliNtrsTcpHost;
    uint16_t cliNtrsTcpPort = 0;
    std::string cliNatHost;
    uint16_t cliNatPort = 0;
    std::string cliTargetHost;
    uint16_t cliTargetPort = 0;
    std::string cliSshUser;
    std::string cliSshKeyPath;
    std::string cliDownloadDir;
    std::string cliIdentityKey;
    std::string cliTrackerUrl;
    std::vector<std::string> cliTrackerFallbacks;
    std::string cliTrackerCa;
    bool cliTrackerAllowHttp = false;
    bool forceDirect = false;
    bool forceP2p = false;
    uint16_t cliDirectPort = 0;
    bool acceptNewHost = false;
    std::string modeStr;
    std::string logDir;
    bool disableUpnp = false;
    bool enableIpv6Flag = false;
    uint32_t cliConnectTimeout = 0;
    uint32_t cliTcpV6Delay = 0;
    uint32_t cliUtpDelay = 0;
    uint32_t cliTcpTimeout = 0;

    const auto addConnectionModeOpts = [&](CLI::App* target) {
        target->add_flag("-d,--direct", forceDirect,
                         "Connect directly via TCP IP/domain and port (bypass NTRS/Tracker)");
        target->add_flag("--p2p", forceP2p, "Force P2P hole-punch mode (disable direct endpoint auto-detection)");
        target->add_option("--direct-port", cliDirectPort, "Direct TCP service port (default: 20022)");
        target->add_flag("--accept-new-host", acceptNewHost,
                         "Automatically trust and save unknown direct daemon host keys");
    };

    const auto addCommonTrackerOpts = [&](CLI::App* target) {
        target->add_option("--identity-key", cliIdentityKey, "Path to directory identity key file");
        target->add_option("--tracker", cliTrackerUrl, "Override the primary Tracker URL");
        target->add_option("--tracker-fallback", cliTrackerFallbacks, "Fallback Tracker URL (repeatable)");
        target->add_option("--tracker-ca", cliTrackerCa, "Custom CA certificate path for Tracker HTTPS");
        target->add_flag("--tracker-allow-http", cliTrackerAllowHttp, "Allow plaintext HTTP Tracker URLs");
    };

    const auto addNetworkOpts = [&](CLI::App* target) {
        target->add_option("--transport", cliTransport, "P2P transport: auto, tcp, or utp")
            ->check(CLI::IsMember({"auto", "tcp", "utp"}, CLI::ignore_case));
        target->add_option("-s,--ntrs", cliNtrsHost, "NTRS server address");
        target->add_option("-P,--ntrs-port", cliNtrsPort, "NTRS server port");
        target->add_option("--ntrs-tcp", cliNtrsTcpHost, "NTRS-TCP server address");
        target->add_option("--ntrs-tcp-port", cliNtrsTcpPort, "NTRS-TCP server port");
        target->add_option("--nat", cliNatHost, "NAT probe server address");
        target->add_option("--nat-port", cliNatPort, "NAT probe server port");
        target->add_option("-t,--timeout", cliConnectTimeout, "Overall connect timeout in ms (default: 15000)");
        target->add_option("--tcp-v6-delay", cliTcpV6Delay, "Stagger delay before TCP IPv6 racing in ms");
        target->add_option("--utp-delay", cliUtpDelay, "Stagger delay before uTP racing in single-stack in ms");
        target->add_option("--tcp-timeout", cliTcpTimeout, "TCP racing timeout before uTP fallback in dual-stack in ms")
            ->check(CLI::PositiveNumber);
        target->add_option("--log-dir", logDir, "Log directory");
        target->add_flag("--no-upnp", disableUpnp, "Disable UPnP port mapping");
        target->add_flag("-6,--ipv6", enableIpv6Flag, "Enable IPv6");
        addConnectionModeOpts(target);
        addCommonTrackerOpts(target);
    };

    // Top-level direct options: e.g. molessh [user@]node_id or [user@]host[:port]
    app.add_option("destination", destination, "Target [user@]host[:port], node_id, or configured host alias");
    app.add_option("-u,--user", cliSshUser, "SSH username");
    app.add_option("-i,--identity", cliSshKeyPath, "Path to SSH private key identity file");
    app.add_option("--download-dir", cliDownloadDir,
                   "Local directory to save ZMODEM (sz) downloads (default: current directory)");
    app.add_option("-H,--host", cliTargetHost, "Target host on remote LAN (default: 127.0.0.1)");
    app.add_option("-p,--port", cliTargetPort, "Target port (default: 22)");
    app.add_option("-m,--mode", modeStr, "Channel mode: auto, ssh, pty (default: auto)");
    app.add_option("-c,--config", configPath, "Path to configuration file");
    addNetworkOpts(&app);

    // Subcommand: connect
    auto* subConnect = app.add_subcommand("connect", "Connect to remote peer in interactive terminal session");
    subConnect->add_option("peer", peerId, "Target remote peer [user@]node_id or alias");
    subConnect->add_option("-c,--config", configPath, "Path to configuration file");
    subConnect->add_option("-u,--user", cliSshUser, "SSH username");
    subConnect->add_option("-i,--identity", cliSshKeyPath, "Path to SSH private key identity file");
    subConnect->add_option("--download-dir", cliDownloadDir,
                          "Local directory to save ZMODEM (sz) downloads (default: current directory)");
    subConnect->add_option("-H,--host", cliTargetHost, "Target host on remote LAN (default: 127.0.0.1)");
    subConnect->add_option("-p,--port", cliTargetPort, "Target port (default: 22)");
    subConnect->add_option("-m,--mode", modeStr, "Channel mode: auto, ssh, pty (default: auto)");
    addNetworkOpts(subConnect);

    // Subcommand: proxy
    auto* subProxy = app.add_subcommand("proxy", "SSH ProxyCommand transparent I/O pipe");
    subProxy->add_option("peer", peerId, "Target remote peer Node ID or alias")->required();
    subProxy->add_option("target_port", proxyPositionalPort, "Target port (e.g. from OpenSSH %p)");
    subProxy->add_option("-c,--config", configPath, "Path to configuration file");
    subProxy->add_option("-H,--host", cliTargetHost, "Target host on remote LAN (default: 127.0.0.1)");
    subProxy->add_option("-p,--port", cliTargetPort, "Target port (default: 22)");
    addNetworkOpts(subProxy);

    // Subcommand: probe
    auto* subProbe = app.add_subcommand("probe", "Perform standalone NAT probe check");
    subProbe->add_option("--nat", cliNatHost, "NAT probe server address");
    subProbe->add_option("--nat-port", cliNatPort, "NAT probe server port");

    // Subcommand: keygen
    std::string keygenOutputPath;
    bool keygenForce = false;
    auto* subKeygen = app.add_subcommand("keygen", "Generate a MoleSSH directory identity key");
    subKeygen->add_option("-o,--output", keygenOutputPath, "Output path for identity key file");
    subKeygen->add_flag("-f,--force", keygenForce, "Overwrite existing key file");

    // Subcommand: ls
    int lsLimit = 50;
    auto* subLs = app.add_subcommand("ls", "List online nodes owned by configured identity keys");
    subLs->add_option("-c,--config", configPath, "Path to configuration file");
    subLs->add_option("-l,--limit", lsLimit, "Page size (1..100, default: 50)");
    addCommonTrackerOpts(subLs);

    // Subcommand: scp
    std::string scpSrc;
    std::string scpDst;
    bool scpRecursive = false;
    bool scpPreserve = false;
    bool scpResume = false;
    bool scpQuiet = false;
    auto* subScp = app.add_subcommand("scp", "Copy files or directories over SSH (native SFTP engine)");
    subScp->add_option("src", scpSrc, "Source local path or [user@]target[:port]:path")->required();
    subScp->add_option("dst", scpDst, "Destination local path or [user@]target[:port]:path")->required();
    subScp->add_flag("-r,--recursive", scpRecursive, "Recursively copy entire directories");
    subScp->add_flag("-p,--preserve", scpPreserve, "Preserve modification times and permissions");
    subScp->add_flag("--resume", scpResume, "Resume partial transfers when supported");
    subScp->add_flag("-q,--quiet", scpQuiet, "Suppress progress meter and non-error messages");
    subScp->add_option("-c,--config", configPath, "Path to configuration file");
    subScp->add_option("-u,--user", cliSshUser, "SSH username");
    subScp->add_option("-i,--identity", cliSshKeyPath, "Path to SSH private key identity file");
    subScp->add_option("-H,--host", cliTargetHost, "Target host on remote LAN (default: 127.0.0.1)");
    subScp->add_option("--port", cliTargetPort, "Target SSH port (default: 22)");
    addNetworkOpts(subScp);

    // Subcommand: sftp
    std::string sftpBatchFile;
    bool sftpQuiet = false;
    auto* subSftp = app.add_subcommand("sftp", "Interactive or batch SFTP session over SSH");
    subSftp->add_option("peer", peerId, "Target [user@]host[:port], node_id, or alias")->required();
    subSftp->add_option("-b,--batch", sftpBatchFile, "Execute commands from batch file ('-' for stdin)");
    subSftp->add_flag("-q,--quiet", sftpQuiet, "Suppress banner and batch command echo");
    subSftp->add_option("-c,--config", configPath, "Path to configuration file");
    subSftp->add_option("-u,--user", cliSshUser, "SSH username");
    subSftp->add_option("-i,--identity", cliSshKeyPath, "Path to SSH private key identity file");
    subSftp->add_option("-H,--host", cliTargetHost, "Target host on remote LAN (default: 127.0.0.1)");
    subSftp->add_option("-p,--port", cliTargetPort, "Target SSH port (default: 22)");
    addNetworkOpts(subSftp);

    argv = app.ensure_utf8(argv);
    CLI11_PARSE(app, argc, argv);

    if (app.got_subcommand(subKeygen)) {
        return RunKeygenSubcommand(keygenOutputPath, keygenForce);
    }

    configPath = molessh::ConfigManager::ExpandUserPath(configPath);
    molessh::ClientConfig config{};
    const bool loadedConfig = molessh::ConfigManager::LoadClientConfig(configPath, config);
    std::error_code configEc;
    if (!loadedConfig && std::filesystem::exists(molessh::PathFromUtf8(configPath), configEc)) {
        std::cerr << "[molessh] Failed to parse configuration: " << configPath << "\n";
        return 1;
    }

    // Apply CLI overrides after loading config
    if (!cliNtrsHost.empty()) config.ntrsHost = cliNtrsHost;
    if (cliNtrsPort != 0) config.ntrsPort = cliNtrsPort;
    if (!cliNtrsTcpHost.empty()) config.ntrsTcpHost = cliNtrsTcpHost;
    if (cliNtrsTcpPort != 0) config.ntrsTcpPort = cliNtrsTcpPort;
    if (!cliNatHost.empty()) config.natHost = cliNatHost;
    if (cliNatPort != 0) config.natPort = cliNatPort;
    if (!cliTargetHost.empty()) config.targetHost = cliTargetHost;
    if (cliTargetPort != 0) config.targetPort = cliTargetPort;
    if (!cliSshUser.empty()) config.sshUser = cliSshUser;
    if (!cliSshKeyPath.empty()) config.sshKeyPath = cliSshKeyPath;
    if (!cliDownloadDir.empty()) config.downloadDir = cliDownloadDir;
    if (!cliIdentityKey.empty()) config.identityKeyPath = cliIdentityKey;
    if (!cliTrackerUrl.empty()) config.trackerUrl = cliTrackerUrl;
    if (!cliTrackerFallbacks.empty()) config.trackerFallbackUrls = cliTrackerFallbacks;
    if (!cliTrackerCa.empty()) config.trackerCaPath = cliTrackerCa;
    if (cliTrackerAllowHttp) config.trackerAllowHttp = true;
    if (cliConnectTimeout != 0) config.connectTimeoutMs = cliConnectTimeout;
    if (cliTcpV6Delay != 0) config.tcpV6DelayMs = cliTcpV6Delay;
    if (cliUtpDelay != 0) config.utpDelayMs = cliUtpDelay;
    if (cliTcpTimeout != 0) config.tcpTimeoutMs = cliTcpTimeout;
    if (disableUpnp) config.upnpEnabled = false;
    if (enableIpv6Flag) config.enableIpv6 = true;

    config.sshKeyPath = molessh::ConfigManager::ExpandUserPath(config.sshKeyPath);
    config.downloadDir = molessh::ConfigManager::ExpandUserPath(config.downloadDir);

    if (app.got_subcommand(subLs)) {
        return RunLsSubcommand(config, cliIdentityKey, lsLimit);
    }

    const bool isScp = app.got_subcommand(subScp);
    const bool isSftp = app.got_subcommand(subSftp);
    molessh::ScpTransferPlan scpPlan{};
    if (isScp) {
        std::string scpErr;
        if (!molessh::PlanScpTransfer(scpSrc, scpDst, scpPlan, scpErr)) {
            std::cerr << "[molessh] " << scpErr << "\n";
            return 1;
        }
        scpPlan.recursive = scpRecursive;
        scpPlan.preserve = scpPreserve;
        scpPlan.resume = scpResume;
        scpPlan.quiet = scpQuiet;
        peerId = scpPlan.remoteUser.empty()
                     ? scpPlan.remoteTarget
                     : (scpPlan.remoteUser + "@" + scpPlan.remoteTarget);
    } else if (!destination.empty()) {
        peerId = destination;
    }

    if (peerId.empty() && !app.got_subcommand(subProbe)) {
        std::cout << app.help();
        return 0;
    }

    if (forceDirect && forceP2p) {
        std::cerr << "[molessh] --direct and --p2p cannot be used together\n";
        return 1;
    }

    // Parse [user@]target syntax (user@ overrides host/client.yaml default, -u/--user overrides both)
    const auto atPos = peerId.find('@');
    const bool hadAtUser = (atPos != std::string::npos);
    if (hadAtUser) {
        if (cliSshUser.empty()) {
            config.sshUser = peerId.substr(0, atPos);
        }
        peerId = peerId.substr(atPos + 1);
    }

    if (proxyPositionalPort != 0) {
        config.targetPort = proxyPositionalPort;
    }

    peerId = StripOpenSshSuffix(peerId);
    const std::string rawPeer = peerId;
    const molessh::HostConfig* hostCfg = config.findHost(rawPeer);
    peerId = StripOpenSshSuffix(config.resolvePeer(rawPeer));
    if (hostCfg == nullptr) {
        hostCfg = config.findHost(peerId);
    }
    if (hostCfg && !hostCfg->transport.empty()) {
        molessh::TransportPreference hostTransport;
        if (!molessh::ParseTransportPreference(hostCfg->transport, hostTransport)) {
            std::cerr << "[molessh] Invalid host transport: " << hostCfg->transport << "\n";
            return 1;
        }
        config.transport = hostTransport;
    }
    if (!cliTransport.empty()) molessh::ParseTransportPreference(cliTransport, config.transport);

#if defined(MOLESSH_OS_WINDOWS)
    if (!app.got_subcommand(subProbe) &&
        (_setmode(STDIN_FILENO, _O_BINARY) == -1 || _setmode(STDOUT_FILENO, _O_BINARY) == -1)) {
        std::cerr << "[molessh] Failed to set binary mode on standard streams\n";
        return 1;
    }
#endif

    const bool isProxy = app.got_subcommand(subProxy);
    const bool isFileTransfer = isScp || isSftp;
    const bool quietStatus = isProxy || (isScp && scpQuiet) || (isSftp && sftpQuiet);
    if (hostCfg != nullptr) {
        if (cliSshUser.empty() && !hadAtUser && !hostCfg->user.empty()) {
            config.sshUser = hostCfg->user;
        }
        if (cliSshKeyPath.empty() && !hostCfg->sshKeyPath.empty()) {
            config.sshKeyPath = molessh::ConfigManager::ExpandUserPath(hostCfg->sshKeyPath);
        }
        if (cliTargetHost.empty() && !hostCfg->targetHost.empty()) {
            config.targetHost = hostCfg->targetHost;
        }
        if (cliTargetPort == 0 && proxyPositionalPort == 0 && hostCfg->targetPort != 0) {
            config.targetPort = hostCfg->targetPort;
        }
        if (!isProxy && !isFileTransfer && modeStr.empty() && !hostCfg->mode.empty()) {
            modeStr = hostCfg->mode;
        }
    }

    if (isProxy || isFileTransfer) {
        config.mode = molessh::ChannelMode::kSsh;  // ProxyCommand & SCP/SFTP require pure SSH TCP bridge
    } else if (!modeStr.empty()) {
        if (modeStr == "ssh")
            config.mode = molessh::ChannelMode::kSsh;
        else if (modeStr == "pty")
            config.mode = molessh::ChannelMode::kPty;
        else
            config.mode = molessh::ChannelMode::kAuto;
    }

    bool isDirectMode = false;
    molessh::DirectEndpoint directEp{};
    if (!forceP2p) {
        if (hostCfg != nullptr && !hostCfg->address.empty()) {
            if (!molessh::ParseDirectEndpoint(hostCfg->address, molessh::kDefaultDirectPort, true, directEp)) {
                std::cerr << "[molessh] Invalid direct address '" << hostCfg->address << "' for host '" << rawPeer
                          << "'\n";
                return 1;
            }
            isDirectMode = true;
        } else if (molessh::ParseDirectEndpoint(peerId, molessh::kDefaultDirectPort,
                                                /*allowBareHostname=*/forceDirect, directEp)) {
            isDirectMode = true;
        } else if (forceDirect) {
            std::cerr << "[molessh] Invalid direct target address: '" << peerId << "'\n";
            return 1;
        }
    }
    if (isDirectMode && cliDirectPort != 0) {
        directEp.port = cliDirectPort;
    }
    if (isDirectMode && config.transport == molessh::TransportPreference::kUtp &&
        (!cliTransport.empty() || (hostCfg && !hostCfg->transport.empty()))) {
        std::cerr << "[molessh] Direct TCP connections cannot use --transport utp\n";
        return 1;
    }

    config.peerId = peerId;
    const bool isLocalTargetHost =
        config.targetHost.empty() || config.targetHost == "127.0.0.1" || config.targetHost == "localhost";
    const bool requireSecureChannel = (!isProxy && config.mode != molessh::ChannelMode::kSsh) || !isLocalTargetHost;

    // Never output logs to console in connect / proxy mode to protect terminal stream!
    molessh::Logger::GetInstance().init(logDir, config.logLevel, false);

    molessh::ActivitySignal activity;
    std::unique_ptr<molessh::TransportManager> transport;

    std::signal(SIGINT, SignalHandler);
    std::signal(SIGTERM, SignalHandler);

    if (app.got_subcommand(subProbe)) {
        molessh::Ed25519KeyPair probeKey{};
        if (!molessh::CryptoUtil::GenerateEd25519KeyPair(probeKey)) {
            std::cerr << "[molessh] Failed to generate probe identity\n";
            return 1;
        }
        const std::string localPeerId = molessh::CryptoUtil::GenerateEphemeralClientPeerId(config.nodeId, probeKey.publicKey);
        if (localPeerId.empty()) {
            std::cerr << "[molessh] Failed to generate client peer ID\n";
            return 1;
        }
        transport = std::make_unique<molessh::TransportManager>(config, localPeerId);
        std::cout << "[molessh] Probing NAT server at " << config.natHost << ":" << config.natPort << "...\n";
        std::atomic<bool> probeDone{false};

        transport->setOnNatProbe([&](utp_status_t st, const utp_nat_probe_result_t* res) {
            if (st == UTP_STATUS_OK && res != nullptr) {
                char mappedIp[INET6_ADDRSTRLEN] = {0};
                if (res->address_family == 4) {
                    inet_ntop(AF_INET, res->primary_mapped_endpoint.address.ipv4, mappedIp, sizeof(mappedIp));
                } else {
                    inet_ntop(AF_INET6, res->primary_mapped_endpoint.address.ipv6, mappedIp, sizeof(mappedIp));
                }
                std::cout << "================ NAT Probe Result ================\n"
                          << " NAT Type:        " << res->nat_class << " (" << molessh::NatClassToString(res->nat_class)
                          << ")\n"
                          << " Public Endpoint: " << mappedIp << ":" << res->primary_mapped_endpoint.port << "\n"
                          << " Latency (RTT):   " << res->primary_rtt_ms << " ms\n"
                          << " Port Samples:    " << static_cast<int>(res->port_sample_count) << "\n"
                          << "==================================================\n";
            } else {
                std::cout << "[molessh] NAT probe completed with status: " << st << "\n";
            }
            probeDone = true;
            activity.notify();
        });

        if (!transport->init() || !transport->startAsClient(false)) {
            std::cerr << "[molessh] Failed to start NAT probe\n";
            transport->stop();
            return 1;
        }

        std::thread loopThread([&]() { transport->run(); });
        const auto probeDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (!probeDone && std::chrono::steady_clock::now() < probeDeadline) {
            const auto generation = activity.generation();
            if (!probeDone) activity.wait(generation);
        }
        transport->invoke([&] { transport->breakLoop(); });
        loopThread.join();
        transport->stop();
        return 0;
    }

    // Resolve identity key & derive target endpoint/peer_id BEFORE launching transport
    const bool trackerEnabled = !isDirectMode && !config.trackerUrl.empty();
    molessh::Ed25519KeyPair identityKp{};
    bool needSecureChannel = true;
    std::string fullNodeId;
    std::string targetPeerId;
    std::vector<molessh::ResolvedDirectAddr> directAddrs;

    if (isDirectMode) {
        // Direct mode uses an ephemeral Ed25519 client identity for MENC encryption
        // so users with only ~/.ssh/id_rsa or password auth do not need an identity.key.
        if (!molessh::CryptoUtil::GenerateEd25519KeyPair(identityKp)) {
            std::cerr << "[molessh] Failed to generate ephemeral Ed25519 session key\n";
            return 1;
        }
        std::string resolveErr;
        if (!molessh::ResolveDirectAddresses(directEp.host, directEp.port, config.enableIpv6, directAddrs,
                                             &resolveErr)) {
            std::cerr << "[molessh] " << resolveErr << "\n";
            return 1;
        }
        fullNodeId = molessh::PeerHostKeyVerifier::FormatEndpointKey(directEp.host, directEp.port);
        config.peerId = fullNodeId;
        needSecureChannel = true;
    } else {
        const std::string chosenKeyRaw = config.resolveIdentityKey(rawPeer, peerId, cliIdentityKey);
        const std::string resolvedKeyPath = molessh::ConfigManager::ExpandUserPath(
            chosenKeyRaw.empty() ? molessh::ConfigManager::GetDefaultIdentityKeyFile() : chosenKeyRaw);

        bool hasIdentityKey = false;
        std::error_code keyFsEc;
        if (std::filesystem::exists(molessh::PathFromUtf8(resolvedKeyPath), keyFsEc)) {
            std::string keyErr;
            if (!molessh::CryptoUtil::LoadIdentityKeyFile(resolvedKeyPath, identityKp, &keyErr)) {
                std::cerr << "[molessh] Failed to load identity key '" << resolvedKeyPath << "': " << keyErr << "\n";
                return 1;
            }
            hasIdentityKey = true;
        } else if (trackerEnabled) {
            std::cerr << "[molessh] Missing identity key '" << resolvedKeyPath
                      << "' in Tracker mode (copy your daemon's identity.key or specify --identity-key)\n";
            return 1;
        } else if (!HasTrailingFingerprintSuffix(peerId)) {
            std::cerr << "[molessh] Identity key '" << resolvedKeyPath
                      << "' not found; pass a full node ID with fingerprint or configure identity_key\n";
            return 1;
        }

        if (!hasIdentityKey && !molessh::CryptoUtil::GenerateEd25519KeyPair(identityKp)) {
            std::cerr << "[molessh] Failed to generate ephemeral client identity\n";
            return 1;
        }

        if (requireSecureChannel && !hasIdentityKey) {
            std::cerr << "[molessh] Missing identity key '" << resolvedKeyPath
                      << "' required for encrypted PTY/auto or jump-host P2P authentication "
                      << "(use '--mode ssh' or 'molessh proxy' for local SSH-only connections)\n";
            return 1;
        }

        std::string matchingNodeId;
        const bool matchingIdentity = hasIdentityKey &&
            molessh::CryptoUtil::BuildFullNodeId(peerId, identityKp.publicKey, true, matchingNodeId);
        needSecureChannel = requireSecureChannel ||
            (matchingIdentity && config.targetPort != 0 && config.targetPort != molessh::kDefaultSshPort);

        std::string nodeErr;
        const std::array<uint8_t, 32> zeroPub{};
        const auto& pubForBuild = hasIdentityKey ? identityKp.publicKey : zeroPub;
        if (!molessh::CryptoUtil::BuildFullNodeId(peerId, pubForBuild, trackerEnabled, fullNodeId, &nodeErr)) {
            std::cerr << "[molessh] Node ID validation failed for '" << peerId << "': " << nodeErr << "\n";
            return 1;
        }
        config.peerId = fullNodeId;
        targetPeerId = molessh::CryptoUtil::DerivePeerId(fullNodeId);
    }

    const std::string localPeerId = molessh::CryptoUtil::GenerateEphemeralClientPeerId(config.nodeId, identityKp.publicKey);
    if (localPeerId.empty()) {
        std::cerr << "[molessh] Failed to generate client peer ID\n";
        return 1;
    }
    transport = std::make_unique<molessh::TransportManager>(config, localPeerId);
    if (!transport->init(/*enableP2p=*/!isDirectMode)) {
        std::cerr << "[molessh] Failed to initialize transport manager\n";
        return 1;
    }

    molessh::TrackerClientConfig trackerCfg;
    std::unique_ptr<molessh::TrackerClient> trackerClient;
    std::unique_ptr<molessh::TrackerSeedRefresher> seedRefresher;
    molessh::ObfuscationKeyset initialSeeds{};
    bool hasInitialSeeds = false;
    if (trackerEnabled) {
        trackerCfg.primaryUrl = config.trackerUrl;
        trackerCfg.fallbackUrls = config.trackerFallbackUrls;
        trackerCfg.caPath = molessh::ConfigManager::ExpandUserPath(config.trackerCaPath);
        trackerCfg.allowHttp = config.trackerAllowHttp;
        trackerCfg.cacheDir = molessh::ConfigManager::GetDefaultConfigDir();

        trackerClient = std::make_unique<molessh::TrackerClient>(trackerCfg);
        molessh::TrackerError seedErr{};
        if (trackerClient->fetchCurrentSeeds(initialSeeds, seedErr)) {
            hasInitialSeeds = true;
            transport->setObfuscationKeyset(initialSeeds);
            MOLE_LOG_INFO("CLIENT", "Loaded Tracker obfuscation keyset (epoch=", initialSeeds.epoch, ")");
        } else if (seedErr.isTlsCertError) {
            std::cerr << "[molessh] Tracker TLS certificate verification failed while fetching seeds: "
                      << seedErr.message << "\n";
            transport->stop();
            return 1;
        } else {
            MOLE_LOG_WARN("CLIENT", "Initial Tracker seed fetch failed (", seedErr.message,
                          "); continuing with default keyset and background refresh");
        }

        seedRefresher = std::make_unique<molessh::TrackerSeedRefresher>(
            transport->eventLoop()->loop(), trackerCfg,
            [&transport](const molessh::ObfuscationKeyset& ks) { transport->setObfuscationKeyset(ks); });
    }

    std::atomic<bool> connected{false};
    std::atomic<bool> connectFailed{false};
    std::atomic<bool> prepDone{false};
    std::shared_ptr<molessh::IMoleStream> activeStream;

    transport->setOnConnected([&](std::shared_ptr<molessh::IMoleStream> stream) {
        activeStream = std::move(stream);
        connected = true;
        activity.notify();
    });

    transport->setOnConnectError([&](utp_status_t status, const std::string& msg) {
        std::cerr << "[molessh] Connection to '" << fullNodeId << "' failed: " << msg << " (status: " << status
                  << ")\n";
        connectFailed = true;
        activity.notify();
    });

    transport->setOnPrepComplete([&]() {
        prepDone = true;
        activity.notify();
    });

    if (!isDirectMode && !transport->startAsClient(/*resolveStaticNtrs=*/!trackerEnabled)) {
        std::cerr << "[molessh] Failed to start transport\n";
        seedRefresher.reset();
        transport->stop();
        return 1;
    }

    if (seedRefresher) {
        seedRefresher->start(hasInitialSeeds ? &initialSeeds : nullptr);
    }

    std::thread reactorThread([&]() { transport->run(); });
    const auto shutdownTransport = [&]() {
        transport->invoke([&] {
            if (seedRefresher) {
                seedRefresher->stop();
            }
            transport->breakLoop();
        });
        if (reactorThread.joinable()) {
            reactorThread.join();
        }
        seedRefresher.reset();
        transport->stop();
    };

    std::vector<molessh::ResolvedRoute> trackerRoutes;
    if (!isDirectMode) {
        if (trackerEnabled) {
            if (!quietStatus) {
                std::cout << "[molessh] Resolving [" << fullNodeId << "] via Tracker...\n";
            }
            molessh::ResolveResult resolveRes{};
            molessh::TrackerError trackerErr{};

            if (!trackerClient->resolve(identityKp, targetPeerId, resolveRes, trackerErr) ||
                resolveRes.routes.empty()) {
                std::cerr << "[molessh] Tracker resolve failed for '" << fullNodeId << "': ";
                if (trackerErr.code != 0) {
                    std::cerr << "code=" << trackerErr.code << " ("
                              << (trackerErr.key.empty() ? trackerErr.message
                                                         : trackerErr.key + ": " + trackerErr.message)
                              << ")\n";
                } else {
                    std::cerr << (trackerErr.message.empty() ? "no active routes available" : trackerErr.message)
                              << "\n";
                }
                shutdownTransport();
                return 1;
            }
            trackerRoutes = std::move(resolveRes.routes);
        }

        if (!quietStatus) {
            std::cout << "[molessh] Waiting for network readiness & NAT probe...\n";
        }

        const auto prepWaitMs = trackerEnabled ? std::chrono::milliseconds(1500) : std::chrono::milliseconds(2000);
        const auto readyDeadline = std::chrono::steady_clock::now() + prepWaitMs;
        while (!prepDone && g_clientRunning && std::chrono::steady_clock::now() < readyDeadline) {
            const auto generation = activity.generation();
            if (!prepDone) activity.wait(generation);
        }

        if (!g_clientRunning) {
            shutdownTransport();
            return 1;
        }
    }

    if (!quietStatus) {
        if (isDirectMode) {
            std::cout << "[molessh] Connecting directly to [" << fullNodeId << "]...\n";
        } else {
            std::cout << "[molessh] Connecting to remote peer [" << fullNodeId << "]...\n";
        }
    }

    std::string connectErr;
    const bool startedConnect = transport->invoke([&]() {
        if (isDirectMode) {
            return transport->connectDirectResolved(directAddrs, config.connectTimeoutMs);
        }
        if (trackerEnabled) {
            return transport->connectToRoutes(trackerRoutes, config.connectTimeoutMs, &connectErr);
        }
        return transport->connectToPeer(targetPeerId, config.connectTimeoutMs, &connectErr);
    });

    if (!startedConnect) {
        std::cerr << "[molessh] Failed to initiate connection to peer\n";
        if (!connectErr.empty()) std::cerr << "[molessh] " << connectErr << "\n";
        shutdownTransport();
        return 1;
    }

    while (!connected && !connectFailed && g_clientRunning) {
        const auto generation = activity.generation();
        if (!connected && !connectFailed) activity.wait(generation);
    }

    if (!connected || activeStream == nullptr) {
        shutdownTransport();
        return 1;
    }

    std::atomic<bool> streamClosed{false};
    struct StreamNotifications {
        molessh::ActivitySignal* activity;
        std::atomic<bool>* closed;
    } notifications{&activity, &streamClosed};

    transport->invoke([&] {
        activeStream->setOnReadable([&notifications]() { notifications.activity->notify(); });
        activeStream->setOnWritable([&notifications]() { notifications.activity->notify(); });
        activeStream->setOnClosed([&notifications]() {
            *notifications.closed = true;
            notifications.activity->notify();
        });
    });

    const auto streamWrite = [&](const void* data, size_t size) -> utp_status_t {
        while (g_clientRunning) {
            const auto generation = activity.generation();
            const auto status = transport->invoke([&] {
                return streamClosed ? UTP_STATUS_CLOSED : activeStream->write(data, size);
            });
            if (status != UTP_STATUS_WOULD_BLOCK) return status;
            activity.wait(generation);
        }
        return UTP_STATUS_CANCELLED;
    };
    std::vector<uint8_t> prefetched;
    size_t prefetchedOffset = 0;
    std::mutex readMutex;
    const auto streamRead = [&](void* data, size_t size, size_t* read) -> utp_status_t {
        std::lock_guard<std::mutex> lock(readMutex);
        if (prefetchedOffset < prefetched.size()) {
            *read = (std::min)(size, prefetched.size() - prefetchedOffset);
            std::memcpy(data, prefetched.data() + prefetchedOffset, *read);
            prefetchedOffset += *read;
            return UTP_STATUS_OK;
        }
        return transport->invoke([&] {
            return activeStream->read(data, size, read);
        });
    };

    if (needSecureChannel) {
        molessh::PeerKeyVerifier peerVerifier;
        bool newlyTrustedHost = false;
        if (isDirectMode) {
            const std::string knownPeersPath = molessh::PeerHostKeyVerifier::GetDefaultKnownPeersFile();
            peerVerifier = [&, knownPeersPath](const std::array<uint8_t, 32>& serverPubKey) -> bool {
                std::string hostKeyErr;
                const auto status = molessh::PeerHostKeyVerifier::VerifyOrTrust(
                    knownPeersPath, directEp.host, directEp.port, serverPubKey,
                    [&](const molessh::PeerHostKeyPromptInfo& info) -> bool {
                        if (acceptNewHost) {
                            return true;
                        }
                        bool isInteractive = false;
#if defined(MOLESSH_OS_WINDOWS)
                        isInteractive = (_isatty(_fileno(stdin)) != 0);
#else
                        isInteractive = (isatty(STDIN_FILENO) != 0);
#endif
                        if (!isInteractive || isProxy) {
                            std::cerr << "[molessh] Daemon host key for " << info.endpointKey << " ("
                                      << info.sha256Fingerprint << ") is not in '" << knownPeersPath
                                      << "' and session is non-interactive. Connect interactively once or pass "
                                         "--accept-new-host.\n";
                            return false;
                        }
                        std::cerr << "\nThe authenticity of MoleSSH host '" << info.endpointKey
                                  << "' cannot be established.\n"
                                  << "ED25519 key fingerprint is " << info.sha256Fingerprint << ".\n"
                                  << "Are you sure you want to continue connecting (yes/no)? " << std::flush;
                        std::string answer;
                        if (!std::getline(std::cin, answer)) {
                            return false;
                        }
                        const auto firstNonSpace = answer.find_first_not_of(" \t\r\n");
                        if (firstNonSpace == std::string::npos) {
                            return false;
                        }
                        const auto lastNonSpace = answer.find_last_not_of(" \t\r\n");
                        std::string trimmed = answer.substr(firstNonSpace, lastNonSpace - firstNonSpace + 1);
                        std::transform(trimmed.begin(), trimmed.end(), trimmed.begin(),
                                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                        return trimmed == "yes" || trimmed == "y";
                    },
                    &hostKeyErr);

                if (status == molessh::PeerHostKeyStatus::kMatch) {
                    return true;
                }
                if (status == molessh::PeerHostKeyStatus::kAddedAndTrusted) {
                    newlyTrustedHost = true;
                    if (!quietStatus) {
                        std::cerr << "[molessh] Permanently added '" << fullNodeId
                                  << "' (ED25519) to '" << knownPeersPath << "'.\n";
                    }
                    return true;
                }
                if (status == molessh::PeerHostKeyStatus::kMismatch) {
                    std::cerr << "\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                              << "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                              << "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                              << "[molessh] " << hostKeyErr << "\n"
                              << "[molessh] Offending entry in: " << knownPeersPath << "\n"
                              << "[molessh] Connection aborted to prevent man-in-the-middle attack.\n";
                    return false;
                }
                if (!hostKeyErr.empty()) {
                    std::cerr << "[molessh] Host key verification failed: " << hostKeyErr << "\n";
                }
                return false;
            };
        } else {
            peerVerifier = molessh::MakeExpectedPeerKeyVerifier(identityKp.publicKey);
        }
        molessh::SecureClientHandshake clientKex(identityKp, std::move(peerVerifier));
        std::vector<uint8_t> clientHello;
        std::string kexErr;
        if (!clientKex.buildClientHello(clientHello, &kexErr)) {
            std::cerr << "[molessh] Secure P2P key exchange init failed: " << kexErr << "\n";
            shutdownTransport();
            return 1;
        }
        if (streamWrite(clientHello.data(), clientHello.size()) != UTP_STATUS_OK) {
            std::cerr << "[molessh] Failed to send secure P2P ClientHello\n";
            shutdownTransport();
            return 1;
        }

        const uint32_t kexTimeoutMs =
            config.connectTimeoutMs == 0 ? 10000u : (std::min)(config.connectTimeoutMs, 10000u);
        const auto kexDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kexTimeoutMs);
        std::vector<uint8_t> serverHelloBuf;
        std::vector<uint8_t> clientAuth;
        molessh::SecureSessionKeys sessionKeys{};
        molessh::HandshakeStepResult kexRes = molessh::HandshakeStepResult::kNeedMoreData;
        size_t consumed = 0;

        while (g_clientRunning && std::chrono::steady_clock::now() < kexDeadline) {
            const auto generation = activity.generation();
            uint8_t buf[1024];
            size_t n = 0;
            const utp_status_t st = streamRead(buf, sizeof(buf), &n);
            if (st == UTP_STATUS_OK && n > 0) {
                serverHelloBuf.insert(serverHelloBuf.end(), buf, buf + n);
                kexRes = clientKex.processServerHello(serverHelloBuf.data(), serverHelloBuf.size(), consumed,
                                                        clientAuth, sessionKeys, &kexErr);
                if (kexRes != molessh::HandshakeStepResult::kNeedMoreData) {
                    break;
                }
            } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
                kexErr = "Stream closed during secure key exchange";
                kexRes = molessh::HandshakeStepResult::kFailed;
                break;
            } else {
                activity.wait(generation);
            }
        }

        if (kexRes != molessh::HandshakeStepResult::kComplete) {
            if (kexErr.empty()) {
                kexErr = "Timed out waiting for ServerHello";
            }
            std::cerr << "[molessh] Secure P2P authentication/key exchange failed: " << kexErr << "\n";
            sessionKeys.wipe();
            shutdownTransport();
            return 1;
        }

        if (streamWrite(clientAuth.data(), clientAuth.size()) != UTP_STATUS_OK) {
            std::cerr << "[molessh] Failed to send secure P2P ClientAuth\n";
            if (newlyTrustedHost) {
                std::cerr << "[molessh] Host key was saved to known_peers; re-run the command to connect immediately.\n";
            }
            sessionKeys.wipe();
            shutdownTransport();
            return 1;
        }

        std::vector<uint8_t> trailingCipher;
        if (consumed < serverHelloBuf.size()) {
            trailingCipher.assign(serverHelloBuf.begin() + consumed, serverHelloBuf.end());
        }

        const bool upgraded = transport->invoke([&] {
            auto encStream = molessh::EncryptedStreamWrapper::Create(activeStream, sessionKeys, trailingCipher);
            if (!encStream) {
                return false;
            }
            encStream->setOnReadable([&notifications]() { notifications.activity->notify(); });
            encStream->setOnWritable([&notifications]() { notifications.activity->notify(); });
            encStream->setOnClosed([&notifications]() {
                *notifications.closed = true;
                notifications.activity->notify();
            });
            if (encStream->isClosed()) {
                streamClosed = true;
            }
            activeStream = std::move(encStream);
            return true;
        });
        sessionKeys.wipe();
        if (!upgraded) {
            std::cerr << "[molessh] Failed to initialize encrypted P2P stream wrapper\n";
            shutdownTransport();
            return 1;
        }
    }

    uint16_t rows = 24;
    uint16_t cols = 80;
    molessh::TerminalGuard::GetWindowSize(rows, cols);

    molessh::HandshakeRequest req{};
    req.mode = config.mode;
    req.rows = rows;
    req.cols = cols;
    req.targetHost = config.targetHost;
    req.targetPort = config.targetPort;
    req.authToken = needSecureChannel ? config.resolveToken(rawPeer, peerId) : "";

    molessh::HandshakeResponse resp{};
    bool handshakeReceived = false;
    int authAttempts = 0;
    constexpr int kMaxAuthAttempts = 3;

    while (g_clientRunning && authAttempts < kMaxAuthAttempts) {
        auto reqFrame = req.serialize();
        if (reqFrame.empty()) {
            std::cerr << "[molessh] Target host or authentication token exceeds the protocol length limit.\n";
            break;
        }
        streamWrite(reqFrame.data(), reqFrame.size());

        std::vector<uint8_t> respBuffer;
        handshakeReceived = false;
        prefetched.clear();

        while (g_clientRunning && !handshakeReceived) {
            const auto generation = activity.generation();
            uint8_t buf[1024];
            size_t n = 0;
            const utp_status_t st = streamRead(buf, sizeof(buf), &n);
            if (st == UTP_STATUS_OK && n > 0) {
                respBuffer.insert(respBuffer.end(), buf, buf + n);
                if (molessh::HandshakeResponse::DeserializeWithTrailing(respBuffer, resp, prefetched)) {
                    handshakeReceived = true;
                    break;
                }
            } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
                break;
            } else {
                activity.wait(generation);
            }
        }

        if (!handshakeReceived) {
            break;
        }

        if (resp.status == molessh::HandshakeStatus::kSuccess) {
            break;
        }

        if (resp.status == molessh::HandshakeStatus::kAuthFailed) {
            authAttempts++;
            bool isInteractive = false;
#if defined(MOLESSH_OS_WINDOWS)
            isInteractive = (_isatty(_fileno(stdin)) != 0);
#else
            isInteractive = (isatty(STDIN_FILENO) != 0);
#endif
            if (!isInteractive || isProxy || authAttempts >= kMaxAuthAttempts) {
                std::cerr << "[molessh] Authentication failed: invalid or missing token for remote peer.\n";
                if (!isInteractive) {
                    std::cerr << "          (Non-interactive session: please configure token in client.yaml)\n";
                }
                break;
            }

            if (!req.authToken.empty() && authAttempts == 1) {
                std::cout << "[molessh] Configured token was rejected by remote peer.\n";
            }
            const std::string tokenKind = (resp.negotiatedMode == molessh::ChannelMode::kPty) ? "PTY token" : "token";
            std::string prompt = "[molessh] Remote peer requires " + tokenKind + " (" + std::to_string(authAttempts) +
                                 "/" + std::to_string(kMaxAuthAttempts) + "): ";
            std::string enteredToken = molessh::TerminalGuard::ReadMaskedPassword(prompt);
            if (!g_clientRunning) {
                break;
            }
            req.authToken = enteredToken;
            if (resp.negotiatedMode == molessh::ChannelMode::kPty) {
                req.mode = molessh::ChannelMode::kPty;
            }
            continue;
        }

        break;
    }

    if (!handshakeReceived || resp.status != molessh::HandshakeStatus::kSuccess) {
        if (resp.status != molessh::HandshakeStatus::kAuthFailed) {
            std::string err = resp.message.empty() ? "Remote rejected handshake" : resp.message;
            std::cerr << "[molessh] Handshake failed: " << err << " (status code: " << static_cast<int>(resp.status)
                      << ")\n";
        }
        shutdownTransport();
        return 1;
    }

    int exitCode = 0;
    if (isProxy) {
        std::thread stdinBridge([&]() {
            uint8_t inBuf[8192];
            while (g_clientRunning) {
#if !defined(MOLESSH_OS_WINDOWS)
                struct pollfd pfd{};
                pfd.fd = STDIN_FILENO;
                pfd.events = POLLIN;
                const int pr = poll(&pfd, 1, 100);
                if (pr < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                if (pr == 0) {
                    continue;
                }
                if (pfd.revents & (POLLERR | POLLNVAL)) {
                    break;
                }
                if (!(pfd.revents & (POLLIN | POLLHUP))) continue;
#endif
                const ssize_t n = read_cross(STDIN_FILENO, inBuf, sizeof(inBuf));
                if (n > 0) {
                    streamWrite(inBuf, static_cast<size_t>(n));
                } else {
                    break;
                }
            }
            transport->invoke([&] {
                if (!streamClosed) {
                    activeStream->shutdown(true);
                }
                return UTP_STATUS_OK;
            });
        });

        uint8_t outBuf[8192];
        while (g_clientRunning) {
            const auto generation = activity.generation();
            size_t n = 0;
            const utp_status_t st = streamRead(outBuf, sizeof(outBuf), &n);
            if (st == UTP_STATUS_OK && n > 0) {
                const ssize_t wr = write_cross(STDOUT_FILENO, outBuf, n);
                if (wr < 0) {
                    break;
                }
            } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
                if (st != UTP_STATUS_CLOSED && st != UTP_STATUS_CANCELLED) {
                    std::cerr << "[molessh] Stream read failed (status: " << st << ")\n";
                    exitCode = 1;
                }
                break;
            } else {
                activity.wait(generation);
            }
        }

        g_clientRunning = false;
        transport->invoke([&] {
            if (!streamClosed) {
                activeStream->shutdown(false);
            }
            return UTP_STATUS_OK;
        });

        if (stdinBridge.joinable()) {
#if defined(MOLESSH_OS_WINDOWS)
            molessh::CancelWindowsInputAndJoin(stdinBridge);
#else
            stdinBridge.join();
#endif
        }
    } else if (isScp || isSftp) {
        molessh::SshClient sshClient(activeStream.get(), config, rows, cols, activity, *transport, streamClosed,
                                     streamRead);
        molessh::SshSftpClient sftpClient(sshClient, g_clientRunning);
        if (!sshClient.connectAndLogin() || !sftpClient.init()) {
            exitCode = 1;
        } else if (isScp) {
            if (!sftpClient.runScp(scpPlan)) {
                exitCode = 1;
            }
        } else {
            if (!sftpClient.runSftpShell(sftpBatchFile, sftpQuiet)) {
                exitCode = 1;
            }
        }
    } else {
        molessh::TerminalGuard termGuard;
        molessh::ZmodemHandler zmodemHandler;
        zmodemHandler.setDownloadDir(config.downloadDir);

        if (resp.negotiatedMode == molessh::ChannelMode::kSsh) {
            molessh::SshClient sshClient(activeStream.get(), config, rows, cols, activity, *transport, streamClosed,
                                         streamRead);
            if (sshClient.connectAndLogin() && sshClient.requestShell()) {
                termGuard.enableRawMode();
                sshClient.runInteractiveLoop(termGuard, zmodemHandler);
                termGuard.disableRawMode();
            } else {
                exitCode = 1;
            }
        } else {
            termGuard.enableRawMode();
            zmodemHandler.setRawModeHandler([&termGuard](bool enable) {
                if (enable) {
                    termGuard.enableRawMode();
                } else {
                    termGuard.enableLineInputMode();
                }
            });
            termGuard.setResizeCallback([&](uint16_t r, uint16_t c) {
                auto resizeFrame = molessh::PtyFrame::EncodeResize(r, c);
                streamWrite(resizeFrame.data(), resizeFrame.size());
            });

            std::thread stdinPtyThread([&]() {
                uint8_t inBuf[1024];
                while (g_clientRunning) {
#if !defined(MOLESSH_OS_WINDOWS)
                    pollfd input{STDIN_FILENO, POLLIN, 0};
                    if (poll(&input, 1, 100) <= 0) continue;
#endif
                    const ssize_t n = read_cross(STDIN_FILENO, inBuf, sizeof(inBuf));
                    if (n > 0) {
                        if (!zmodemHandler.processOutgoing(inBuf, static_cast<size_t>(n),
                                                           [&](const uint8_t* d, size_t len) {
                                                               auto frame = molessh::PtyFrame::EncodeData(d, len);
                                                               streamWrite(frame.data(), frame.size());
                                                           })) {
                            auto frame = molessh::PtyFrame::EncodeData(inBuf, static_cast<size_t>(n));
                            streamWrite(frame.data(), frame.size());
                        }
                    } else {
                        break;
                    }
                }
            });

            uint8_t outBuf[4096];
            std::vector<uint8_t> ptyBuffer;

            while (g_clientRunning) {
                const auto generation = activity.generation();
                size_t n = 0;
                const utp_status_t st = streamRead(outBuf, sizeof(outBuf), &n);
                if (st == UTP_STATUS_OK && n > 0) {
                    ptyBuffer.insert(ptyBuffer.end(), outBuf, outBuf + n);
                    size_t offset = 0;
                    while (offset < ptyBuffer.size()) {
                        molessh::PtyFrameType fType{};
                        std::vector<uint8_t> payload;
                        size_t consumed = 0;

                        if (!molessh::PtyFrame::Decode(ptyBuffer.data() + offset, ptyBuffer.size() - offset, fType,
                                                       payload, consumed)) {
                            break;
                        }
                        offset += consumed;

                        if (fType == molessh::PtyFrameType::kData) {
                            std::vector<uint8_t> passthrough;
                            if (!zmodemHandler.processIncoming(payload.data(), payload.size(), passthrough,
                                                               [&](const uint8_t* d, size_t l) {
                                                                   auto frame = molessh::PtyFrame::EncodeData(d, l);
                                                                   streamWrite(frame.data(), frame.size());
                                                               })) {
                                if (!passthrough.empty()) {
                                    const ssize_t wr =
                                        write_cross(STDOUT_FILENO, passthrough.data(), passthrough.size());
                                    (void)wr;
                                }
                            }
                        }
                    }

                    if (offset > 0) {
                        ptyBuffer.erase(ptyBuffer.begin(), ptyBuffer.begin() + offset);
                    }
                } else if (st != UTP_STATUS_OK && st != UTP_STATUS_WOULD_BLOCK) {
                    if (st != UTP_STATUS_CLOSED && st != UTP_STATUS_CANCELLED) {
                        std::cerr << "[molessh] Stream read failed (status: " << st << ")\n";
                        exitCode = 1;
                    }
                    break;
                } else {
                    std::vector<uint8_t> flushed;
                    if (zmodemHandler.flushPendingOutput(flushed, false)) {
                        const ssize_t wr = write_cross(STDOUT_FILENO, flushed.data(), flushed.size());
                        (void)wr;
                    }
                    activity.wait(generation);
                }
            }

            {
                std::vector<uint8_t> flushed;
                if (zmodemHandler.flushPendingOutput(flushed, true)) {
                    const ssize_t wr = write_cross(STDOUT_FILENO, flushed.data(), flushed.size());
                    (void)wr;
                }
            }

            g_clientRunning = false;
            termGuard.disableRawMode();
            if (stdinPtyThread.joinable()) {
#if defined(MOLESSH_OS_WINDOWS)
                molessh::CancelWindowsInputAndJoin(stdinPtyThread);
#else
                stdinPtyThread.join();
#endif
            }
        }
    }

    shutdownTransport();
    return exitCode;
}
