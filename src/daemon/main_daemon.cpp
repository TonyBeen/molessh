#include "molessh/system_error.hpp"
#include <event2/event.h>

#include <atomic>
#include <csignal>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>
#include <utils/CLI11.hpp>

#include "molessh/audit_logger.hpp"
#include "molessh/common.hpp"
#include "molessh/config.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/logger.hpp"
#include "molessh/tracker_coordinator.hpp"
#include "molessh/transport.hpp"
#include "molessh/socket_runtime.hpp"
#include "molessh/utf8_path.hpp"
#include "session_manager.hpp"

namespace {

struct DaemonSignalState {
    molessh::TransportManager* transport{nullptr};
    molessh::TrackerDaemonCoordinator* coordinator{nullptr};
    bool shuttingDown{false};
};

void OnDaemonSignal(evutil_socket_t sig, short events, void* arg) {
    (void)sig;
    (void)events;
    auto* state = static_cast<DaemonSignalState*>(arg);
    if (state == nullptr || state->transport == nullptr) {
        return;
    }
    if (!state->shuttingDown) {
        state->shuttingDown = true;
        if (state->coordinator != nullptr) {
            state->coordinator->shutdown(1800, [state]() { state->transport->breakLoop(); });
            return;
        }
    }
    state->transport->breakLoop();
}

int RunKeygenSubcommand(const std::string& outputPathArg, bool forceOverwrite) {
    const std::string rawPath =
        outputPathArg.empty() ? molessh::ConfigManager::GetDefaultIdentityKeyFile() : outputPathArg;
    const std::string outPath = molessh::ConfigManager::ExpandUserPath(rawPath);

    std::error_code ec;
    if (std::filesystem::exists(molessh::PathFromUtf8(outPath), ec) && !forceOverwrite) {
        std::cerr << "[molesshd] Identity key already exists at: " << outPath
                  << " (pass --force to overwrite)\n";
        return 1;
    }

    molessh::Ed25519KeyPair kp{};
    if (!molessh::CryptoUtil::GenerateEd25519KeyPair(kp)) {
        std::cerr << "[molesshd] Failed to generate Ed25519 identity key via OS CSPRNG\n";
        return 1;
    }

    std::string err;
    if (!molessh::CryptoUtil::SaveIdentityKeyFile(outPath, kp, &err)) {
        std::cerr << "[molesshd] Failed to save identity key to '" << outPath << "': " << err << "\n";
        return 1;
    }

    const std::string fingerprint = molessh::CryptoUtil::DeriveNodeFingerprint(kp.publicKey);
    std::cout << "[molesshd] Generated directory identity key (0600): " << outPath << "\n";
    std::cout << "[molesshd] Public key fingerprint: " << fingerprint << "\n";
    std::cout << "[molesshd] Copy this file securely to your client machine (identity_key) to share directory access.\n";
    return 0;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (const int err = molessh::InitializeSocketRuntime(); err != 0) {
        std::cerr << "[molesshd] Failed to initialize Winsock: " << err << "\n";
        return 1;
    }
#if !defined(MOLESSH_OS_WINDOWS)
    std::signal(SIGPIPE, SIG_IGN);
#endif
    CLI::App app{"MoleSSH Controlled-End Daemon (molesshd)"};
    app.set_version_flag("--version", "molesshd " MOLESSH_VERSION);
    app.require_subcommand(0, 1);

    std::string configPath = molessh::ConfigManager::GetDefaultConfigFile();
    std::string nodeIdOverride;
    std::string identityKeyOverride;
    std::string trackerUrlOverride;
    std::vector<std::string> trackerFallbackOverrides;
    std::string trackerCaOverride;
    bool trackerAllowHttpFlag = false;
    std::string ntrsHost;
    uint16_t ntrsPort = 0;
    std::string ntrsTcpHost;
    uint16_t ntrsTcpPort = 0;
    std::string natHost;
    uint16_t natPort = 0;
    uint16_t sshPort = 0;
    std::string defaultShell;
    std::string logDir;
    std::string logLevelStr;
    std::string auditLogOverride;
    bool disableUpnp = false;
    bool enableIpv6 = false;
    std::string bindHostOverride;
    uint16_t listenPortOverride = 0;
    uint16_t bindPortOverride = 0;
    bool noP2pFlag = false;
    std::string cliTransport;

    uint32_t tcpV6Delay = 0;
    uint32_t utpDelay = 0;
    uint32_t tcpTimeout = 0;
    uint32_t connectTimeout = 0;

    app.add_option("-c,--config", configPath, "Path to configuration file");
    app.add_option("-i,--node-id", nodeIdOverride, "Override local node ID");
    app.add_option("--identity-key", identityKeyOverride, "Path to directory identity key file");
    app.add_option("--tracker", trackerUrlOverride, "Override the primary Tracker URL");
    app.add_option("--tracker-fallback", trackerFallbackOverrides, "Fallback Tracker URL (repeatable)");
    app.add_option("--tracker-ca", trackerCaOverride, "Custom CA certificate path for Tracker HTTPS");
    app.add_flag("--tracker-allow-http", trackerAllowHttpFlag, "Allow plaintext HTTP Tracker URLs (testing only)");
    app.add_option("--ntrs", ntrsHost, "NTRS server address");
    app.add_option("--ntrs-port", ntrsPort, "NTRS server port");
    app.add_option("--ntrs-tcp", ntrsTcpHost, "NTRS-TCP server address");
    app.add_option("--ntrs-tcp-port", ntrsTcpPort, "NTRS-TCP server port");
    app.add_option("--nat", natHost, "NAT probe server address");
    app.add_option("--nat-port", natPort, "NAT probe server port");
    app.add_option("-t,--timeout", connectTimeout, "Overall connect timeout in ms");
    app.add_option("--tcp-v6-delay", tcpV6Delay, "Stagger delay before TCP IPv6 racing in ms");
    app.add_option("--utp-delay", utpDelay, "Stagger delay before uTP racing in single-stack in ms");
    app.add_option("--tcp-timeout", tcpTimeout, "TCP racing timeout before uTP fallback in dual-stack in ms")
        ->check(CLI::PositiveNumber);
    app.add_option("-p,--ssh-port", sshPort, "Local SSH server port (default: 22)");
    app.add_option("-s,--shell", defaultShell, "Default PTY shell (e.g. bash, zsh, powershell, cmd)");
    app.add_option("--log-dir", logDir, "Directory to store log files");
    app.add_option("--log-level", logLevelStr, "Log level (debug, info, warn, error, off; trace maps to debug)")
        ->check(CLI::IsMember({"debug", "info", "warn", "error", "off", "trace"}));
    app.add_option("--audit-log", auditLogOverride,
                   "Path to Fail2Ban auth audit log (default: <log_dir>/auth.log; 'none' to disable)");
    app.add_flag("--no-upnp", disableUpnp, "Disable UPnP port mapping");
    app.add_flag("-6,--ipv6", enableIpv6, "Enable IPv6");
    app.add_option("--listen-host", bindHostOverride,
                   "Local address for direct TCP listener (default: all interfaces)");
    auto* optListenPort =
        app.add_option("--listen-port", listenPortOverride, "Direct TCP listener port (default: 20022)");
    auto* optBindPort =
        app.add_option("--bind-port", bindPortOverride, "Local P2P UDP bind port (default: 0, ephemeral)");
    app.add_flag("--no-p2p", noP2pFlag, "Disable P2P/NTRS/Tracker and run direct TCP listener only");
    app.add_option("--transport", cliTransport, "P2P transport: auto, tcp, or utp")
        ->check(CLI::IsMember({"auto", "tcp", "utp"}, CLI::ignore_case));

    std::string keygenOutputPath;
    bool keygenForce = false;
    auto* subKeygen = app.add_subcommand("keygen", "Generate a MoleSSH directory identity key");
    subKeygen->add_option("-o,--output", keygenOutputPath, "Output path for identity key file");
    subKeygen->add_flag("-f,--force", keygenForce, "Overwrite existing key file");

    argv = app.ensure_utf8(argv);
    CLI11_PARSE(app, argc, argv);

    if (app.got_subcommand(subKeygen)) {
        return RunKeygenSubcommand(keygenOutputPath, keygenForce);
    }

    configPath = molessh::ConfigManager::ExpandUserPath(configPath);
    molessh::DaemonConfig config{};
    std::error_code cfgEc;
    const bool configExists = std::filesystem::exists(molessh::PathFromUtf8(configPath), cfgEc);
    if (cfgEc) {
        std::cerr << "[molesshd] Failed to inspect config path '" << configPath << "': " << molessh::SystemErrorMessage(cfgEc) << "\n";
        return 1;
    }
    if (configExists) {
        if (!molessh::ConfigManager::LoadDaemonConfig(configPath, config)) {
            std::cerr << "[molesshd] Failed to parse existing configuration file: " << configPath << "\n";
            return 1;
        }
    } else {
        config.nodeId = molessh::ConfigManager::GenerateRandomNodeId();
        config.authToken = molessh::ConfigManager::GenerateRandomToken(16);
        molessh::ConfigManager::SaveDaemonConfig(configPath, config);
        std::cout << "[molesshd] Created initial configuration at: " << configPath << "\n";
        std::cout << "[molesshd] Generated auth token: " << config.authToken << "\n";
    }

    if (!nodeIdOverride.empty()) config.nodeId = nodeIdOverride;
    if (!identityKeyOverride.empty()) config.identityKeyPath = identityKeyOverride;
    if (!trackerUrlOverride.empty()) config.trackerUrl = trackerUrlOverride;
    if (!trackerFallbackOverrides.empty()) config.trackerFallbackUrls = trackerFallbackOverrides;
    if (!trackerCaOverride.empty()) config.trackerCaPath = trackerCaOverride;
    if (trackerAllowHttpFlag) config.trackerAllowHttp = true;
    if (!ntrsHost.empty()) config.ntrsHost = ntrsHost;
    if (ntrsPort != 0) config.ntrsPort = ntrsPort;
    if (!ntrsTcpHost.empty()) config.ntrsTcpHost = ntrsTcpHost;
    if (ntrsTcpPort != 0) config.ntrsTcpPort = ntrsTcpPort;
    if (!natHost.empty()) config.natHost = natHost;
    if (natPort != 0) config.natPort = natPort;
    if (sshPort != 0) config.localSshPort = sshPort;
    if (!defaultShell.empty()) config.defaultShell = defaultShell;
    if (!auditLogOverride.empty()) config.auditLogPath = auditLogOverride;
    if (disableUpnp) config.upnpEnabled = false;
    if (enableIpv6) config.enableIpv6 = true;
    if (!bindHostOverride.empty()) config.bindHost = bindHostOverride;
    if (optListenPort->count() > 0) config.listenPort = listenPortOverride;
    if (optBindPort->count() > 0) config.bindPort = bindPortOverride;
    if (noP2pFlag) config.p2pEnabled = false;
    if (!cliTransport.empty()) molessh::ParseTransportPreference(cliTransport, config.transport);
    if (noP2pFlag && !cliTransport.empty() && config.transport == molessh::TransportPreference::kUtp) {
        std::cerr << "[molesshd] --no-p2p cannot be combined with --transport utp\n";
        return 1;
    }
    if (connectTimeout != 0) config.connectTimeoutMs = connectTimeout;
    if (tcpV6Delay != 0) config.tcpV6DelayMs = tcpV6Delay;
    if (utpDelay != 0) config.utpDelayMs = utpDelay;
    if (tcpTimeout != 0) config.tcpTimeoutMs = tcpTimeout;

    if (!logLevelStr.empty()) {
        if (logLevelStr == "debug" || logLevelStr == "trace")
            config.logLevel = molessh::LogLevel::kDebug;
        else if (logLevelStr == "warn")
            config.logLevel = molessh::LogLevel::kWarn;
        else if (logLevelStr == "error")
            config.logLevel = molessh::LogLevel::kError;
        else if (logLevelStr == "off")
            config.logLevel = molessh::LogLevel::kOff;
        else
            config.logLevel = molessh::LogLevel::kInfo;
    }

    const std::string resolvedIdentityPath = !identityKeyOverride.empty()
        ? molessh::ConfigManager::ExpandUserPath(identityKeyOverride)
        : config.identityKeyPath.empty()
            ? molessh::ConfigManager::GetDefaultIdentityKeyFile()
            : molessh::ConfigManager::ResolveConfigPath(configPath, config.identityKeyPath);

    molessh::Ed25519KeyPair identityKp{};
    bool keyCreated = false;
    std::string keyErr;
    if (!molessh::CryptoUtil::LoadOrCreateIdentityKeyFile(resolvedIdentityPath, identityKp, keyCreated, &keyErr)) {
        std::cerr << "[molesshd] Failed to load or create identity key '" << resolvedIdentityPath
                  << "': " << keyErr << "\n";
        return 1;
    }

    const std::string fingerprint = molessh::CryptoUtil::DeriveNodeFingerprint(identityKp.publicKey);
    if (keyCreated) {
        std::cout << "[molesshd] Generated directory identity key (0600): " << resolvedIdentityPath << "\n";
        std::cout << "[molesshd] Public key fingerprint: " << fingerprint << "\n";
        std::cout << "[molesshd] Copy this file securely to your client machine(s) to discover & connect.\n";
    }

    const bool p2pEnabled = config.p2pEnabled;
    const bool trackerEnabled = p2pEnabled && !config.trackerUrl.empty();
    std::string fullNodeId;
    std::string nodeErr;
    if (!molessh::CryptoUtil::BuildFullNodeId(config.nodeId, identityKp.publicKey, trackerEnabled, fullNodeId,
                                              &nodeErr)) {
        std::cerr << "[molesshd] Invalid node_id '" << config.nodeId << "': " << nodeErr << "\n";
        return 1;
    }
    const std::string peerId = molessh::CryptoUtil::DerivePeerId(fullNodeId);

    // Initialize high-performance file logger (never clutters stdout/stderr)
    molessh::Logger::GetInstance().init(logDir, config.logLevel, false);

    const std::string resolvedAuditPath = molessh::AuthAuditLogger::ResolveAuditLogPath(config.auditLogPath, logDir);
    auto auditLogger = std::make_shared<molessh::AuthAuditLogger>();
    if (!resolvedAuditPath.empty() && !auditLogger->init(resolvedAuditPath)) {
        std::cerr << "[molesshd] Warning: failed to initialize audit log at '" << resolvedAuditPath
                  << "'; writing auth events to main log only\n";
    }

    auto transport = std::make_unique<molessh::TransportManager>(config, peerId);
    if (!transport->init(/*enableP2p=*/p2pEnabled)) {
        std::cerr << "[molesshd] Failed to initialize transport manager\n";
        return 1;
    }

    auto sessionManager =
        std::make_unique<molessh::SessionManager>(transport->eventLoop()->loop(), config, identityKp);
    sessionManager->setAuditLogger(auditLogger);
    transport->setOnIncomingStream([&sessionManager](std::shared_ptr<molessh::IMoleStream> stream) {
        sessionManager->handleIncomingStream(stream);
    });

    if (config.authToken.empty()) {
        MOLE_LOG_WARN("DAEMON", "Direct TCP disabled: auth_token is not configured");
    }
    if (config.authToken.empty() && !p2pEnabled) {
        std::cerr << "[molesshd] Cannot start: direct mode requires a non-empty auth_token and P2P is disabled.\n";
        sessionManager.reset();
        transport->stop();
        return 1;
    }

    std::string directErr;
    if (!config.authToken.empty() &&
        !transport->startDirectListener(config.bindHost, config.listenPort, config.enableIpv6, &directErr)) {
        std::cerr << "[molesshd] Failed to start direct TCP listener: " << directErr << "\n";
        sessionManager.reset();
        transport->stop();
        return 1;
    }

    const auto directEndpoints = transport->directBoundEndpoints();
    std::string directSummary = config.authToken.empty() ? "disabled (auth_token not configured)" : "";
    for (size_t i = 0; i < directEndpoints.size(); ++i) {
        if (i > 0) directSummary += ", ";
        directSummary += directEndpoints[i];
    }

    std::cout << "========================================================\n"
              << " Starting MoleSSH Daemon (molesshd)\n"
              << " Node ID:      " << (p2pEnabled ? fullNodeId : config.nodeId) << "\n"
              << " Direct TCP:   " << directSummary << "\n"
              << " P2P Mode:     " << (p2pEnabled ? "enabled" : "disabled (direct-only)") << "\n"
              << " P2P Transport: " << molessh::TransportPreferenceToString(config.transport) << "\n"
              << " Host Key:     " << resolvedIdentityPath << "\n"
              << " Fingerprint:  " << fingerprint << "\n";
    if (trackerEnabled) {
        std::cout << " Tracker:      " << config.trackerUrl << "\n";
    }
    if (p2pEnabled && (config.ntrsHost != molessh::DefaultNtrsHost() || config.ntrsPort != molessh::kDefaultNtrsPort ||
                       !config.ntrsTcpHost.empty() || config.ntrsTcpPort != molessh::kDefaultNtrsTcpPort)) {
        std::cout << " NTRS:         " << config.ntrsHost << ":" << config.ntrsPort << "\n";
    }
    if (p2pEnabled && (config.natHost != molessh::DefaultNatHost() || config.natPort != molessh::kDefaultNatPort)) {
        std::cout << " NAT Probe:    " << config.natHost << ":" << config.natPort << "\n";
    }
    std::cout << " Local SSH:    127.0.0.1:" << config.localSshPort << "\n"
              << " Shell:        " << config.defaultShell << "\n"
              << " Config:       " << configPath << "\n"
              << " Log:          "
              << (logDir.empty() ? molessh::ConfigManager::GetDefaultConfigDir() + "/logs/" : logDir) << "\n"
              << " Audit Log:    "
              << (auditLogger->isFileEnabled() ? auditLogger->filePath() : "disabled (main log only)") << "\n"
              << "========================================================\n";
    if (config.authToken.empty()) {
        std::cout << "[molesshd] Note: direct TCP is disabled because auth_token is empty; P2P remains enabled.\n";
    }

    MOLE_LOG_INFO("DAEMON", "Starting molesshd (direct=", directSummary, ", p2p=", (p2pEnabled ? "on" : "off"),
                  ", node=", (p2pEnabled ? fullNodeId : config.nodeId), ")");

    std::atomic<int> exitCode{0};
    std::unique_ptr<molessh::TrackerDaemonCoordinator> coordinator;
    std::unique_ptr<molessh::TrackerSeedRefresher> seedRefresher;
    molessh::ObfuscationKeyset initialSeeds{};
    bool hasInitialSeeds = false;
    if (trackerEnabled) {
        molessh::TrackerClientConfig trackerCfg;
        trackerCfg.primaryUrl = config.trackerUrl;
        trackerCfg.fallbackUrls = config.trackerFallbackUrls;
        trackerCfg.caPath = molessh::ConfigManager::ExpandUserPath(config.trackerCaPath);
        trackerCfg.allowHttp = config.trackerAllowHttp;
        trackerCfg.cacheDir = molessh::ConfigManager::GetDefaultConfigDir();

        {
            molessh::TrackerClient seedClient(trackerCfg);
            molessh::TrackerError seedErr{};
            if (seedClient.fetchCurrentSeeds(initialSeeds, seedErr)) {
                hasInitialSeeds = true;
                transport->setObfuscationKeyset(initialSeeds);
                MOLE_LOG_INFO("DAEMON", "Loaded Tracker obfuscation keyset (epoch=", initialSeeds.epoch, ")");
            } else if (seedErr.isTlsCertError) {
                std::cerr << "[molesshd] Tracker TLS certificate verification failed while fetching seeds: "
                          << seedErr.message << "\n";
                sessionManager.reset();
                transport->stop();
                return 1;
            } else {
                std::cerr << "[molesshd] Warning: initial Tracker seed fetch failed (" << seedErr.message
                          << "); continuing with default keyset and background refresh\n";
                MOLE_LOG_WARN("DAEMON", "Initial Tracker seed fetch failed: ", seedErr.message);
            }
        }

        seedRefresher = std::make_unique<molessh::TrackerSeedRefresher>(
            transport->eventLoop()->loop(), trackerCfg,
            [&transport](const molessh::ObfuscationKeyset& ks) { transport->setObfuscationKeyset(ks); });

        coordinator = std::make_unique<molessh::TrackerDaemonCoordinator>(
            transport->eventLoop()->loop(), std::move(trackerCfg), identityKp, peerId,
            [&](const std::string& reason) {
                (void)reason;
                exitCode = 1;
                transport->breakLoop();
            });

        transport->setOnChannelRoute([&coordinator](const molessh::ChannelRouteInfo& route) {
            if (coordinator) {
                coordinator->onChannelRoute(route);
            }
        });
    }

    DaemonSignalState signalState{};
    signalState.transport = transport.get();
    signalState.coordinator = coordinator.get();

    struct event* sigIntEv = evsignal_new(transport->eventLoop()->loop(), SIGINT, OnDaemonSignal, &signalState);
    if (sigIntEv != nullptr) {
        evsignal_add(sigIntEv, nullptr);
    }
#if !defined(_WIN32)
    struct event* sigTermEv = evsignal_new(transport->eventLoop()->loop(), SIGTERM, OnDaemonSignal, &signalState);
    if (sigTermEv != nullptr) {
        evsignal_add(sigTermEv, nullptr);
    }
#endif

    if (p2pEnabled) {
        if (!transport->startAsDaemon()) {
            std::cerr << "[molesshd] Warning: P2P/NTRS startup failed; continuing in direct TCP mode\n";
            MOLE_LOG_WARN("DAEMON", "P2P/NTRS startup failed; continuing in direct TCP mode");
            coordinator.reset();
            seedRefresher.reset();
        } else {
            if (seedRefresher) {
                seedRefresher->start(hasInitialSeeds ? &initialSeeds : nullptr);
            }
            if (coordinator) {
                coordinator->start();
            }
        }
    }

    std::cout << "[molesshd] Running event reactor loop... Press Ctrl+C to stop.\n";
    transport->run();

    std::cout << "\n[molesshd] Shutting down...\n";
    if (sigIntEv != nullptr) {
        event_del(sigIntEv);
        event_free(sigIntEv);
    }
#if !defined(_WIN32)
    if (sigTermEv != nullptr) {
        event_del(sigTermEv);
        event_free(sigTermEv);
    }
#endif
    seedRefresher.reset();
    coordinator.reset();
    sessionManager.reset();
    transport->stop();
    // DNS cancellation and resolver retirement use deferred libevent callbacks.
    // Drain them after stopping transport events, while the event base is alive.
    event_base_loop(transport->eventLoop()->loop(), EVLOOP_NONBLOCK);
    MOLE_LOG_INFO("DAEMON", "Daemon stopped cleanly");

    return exitCode.load();
}
