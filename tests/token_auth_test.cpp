#include <catch2/catch.hpp>
#include "molessh/config.hpp"
#include "molessh/protocol.hpp"
#include "molessh/terminal_guard.hpp"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <filesystem>
#include <sstream>
#if !defined(_WIN32)
#include <unistd.h>
#endif

static int run_existing_test() {
    std::cout << "[token_auth_test] Starting Token Authentication unit tests...\n";

    // 1. Test ClientConfig::resolveToken
    molessh::ClientConfig clientCfg;
    clientCfg.authToken = "global_default_token";
    clientCfg.aliases["my_office"] = "node-beijing-pc";
    clientCfg.tokens["my_office"] = "office_token_111";
    clientCfg.tokens["node-hk-server"] = "hk_token_222";

    // Test alias match
    REQUIRE((clientCfg.resolveToken("my_office", "node-beijing-pc") == "office_token_111"));

    // Test resolved peerId match (when input name is not in tokens)
    REQUIRE((clientCfg.resolveToken("direct_connect", "node-hk-server") == "hk_token_222"));

    // Test fallback to global default token
    REQUIRE((clientCfg.resolveToken("other_peer", "other_peer_id") == "global_default_token"));

    // Test environment variable override
#if defined(_WIN32)
    _putenv("MOLESSH_TOKEN=env_secret_token_999");
#else
    setenv("MOLESSH_TOKEN", "env_secret_token_999", 1);
#endif
    REQUIRE((clientCfg.resolveToken("my_office", "node-beijing-pc") == "env_secret_token_999"));

#if defined(_WIN32)
    _putenv("MOLESSH_TOKEN=");
#else
    unsetenv("MOLESSH_TOKEN");
#endif
    REQUIRE((clientCfg.resolveToken("my_office", "node-beijing-pc") == "office_token_111"));
    std::cout << "[token_auth_test] resolveToken tests passed.\n";

    // 2. Test ClientConfig YAML save & load with tokens
    namespace fs = std::filesystem;
    const std::string tmpClientYaml = (fs::temp_directory_path() / "molessh_test_client.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveClientConfig(tmpClientYaml, clientCfg)));

    molessh::ClientConfig loadedClient;
    REQUIRE((molessh::ConfigManager::LoadClientConfig(tmpClientYaml, loadedClient)));
    REQUIRE((loadedClient.authToken == "global_default_token"));
    REQUIRE((loadedClient.tokens["my_office"] == "office_token_111"));
    REQUIRE((loadedClient.tokens["node-hk-server"] == "hk_token_222"));
    fs::remove(tmpClientYaml);
    std::cout << "[token_auth_test] ClientConfig YAML tokens round-trip passed.\n";

    // 3. Test DaemonConfig YAML save & load with auth_token
    molessh::DaemonConfig daemonCfg;
    daemonCfg.nodeId = "test-daemon-node";
    daemonCfg.authToken = "daemon_super_secret_token_xyz";
    const std::string tmpDaemonYaml = (fs::temp_directory_path() / "molessh_test_daemon.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveDaemonConfig(tmpDaemonYaml, daemonCfg)));

    molessh::DaemonConfig loadedDaemon;
    REQUIRE((molessh::ConfigManager::LoadDaemonConfig(tmpDaemonYaml, loadedDaemon)));
    REQUIRE((loadedDaemon.nodeId == "test-daemon-node"));
    REQUIRE((loadedDaemon.authToken == "daemon_super_secret_token_xyz"));
    fs::remove(tmpDaemonYaml);
    std::cout << "[token_auth_test] DaemonConfig YAML auth_token round-trip passed.\n";

    // 4. Test HandshakeRequest token serialization / deserialization
    molessh::HandshakeRequest req;
    req.mode = molessh::ChannelMode::kPty;
    req.authToken = "auth_tok_pass_12345";
    req.targetHost = "10.0.0.1";
    req.targetPort = 8080;
    auto bytes = req.serialize();

    molessh::HandshakeRequest parsedReq;
    size_t consumed = 0;
    REQUIRE((molessh::HandshakeRequest::Deserialize(bytes.data(), bytes.size(), parsedReq, consumed)));
    REQUIRE((consumed == bytes.size()));
    REQUIRE((parsedReq.authToken == "auth_tok_pass_12345"));
    REQUIRE((parsedReq.targetHost == "10.0.0.1"));
    REQUIRE((parsedReq.targetPort == 8080));
    REQUIRE((parsedReq.mode == molessh::ChannelMode::kPty));
    std::cout << "[token_auth_test] HandshakeRequest serialization tests passed.\n";

    // 5. Test TerminalGuard::ReadMaskedPassword (non-interactive pipe fallback)
#if !defined(_WIN32)
    {
        int pipeFds[2];
        if (pipe(pipeFds) == 0) {
            const char* testInput = "test_pipe_token_123\n";
            auto w = write(pipeFds[1], testInput, std::strlen(testInput));
            (void)w;
            close(pipeFds[1]);

            int savedStdin = dup(STDIN_FILENO);
            dup2(pipeFds[0], STDIN_FILENO);
            close(pipeFds[0]);

            std::string readToken = molessh::TerminalGuard::ReadMaskedPassword("Prompt: ");

            dup2(savedStdin, STDIN_FILENO);
            close(savedStdin);

            REQUIRE((readToken == "test_pipe_token_123"));
            std::cout << "[token_auth_test] TerminalGuard::ReadMaskedPassword pipe fallback passed.\n";
        }
    }
#endif

    // 6. Test In-Stream Challenge & Retry Protocol Simulation
    {
        const std::string daemonExpectedToken = "secure_cluster_token_888";
        uint32_t daemonAuthFailures = 0;
        bool authenticated = false;

        // Attempt 1: Client sends request without token or wrong token
        molessh::HandshakeRequest clientReq;
        clientReq.mode = molessh::ChannelMode::kPty;
        clientReq.authToken = "wrong_initial_guess";
        auto reqBytes1 = clientReq.serialize();

        // Daemon receives attempt 1
        molessh::HandshakeRequest daemonParsedReq1;
        size_t consumed = 0;
        REQUIRE((molessh::HandshakeRequest::Deserialize(reqBytes1.data(), reqBytes1.size(), daemonParsedReq1, consumed)));
        if (daemonParsedReq1.authToken != daemonExpectedToken) {
            daemonAuthFailures++;
            molessh::HandshakeResponse resp{molessh::HandshakeStatus::kAuthFailed, molessh::ChannelMode::kPty,
                                            "Invalid token"};
            auto respBytes = resp.serialize();

            // Client receives attempt 1 response
            molessh::HandshakeResponse clientParsedResp;
            size_t respConsumed = 0;
            REQUIRE((molessh::HandshakeResponse::Deserialize(respBytes.data(), respBytes.size(), clientParsedResp,
                                                           respConsumed)));
            REQUIRE((clientParsedResp.status == molessh::HandshakeStatus::kAuthFailed));

            // Attempt 2: Client challenges user, gets correct token, retries on same stream
            clientReq.authToken = "secure_cluster_token_888";
            auto reqBytes2 = clientReq.serialize();

            // Daemon receives attempt 2
            molessh::HandshakeRequest daemonParsedReq2;
            consumed = 0;
            REQUIRE((molessh::HandshakeRequest::Deserialize(reqBytes2.data(), reqBytes2.size(), daemonParsedReq2, consumed)));
            if (daemonParsedReq2.authToken == daemonExpectedToken) {
                authenticated = true;
                molessh::HandshakeResponse successResp{molessh::HandshakeStatus::kSuccess, molessh::ChannelMode::kPty,
                                                       "PTY spawned"};
                auto successBytes = successResp.serialize();

                // Client receives success
                molessh::HandshakeResponse clientParsedSuccess;
                respConsumed = 0;
                REQUIRE((molessh::HandshakeResponse::Deserialize(successBytes.data(), successBytes.size(),
                                                               clientParsedSuccess, respConsumed)));
                REQUIRE((clientParsedSuccess.status == molessh::HandshakeStatus::kSuccess));
            }
        }
        REQUIRE((daemonAuthFailures == 1));
        REQUIRE((authenticated == true));
        std::cout << "[token_auth_test] In-stream challenge & retry protocol simulation passed.\n";
    }

    std::cout << "[token_auth_test] All Token Authentication tests PASSED successfully!\n";
    return 0;
}

TEST_CASE("token_auth_test", "[regression]") {
    REQUIRE(run_existing_test() == 0);
}
