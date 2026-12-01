#include "molessh/common.hpp"
#include <catch2/catch.hpp>
#include "molessh/audit_logger.hpp"
#include "molessh/config.hpp"
#include "molessh/utf8_path.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void Expect(bool cond, const std::string& msg) {
    INFO(msg);
    CHECK(cond);
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        ++g_failures;
    }
}

std::vector<std::string> ReadAllLines(const std::filesystem::path& p) {
    std::vector<std::string> lines;
    std::ifstream ifs(p);
    std::string line;
    while (std::getline(ifs, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (!line.empty()) {
            lines.push_back(line);
        }
    }
    return lines;
}

void TestSanitizeField() {
    using molessh::AuthAuditLogger;
    Expect(AuthAuditLogger::SanitizeField("") == "unknown", "Empty field should sanitize to 'unknown'");
    Expect(AuthAuditLogger::SanitizeField("203.0.113.45") == "203.0.113.45", "IPv4 should stay unchanged");
    Expect(AuthAuditLogger::SanitizeField("2001:db8::1") == "2001:db8::1", "IPv6 should stay unchanged");
    Expect(AuthAuditLogger::SanitizeField("bad\n[AUTH] fake") == "bad_[AUTH]_fake",
           "Control chars and spaces must be neutralized to prevent log injection");
    Expect(AuthAuditLogger::SanitizeField("a\r\tb\x1f") == "a__b_",
           "CR, tab, and ASCII control chars must be sanitized");
}

void TestFormatAndFail2BanRegex() {
    using molessh::AuthAuditLogger;

    const std::string f1 =
        AuthAuditLogger::FormatAuthFailureLine("2026-11-27 10:15:30", "203.0.113.45", 54321, "direct-tcp",
                                               "invalid_token");
    Expect(f1 ==
               "2026-11-27 10:15:30 [WARN] [AUTH] Failed authentication from 203.0.113.45 port 54321 "
               "transport=direct-tcp reason=invalid_token",
           "Unexpected IPv4 failure format: " + f1);

    const std::string f2 = AuthAuditLogger::FormatAuthFailureLine("2026-11-27 10:15:31", "2001:db8::1", 49152, "p2p-utp",
                                                                  "menc_auth_failed");
    Expect(f2 ==
               "2026-11-27 10:15:31 [WARN] [AUTH] Failed authentication from 2001:db8::1 port 49152 "
               "transport=p2p-utp reason=menc_auth_failed",
           "Unexpected IPv6 failure format: " + f2);

    const std::string a1 = AuthAuditLogger::FormatSessionAcceptedLine(
        "2026-11-27 10:16:00", "198.51.100.7", 41234, "p2p-tcp", "ssh", "127.0.0.1:22", "127.0.0.1:51002");
    Expect(a1 ==
               "2026-11-27 10:16:00 [INFO] [AUTH] Accepted session from 198.51.100.7 port 41234 "
               "transport=p2p-tcp mode=ssh target=127.0.0.1:22 local_bridge=127.0.0.1:51002",
           "Unexpected accepted SSH session format: " + a1);

    const std::string a2 =
        AuthAuditLogger::FormatSessionAcceptedLine("2026-11-27 10:16:05", "198.51.100.8", 41235, "p2p-utp", "pty",
                                                   "zsh");
    Expect(a2.find("local_bridge=") == std::string::npos, "PTY accepted line must omit empty local_bridge");

    // Verify Fail2Ban filter pattern behavior (mirrors ^.*\[AUTH\] Failed authentication from <HOST> port \d+ .*$)
    const std::regex failRegex(R"(^.*\[AUTH\] Failed authentication from ([0-9a-fA-F:\.]+) port \d+ .*$)");
    std::smatch m;
    Expect(std::regex_match(f1, m, failRegex) && m[1] == "203.0.113.45",
           "Fail2Ban regex must extract IPv4 host");
    Expect(std::regex_match(f2, m, failRegex) && m[1] == "2001:db8::1",
           "Fail2Ban regex must extract IPv6 host");
    Expect(!std::regex_match(a1, failRegex), "Accepted session must NOT match Fail2Ban failregex");
    Expect(!std::regex_match(a2, failRegex), "Accepted PTY session must NOT match Fail2Ban failregex");
}

void TestFileWriteAndRotation(const std::filesystem::path& tempRoot) {
    using molessh::AuthAuditLogger;

    const std::filesystem::path logFile = tempRoot / "sub" / "auth.log";
    AuthAuditLogger logger;
    Expect(logger.init(logFile.string()), "AuthAuditLogger::init should create parent dirs and open auth.log");
    Expect(logger.isFileEnabled(), "Separate audit file should be enabled");

    logger.logAuthFailure("203.0.113.10", 12345, "direct-tcp", "invalid_token");
    logger.logSessionAccepted("203.0.113.11", 23456, "p2p-utp", "ssh", "127.0.0.1:22", "127.0.0.1:44444");

    auto lines = ReadAllLines(logFile);
    Expect(lines.size() == 2, "Expected 2 lines written before rotation, got " + std::to_string(lines.size()));

    // Simulate external logrotate move
    const std::filesystem::path rotated = tempRoot / "sub" / "auth.log.1";
    std::filesystem::rename(logFile, rotated);
    Expect(!std::filesystem::exists(logFile), "Original auth.log should be moved away");

    logger.logAuthFailure("203.0.113.12", 34567, "p2p-tcp", "menc_auth_failed");
    Expect(std::filesystem::exists(logFile), "Logger should transparently recreate auth.log after rotation");

    auto afterLines = ReadAllLines(logFile);
    Expect(afterLines.size() == 1, "Rotated auth.log should contain newly written failure line");
    Expect(!afterLines.empty() && afterLines[0].find("203.0.113.12") != std::string::npos,
           "Recreated auth.log should contain the post-rotation IP");
}

void TestResolveAndYamlConfig(const std::filesystem::path& tempRoot) {
    using molessh::AuthAuditLogger;
    using molessh::ConfigManager;
    using molessh::DaemonConfig;

    Expect(AuthAuditLogger::ResolveAuditLogPath("none", "/var/log/molessh").empty(),
           "'none' should disable separate audit file");
    Expect(AuthAuditLogger::ResolveAuditLogPath("OFF", "/var/log/molessh").empty(),
           "'OFF' should disable separate audit file");
    const std::string resolvedDefault = AuthAuditLogger::ResolveAuditLogPath("", (tempRoot / "logs").string());
    Expect(resolvedDefault == (tempRoot / "logs" / "auth.log").string(),
           "Empty audit_log should default to <log_dir>/auth.log, got " + resolvedDefault);

    const std::filesystem::path cfgPath = tempRoot / "daemon.yaml";
    DaemonConfig outCfg{};
    outCfg.nodeId = "audit-node";
    outCfg.authToken = "tok-123";
    outCfg.auditLogPath = (tempRoot / "custom_auth.log").string();
    Expect(ConfigManager::SaveDaemonConfig(cfgPath.string(), outCfg), "SaveDaemonConfig should succeed");

    DaemonConfig inCfg{};
    Expect(ConfigManager::LoadDaemonConfig(cfgPath.string(), inCfg), "LoadDaemonConfig should succeed");
    Expect(inCfg.auditLogPath == outCfg.auditLogPath, "audit_log should roundtrip through daemon YAML");
}

void TestUnicodeAuditPath(const std::filesystem::path& tempRoot) {
    using molessh::AuthAuditLogger;
    using molessh::PathFromUtf8;
    using molessh::PathToUtf8;

    const std::filesystem::path unicodeDir =
        tempRoot / PathFromUtf8("\xE5\xAE\xA1\xE8\xAE\xA1\xE6\x97\xA5\xE5\xBF\x97");
    const std::filesystem::path logFile = unicodeDir / PathFromUtf8("\xE8\xAE\xB0\xE5\xBD\x95.log");
    const std::filesystem::path rotatedFile = unicodeDir / PathFromUtf8("\xE8\xAE\xB0\xE5\xBD\x95.log.1");

    AuthAuditLogger logger;
    Expect(logger.init(PathToUtf8(logFile)), "AuthAuditLogger::init should support UTF-8 directory and filename");
    logger.logAuthFailure("192.0.2.55", 5555, "direct-tcp", "invalid_token");
    Expect(ReadAllLines(logFile).size() == 1, "Expected 1 line in UTF-8 audit log");

    std::error_code ec;
    std::filesystem::rename(logFile, rotatedFile, ec);
    Expect(!ec, "Failed to rotate UTF-8 audit log file: " + ec.message());

    logger.logSessionAccepted("192.0.2.56", 5556, "p2p-tcp", "ssh", "127.0.0.1:22", "127.0.0.1:50000");
    Expect(ReadAllLines(logFile).size() == 1, "Rotated UTF-8 audit log should be recreated");
    Expect(ReadAllLines(rotatedFile).size() == 1, "Rotated UTF-8 archive should keep original line");
}

}  // namespace

static int run_existing_test() {
    const auto uniqueSuffix = std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const std::filesystem::path tempRoot =
        std::filesystem::temp_directory_path() / ("molessh_audit_test_" + uniqueSuffix);
    std::error_code ec;
    std::filesystem::create_directories(tempRoot, ec);

    TestSanitizeField();
    TestFormatAndFail2BanRegex();
    TestFileWriteAndRotation(tempRoot);
    TestResolveAndYamlConfig(tempRoot);
    TestUnicodeAuditPath(tempRoot);

    std::filesystem::remove_all(tempRoot, ec);
    if (g_failures != 0) {
        std::cerr << "[audit_log_test] " << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "[audit_log_test] All assertions passed.\n";
    return 0;
}

TEST_CASE("audit_log_test", "[regression]") {
    REQUIRE(run_existing_test() == 0);
}
