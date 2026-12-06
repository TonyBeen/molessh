#include <catch2/catch.hpp>
#include "molessh/config.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/json.hpp"

#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

namespace {

using molessh::CryptoUtil;
using molessh::Ed25519KeyPair;
using molessh::JsonDoc;
using molessh::JsonVal;

std::array<uint8_t, 32> HexTo32(std::string_view hex) {
    std::vector<uint8_t> bytes;
    REQUIRE((CryptoUtil::HexDecode(hex, bytes) && bytes.size() == 32));
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), bytes.data(), 32);
    return out;
}

std::array<uint8_t, 64> HexTo64(std::string_view hex) {
    std::vector<uint8_t> bytes;
    REQUIRE((CryptoUtil::HexDecode(hex, bytes) && bytes.size() == 64));
    std::array<uint8_t, 64> out{};
    std::memcpy(out.data(), bytes.data(), 64);
    return out;
}

void TestSha256AndEncodings() {
    // NIST SHA-256("abc")
    REQUIRE((CryptoUtil::Sha256Hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    REQUIRE((CryptoUtil::Sha256Hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

    // Base64URL without padding
    const uint8_t sample[] = {0xFB, 0xFF, 0xBF, 0x01};
    const std::string b64 = CryptoUtil::Base64UrlEncode(sample, sizeof(sample));
    REQUIRE((b64 == "-_-_AQ"));
    std::vector<uint8_t> decoded;
    REQUIRE((CryptoUtil::Base64UrlDecode(b64, decoded)));
    REQUIRE((decoded.size() == sizeof(sample)));
    REQUIRE((std::memcmp(decoded.data(), sample, sizeof(sample)) == 0));

    // Reject padding, standard base64 chars, and invalid remainder
    REQUIRE((!CryptoUtil::Base64UrlDecode("AA==", decoded)));
    REQUIRE((!CryptoUtil::Base64UrlDecode("+/8=", decoded)));
    REQUIRE((!CryptoUtil::Base64UrlDecode("A", decoded)));
    REQUIRE((!CryptoUtil::Base64UrlDecode("AB", decoded)));  // non-zero unused bits

    // Crockford Base32 16B -> 26 chars, no i/l/o/u
    uint8_t allZero[16]{};
    const std::string fpZero = CryptoUtil::CrockfordBase32EncodeLower(allZero, sizeof(allZero));
    REQUIRE((fpZero == "00000000000000000000000000"));
    REQUIRE((CryptoUtil::IsValidCrockfordBase32Fingerprint(fpZero)));

    uint8_t allFF[16];
    std::memset(allFF, 0xFF, sizeof(allFF));
    const std::string fpFF = CryptoUtil::CrockfordBase32EncodeLower(allFF, sizeof(allFF));
    REQUIRE((fpFF.size() == 26));
    REQUIRE((fpFF == "zzzzzzzzzzzzzzzzzzzzzzzzzw"));
    REQUIRE((CryptoUtil::IsValidCrockfordBase32Fingerprint(fpFF)));
    REQUIRE((!CryptoUtil::IsValidCrockfordBase32Fingerprint("0000000000000000000000000i")));
    REQUIRE((!CryptoUtil::IsValidCrockfordBase32Fingerprint("0000000000000000000000000l")));
    REQUIRE((!CryptoUtil::IsValidCrockfordBase32Fingerprint("0000000000000000000000000o")));
    REQUIRE((!CryptoUtil::IsValidCrockfordBase32Fingerprint("0000000000000000000000000u")));
}

void TestRfc8032Ed25519Vectors() {
    // RFC 8032 Section 7.1 TEST 1 (empty message)
    {
        const auto seed = HexTo32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        const auto expectedPub = HexTo32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        const auto expectedSig = HexTo64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

        Ed25519KeyPair kp{};
        CryptoUtil::Ed25519KeyPairFromSeed(seed, kp);
        REQUIRE((kp.seed == seed));
        REQUIRE((kp.publicKey == expectedPub));

        const auto sig = CryptoUtil::Ed25519Sign(kp, "");
        REQUIRE((sig == expectedSig));
        REQUIRE((CryptoUtil::Ed25519Verify(expectedPub, "", sig)));

        auto tamperedSig = sig;
        tamperedSig[0] ^= 0x01;
        REQUIRE((!CryptoUtil::Ed25519Verify(expectedPub, "", tamperedSig)));
        REQUIRE((!CryptoUtil::Ed25519Verify(expectedPub, "x", sig)));
    }

    // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
    {
        const auto seed = HexTo32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        const auto expectedPub = HexTo32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        const auto expectedSig = HexTo64(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        const uint8_t msg[1] = {0x72};

        Ed25519KeyPair kp{};
        CryptoUtil::Ed25519KeyPairFromSeed(seed, kp);
        REQUIRE((kp.publicKey == expectedPub));

        const auto sig = CryptoUtil::Ed25519Sign(kp, msg, sizeof(msg));
        REQUIRE((sig == expectedSig));
        REQUIRE((CryptoUtil::Ed25519Verify(expectedPub, msg, sizeof(msg), sig)));
    }
}

void TestIdentityKeyPersistenceAndNodeIdDerivation() {
    namespace fs = std::filesystem;
    const fs::path keyPath = fs::temp_directory_path() / "molessh_test_dir" / "identity.key";
    std::error_code ec;
    fs::remove_all(keyPath.parent_path(), ec);

    Ed25519KeyPair kp{};
    bool created = false;
    std::string err;
    REQUIRE((CryptoUtil::LoadOrCreateIdentityKeyFile(keyPath.string(), kp, created, &err)));
    REQUIRE((created == true));

#if !defined(_WIN32)
    struct stat st {};
    REQUIRE((stat(keyPath.c_str(), &st) == 0));
    REQUIRE(((st.st_mode & 0777) == 0600));
#endif

    // Append trailing spaces/newlines and verify reload is idempotent
    {
        std::ofstream appendWs(keyPath, std::ios::app);
        appendWs << "   \r\n";
    }
    Ed25519KeyPair kp2{};
    bool created2 = true;
    REQUIRE((CryptoUtil::LoadOrCreateIdentityKeyFile(keyPath.string(), kp2, created2, &err)));
    REQUIRE((created2 == false));
    REQUIRE((kp2.seed == kp.seed));
    REQUIRE((kp2.publicKey == kp.publicKey));

    // Reject corrupted header
    const fs::path badKeyPath = keyPath.parent_path() / "bad.key";
    {
        std::ofstream bad(badKeyPath);
        bad << "wrong-header:AAAA\n";
    }
    Ed25519KeyPair badKp{};
    REQUIRE((!CryptoUtil::LoadIdentityKeyFile(badKeyPath.string(), badKp, &err)));

#if !defined(_WIN32)
    // Reject overly permissive 0644 identity key files on POSIX
    const fs::path permKeyPath = keyPath.parent_path() / "perm644.key";
    REQUIRE((CryptoUtil::SaveIdentityKeyFile(permKeyPath.string(), kp, &err)));
    REQUIRE((chmod(permKeyPath.c_str(), 0644) == 0));
    REQUIRE((!CryptoUtil::LoadIdentityKeyFile(permKeyPath.string(), badKp, &err)));
    REQUIRE((chmod(permKeyPath.c_str(), 0600) == 0));
#endif
    fs::remove_all(keyPath.parent_path(), ec);

    // Node ID & Peer ID derivation
    const std::string fp = CryptoUtil::DeriveNodeFingerprint(kp.publicKey);
    REQUIRE((CryptoUtil::IsValidCrockfordBase32Fingerprint(fp)));

    std::string fullDefault;
    REQUIRE((CryptoUtil::BuildFullNodeId("", kp.publicKey, true, fullDefault)));
    REQUIRE((fullDefault == "mole-" + fp));

    std::string fullMixedCase;
    REQUIRE((CryptoUtil::BuildFullNodeId("My Office@PC!", kp.publicKey, true, fullMixedCase)));
    REQUIRE((fullMixedCase == "my-office-pc-" + fp));

    // Long prefix (>32B) with already-attached fingerprint: suffix preserved, prefix truncated to 32B
    const std::string longWithFp = "very-long-machine-label-exceeding-thirty-two-bytes-" + fp;
    std::string fullLong;
    REQUIRE((CryptoUtil::BuildFullNodeId(longWithFp, kp.publicKey, true, fullLong)));
    REQUIRE((fullLong.size() == 32 + 1 + 26));
    REQUIRE((fullLong.substr(fullLong.size() - 26) == fp));

    // Idempotency (including uppercase / mixed-case fingerprint suffixes)
    std::string fullAgain;
    REQUIRE((CryptoUtil::BuildFullNodeId(fullMixedCase, kp.publicKey, true, fullAgain)));
    REQUIRE((fullAgain == fullMixedCase));

    std::string upperInput = "UBUNTU-";
    for (char c : fp) {
        upperInput.push_back((c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c);
    }
    std::string fullUpper;
    REQUIRE((CryptoUtil::BuildFullNodeId(upperInput, kp.publicKey, true, fullUpper)));
    REQUIRE((fullUpper == "ubuntu-" + fp));

    // Different key fingerprint mismatch (lowercase & uppercase must both be rejected in strict mode)
    Ed25519KeyPair otherKp{};
    REQUIRE((CryptoUtil::GenerateEd25519KeyPair(otherKp)));
    const std::string otherFp = CryptoUtil::DeriveNodeFingerprint(otherKp.publicKey);
    REQUIRE((otherFp != fp));

    std::string upperOtherFp;
    for (char c : otherFp) {
        upperOtherFp.push_back((c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c);
    }
    std::string mismatchOut;
    REQUIRE((!CryptoUtil::BuildFullNodeId("ubuntu-" + otherFp, kp.publicKey, true, mismatchOut, &err)));
    REQUIRE((!CryptoUtil::BuildFullNodeId("ubuntu-" + upperOtherFp, kp.publicKey, true, mismatchOut, &err)));
    // Direct NTRS mode keeps foreign fingerprint (normalized lowercase) without double-appending
    REQUIRE((CryptoUtil::BuildFullNodeId("Ubuntu-" + upperOtherFp, kp.publicKey, false, mismatchOut)));
    REQUIRE((mismatchOut == "ubuntu-" + otherFp));

    // The server ID retains the node name and hashes the fingerprint independently.
    const std::string peer1 = CryptoUtil::DerivePeerId(fullMixedCase);
    const std::string peer2 = CryptoUtil::DerivePeerId("my-office-pc-" + fp);
    REQUIRE((peer1 == peer2));
    REQUIRE(peer1.rfind("molesshd-my-office-pc-", 0) == 0);
    REQUIRE(peer1.size() == std::string("molesshd-my-office-pc-").size() + 26);
    REQUIRE(peer1.find(fp) == std::string::npos);
    REQUIRE(CryptoUtil::DerivePeerId("invalid").empty());
    REQUIRE(CryptoUtil::DerivePeerId("test-00000000000000000000000000") ==
            "molesshd-test-7d5mqyjmyxtfv3xe2abphsggc4");
    REQUIRE(CryptoUtil::DerivePeerId(std::string(32, 'a') + "-" + fp).size() == 68);
    const auto otherName = CryptoUtil::DerivePeerId("other-" + fp);
    REQUIRE(otherName.substr(otherName.size() - 26) == peer1.substr(peer1.size() - 26));
    REQUIRE(CryptoUtil::DerivePeerId("my-office-pc-" + otherFp) != peer1);

    // Ephemeral client peer_id includes an independent per-process suffix.
    const std::string cli1 = CryptoUtil::GenerateEphemeralClientPeerId("client", kp.publicKey);
    const std::string cli2 = CryptoUtil::GenerateEphemeralClientPeerId("client", kp.publicKey);
    REQUIRE(cli1.rfind("molessh-client-", 0) == 0);
    REQUIRE(cli1.find(peer1.substr(peer1.size() - 26)) != std::string::npos);
    REQUIRE((cli1 != cli2));
    const auto randomClient = CryptoUtil::GenerateEphemeralClientPeerId("", kp.publicKey);
    REQUIRE(randomClient.rfind("molessh-", 0) == 0);
    REQUIRE(randomClient[16] == '-');
}

void TestJsonWrapperAndUint64String() {
    JsonDoc req = JsonDoc::Object();
    req["namespace"] = "molessh";
    req["node_id"] = "p-4m8n2q6r9v3w5x7y1z2a4c6e8g";
    req["binding_epoch"] = JsonDoc::Uint64Str(0);
    req["service_epoch"] = JsonDoc::Uint64Str(std::numeric_limits<uint64_t>::max());
    req["mutation_at_unix_ms"] = int64_t{1794888000000LL};
    req["ok"] = true;
    // Verify overwrite via yyjson_mut_obj_put does not duplicate keys
    req["namespace"] = "molessh";

    auto routes = req.addArray("routes");
    auto r1 = routes.appendObject();
    r1["route_id"] = "tcp-v4";
    r1["ttl_seconds"] = 45;
    auto r2 = routes.appendObject();
    r2["route_id"] = "utp-v6";
    r2["ttl_seconds"] = 60;

    const std::string dumped = req.dump();
    REQUIRE((!dumped.empty()));

    JsonDoc parsed;
    std::string err;
    REQUIRE((JsonDoc::Parse(dumped, parsed, &err)));
    REQUIRE((parsed["namespace"].asStringView() == "molessh"));
    REQUIRE((parsed["missing"].isValid() == false));
    REQUIRE((parsed["missing"].asString("fallback") == "fallback"));

    uint64_t bEpoch = 999;
    REQUIRE((parsed["binding_epoch"].getUint64String(bEpoch) && bEpoch == 0));
    uint64_t sEpoch = 0;
    REQUIRE((parsed["service_epoch"].getUint64String(sEpoch) && sEpoch == std::numeric_limits<uint64_t>::max()));

    int64_t ts = 0;
    REQUIRE((parsed["mutation_at_unix_ms"].getInt64(ts) && ts == 1794888000000LL));
    bool ok = false;
    REQUIRE((parsed["ok"].getBool(ok) && ok));

    size_t routeCount = 0;
    for (JsonVal item : parsed["routes"].array()) {
        REQUIRE((item["route_id"].isString()));
        ++routeCount;
    }
    REQUIRE((routeCount == 2));
    REQUIRE((parsed["routes"][1]["route_id"].asStringView() == "utp-v6"));

    // Strict Uint64String validation
    JsonDoc badCases;
    REQUIRE((JsonDoc::Parse(
        R"({"leadZero":"01","neg":"-1","hex":"0x10","num":12,"empty":"","overflow":"18446744073709551616","valid":"42"})",
        badCases)));
    uint64_t v = 0;
    REQUIRE((!badCases["leadZero"].getUint64String(v)));
    REQUIRE((!badCases["neg"].getUint64String(v)));
    REQUIRE((!badCases["hex"].getUint64String(v)));
    REQUIRE((!badCases["num"].getUint64String(v)));
    REQUIRE((!badCases["empty"].getUint64String(v)));
    REQUIRE((!badCases["overflow"].getUint64String(v)));
    REQUIRE((badCases["valid"].getUint64String(v) && v == 42));

    // Default std::string_view{} and (const char*)nullptr serialize as "" instead of dropping keys
    JsonDoc emptyStrDoc = JsonDoc::Object();
    emptyStrDoc["empty_sv"] = std::string_view{};
    emptyStrDoc["null_cstr"] = static_cast<const char*>(nullptr);
    auto emptyArr = emptyStrDoc.addArray("arr");
    REQUIRE((emptyArr.append(std::string_view{})));
    REQUIRE((emptyArr.append(static_cast<const char*>(nullptr))));
    JsonDoc reparsedEmpty;
    REQUIRE((JsonDoc::Parse(emptyStrDoc.dump(), reparsedEmpty)));
    REQUIRE((reparsedEmpty["empty_sv"].isString() && reparsedEmpty["empty_sv"].asStringView() == ""));
    REQUIRE((reparsedEmpty["null_cstr"].isString() && reparsedEmpty["null_cstr"].asStringView() == ""));
    REQUIRE((reparsedEmpty["arr"].size() == 2));
    REQUIRE((reparsedEmpty["arr"][0].asStringView() == ""));
    REQUIRE((reparsedEmpty["arr"][1].asStringView() == ""));
    REQUIRE((reparsedEmpty[std::string_view{}].isValid() == false));
}

void TestConfigManagerRoundTripAndKeyResolution() {
    namespace fs = std::filesystem;
    const fs::path tmpDir = fs::temp_directory_path() / "molessh_cfg_test";
    std::error_code ec;
    fs::create_directories(tmpDir, ec);

    // The default is shared by client and daemon; an explicit empty URL disables it.
    const std::string defaultTracker = molessh::DefaultTrackerUrl();
    REQUIRE(molessh::ClientConfig{}.trackerUrl == defaultTracker);
    REQUIRE(molessh::DaemonConfig{}.trackerUrl == defaultTracker);
    molessh::ClientConfig disabledClient;
    disabledClient.trackerUrl.clear();
    const std::string disabledPath = (tmpDir / "tracker_disabled.yaml").string();
    REQUIRE(molessh::ConfigManager::SaveClientConfig(disabledPath, disabledClient));
    molessh::ClientConfig loadedDisabled;
    REQUIRE(molessh::ConfigManager::LoadClientConfig(disabledPath, loadedDisabled));
    REQUIRE(loadedDisabled.trackerUrl.empty());
    {
        std::ofstream invalid(disabledPath);
        invalid << "network:\n  upnp_lease_seconds: 20\n  upnp_check_interval_seconds: 11\n";
    }
    molessh::ClientConfig invalidUpnp;
    REQUIRE_FALSE(molessh::ConfigManager::LoadClientConfig(disabledPath, invalidUpnp));

    // ClientConfig round-trip with identity_key, identity_keys, tracker_fallback_urls
    molessh::ClientConfig cli;
    cli.nodeId = "my-client";
    cli.identityKeyPath = "~/.config/molessh/personal.key";
    cli.trackerUrl = "https://tracker.example.com";
    cli.trackerFallbackUrls = {"https://t2.example.com", "https://t3.example.com"};
    cli.trackerCaPath = "/etc/ssl/custom-ca.pem";
    cli.trackerAllowHttp = true;
    cli.upnpLeaseSeconds = 120;
    cli.upnpCheckIntervalSeconds = 5;
    cli.logLevel = molessh::LogLevel::kOff;
    cli.aliases["prod"] = "db-primary";
    cli.identityKeys["prod"] = "~/.config/molessh/corp.key";
    cli.identityKeys["gpu-box"] = "/opt/keys/gpu.key";

    // Priority: CLI override > rawTarget > resolvedTarget > default identityKeyPath
    REQUIRE((cli.resolveIdentityKey("prod", "db-primary", "/tmp/override.key") == "/tmp/override.key"));
    REQUIRE((cli.resolveIdentityKey("prod", "db-primary") == "~/.config/molessh/corp.key"));
    REQUIRE((cli.resolveIdentityKey("alias-unknown", "gpu-box") == "/opt/keys/gpu.key"));
    REQUIRE((cli.resolveIdentityKey("ubuntu", "ubuntu") == "~/.config/molessh/personal.key"));

    const std::string clientYaml = (tmpDir / "client.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveClientConfig(clientYaml, cli)));

    molessh::ClientConfig loadedCli;
    REQUIRE((molessh::ConfigManager::LoadClientConfig(clientYaml, loadedCli)));
    REQUIRE((loadedCli.identityKeyPath == cli.identityKeyPath));
    REQUIRE(loadedCli.nodeId == "my-client");
    REQUIRE((loadedCli.trackerUrl == cli.trackerUrl));
    REQUIRE((loadedCli.trackerFallbackUrls == cli.trackerFallbackUrls));
    REQUIRE((loadedCli.trackerCaPath == cli.trackerCaPath));
    REQUIRE((loadedCli.trackerAllowHttp == true));
    REQUIRE(loadedCli.upnpLeaseSeconds == 120);
    REQUIRE(loadedCli.upnpCheckIntervalSeconds == 5);
    REQUIRE(loadedCli.logLevel == molessh::LogLevel::kOff);
    REQUIRE((loadedCli.identityKeys["prod"] == "~/.config/molessh/corp.key"));
    REQUIRE((loadedCli.identityKeys["gpu-box"] == "/opt/keys/gpu.key"));

    // DaemonConfig round-trip (including Windows backslash paths and special YAML chars)
    molessh::DaemonConfig dmn;
    dmn.nodeId = "ubuntu";
    dmn.identityKeyPath = R"(C:\Users\alice\AppData\Roaming\molessh\identity.key)";
    dmn.authToken = R"(tok\"with\special)";
    dmn.trackerUrl = "https://tracker.example.com";
    dmn.trackerFallbackUrls = {"https://t2.example.com"};
    dmn.localSshPort = 2222;
    dmn.logLevel = molessh::LogLevel::kDebug;
    const std::string daemonYaml = (tmpDir / "config.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveDaemonConfig(daemonYaml, dmn)));

    molessh::DaemonConfig loadedDmn;
    REQUIRE((molessh::ConfigManager::LoadDaemonConfig(daemonYaml, loadedDmn)));
    REQUIRE((loadedDmn.nodeId == "ubuntu"));
    REQUIRE((loadedDmn.identityKeyPath == dmn.identityKeyPath));
    REQUIRE((loadedDmn.authToken == dmn.authToken));
    REQUIRE((loadedDmn.trackerUrl == "https://tracker.example.com"));
    REQUIRE((loadedDmn.trackerFallbackUrls == std::vector<std::string>{"https://t2.example.com"}));
    REQUIRE((loadedDmn.localSshPort == 2222));
    REQUIRE(loadedDmn.logLevel == molessh::LogLevel::kDebug);

    {
        std::ofstream legacy(clientYaml);
        legacy << "logging:\n  level: TrAcE\n";
    }
    molessh::ClientConfig legacyCli;
    REQUIRE(molessh::ConfigManager::LoadClientConfig(clientYaml, legacyCli));
    REQUIRE(legacyCli.logLevel == molessh::LogLevel::kDebug);
    {
        std::ofstream legacy(daemonYaml);
        legacy << "logging:\n  level: trace\n";
    }
    molessh::DaemonConfig legacyDmn;
    REQUIRE(molessh::ConfigManager::LoadDaemonConfig(daemonYaml, legacyDmn));
    REQUIRE(legacyDmn.logLevel == molessh::LogLevel::kDebug);

    // ClientConfig YAML escaping for Windows paths and special map keys
    molessh::ClientConfig winCli;
    winCli.identityKeyPath = R"(C:\Users\bob\identity.key)";
    winCli.aliases["box:1"] = "srv";
    winCli.identityKeys["box:1"] = R"(D:\keys\k"1.key)";
    const std::string winYaml = (tmpDir / "win_client.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveClientConfig(winYaml, winCli)));
    molessh::ClientConfig loadedWinCli;
    REQUIRE((molessh::ConfigManager::LoadClientConfig(winYaml, loadedWinCli)));
    REQUIRE((loadedWinCli.identityKeyPath == winCli.identityKeyPath));
    REQUIRE((loadedWinCli.aliases["box:1"] == "srv"));
    REQUIRE((loadedWinCli.identityKeys["box:1"] == winCli.identityKeys["box:1"]));

    // Random generators use high entropy CSPRNG and prefix-safe node IDs for Tracker mode
    const std::string id1 = molessh::ConfigManager::GenerateRandomNodeId();
    const std::string id2 = molessh::ConfigManager::GenerateRandomNodeId();
    REQUIRE((id1.size() == 17 && id1.rfind("mole-", 0) == 0));
    REQUIRE((id1 != id2));
    Ed25519KeyPair strictKp{};
    REQUIRE((CryptoUtil::GenerateEd25519KeyPair(strictKp)));
    std::string fullFromRandom;
    REQUIRE((CryptoUtil::BuildFullNodeId(id1, strictKp.publicKey, true, fullFromRandom)));
    const std::string tok = molessh::ConfigManager::GenerateRandomToken(24);
    REQUIRE((tok.size() == 24));

    // ExpandUserPath
    const std::string expanded = molessh::ConfigManager::ExpandUserPath("~/sub/file.key");
    REQUIRE((expanded.empty() == false));
    REQUIRE((expanded.find("~/") == std::string::npos));

    fs::remove_all(tmpDir, ec);
}

}  // namespace

TEST_CASE("TestSha256AndEncodings", "[regression]") {
    TestSha256AndEncodings();
}

TEST_CASE("TestRfc8032Ed25519Vectors", "[regression]") {
    TestRfc8032Ed25519Vectors();
}

TEST_CASE("TestIdentityKeyPersistenceAndNodeIdDerivation", "[regression]") {
    TestIdentityKeyPersistenceAndNodeIdDerivation();
}

TEST_CASE("TestJsonWrapperAndUint64String", "[regression]") {
    TestJsonWrapperAndUint64String();
}

TEST_CASE("TestConfigManagerRoundTripAndKeyResolution", "[regression]") {
    TestConfigManagerRoundTripAndKeyResolution();
}

TEST_CASE("Identity key paths resolve relative to the configuration file", "[config]") {
    namespace fs = std::filesystem;
    const auto config = fs::temp_directory_path() / "molessh-config-path" / "config.yaml";
    const auto expected = (config.parent_path() / "keys" / "identity.key").lexically_normal();
    REQUIRE(fs::path(molessh::ConfigManager::ResolveConfigPath(config.string(), "keys/identity.key")) == expected);
    REQUIRE(fs::path(molessh::ConfigManager::ResolveConfigPath(config.string(), "./keys/../identity.key")) ==
            config.parent_path() / "identity.key");
    REQUIRE(molessh::ConfigManager::ResolveConfigPath(config.string(), "~/identity.key") ==
            molessh::ConfigManager::ExpandUserPath("~/identity.key"));
    REQUIRE(molessh::ConfigManager::ResolveConfigPath(config.string(), expected.string()) == expected.string());
    REQUIRE(molessh::ConfigManager::ResolveConfigPath(config.string(), "").empty());
}

TEST_CASE("transport preference configuration round trip", "[regression]") {
    molessh::TransportPreference parsed;
    REQUIRE(molessh::ParseTransportPreference("  UtP \t", parsed));
    REQUIRE(parsed == molessh::TransportPreference::kUtp);
    REQUIRE_FALSE(molessh::ParseTransportPreference("udp", parsed));
    const auto path = (std::filesystem::temp_directory_path() / "molessh_transport_config_test.yaml").string();
    molessh::ClientConfig config;
    config.transport = molessh::TransportPreference::kTcp;
    config.tcpTimeoutMs = 12000;
    config.hosts["server"].address = "127.0.0.1";
    config.hosts["server"].transport = "utp";
    REQUIRE(molessh::ConfigManager::SaveClientConfig(path, config));
    molessh::ClientConfig loaded;
    REQUIRE(molessh::ConfigManager::LoadClientConfig(path, loaded));
    REQUIRE(loaded.transport == molessh::TransportPreference::kTcp);
    REQUIRE(loaded.tcpTimeoutMs == 12000);
    REQUIRE(loaded.hosts.at("server").transport == "utp");
    REQUIRE(loaded.hosts.at("server").address == "127.0.0.1");
    {
        std::ofstream invalid(path);
        invalid << "network:\n  tcp_timeout_ms: 0\n";
    }
    molessh::ClientConfig invalidConfig;
    REQUIRE_FALSE(molessh::ConfigManager::LoadClientConfig(path, invalidConfig));
    std::filesystem::remove(path);
}
