#include "molessh/system_error.hpp"
#include "molessh/peer_hostkey.hpp"

#include <monocypher.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>

#if defined(MOLESSH_OS_WINDOWS)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "molessh/config.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/utf8_path.hpp"

namespace molessh {

namespace {

constexpr char kBase64StdAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr std::string_view kPeerKeyType = "molessh-ed25519";

std::string Base64EncodeNoPad(const uint8_t* data, size_t len) {
    if (data == nullptr || len == 0) {
        return {};
    }
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const bool hasB1 = (i + 1) < len;
        const bool hasB2 = (i + 2) < len;
        const uint32_t b1 = hasB1 ? data[i + 1] : 0;
        const uint32_t b2 = hasB2 ? data[i + 2] : 0;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        out.push_back(kBase64StdAlphabet[(triple >> 18) & 0x3F]);
        out.push_back(kBase64StdAlphabet[(triple >> 12) & 0x3F]);
        if (hasB1) {
            out.push_back(kBase64StdAlphabet[(triple >> 6) & 0x3F]);
        }
        if (hasB2) {
            out.push_back(kBase64StdAlphabet[triple & 0x3F]);
        }
    }
    return out;
}

std::string TrimAscii(std::string_view s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        --end;
    }
    return std::string(s.substr(start, end - start));
}

void SetErr(std::string* errOut, const std::string& msg) {
    if (errOut != nullptr) {
        *errOut = msg;
    }
}

bool LoadKnownPeersLines(const std::string& path, std::vector<std::string>& outLines, std::string* errOut) {
    outLines.clear();
    const std::filesystem::path fsPath = PathFromUtf8(path);
    std::error_code fsEc;
    if (!std::filesystem::exists(fsPath, fsEc)) {
        if (fsEc) {
            SetErr(errOut, "Failed to inspect known_peers path: " + molessh::SystemErrorMessage(fsEc));
            return false;
        }
        return true;
    }

    std::ifstream in(fsPath, std::ios::binary);
    if (!in.is_open()) {
        SetErr(errOut, "Failed to open known_peers file: " + path);
        return false;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        outLines.push_back(std::move(line));
    }
    if (in.bad()) {
        SetErr(errOut, "Failed while reading known_peers file: " + path);
        return false;
    }
    return true;
}

PeerHostKeyStatus CheckLinesForKey(const std::vector<std::string>& lines, const std::string& endpointKey,
                                   const std::array<uint8_t, 32>& peerPubKey, std::string* errOut) {
    for (const auto& rawLine : lines) {
        const std::string trimmed = TrimAscii(rawLine);
        if (trimmed.empty() || trimmed[0] == '#') {
            continue;
        }
        std::istringstream iss(trimmed);
        std::string lineEndpoint;
        std::string keyType;
        std::string encodedKey;
        if (!(iss >> lineEndpoint >> keyType >> encodedKey)) {
            continue;
        }
        if (lineEndpoint != endpointKey || keyType != kPeerKeyType) {
            continue;
        }
        std::vector<uint8_t> storedPub;
        if (!CryptoUtil::Base64UrlDecode(encodedKey, storedPub) || storedPub.size() != 32) {
            SetErr(errOut, "Malformed known_peers entry for " + endpointKey);
            return PeerHostKeyStatus::kError;
        }
        if (crypto_verify32(storedPub.data(), peerPubKey.data()) == 0) {
            return PeerHostKeyStatus::kMatch;
        }
        SetErr(errOut, "REMOTE PEER IDENTITY HAS CHANGED for " + endpointKey +
                           " (fingerprint: " + PeerHostKeyVerifier::FormatSha256Fingerprint(peerPubKey) + ")");
        return PeerHostKeyStatus::kMismatch;
    }
    return PeerHostKeyStatus::kRejected;  // sentinel: not found
}

}  // namespace

std::string PeerHostKeyVerifier::GetDefaultKnownPeersFile() {
    return ConfigManager::GetDefaultConfigDir() +
#if defined(MOLESSH_OS_WINDOWS)
           "\\known_peers";
#else
           "/known_peers";
#endif
}

std::string PeerHostKeyVerifier::FormatEndpointKey(std::string_view host, uint16_t port) {
    std::string h = TrimAscii(host);
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        h = h.substr(1, h.size() - 2);
    }
    std::transform(h.begin(), h.end(), h.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    struct in_addr addr4 {};
    if (!h.empty() && inet_pton(AF_INET, h.c_str(), &addr4) == 1) {
        char buf[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, &addr4, buf, sizeof(buf)) != nullptr) {
            h = buf;
        }
    } else {
        struct in6_addr addr6 {};
        if (!h.empty() && inet_pton(AF_INET6, h.c_str(), &addr6) == 1) {
            char buf[INET6_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET6, &addr6, buf, sizeof(buf)) != nullptr) {
                h = buf;
            }
        }
    }

    const uint16_t effectivePort = (port == 0) ? kDefaultDirectPort : port;
    return "[" + h + "]:" + std::to_string(effectivePort);
}

std::string PeerHostKeyVerifier::FormatSha256Fingerprint(const std::array<uint8_t, 32>& pubKey) {
    const std::array<uint8_t, 32> digest = CryptoUtil::Sha256(pubKey.data(), pubKey.size());
    return "SHA256:" + Base64EncodeNoPad(digest.data(), digest.size());
}

PeerHostKeyStatus PeerHostKeyVerifier::VerifyOrTrust(const std::string& knownPeersPath, std::string_view host,
                                                     uint16_t port, const std::array<uint8_t, 32>& peerPubKey,
                                                     const PeerHostKeyPromptCallback& promptCallback,
                                                     std::string* errOut) {
    const std::string cleanHost = TrimAscii(host);
    if (knownPeersPath.empty() || cleanHost.empty()) {
        SetErr(errOut, "Invalid parameters for peer host key verification");
        return PeerHostKeyStatus::kError;
    }

    const uint16_t effectivePort = (port == 0) ? kDefaultDirectPort : port;
    const std::string endpointKey = FormatEndpointKey(cleanHost, effectivePort);

    std::vector<std::string> lines;
    if (!LoadKnownPeersLines(knownPeersPath, lines, errOut)) {
        return PeerHostKeyStatus::kError;
    }

    const PeerHostKeyStatus preCheck = CheckLinesForKey(lines, endpointKey, peerPubKey, errOut);
    if (preCheck != PeerHostKeyStatus::kRejected) {
        return preCheck;
    }

    const PeerHostKeyPromptInfo info{
        endpointKey,
        cleanHost,
        effectivePort,
        FormatSha256Fingerprint(peerPubKey)
    };
    if (!promptCallback || !promptCallback(info)) {
        SetErr(errOut, "Peer host key not trusted by user or non-interactive session");
        return PeerHostKeyStatus::kRejected;
    }

    const std::filesystem::path knownPeersFsPath = PathFromUtf8(knownPeersPath);
    std::error_code fsEc;
    const std::filesystem::path parentDir = knownPeersFsPath.parent_path();
    if (!parentDir.empty()) {
        std::filesystem::create_directories(parentDir, fsEc);
        if (fsEc) {
            SetErr(errOut, "Failed to create directory for known_peers: " + molessh::SystemErrorMessage(fsEc));
            return PeerHostKeyStatus::kError;
        }
    }

#if !defined(MOLESSH_OS_WINDOWS)
    struct FileLock {
        int fd{-1};
        ~FileLock() {
            if (fd >= 0) {
                flock(fd, LOCK_UN);
                ::close(fd);
            }
        }
    } lock;
    lock.fd = ::open((knownPeersPath + ".lock").c_str(), O_CREAT | O_RDWR, 0600);
    if (lock.fd < 0 || flock(lock.fd, LOCK_EX) != 0) {
        SetErr(errOut, "Failed to lock known_peers");
        return PeerHostKeyStatus::kError;
    }
#else
    struct FileLock {
        HANDLE handle{INVALID_HANDLE_VALUE};
        OVERLAPPED overlapped{};
        ~FileLock() {
            if (handle != INVALID_HANDLE_VALUE) {
                UnlockFileEx(handle, 0, MAXDWORD, MAXDWORD, &overlapped);
                CloseHandle(handle);
            }
        }
    } lock;
    const auto lockPath = PathFromUtf8(knownPeersPath + ".lock");
    lock.handle = CreateFileW(lockPath.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (lock.handle == INVALID_HANDLE_VALUE ||
        !LockFileEx(lock.handle, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &lock.overlapped)) {
        SetErr(errOut, "Failed to lock known_peers");
        return PeerHostKeyStatus::kError;
    }
#endif

    // Re-read under lock in case another client wrote an entry while waiting for prompt confirmation.
    if (!LoadKnownPeersLines(knownPeersPath, lines, errOut)) {
        return PeerHostKeyStatus::kError;
    }
    const PeerHostKeyStatus lockedCheck = CheckLinesForKey(lines, endpointKey, peerPubKey, errOut);
    if (lockedCheck != PeerHostKeyStatus::kRejected) {
        return lockedCheck;
    }

    const std::string newLine =
        endpointKey + " " + std::string(kPeerKeyType) + " " + CryptoUtil::Base64UrlEncode(peerPubKey.data(), 32);
    lines.push_back(newLine);

    std::filesystem::path tempPath;
#if !defined(MOLESSH_OS_WINDOWS)
    std::string tempTemplate = knownPeersPath + ".tmp.XXXXXX";
    const int tempFd = mkstemp(tempTemplate.data());
    if (tempFd < 0) {
        SetErr(errOut, "Failed to create known_peers temporary file");
        return PeerHostKeyStatus::kError;
    }
    fchmod(tempFd, 0600);
    ::close(tempFd);
    tempPath = tempTemplate;
#else
    wchar_t tempName[MAX_PATH];
    const auto tempDir = parentDir.empty() ? std::filesystem::path(L".") : parentDir;
    if (!GetTempFileNameW(tempDir.c_str(), L"mpk", 0, tempName)) {
        SetErr(errOut, "Failed to create known_peers temporary file");
        return PeerHostKeyStatus::kError;
    }
    tempPath = tempName;
#endif

    {
        std::ofstream out(tempPath, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            std::filesystem::remove(tempPath, fsEc);
            SetErr(errOut, "Failed to write temporary known_peers file");
            return PeerHostKeyStatus::kError;
        }
        for (const auto& l : lines) {
            out << l << '\n';
        }
        out.flush();
        if (!out.good()) {
            std::filesystem::remove(tempPath, fsEc);
            SetErr(errOut, "Failed while writing temporary known_peers file");
            return PeerHostKeyStatus::kError;
        }
    }

#if !defined(MOLESSH_OS_WINDOWS)
    chmod(tempPath.c_str(), 0600);
    const bool replaced = ::rename(tempPath.c_str(), knownPeersPath.c_str()) == 0;
#else
    const bool replaced = MoveFileExW(tempPath.c_str(), knownPeersFsPath.c_str(),
                                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#endif
    if (!replaced) {
        std::filesystem::remove(tempPath, fsEc);
        SetErr(errOut, "Failed to replace known_peers file: " + knownPeersPath);
        return PeerHostKeyStatus::kError;
    }

    return PeerHostKeyStatus::kAddedAndTrusted;
}

}  // namespace molessh
