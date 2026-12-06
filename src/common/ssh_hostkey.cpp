#include "molessh/system_error.hpp"
#include "molessh/ssh_hostkey.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>

#include "molessh/common.hpp"

#if !defined(MOLESSH_OS_WINDOWS)
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#include <windows.h>
#endif

#include "molessh/config.hpp"
#include "molessh/utf8_path.hpp"
#include "molessh/crypto_util.hpp"

namespace molessh {

namespace {

constexpr char kBase64StdAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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

int ToLibssh2KnownHostKeyBit(int libssh2HostKeyType) noexcept {
    switch (libssh2HostKeyType) {
        case LIBSSH2_HOSTKEY_TYPE_RSA:
            return LIBSSH2_KNOWNHOST_KEY_SSHRSA;
        case LIBSSH2_HOSTKEY_TYPE_DSS:
            return LIBSSH2_KNOWNHOST_KEY_SSHDSS;
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_256:
            return LIBSSH2_KNOWNHOST_KEY_ECDSA_256;
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_384:
            return LIBSSH2_KNOWNHOST_KEY_ECDSA_384;
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_521:
            return LIBSSH2_KNOWNHOST_KEY_ECDSA_521;
        case LIBSSH2_HOSTKEY_TYPE_ED25519:
            return LIBSSH2_KNOWNHOST_KEY_ED25519;
        default:
            return 0;
    }
}

void SetErr(std::string* errOut, const std::string& msg) {
    if (errOut != nullptr) {
        *errOut = msg;
    }
}

}  // namespace

std::string SshHostKeyVerifier::GetDefaultKnownHostsFile() {
    return ConfigManager::GetDefaultConfigDir() + "/known_hosts";
}

std::string SshHostKeyVerifier::BuildHostLabel(std::string_view peerId, std::string_view targetHost) {
    const auto host = targetHost.empty() ? std::string_view("127.0.0.1") : targetHost;
    return CryptoUtil::Base64UrlEncode(reinterpret_cast<const uint8_t*>(peerId.data()), peerId.size()) + "." +
           CryptoUtil::Base64UrlEncode(reinterpret_cast<const uint8_t*>(host.data()), host.size());
}

std::string SshHostKeyVerifier::FormatScopedHostEntry(std::string_view hostLabel, uint16_t port) {
    const uint16_t effectivePort = (port == 0) ? kDefaultSshPort : port;
    return "[" + std::string(hostLabel) + "]:" + std::to_string(effectivePort);
}

std::string SshHostKeyVerifier::FormatSha256Fingerprint(const uint8_t* rawKey, size_t keyLen) {
    if (rawKey == nullptr || keyLen == 0) {
        return {};
    }
    const std::array<uint8_t, 32> digest = CryptoUtil::Sha256(rawKey, keyLen);
    return "SHA256:" + Base64EncodeNoPad(digest.data(), digest.size());
}

std::string SshHostKeyVerifier::KeyTypeName(int libssh2HostKeyType) {
    switch (libssh2HostKeyType) {
        case LIBSSH2_HOSTKEY_TYPE_RSA:
            return "RSA";
        case LIBSSH2_HOSTKEY_TYPE_DSS:
            return "DSS";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_256:
            return "ECDSA-256";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_384:
            return "ECDSA-384";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_521:
            return "ECDSA-521";
        case LIBSSH2_HOSTKEY_TYPE_ED25519:
            return "ED25519";
        default:
            return "UNKNOWN";
    }
}

HostKeyVerifyStatus SshHostKeyVerifier::VerifyOrTrust(LIBSSH2_SESSION* session, const std::string& knownHostsPath,
                                                      const std::string& hostLabel, uint16_t port,
                                                      const uint8_t* rawKey, size_t keyLen, int libssh2HostKeyType,
                                                      const HostKeyPromptCallback& promptCallback,
                                                      std::string* errOut, std::string_view comment) {
    if (session == nullptr || knownHostsPath.empty() || hostLabel.empty() || rawKey == nullptr || keyLen == 0) {
        SetErr(errOut, "Invalid parameters for SSH host key verification");
        return HostKeyVerifyStatus::kError;
    }

    const int keyBit = ToLibssh2KnownHostKeyBit(libssh2HostKeyType);
    if (keyBit == 0) {
        SetErr(errOut, "Unsupported or unknown SSH host key type");
        return HostKeyVerifyStatus::kError;
    }

    LIBSSH2_KNOWNHOSTS* hosts = libssh2_knownhost_init(session);
    if (hosts == nullptr) {
        SetErr(errOut, "libssh2_knownhost_init failed");
        return HostKeyVerifyStatus::kError;
    }

    const std::filesystem::path knownHostsFsPath = PathFromUtf8(knownHostsPath);
    std::error_code fsEc;
    if (std::filesystem::exists(knownHostsFsPath, fsEc)) {
        const int readRc = libssh2_knownhost_readfile(hosts, knownHostsPath.c_str(), LIBSSH2_KNOWNHOST_FILE_OPENSSH);
        if (readRc < 0) {
            libssh2_knownhost_free(hosts);
            SetErr(errOut, "Failed to parse known_hosts file: " + knownHostsPath);
            return HostKeyVerifyStatus::kError;
        }
    } else if (fsEc) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "Failed to inspect known_hosts path: " + molessh::SystemErrorMessage(fsEc));
        return HostKeyVerifyStatus::kError;
    }

    const uint16_t effectivePort = (port == 0) ? kDefaultSshPort : port;
    const std::string scopedEntry = FormatScopedHostEntry(hostLabel, effectivePort);
    // Pass the encoded length explicitly. Recent libssh2 revisions compare
    // base64 lengths, including when callers pass an already encoded key.
    std::string encodedKey = Base64EncodeNoPad(rawKey, keyLen);
    while (encodedKey.size() % 4 != 0) encodedKey.push_back('=');
    const int checkMask = LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_BASE64;

    struct libssh2_knownhost* foundEntry = nullptr;
    // Check with exact scoped "[peer__targetHost]:port" key so different peers/ports never collide.
    const int checkRc = libssh2_knownhost_check(hosts, scopedEntry.c_str(), encodedKey.data(),
                                                encodedKey.size(), checkMask, &foundEntry);

    if (checkRc == LIBSSH2_KNOWNHOST_CHECK_MATCH) {
        libssh2_knownhost_free(hosts);
        return HostKeyVerifyStatus::kMatch;
    }

    if (checkRc == LIBSSH2_KNOWNHOST_CHECK_MISMATCH) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "REMOTE HOST IDENTIFICATION HAS CHANGED for " + scopedEntry +
                           " (fingerprint: " + FormatSha256Fingerprint(rawKey, keyLen) + ")");
        return HostKeyVerifyStatus::kMismatch;
    }

    if (checkRc != LIBSSH2_KNOWNHOST_CHECK_NOTFOUND) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "libssh2_knownhost_check failed");
        return HostKeyVerifyStatus::kError;
    }

    const HostKeyPromptInfo info{
        hostLabel,
        effectivePort,
        KeyTypeName(libssh2HostKeyType),
        FormatSha256Fingerprint(rawKey, keyLen)
    };

    if (!promptCallback || !promptCallback(info)) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "Host key not trusted by user or non-interactive session");
        return HostKeyVerifyStatus::kRejected;
    }

    const std::filesystem::path parentDir = knownHostsFsPath.parent_path();
    if (!parentDir.empty()) {
        std::filesystem::create_directories(parentDir, fsEc);
        if (fsEc) {
            libssh2_knownhost_free(hosts);
            SetErr(errOut, "Failed to create directory for known_hosts: " + molessh::SystemErrorMessage(fsEc));
            return HostKeyVerifyStatus::kError;
        }
    }

#if !defined(MOLESSH_OS_WINDOWS)
    struct FileLock {
        int fd{-1};
        ~FileLock() { if (fd >= 0) { flock(fd, LOCK_UN); ::close(fd); } }
    } lock;
    lock.fd = ::open((knownHostsPath + ".lock").c_str(), O_CREAT | O_RDWR, 0600);
    if (lock.fd < 0 || flock(lock.fd, LOCK_EX) != 0) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "Failed to lock known_hosts");
        return HostKeyVerifyStatus::kError;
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
    const auto lockPath = PathFromUtf8(knownHostsPath + ".lock");
    lock.handle = CreateFileW(lockPath.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (lock.handle == INVALID_HANDLE_VALUE ||
        !LockFileEx(lock.handle, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &lock.overlapped)) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "Failed to lock known_hosts");
        return HostKeyVerifyStatus::kError;
    }
#endif
    // Another client may have updated the file while this user was confirming the key.
    libssh2_knownhost_free(hosts);
    hosts = libssh2_knownhost_init(session);
#if !defined(MOLESSH_OS_WINDOWS)
    const int fd = ::open(knownHostsPath.c_str(), O_CREAT | O_RDWR, 0600);
    if (hosts == nullptr || fd < 0) {
        if (fd >= 0) ::close(fd);
        if (hosts != nullptr) libssh2_knownhost_free(hosts);
        SetErr(errOut, "Failed to open known_hosts");
        return HostKeyVerifyStatus::kError;
    }
    ::close(fd);
#else
    const bool available = hosts != nullptr;
    if (!available) {
        SetErr(errOut, "Failed to open known_hosts");
        return HostKeyVerifyStatus::kError;
    }
#endif
    const bool knownHostsExists = std::filesystem::exists(knownHostsFsPath, fsEc);
    if (fsEc) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "Failed to inspect known_hosts path: " + molessh::SystemErrorMessage(fsEc));
        return HostKeyVerifyStatus::kError;
    }
    if (knownHostsExists &&
        libssh2_knownhost_readfile(hosts, knownHostsPath.c_str(), LIBSSH2_KNOWNHOST_FILE_OPENSSH) < 0) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "Failed to read known_hosts");
        return HostKeyVerifyStatus::kError;
    }
    const int updatedCheck = libssh2_knownhost_check(hosts, scopedEntry.c_str(),
        encodedKey.data(), encodedKey.size(), checkMask, nullptr);
    if (updatedCheck != LIBSSH2_KNOWNHOST_CHECK_NOTFOUND) {
        libssh2_knownhost_free(hosts);
        if (updatedCheck == LIBSSH2_KNOWNHOST_CHECK_MATCH) return HostKeyVerifyStatus::kMatch;
        SetErr(errOut, "Host key changed while confirming: " + scopedEntry);
        return HostKeyVerifyStatus::kMismatch;
    }
    const int addMask = LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW | keyBit;
    const int addRc = libssh2_knownhost_addc(hosts, scopedEntry.c_str(), nullptr,
                                             reinterpret_cast<const char*>(rawKey), keyLen,
                                             comment.empty() ? nullptr : comment.data(), comment.size(), addMask,
                                             nullptr);
    if (addRc != 0) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "libssh2_knownhost_addc failed");
        return HostKeyVerifyStatus::kError;
    }

    std::filesystem::path tempPath;
#if !defined(MOLESSH_OS_WINDOWS)
    std::string tempTemplate = knownHostsPath + ".tmp.XXXXXX";
    const int tempFd = mkstemp(tempTemplate.data());
    if (tempFd >= 0) ::close(tempFd);
    if (tempFd < 0) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "Failed to create known_hosts temporary file");
        return HostKeyVerifyStatus::kError;
    }
    tempPath = tempTemplate;
#else
    wchar_t tempName[MAX_PATH];
    const auto tempDir = parentDir.empty() ? std::filesystem::path(L".") : parentDir;
    if (!GetTempFileNameW(tempDir.c_str(), L"msh", 0, tempName)) {
        libssh2_knownhost_free(hosts);
        SetErr(errOut, "Failed to create known_hosts temporary file");
        return HostKeyVerifyStatus::kError;
    }
    tempPath = tempName;
#endif
    const int writeRc = libssh2_knownhost_writefile(hosts, tempPath.string().c_str(), LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    libssh2_knownhost_free(hosts);
    if (writeRc != 0) {
        std::filesystem::remove(tempPath, fsEc);
        SetErr(errOut, "Failed to persist known_hosts file: " + knownHostsPath);
        return HostKeyVerifyStatus::kError;
    }

#if !defined(MOLESSH_OS_WINDOWS)
    const bool replaced = ::rename(tempPath.c_str(), knownHostsPath.c_str()) == 0;
#else
    const bool replaced = MoveFileExW(tempPath.c_str(), knownHostsFsPath.c_str(),
                                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#endif
    if (!replaced) {
        std::filesystem::remove(tempPath, fsEc);
        SetErr(errOut, "Failed to replace known_hosts file: " + knownHostsPath);
        return HostKeyVerifyStatus::kError;
    }

    return HostKeyVerifyStatus::kAddedAndTrusted;
}

}  // namespace molessh
