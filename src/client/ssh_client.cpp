#include "molessh/ssh_client.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <thread>

#include "molessh/logger.hpp"
#include "molessh/console_input.hpp"
#include "molessh/ssh_hostkey.hpp"
#include "molessh/utf8_path.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <io.h>
#include <winsock2.h>
#ifndef STDIN_FILENO
#define STDIN_FILENO 0
#endif
#ifndef STDOUT_FILENO
#define STDOUT_FILENO 1
#endif
#define read_cross(fd, buf, sz) molessh::ReadConsoleInputUtf8(fd, buf, sz)
#else
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <unistd.h>
#define read_cross(fd, buf, sz) read(fd, buf, sz)
#endif

namespace molessh {

namespace {

constexpr size_t kMaxKeyFileBytes = 1024 * 1024;

bool WriteStdoutAll(const uint8_t* data, size_t size) {
    while (size > 0) {
#if defined(MOLESSH_OS_WINDOWS)
        const auto chunk = static_cast<unsigned int>(std::min(size, static_cast<size_t>((std::numeric_limits<int>::max)())));
        const int written = _write(STDOUT_FILENO, data, chunk);
#else
        const size_t chunk = std::min(size, static_cast<size_t>((std::numeric_limits<ssize_t>::max)()));
        const ssize_t written = write(STDOUT_FILENO, data, chunk);
#endif
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;
        data += written;
        size -= static_cast<size_t>(written);
    }
    return true;
}

struct SecureZeroString {
    std::string& value;
    ~SecureZeroString() {
        for (volatile char* p = value.data(); p < value.data() + value.size(); ++p) {
            *p = 0;
        }
        value.clear();
    }
};

bool ReadKeyFileBounded(std::string_view pathUtf8, std::string& outData) {
    outData.clear();
    if (pathUtf8.empty()) {
        return false;
    }
    std::ifstream ifs(PathFromUtf8(pathUtf8), std::ios::binary);
    if (!ifs.is_open()) {
        return false;
    }

    char chunk[4096];
    while (ifs.read(chunk, sizeof(chunk)) || ifs.gcount() > 0) {
        const size_t n = static_cast<size_t>(ifs.gcount());
        if (outData.size() + n > kMaxKeyFileBytes) {
            outData.clear();
            return false;
        }
        outData.append(chunk, n);
        if (ifs.eof()) {
            break;
        }
    }
    if (ifs.bad() || (!ifs.eof() && ifs.fail()) || outData.empty()) {
        outData.clear();
        return false;
    }
    return true;
}

}  // namespace

bool LoadUtf8KeyPairMemory(std::string_view privKeyUtf8, std::string& outPrivKeyData, std::string& outPubKeyData) {
    outPrivKeyData.clear();
    outPubKeyData.clear();
    if (!ReadKeyFileBounded(privKeyUtf8, outPrivKeyData)) {
        return false;
    }
    std::string pubKeyPath(privKeyUtf8);
    pubKeyPath += ".pub";
    // Companion .pub is optional; libssh2 derives the public key from private data when empty.
    if (!ReadKeyFileBounded(pubKeyPath, outPubKeyData)) {
        outPubKeyData.clear();
    }
    return true;
}

LIBSSH2_SEND_FUNC(SshClient::CustomSend) {
    (void)socket;
    (void)flags;
    auto* self = static_cast<SshClient*>(*abstract);
    if (self == nullptr || self->stream() == nullptr) {
        return -ECONNRESET;
    }

    const utp_status_t status = self->transport().invoke([&] {
        return self->streamClosed() ? UTP_STATUS_CLOSED : self->stream()->write(buffer, length);
    });
    if (status == UTP_STATUS_OK) {
        return static_cast<ssize_t>(length);
    }
    if (status == UTP_STATUS_WOULD_BLOCK) {
        return -EAGAIN;
    }
    return -ECONNRESET;
}

LIBSSH2_RECV_FUNC(SshClient::CustomRecv) {
    (void)socket;
    (void)flags;
    auto* self = static_cast<SshClient*>(*abstract);
    if (self == nullptr || self->stream() == nullptr) {
        return -ECONNRESET;
    }

    size_t outLength = 0;
    const utp_status_t status = self->readStream(buffer, length, &outLength);
    if (status == UTP_STATUS_OK && outLength > 0) {
        return static_cast<ssize_t>(outLength);
    }
    if (status == UTP_STATUS_WOULD_BLOCK || (status == UTP_STATUS_OK && outLength == 0)) {
        return -EAGAIN;
    }
    if (status == UTP_STATUS_CLOSED || status == UTP_STATUS_CANCELLED) {
        return 0;  // EOF
    }
    return -ECONNRESET;
}

SshClient::SshClient(IMoleStream* stream, ClientConfig config, uint16_t rows, uint16_t cols, ActivitySignal& activity,
                     TransportManager& transport, std::atomic<bool>& streamClosed, StreamReader reader)
    : m_stream(stream), m_activity(activity), m_transport(transport), m_streamClosed(streamClosed),
      m_reader(std::move(reader)), m_config(std::move(config)), m_rows(rows == 0 ? 24 : rows),
      m_cols(cols == 0 ? 80 : cols) {}

SshClient::~SshClient() {
    stop();
}

bool SshClient::connectAndLogin() {
    if (m_stream == nullptr) {
        return false;
    }

    libssh2_init(0);
    m_session = libssh2_session_init();
    if (m_session == nullptr) {
        MOLE_LOG_ERROR("SSH", "Failed to initialize libssh2 session");
        return false;
    }

    *libssh2_session_abstract(m_session) = this;
    libssh2_session_callback_set2(m_session, LIBSSH2_CALLBACK_SEND, reinterpret_cast<libssh2_cb_generic*>(CustomSend));
    libssh2_session_callback_set2(m_session, LIBSSH2_CALLBACK_RECV, reinterpret_cast<libssh2_cb_generic*>(CustomRecv));

    libssh2_session_set_blocking(m_session, 0);

#if defined(MOLESSH_OS_WINDOWS)
    m_dummySock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#else
    m_dummySock = socket(AF_INET, SOCK_STREAM, 0);
#endif

    MOLE_LOG_INFO("SSH", "Starting SSH protocol handshake over UTP stream...");
    int rc = 0;
    while (true) {
        const auto gen = m_activity.generation();
        rc = libssh2_session_handshake(m_session, m_dummySock);
        if (rc != LIBSSH2_ERROR_EAGAIN || m_streamClosed.load()) {
            break;
        }
        m_activity.wait(gen);
    }

    if (rc != 0) {
        char* errMsg = nullptr;
        libssh2_session_last_error(m_session, &errMsg, nullptr, 0);
        MOLE_LOG_ERROR("SSH", "SSH handshake failed (rc=", rc, "): ", errMsg ? errMsg : "Unknown");
        return false;
    }

    MOLE_LOG_INFO("SSH", "SSH protocol handshake succeeded. Verifying server host key...");
    if (!verifyHostKey()) {
        MOLE_LOG_ERROR("SSH", "SSH host key verification failed; aborting before authentication");
        return false;
    }

    MOLE_LOG_INFO("SSH", "Server host key verified. Authenticating...");
    if (!tryAuthenticate()) {
        MOLE_LOG_ERROR("SSH", "All SSH authentication methods failed");
        return false;
    }

    MOLE_LOG_INFO("SSH", "SSH authentication successful!");
    return true;
}

bool SshClient::verifyHostKey() {
    if (m_session == nullptr) {
        return false;
    }

    size_t keyLen = 0;
    int keyType = LIBSSH2_HOSTKEY_TYPE_UNKNOWN;
    const char* rawKey = libssh2_session_hostkey(m_session, &keyLen, &keyType);
    if (rawKey == nullptr || keyLen == 0) {
        std::cerr << "[molessh] Failed to retrieve SSH server host key.\n";
        return false;
    }

    const std::string knownHostsPath = SshHostKeyVerifier::GetDefaultKnownHostsFile();
    const std::string hostLabel = SshHostKeyVerifier::BuildHostLabel(m_config.peerId, m_config.targetHost);
    const uint16_t effectivePort = (m_config.targetPort == 0) ? kDefaultSshPort : m_config.targetPort;
    std::string displayTarget = m_config.peerId + "@" + m_config.targetHost + ":" + std::to_string(effectivePort);
    std::replace_if(displayTarget.begin(), displayTarget.end(),
                    [](unsigned char c) { return c < 32 || c == 127; }, '_');

    std::string errMsg;
    const HostKeyVerifyStatus status = SshHostKeyVerifier::VerifyOrTrust(
        m_session, knownHostsPath, hostLabel, effectivePort, reinterpret_cast<const uint8_t*>(rawKey), keyLen,
        keyType,
        [&](const HostKeyPromptInfo& info) -> bool {
            bool isInteractive = false;
#if defined(MOLESSH_OS_WINDOWS)
            isInteractive = (_isatty(_fileno(stdin)) != 0);
#else
            isInteractive = (isatty(STDIN_FILENO) != 0);
#endif
            if (!isInteractive) {
                std::cerr << "[molessh] SSH host key for "
                          << displayTarget
                          << " (" << info.keyTypeName << " " << info.sha256Fingerprint
                          << ") is not in '" << knownHostsPath
                          << "' and stdin is non-interactive. Rejecting connection.\n";
                return false;
            }

            std::cerr << "\nThe authenticity of host '" << m_config.peerId << " / " << m_config.targetHost << ":" << info.port
                      << "' cannot be established.\n"
                      << info.keyTypeName << " key fingerprint is " << info.sha256Fingerprint << ".\n"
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
            return trimmed == "yes";
        },
        &errMsg, displayTarget);

    if (status == HostKeyVerifyStatus::kMatch) {
        return true;
    }
    if (status == HostKeyVerifyStatus::kAddedAndTrusted) {
        std::cerr << "[molessh] Permanently added '" << m_config.peerId << " / " << m_config.targetHost << ":" << effectivePort
                  << "' (" << SshHostKeyVerifier::KeyTypeName(keyType) << ") to '" << knownHostsPath << "'.\n";
        return true;
    }
    if (status == HostKeyVerifyStatus::kMismatch) {
        std::cerr << "\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                  << "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                  << "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                  << "[molessh] " << errMsg << "\n"
                  << "[molessh] Target: " << displayTarget << "\n"
                  << "[molessh] Offending entry in: " << knownHostsPath << "\n"
                  << "[molessh] Connection aborted to prevent man-in-the-middle attack.\n";
        return false;
    }

    if (!errMsg.empty()) {
        std::cerr << "[molessh] Host key verification failed: " << errMsg << "\n";
    }
    return false;
}

bool SshClient::tryAuthenticate() {
    if (m_config.sshUser.empty()) {
#if !defined(MOLESSH_OS_WINDOWS)
        const char* user = std::getenv("USER");
        if (user != nullptr && *user != '\0') {
            m_config.sshUser = user;
        } else {
            struct passwd* pw = getpwuid(getuid());
            if (pw != nullptr) {
                m_config.sshUser = pw->pw_name;
            }
        }
#else
        const char* user = std::getenv("USERNAME");
        if (user != nullptr) {
            m_config.sshUser = user;
        }
#endif
    }

    if (m_config.sshUser.empty()) {
        m_config.sshUser = "root";
    }

    // 1. Try SSH Agent
    if (tryAgentAuth()) {
        return true;
    }

    // 2. Try Public Key
    if (tryPublicKeyAuth()) {
        return true;
    }

    // 3. Try Password
    if (tryPasswordAuth()) {
        return true;
    }

    return false;
}

bool SshClient::tryAgentAuth() {
    LIBSSH2_AGENT* agent = libssh2_agent_init(m_session);
    if (agent == nullptr) {
        return false;
    }

    if (libssh2_agent_connect(agent) != 0) {
        libssh2_agent_free(agent);
        return false;
    }

    if (libssh2_agent_list_identities(agent) != 0) {
        libssh2_agent_disconnect(agent);
        libssh2_agent_free(agent);
        return false;
    }

    struct libssh2_agent_publickey* identity = nullptr;
    struct libssh2_agent_publickey* prev = nullptr;

    while (libssh2_agent_get_identity(agent, &identity, prev) == 0) {
        int rc = 0;
        while (true) {
            const auto gen = m_activity.generation();
            rc = libssh2_agent_userauth(agent, m_config.sshUser.c_str(), identity);
            if (rc != LIBSSH2_ERROR_EAGAIN || m_streamClosed.load()) {
                break;
            }
            m_activity.wait(gen);
        }
        if (rc == 0) {
            MOLE_LOG_INFO("SSH", "Authenticated via SSH Agent");
            libssh2_agent_disconnect(agent);
            libssh2_agent_free(agent);
            return true;
        }
        prev = identity;
    }

    libssh2_agent_disconnect(agent);
    libssh2_agent_free(agent);
    return false;
}

bool SshClient::tryPublicKeyAuth() {
    std::vector<std::string> keyCandidates;
    if (!m_config.sshKeyPath.empty()) {
        keyCandidates.push_back(m_config.sshKeyPath);
    } else {
        keyCandidates.push_back(ConfigManager::ExpandUserPath("~/.ssh/id_ed25519"));
        keyCandidates.push_back(ConfigManager::ExpandUserPath("~/.ssh/id_rsa"));
    }

    for (const auto& privKey : keyCandidates) {
        std::string privData;
        SecureZeroString scrubPriv{privData};
        std::string pubData;
        if (!LoadUtf8KeyPairMemory(privKey, privData, pubData)) {
            continue;
        }
        const char* pubPtr = pubData.empty() ? nullptr : pubData.data();
        const size_t pubLen = pubData.empty() ? 0 : pubData.size();
        int rc = 0;
        while (true) {
            const auto gen = m_activity.generation();
            rc = libssh2_userauth_publickey_frommemory(m_session, m_config.sshUser.c_str(), m_config.sshUser.size(),
                                                       pubPtr, pubLen, privData.data(), privData.size(), nullptr);
            if (rc != LIBSSH2_ERROR_EAGAIN || m_streamClosed.load()) {
                break;
            }
            m_activity.wait(gen);
        }
        if (rc == 0) {
            MOLE_LOG_INFO("SSH", "Authenticated via public key: ", privKey);
            return true;
        }
    }
    return false;
}

bool SshClient::tryPasswordAuth() {
    const auto attemptPassword = [&](const std::string& password) -> bool {
        int rc = 0;
        while (true) {
            const auto gen = m_activity.generation();
            rc = libssh2_userauth_password(m_session, m_config.sshUser.c_str(), password.c_str());
            if (rc != LIBSSH2_ERROR_EAGAIN || m_streamClosed.load()) {
                break;
            }
            m_activity.wait(gen);
        }
        return rc == 0;
    };

    if (!m_config.sshPassword.empty()) {
        if (attemptPassword(m_config.sshPassword)) {
            return true;
        }
    }

    bool isInteractive = false;
#if defined(MOLESSH_OS_WINDOWS)
    isInteractive = (_isatty(_fileno(stdin)) != 0);
#else
    isInteractive = (isatty(STDIN_FILENO) != 0);
#endif
    if (!isInteractive) {
        return false;
    }

    const std::string hostLabel = !m_config.peerId.empty() ? m_config.peerId : m_config.targetHost;
    constexpr int kMaxPasswordAttempts = 3;
    for (int attempt = 0; attempt < kMaxPasswordAttempts; ++attempt) {
        if (m_streamClosed.load()) {
            return false;
        }
        const std::string prompt = m_config.sshUser + "@" + hostLabel + "'s password: ";
        std::string entered = TerminalGuard::ReadMaskedPassword(prompt);
        if (entered.empty()) {
            return false;
        }
        const bool ok = attemptPassword(entered);
        std::fill(entered.begin(), entered.end(), '\0');
        if (ok) {
            return true;
        }
        if (attempt + 1 < kMaxPasswordAttempts) {
            std::cerr << "Permission denied, please try again.\n";
        }
    }
    return false;
}

bool SshClient::requestShell() {
    if (m_session == nullptr) {
        return false;
    }

    while (true) {
        const auto gen = m_activity.generation();
        m_channel = libssh2_channel_open_session(m_session);
        if (m_channel != nullptr || libssh2_session_last_errno(m_session) != LIBSSH2_ERROR_EAGAIN ||
            m_streamClosed.load()) {
            break;
        }
        m_activity.wait(gen);
    }

    if (m_channel == nullptr) {
        MOLE_LOG_ERROR("SSH", "Failed to open SSH session channel");
        return false;
    }

    int ptyRc = 0;
    while (true) {
        const auto gen = m_activity.generation();
        ptyRc = libssh2_channel_request_pty_ex(m_channel, "xterm-256color", sizeof("xterm-256color") - 1, nullptr, 0,
                                               m_cols, m_rows, 0, 0);
        if (ptyRc != LIBSSH2_ERROR_EAGAIN || m_streamClosed.load()) {
            break;
        }
        m_activity.wait(gen);
    }
    if (ptyRc != 0) {
        MOLE_LOG_ERROR("SSH", "Failed to request PTY (rc=", ptyRc, ")");
        return false;
    }

    int shellRc = 0;
    while (true) {
        const auto gen = m_activity.generation();
        shellRc = libssh2_channel_shell(m_channel);
        if (shellRc != LIBSSH2_ERROR_EAGAIN || m_streamClosed.load()) {
            break;
        }
        m_activity.wait(gen);
    }
    if (shellRc != 0) {
        MOLE_LOG_ERROR("SSH", "Failed to request shell on channel (rc=", shellRc, ")");
        return false;
    }

    return true;
}

void SshClient::resize(uint16_t rows, uint16_t cols) {
    m_rows = rows;
    m_cols = cols;
    std::lock_guard<std::mutex> lock(m_sessionMutex);
    if (m_channel != nullptr) {
        libssh2_channel_request_pty_size(m_channel, cols, rows);
    }
}

bool SshClient::writeChannelAll(const uint8_t* data, size_t length) {
    if (data == nullptr || length == 0) {
        return true;
    }
    size_t written = 0;
    while (written < length && m_running) {
        ssize_t wr = 0;
        {
            std::lock_guard<std::mutex> lock(m_sessionMutex);
            if (m_channel == nullptr || libssh2_channel_eof(m_channel)) {
                return false;
            }
            wr = libssh2_channel_write(
                m_channel, reinterpret_cast<const char*>(data + written), length - written);
        }
        if (wr > 0) {
            written += static_cast<size_t>(wr);
        } else if (wr == LIBSSH2_ERROR_EAGAIN) {
            m_activity.wait(m_activity.generation(), std::chrono::milliseconds(10));
        } else {
            return false;
        }
    }
    return written == length;
}

void SshClient::runInteractiveLoop(TerminalGuard& termGuard, ZmodemHandler& zmodemHandler) {
    if (m_session == nullptr || m_channel == nullptr) {
        return;
    }

    m_running = true;
    libssh2_session_set_blocking(m_session, 0);  // Non-blocking

    termGuard.setResizeCallback([this](uint16_t rows, uint16_t cols) { resize(rows, cols); });
    zmodemHandler.setRawModeHandler([&termGuard](bool enable) {
        if (enable) {
            termGuard.enableRawMode();
        } else {
            termGuard.enableLineInputMode();
        }
    });

    // Stdin reading thread
    std::thread stdinThread([this, &zmodemHandler]() {
        uint8_t inBuf[1024];
        while (m_running) {
#if !defined(MOLESSH_OS_WINDOWS)
            pollfd input{STDIN_FILENO, POLLIN, 0};
            if (poll(&input, 1, 100) <= 0) continue;
#endif
            const ssize_t n = read_cross(STDIN_FILENO, inBuf, sizeof(inBuf));
            if (n > 0) {
                if (!zmodemHandler.processOutgoing(inBuf, static_cast<size_t>(n), [this](const uint8_t* d, size_t len) {
                        writeChannelAll(d, len);
                    })) {
                    writeChannelAll(inBuf, static_cast<size_t>(n));
                }
            } else if (n == 0) {
                // EOF on stdin
                break;
            } else {
                break;
            }
        }
    });

    uint8_t outBuf[4096];
    while (m_running) {
        ssize_t n = 0;
        {
            std::lock_guard<std::mutex> lock(m_sessionMutex);
            if (m_channel == nullptr || libssh2_channel_eof(m_channel)) {
                break;
            }
            n = libssh2_channel_read(m_channel, reinterpret_cast<char*>(outBuf), sizeof(outBuf));
        }
        if (n > 0) {
            std::vector<uint8_t> passthrough;
            if (!zmodemHandler.processIncoming(outBuf, static_cast<size_t>(n), passthrough,
                                               [this](const uint8_t* d, size_t l) { writeChannelAll(d, l); })) {
                if (!passthrough.empty()) {
                    if (!WriteStdoutAll(passthrough.data(), passthrough.size())) break;
                }
            }
        } else if (n == LIBSSH2_ERROR_EAGAIN) {
            std::vector<uint8_t> flushed;
            if (zmodemHandler.flushPendingOutput(flushed, false)) {
                if (!WriteStdoutAll(flushed.data(), flushed.size())) break;
            }
            m_activity.wait(m_activity.generation(), std::chrono::milliseconds(10));
        } else {
            break;
        }
    }

    {
        std::vector<uint8_t> flushed;
        if (zmodemHandler.flushPendingOutput(flushed, true)) {
            (void)WriteStdoutAll(flushed.data(), flushed.size());
        }
    }

    m_running = false;
    if (stdinThread.joinable()) {
#if defined(MOLESSH_OS_WINDOWS)
        CancelWindowsInputAndJoin(stdinThread);
#else
        stdinThread.join();
#endif
    }
}

void SshClient::stop() {
    m_running = false;
    std::lock_guard<std::mutex> lock(m_sessionMutex);
    if (m_channel != nullptr) {
        libssh2_channel_free(m_channel);
        m_channel = nullptr;
    }
    if (m_session != nullptr) {
        libssh2_session_disconnect(m_session, "Normal Shutdown");
        libssh2_session_free(m_session);
        m_session = nullptr;
    }
    if (m_dummySock != LIBSSH2_INVALID_SOCKET) {
#if defined(MOLESSH_OS_WINDOWS)
        closesocket(m_dummySock);
#else
        close(m_dummySock);
#endif
        m_dummySock = LIBSSH2_INVALID_SOCKET;
    }
}

}  // namespace molessh
