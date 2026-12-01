#pragma once

#include <libssh2.h>

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "molessh/common.hpp"
#include "molessh/activity_signal.hpp"
#include "molessh/config.hpp"
#include "molessh/stream.hpp"
#include "molessh/terminal_guard.hpp"
#include "molessh/transport.hpp"
#include "molessh/zmodem_handler.hpp"

namespace molessh {

/**
 * Read private key bytes (and optional ".pub" companion file) via UTF-8/UTF-16-safe filesystem paths
 * for in-memory libssh2 authentication.
 */
bool LoadUtf8KeyPairMemory(std::string_view privKeyUtf8, std::string& outPrivKeyData, std::string& outPubKeyData);

class SshClient {
public:
    using StreamReader = std::function<utp_status_t(void*, size_t, size_t*)>;
    SshClient(IMoleStream* stream, ClientConfig config, uint16_t rows, uint16_t cols, ActivitySignal& activity,
              TransportManager& transport, std::atomic<bool>& streamClosed, StreamReader reader);
    ~SshClient();

    SshClient(const SshClient&) = delete;
    SshClient& operator=(const SshClient&) = delete;

    bool connectAndLogin();
    bool requestShell();
    void runInteractiveLoop(TerminalGuard& termGuard, ZmodemHandler& zmodemHandler);
    void resize(uint16_t rows, uint16_t cols);
    void stop();

    [[nodiscard]] IMoleStream* stream() noexcept { return m_stream; }
    [[nodiscard]] TransportManager& transport() noexcept { return m_transport; }
    [[nodiscard]] LIBSSH2_SESSION* session() noexcept { return m_session; }
    [[nodiscard]] ActivitySignal& activity() noexcept { return m_activity; }
    [[nodiscard]] const ClientConfig& config() const noexcept { return m_config; }
    [[nodiscard]] bool streamClosed() const noexcept { return m_streamClosed.load(); }
    utp_status_t readStream(void* data, size_t size, size_t* length) { return m_reader(data, size, length); }

private:
    static LIBSSH2_SEND_FUNC(CustomSend);
    static LIBSSH2_RECV_FUNC(CustomRecv);

    bool tryAuthenticate();
    bool verifyHostKey();
    bool tryAgentAuth();
    bool tryPublicKeyAuth();
    bool tryPasswordAuth();
    bool writeChannelAll(const uint8_t* data, size_t length);

    IMoleStream* m_stream;
    ActivitySignal& m_activity;
    TransportManager& m_transport;
    std::atomic<bool>& m_streamClosed;
    StreamReader m_reader;
    ClientConfig m_config;
    uint16_t m_rows;
    uint16_t m_cols;
    LIBSSH2_SESSION* m_session{nullptr};
    LIBSSH2_CHANNEL* m_channel{nullptr};
    libssh2_socket_t m_dummySock{LIBSSH2_INVALID_SOCKET};
    std::atomic<bool> m_running{false};
    std::mutex m_sessionMutex;
};

}  // namespace molessh
