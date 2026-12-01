#pragma once

#include <event2/event.h>
#include <utp/stream.h>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "molessh/protocol.hpp"
#include "molessh/session.hpp"
#include "molessh/stream.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <windows.h>
#else
#include <sys/types.h>
#endif

namespace molessh {

class PtySession : public Session, public std::enable_shared_from_this<PtySession> {
public:
    PtySession(struct event_base* base, std::shared_ptr<IMoleStream> stream, std::string shell, uint16_t rows, uint16_t cols,
               CloseCallback closeCallback);
    ~PtySession() override;

    bool start() override;
    void stop() override;
    void handleUtpData(const uint8_t* data, size_t length) override;
    void resize(uint16_t rows, uint16_t cols);

    [[nodiscard]] bool isAlive() const noexcept override { return m_isAlive.load(); }
    void setCloseCallback(CloseCallback cb) override { m_closeCallback = std::move(cb); }

private:
#if defined(MOLESSH_OS_WINDOWS)
    void startWindowsConPty();
    void stopWindowsConPty();
    void readWindowsConPtyOutput();
    void writeWindowsConPtyInput();
    void drainWindowsConPtyOutput();
    static void OnWindowsConPtyPoll(evutil_socket_t, short, void* ctx);
#else
    bool startPosixPty();
    void stopPosixPty();
    static void OnPosixPtyRead(evutil_socket_t fd, short what, void* ctx);
    static void OnPosixPtyWrite(evutil_socket_t fd, short what, void* ctx);
    void handlePosixRead();
    void flushStreamOutput();
    void flushPosixInput();
#endif

    struct event_base* m_base;
    std::shared_ptr<IMoleStream> m_stream;
    std::string m_shell;
    uint16_t m_rows;
    uint16_t m_cols;
    CloseCallback m_closeCallback;
    std::atomic_bool m_isAlive{false};

    // Protocol parser buffer for incoming PTY frames from client
    std::vector<uint8_t> m_incomingBuffer;

#if defined(MOLESSH_OS_WINDOWS)
    HPCON m_hpc{nullptr};
    HANDLE m_hProcess{nullptr};
    HANDLE m_hThread{nullptr};
    HANDLE m_pipeIn{INVALID_HANDLE_VALUE};
    HANDLE m_pipeOut{INVALID_HANDLE_VALUE};
    std::thread m_readThread;
    std::thread m_writeThread;
    std::mutex m_inputMutex;
    std::condition_variable m_inputAvailable;
    std::vector<uint8_t> m_inputBuffer;
    std::atomic_bool m_inputFailed{false};
    std::mutex m_outputMutex;
    std::condition_variable m_outputAvailable;
    std::vector<uint8_t> m_outputBuffer;
    bool m_outputEof{false};
    unsigned int m_exitedPolls{0};
    struct event* m_outputEvent{nullptr};
#else
    int m_masterFd{-1};
    pid_t m_childPid{-1};
    struct event* m_readEvent{nullptr};
    struct event* m_writeEvent{nullptr};
    bool m_readPaused{false};
    bool m_writeEventActive{false};
    std::deque<std::vector<uint8_t>> m_pendingStreamFrames;
    size_t m_pendingStreamBytes{0};
    std::vector<uint8_t> m_pendingPtyInput;
    size_t m_pendingPtyInputOffset{0};
#endif
};

}  // namespace molessh
