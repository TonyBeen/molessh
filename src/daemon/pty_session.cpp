#include "molessh/pty_session.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>

#include "molessh/logger.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <windows.h>
#include "molessh/windows_encoding.hpp"
#elif defined(__APPLE__)
#include <fcntl.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <util.h>
#else
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace molessh {

PtySession::PtySession(struct event_base* base, std::shared_ptr<IMoleStream> stream, std::string shell, uint16_t rows, uint16_t cols,
                       CloseCallback closeCallback)
    : m_base(base),
      m_stream(std::move(stream)),
      m_shell(std::move(shell)),
      m_rows(rows == 0 ? 24 : rows),
      m_cols(cols == 0 ? 80 : cols),
      m_closeCallback(std::move(closeCallback)) {}

PtySession::~PtySession() {
    stop();
}

bool PtySession::start() {
#if defined(MOLESSH_OS_WINDOWS)
    startWindowsConPty();
    return m_isAlive;
#else
    return startPosixPty();
#endif
}

#if !defined(MOLESSH_OS_WINDOWS)

bool PtySession::startPosixPty() {
    std::string shellPath = m_shell;
    if (shellPath.empty() || shellPath == "auto") {
        const char* envShell = std::getenv("SHELL");
        if (envShell != nullptr && *envShell != '\0') {
            shellPath = envShell;
        } else if (access("/bin/bash", X_OK) == 0) {
            shellPath = "/bin/bash";
        } else if (access("/bin/zsh", X_OK) == 0) {
            shellPath = "/bin/zsh";
        } else {
            shellPath = "/bin/sh";
        }
    }

    struct winsize ws{};
    ws.ws_row = m_rows;
    ws.ws_col = m_cols;

    int slaveFd = -1;
    if (openpty(&m_masterFd, &slaveFd, nullptr, nullptr, &ws) < 0) {
        MOLE_LOG_ERROR("PTY", "openpty failed");
        return false;
    }

    m_childPid = fork();
    if (m_childPid < 0) {
        MOLE_LOG_ERROR("PTY", "fork failed");
        close(m_masterFd);
        close(slaveFd);
        m_masterFd = -1;
        return false;
    }

    if (m_childPid == 0) {
        // Child process
        close(m_masterFd);
        setsid();
#if defined(TIOCSCTTY)
        ioctl(slaveFd, TIOCSCTTY, 0);
#endif
        dup2(slaveFd, STDIN_FILENO);
        dup2(slaveFd, STDOUT_FILENO);
        dup2(slaveFd, STDERR_FILENO);
        if (slaveFd > STDERR_FILENO) {
            close(slaveFd);
        }

        setenv("TERM", "xterm-256color", 1);
        setenv("COLORTERM", "truecolor", 1);

        const char* baseName = shellPath.c_str();
        const char* lastSlash = strrchr(baseName, '/');
        if (lastSlash != nullptr) {
            baseName = lastSlash + 1;
        }

        execl(shellPath.c_str(), baseName, nullptr);
        _exit(127);
    }

    // Parent process
    close(slaveFd);

    evutil_make_socket_nonblocking(m_masterFd);
    m_readEvent = event_new(m_base, m_masterFd, EV_READ | EV_PERSIST, OnPosixPtyRead, this);
    if (m_readEvent == nullptr) {
        MOLE_LOG_ERROR("PTY", "event_new failed for PTY master fd");
        stopPosixPty();
        return false;
    }
    m_writeEvent = event_new(m_base, m_masterFd, EV_WRITE | EV_PERSIST, OnPosixPtyWrite, this);
    if (m_writeEvent == nullptr) {
        MOLE_LOG_ERROR("PTY", "event_new failed for PTY master write fd");
        stopPosixPty();
        return false;
    }

    m_readPaused = false;
    m_writeEventActive = false;
    event_add(m_readEvent, nullptr);
    if (m_stream != nullptr) {
        m_stream->setOnWritable([weakSelf = weak_from_this()] {
            if (auto self = weakSelf.lock()) self->flushStreamOutput();
        });
    }
    m_isAlive = true;
    MOLE_LOG_INFO("PTY", "Spawned PTY session with shell '", shellPath, "', pid=", m_childPid,
                  ", initial size=", m_rows, "x", m_cols);
    return true;
}

void PtySession::OnPosixPtyRead(evutil_socket_t fd, short what, void* ctx) {
    (void)fd;
    (void)what;
    auto* self = static_cast<PtySession*>(ctx);
    if (self != nullptr) {
        self->handlePosixRead();
    }
}

void PtySession::OnPosixPtyWrite(evutil_socket_t fd, short what, void* ctx) {
    (void)fd;
    (void)what;
    auto* self = static_cast<PtySession*>(ctx);
    if (self != nullptr) {
        self->flushPosixInput();
    }
}

void PtySession::flushStreamOutput() {
    auto keepAlive = weak_from_this().lock();
    if (!m_isAlive || m_stream == nullptr) {
        return;
    }

    while (!m_pendingStreamFrames.empty() && m_isAlive) {
        const auto& front = m_pendingStreamFrames.front();
        const utp_status_t status = m_stream->write(front.data(), front.size());
        if (status == UTP_STATUS_OK) {
            m_pendingStreamBytes -= front.size();
            m_pendingStreamFrames.pop_front();
        } else if (status == UTP_STATUS_WOULD_BLOCK) {
            return;
        } else {
            MOLE_LOG_WARN("PTY", "stream write returned error during flush: ", status);
            stop();
            return;
        }
    }

    constexpr size_t kLowWaterBytes = 512 * 1024;
    if (m_isAlive && m_readPaused && m_pendingStreamBytes < kLowWaterBytes && m_readEvent != nullptr) {
        event_add(m_readEvent, nullptr);
        m_readPaused = false;
        handlePosixRead();
    }
}

void PtySession::handlePosixRead() {
    auto keepAlive = weak_from_this().lock();
    if (!m_isAlive || m_masterFd < 0 || m_stream == nullptr) {
        return;
    }

    flushStreamOutput();
    if (!m_isAlive || !m_pendingStreamFrames.empty()) {
        return;
    }

    constexpr size_t kHighWaterBytes = 2 * 1024 * 1024;
    uint8_t buf[4096];
    while (m_isAlive) {
        const ssize_t n = read(m_masterFd, buf, sizeof(buf));
        if (n > 0) {
            auto frame = PtyFrame::EncodeData(buf, static_cast<size_t>(n));
            if (m_pendingStreamFrames.empty()) {
                const utp_status_t status = m_stream->write(frame.data(), frame.size());
                if (status == UTP_STATUS_OK) {
                    continue;
                }
                if (status != UTP_STATUS_WOULD_BLOCK) {
                    MOLE_LOG_WARN("PTY", "stream write failed: ", status);
                    stop();
                    break;
                }
            }
            if (frame.size() > kHighWaterBytes - m_pendingStreamBytes) {
                MOLE_LOG_WARN("PTY", "Outbound PTY stream queue exceeded limit, closing session");
                stop();
                break;
            }
            m_pendingStreamBytes += frame.size();
            m_pendingStreamFrames.push_back(std::move(frame));
            if (!m_readPaused && m_readEvent != nullptr) {
                event_del(m_readEvent);
                m_readPaused = true;
            }
            break;
        } else if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                break;
            }
            MOLE_LOG_INFO("PTY", "PTY master fd read error or EOF (errno: ", errno, ")");
            stop();
            break;
        } else {
            // EOF
            MOLE_LOG_INFO("PTY", "PTY master fd reached EOF");
            stop();
            break;
        }
    }
}

void PtySession::flushPosixInput() {
    auto keepAlive = weak_from_this().lock();
    if (!m_isAlive || m_masterFd < 0) {
        return;
    }

    while (m_isAlive && m_masterFd >= 0 && m_pendingPtyInputOffset < m_pendingPtyInput.size()) {
        const size_t remaining = m_pendingPtyInput.size() - m_pendingPtyInputOffset;
        const ssize_t wr = write(m_masterFd, m_pendingPtyInput.data() + m_pendingPtyInputOffset, remaining);
        if (wr > 0) {
            m_pendingPtyInputOffset += static_cast<size_t>(wr);
            continue;
        }
        if (wr < 0 && errno == EINTR) {
            continue;
        }
        if (wr < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (m_writeEvent != nullptr && !m_writeEventActive) {
                event_add(m_writeEvent, nullptr);
                m_writeEventActive = true;
            }
            if (m_pendingPtyInputOffset >= 4096) {
                const size_t rem = m_pendingPtyInput.size() - m_pendingPtyInputOffset;
                std::memmove(m_pendingPtyInput.data(), m_pendingPtyInput.data() + m_pendingPtyInputOffset, rem);
                m_pendingPtyInput.resize(rem);
                m_pendingPtyInputOffset = 0;
            }
            return;
        }
        MOLE_LOG_WARN("PTY", "PTY master fd write error (errno: ", errno, ")");
        stop();
        return;
    }

    m_pendingPtyInput.clear();
    m_pendingPtyInputOffset = 0;
    if (m_writeEvent != nullptr && m_writeEventActive) {
        event_del(m_writeEvent);
        m_writeEventActive = false;
    }
}

void PtySession::stopPosixPty() {
    if (m_stream != nullptr) {
        m_stream->setOnWritable(nullptr);
    }
    if (m_writeEvent != nullptr) {
        if (m_writeEventActive) {
            event_del(m_writeEvent);
            m_writeEventActive = false;
        }
        event_free(m_writeEvent);
        m_writeEvent = nullptr;
    }
    if (m_readEvent != nullptr) {
        if (!m_readPaused) {
            event_del(m_readEvent);
        }
        m_readPaused = false;
        event_free(m_readEvent);
        m_readEvent = nullptr;
    }

    m_pendingStreamFrames.clear();
    m_pendingStreamBytes = 0;
    m_pendingPtyInput.clear();
    m_pendingPtyInputOffset = 0;

    if (m_masterFd >= 0) {
        close(m_masterFd);
        m_masterFd = -1;
    }

    if (m_childPid > 0) {
        kill(m_childPid, SIGHUP);
        int status = 0;
        waitpid(m_childPid, &status, WNOHANG);
        m_childPid = -1;
    }
}

#endif  // !MOLESSH_OS_WINDOWS

#if defined(MOLESSH_OS_WINDOWS)
namespace {

bool IsValidHandle(HANDLE handle) {
    return handle != nullptr && handle != INVALID_HANDLE_VALUE;
}

std::wstring WindowsEnvironment(const wchar_t* name) {
    const DWORD size = GetEnvironmentVariableW(name, nullptr, 0);
    if (!size) return {};
    std::wstring value(size, L'\0');
    const DWORD written = GetEnvironmentVariableW(name, value.data(), size);
    if (!written || written >= size) return {};
    value.resize(written);
    return value;
}

std::wstring ResolveWindowsShell(const std::string& shell) {
    const std::wstring systemDirectory = WindowsEnvironment(L"SystemRoot") + L"\\System32\\";
    if (shell.empty() || shell == "auto") {
        return systemDirectory + L"WindowsPowerShell\\v1.0\\powershell.exe";
    }
    if (shell == "cmd") {
        const auto comSpec = WindowsEnvironment(L"ComSpec");
        return !comSpec.empty() ? comSpec : systemDirectory + L"cmd.exe";
    }
    if (shell == "powershell") {
        return systemDirectory + L"WindowsPowerShell\\v1.0\\powershell.exe";
    }
    if (shell == "pwsh") {
        return L"pwsh.exe";
    }
    if (shell == "bash") {
        const auto programFiles = WindowsEnvironment(L"ProgramFiles");
        if (!programFiles.empty()) {
            std::wstring gitBash = programFiles + L"\\Git\\bin\\bash.exe";
            if (GetFileAttributesW(gitBash.c_str()) != INVALID_FILE_ATTRIBUTES) {
                return gitBash;
            }
        }
        return L"bash.exe";
    }
    std::string bytes;
    if (!ConvertWindowsEncoding("UTF-8", "UTF-16LE", shell.data(), shell.size(), bytes)) {
        const std::string codePage = "CP" + std::to_string(GetACP());
        if (!ConvertWindowsEncoding(codePage.c_str(), "UTF-16LE", shell.data(), shell.size(), bytes)) return {};
    }
    std::wstring result(bytes.size() / sizeof(wchar_t), L'\0');
    if (!bytes.empty()) std::memcpy(result.data(), bytes.data(), bytes.size());
    return result;
}

}  // namespace

void PtySession::startWindowsConPty() {
    if (m_base == nullptr || m_stream == nullptr) {
        MOLE_LOG_ERROR("PTY", "Cannot start Windows ConPTY without an event base and UTP stream");
        return;
    }

    SECURITY_ATTRIBUTES securityAttributes{};
    securityAttributes.nLength = sizeof(securityAttributes);
    securityAttributes.bInheritHandle = FALSE;

    HANDLE ptyInputRead = INVALID_HANDLE_VALUE;
    HANDLE ptyOutputWrite = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&ptyInputRead, &m_pipeIn, &securityAttributes, 0) ||
        !CreatePipe(&m_pipeOut, &ptyOutputWrite, &securityAttributes, 0)) {
        MOLE_LOG_ERROR("PTY", "CreatePipe failed for Windows ConPTY: ", GetLastError());
        if (IsValidHandle(ptyInputRead)) {
            CloseHandle(ptyInputRead);
        }
        if (IsValidHandle(ptyOutputWrite)) {
            CloseHandle(ptyOutputWrite);
        }
        stopWindowsConPty();
        return;
    }

    const COORD size{static_cast<SHORT>(m_cols), static_cast<SHORT>(m_rows)};
    const HRESULT conPtyResult = CreatePseudoConsole(size, ptyInputRead, ptyOutputWrite, 0, &m_hpc);
    CloseHandle(ptyInputRead);
    CloseHandle(ptyOutputWrite);
    if (FAILED(conPtyResult)) {
        MOLE_LOG_ERROR("PTY", "CreatePseudoConsole failed: ", static_cast<unsigned long>(conPtyResult));
        stopWindowsConPty();
        return;
    }

    SIZE_T attributeListSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeListSize);
    std::vector<uint8_t> attributeListStorage(attributeListSize);
    auto* attributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributeListStorage.data());
    if (!InitializeProcThreadAttributeList(attributeList, 1, 0, &attributeListSize)) {
        MOLE_LOG_ERROR("PTY", "InitializeProcThreadAttributeList failed: ", GetLastError());
        stopWindowsConPty();
        return;
    }

    if (!UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, m_hpc, sizeof(m_hpc),
                                   nullptr, nullptr)) {
        MOLE_LOG_ERROR("PTY", "UpdateProcThreadAttribute failed: ", GetLastError());
        DeleteProcThreadAttributeList(attributeList);
        stopWindowsConPty();
        return;
    }

    std::wstring shellPath = ResolveWindowsShell(m_shell);
    if (!shellPath.empty() && shellPath.find_first_of(L"\\/:") == std::wstring::npos) {
        const DWORD required = SearchPathW(nullptr, shellPath.c_str(), L".exe", 0, nullptr, nullptr);
        if (required != 0) {
            std::wstring resolved(required, L'\0');
            const DWORD written = SearchPathW(nullptr, shellPath.c_str(), L".exe", required, resolved.data(), nullptr);
            if (written != 0 && written < required) {
                resolved.resize(written);
                shellPath = std::move(resolved);
            }
        }
    }
    if (shellPath.empty()) {
        MOLE_LOG_ERROR("PTY", "Invalid shell path encoding");
        DeleteProcThreadAttributeList(attributeList);
        stopWindowsConPty();
        return;
    }
    STARTUPINFOEXW startupInfo{};
    startupInfo.StartupInfo.cb = sizeof(startupInfo);
    startupInfo.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startupInfo.lpAttributeList = attributeList;
    PROCESS_INFORMATION processInfo{};
    const BOOL created = CreateProcessW(shellPath.c_str(), nullptr, nullptr, nullptr, FALSE,
                                        EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &startupInfo.StartupInfo,
                                        &processInfo);
    DeleteProcThreadAttributeList(attributeList);

    if (!created) {
        MOLE_LOG_ERROR("PTY", "CreateProcess failed for shell '", m_shell, "': ", GetLastError());
        stopWindowsConPty();
        return;
    }

    m_hProcess = processInfo.hProcess;
    m_hThread = processInfo.hThread;
    m_outputEvent = event_new(m_base, -1, EV_PERSIST, OnWindowsConPtyPoll, this);
    const timeval interval{0, 10000};
    if (m_outputEvent == nullptr || event_add(m_outputEvent, &interval) != 0) {
        MOLE_LOG_ERROR("PTY", "Failed to start ConPTY output event");
        stopWindowsConPty();
        return;
    }
    m_isAlive = true;
    m_readThread = std::thread(&PtySession::readWindowsConPtyOutput, this);
    m_writeThread = std::thread(&PtySession::writeWindowsConPtyInput, this);
    MOLE_LOG_INFO("PTY", "Spawned Windows ConPTY shell '", m_shell, "', pid=", processInfo.dwProcessId,
                  ", initial size=", m_rows, "x", m_cols);
}

void PtySession::writeWindowsConPtyInput() {
    for (;;) {
        std::vector<uint8_t> pending;
        {
            std::unique_lock<std::mutex> lock(m_inputMutex);
            m_inputAvailable.wait(lock, [this] { return !m_isAlive || !m_inputBuffer.empty(); });
            if (!m_isAlive) return;
            pending.swap(m_inputBuffer);
        }
        size_t offset = 0;
        while (offset < pending.size() && m_isAlive) {
            DWORD written = 0;
            if (!WriteFile(m_pipeIn, pending.data() + offset, static_cast<DWORD>(pending.size() - offset),
                           &written, nullptr) || written == 0) {
                if (m_isAlive) m_inputFailed = true;
                return;
            }
            offset += written;
        }
    }
}

void PtySession::readWindowsConPtyOutput() {
    const HANDLE pipeOut = m_pipeOut;
    uint8_t buffer[4096];
    while (IsValidHandle(pipeOut)) {
        DWORD bytesRead = 0;
        if (!ReadFile(pipeOut, buffer, sizeof(buffer), &bytesRead, nullptr) || bytesRead == 0) {
            const DWORD error = GetLastError();
            if (m_isAlive.load() && error != ERROR_BROKEN_PIPE && error != ERROR_OPERATION_ABORTED) {
                MOLE_LOG_WARN("PTY", "ConPTY output pipe read failed: ", error);
            }
            break;
        }

        if (!m_isAlive.load()) continue;
        std::unique_lock<std::mutex> lock(m_outputMutex);
        m_outputAvailable.wait(lock, [this] { return !m_isAlive || m_outputBuffer.size() < 256 * 1024; });
        if (!m_isAlive) continue;
        m_outputBuffer.insert(m_outputBuffer.end(), buffer, buffer + bytesRead);
    }
    std::lock_guard<std::mutex> lock(m_outputMutex);
    m_outputEof = true;
}

void PtySession::OnWindowsConPtyPoll(evutil_socket_t, short, void* ctx) {
    static_cast<PtySession*>(ctx)->drainWindowsConPtyOutput();
}

void PtySession::drainWindowsConPtyOutput() {
    auto keepAlive = weak_from_this().lock();
    bool finished = m_inputFailed.load();
    {
        std::lock_guard<std::mutex> lock(m_outputMutex);
        if (!m_outputBuffer.empty()) {
            m_exitedPolls = 0;
            const size_t count = (std::min)(m_outputBuffer.size(), size_t{4096});
            auto frame = PtyFrame::EncodeData(m_outputBuffer.data(), count);
            const utp_status_t status = m_stream->write(frame.data(), frame.size());
            if (status == UTP_STATUS_OK) {
                m_outputBuffer.erase(m_outputBuffer.begin(), m_outputBuffer.begin() + count);
                m_outputAvailable.notify_one();
            } else if (status != UTP_STATUS_WOULD_BLOCK) {
                MOLE_LOG_WARN("PTY", "utp_stream_write failed: ", status);
                finished = true;
            }
        }
        if (IsValidHandle(m_hProcess) && WaitForSingleObject(m_hProcess, 0) == WAIT_OBJECT_0) {
            ++m_exitedPolls;
        }
        finished = finished || (m_outputBuffer.empty() && (m_outputEof || m_exitedPolls >= 20));
    }
    if (finished) stop();
}

void PtySession::stopWindowsConPty() {
    if (m_outputEvent != nullptr) {
        event_del(m_outputEvent);
        event_free(m_outputEvent);
        m_outputEvent = nullptr;
    }
    m_outputAvailable.notify_all();
    m_inputAvailable.notify_all();
    if (m_writeThread.joinable()) {
        while (WaitForSingleObject(m_writeThread.native_handle(), 0) == WAIT_TIMEOUT) {
            CancelSynchronousIo(m_writeThread.native_handle());
            WaitForSingleObject(m_writeThread.native_handle(), 50);
        }
        m_writeThread.join();
    }
    if (IsValidHandle(m_pipeIn)) {
        CloseHandle(m_pipeIn);
        m_pipeIn = INVALID_HANDLE_VALUE;
    }
    if (IsValidHandle(m_hProcess)) {
        if (WaitForSingleObject(m_hProcess, 1000) == WAIT_TIMEOUT) {
            TerminateProcess(m_hProcess, 1);
            WaitForSingleObject(m_hProcess, 1000);
        }
    }

    // ConPTY may block on shutdown until its output is consumed.
    if (m_hpc != nullptr && m_readThread.joinable()) {
        ClosePseudoConsole(m_hpc);
        m_hpc = nullptr;
    }
    if (m_readThread.joinable()) {
        while (WaitForSingleObject(m_readThread.native_handle(), 0) == WAIT_TIMEOUT) {
            CancelSynchronousIo(m_readThread.native_handle());
            WaitForSingleObject(m_readThread.native_handle(), 50);
        }
        m_readThread.join();
    }
    if (IsValidHandle(m_pipeOut)) {
        CloseHandle(m_pipeOut);
        m_pipeOut = INVALID_HANDLE_VALUE;
    }
    if (IsValidHandle(m_hThread)) {
        CloseHandle(m_hThread);
        m_hThread = nullptr;
    }
    if (IsValidHandle(m_hProcess)) {
        CloseHandle(m_hProcess);
        m_hProcess = nullptr;
    }
    if (m_hpc != nullptr) {
        ClosePseudoConsole(m_hpc);
        m_hpc = nullptr;
    }
}
#endif

void PtySession::resize(uint16_t rows, uint16_t cols) {
    m_rows = rows;
    m_cols = cols;

#if !defined(MOLESSH_OS_WINDOWS)
    if (m_masterFd >= 0) {
        struct winsize ws{};
        ws.ws_row = m_rows;
        ws.ws_col = m_cols;
        ioctl(m_masterFd, TIOCSWINSZ, &ws);
        MOLE_LOG_INFO("PTY", "Resized PTY window to ", m_rows, "x", m_cols);
    }
#else
    if (m_hpc != nullptr) {
        const COORD size{static_cast<SHORT>(m_cols), static_cast<SHORT>(m_rows)};
        const HRESULT result = ResizePseudoConsole(m_hpc, size);
        if (FAILED(result)) {
            MOLE_LOG_WARN("PTY", "ResizePseudoConsole failed: ", static_cast<unsigned long>(result));
        }
    }
#endif
}

void PtySession::handleUtpData(const uint8_t* data, size_t length) {
    auto keepAlive = weak_from_this().lock();
    if (!m_isAlive || data == nullptr || length == 0) {
        return;
    }

    m_incomingBuffer.insert(m_incomingBuffer.end(), data, data + length);

    size_t offset = 0;
    while (offset < m_incomingBuffer.size()) {
        PtyFrameType type{};
        std::vector<uint8_t> payload;
        size_t consumed = 0;

        if (!PtyFrame::Decode(m_incomingBuffer.data() + offset, m_incomingBuffer.size() - offset, type, payload,
                              consumed)) {
            break;
        }

        offset += consumed;

        if (type == PtyFrameType::kData) {
#if !defined(MOLESSH_OS_WINDOWS)
            if (m_masterFd >= 0 && !payload.empty()) {
                constexpr size_t kInputLimit = 2 * 1024 * 1024;
                const size_t unread = m_pendingPtyInput.size() - m_pendingPtyInputOffset;
                if (payload.size() > kInputLimit - unread) {
                    MOLE_LOG_WARN("PTY", "POSIX PTY input buffer limit reached, closing session");
                    stop();
                    break;
                }
                m_pendingPtyInput.insert(m_pendingPtyInput.end(), payload.begin(), payload.end());
                flushPosixInput();
                if (!m_isAlive) {
                    break;
                }
            }
#else
            if (IsValidHandle(m_pipeIn) && !payload.empty()) {
                {
                    std::lock_guard<std::mutex> lock(m_inputMutex);
                    constexpr size_t kInputLimit = 1024 * 1024;
                    if (payload.size() > kInputLimit - m_inputBuffer.size()) {
                        MOLE_LOG_WARN("PTY", "ConPTY input buffer limit reached");
                        m_inputFailed = true;
                    } else {
                        m_inputBuffer.insert(m_inputBuffer.end(), payload.begin(), payload.end());
                    }
                }
                m_inputAvailable.notify_one();
            }
#endif
        } else if (type == PtyFrameType::kResize) {
            PtyResizePayload resizePayload{};
            if (PtyResizePayload::Deserialize(payload.data(), payload.size(), resizePayload)) {
                resize(resizePayload.rows, resizePayload.cols);
            }
        }
    }

    if (offset > 0) {
        m_incomingBuffer.erase(m_incomingBuffer.begin(), m_incomingBuffer.begin() + offset);
    }
}

void PtySession::stop() {
    auto keepAlive = weak_from_this().lock();
    if (!m_isAlive) {
        return;
    }
#if defined(MOLESSH_OS_WINDOWS)
    {
        std::scoped_lock lock(m_inputMutex, m_outputMutex);
        m_isAlive = false;
    }
    stopWindowsConPty();
#else
    m_isAlive = false;
    stopPosixPty();
#endif

    if (m_stream != nullptr) {
        m_stream->shutdown();
    }

    if (m_closeCallback) {
        auto cb = std::move(m_closeCallback);
        m_closeCallback = nullptr;
        cb(this);
    }
}

}  // namespace molessh
