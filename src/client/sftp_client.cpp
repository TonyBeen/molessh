#include "molessh/system_error.hpp"
#include "molessh/sftp_client.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <system_error>

#include "molessh/config.hpp"
#include "molessh/logger.hpp"
#include "molessh/utf8_path.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <io.h>
#include <sys/utime.h>
#include <windows.h>
#ifndef STDERR_FILENO
#define STDERR_FILENO 2
#endif
#ifndef STDIN_FILENO
#define STDIN_FILENO 0
#endif
#else
#include <fcntl.h>
#include <unistd.h>
#include <utime.h>
#endif

namespace molessh {

namespace {

constexpr size_t kSftpChunkBytes = 65536;
constexpr int kMaxRecursionDepth = 64;

bool IsStdinTty() noexcept {
#if defined(MOLESSH_OS_WINDOWS)
    return _isatty(_fileno(stdin)) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

bool ReadSftpCommandLine(std::istream& input, bool interactivePrompt, std::string& outLine) {
    outLine.clear();
#if defined(MOLESSH_OS_WINDOWS)
    if (interactivePrompt) {
        HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode = 0;
        if (hIn != INVALID_HANDLE_VALUE && hIn != nullptr && GetConsoleMode(hIn, &mode)) {
            std::wstring wideLine;
            wchar_t chunk[256];
            while (true) {
                DWORD count = 0;
                if (!ReadConsoleW(hIn, chunk, 256, &count, nullptr) || count == 0) {
                    if (wideLine.empty()) {
                        return false;
                    }
                    break;
                }
                if (wideLine.empty() && chunk[0] == 0x1A) {
                    return false;
                }
                wideLine.append(chunk, count);
                if (wideLine.find(L'\n') != std::wstring::npos || wideLine.back() == 0x1A) {
                    break;
                }
            }
            while (!wideLine.empty() &&
                   (wideLine.back() == L'\n' || wideLine.back() == L'\r' || wideLine.back() == 0x1A)) {
                wideLine.pop_back();
            }
            if (!WideToUtf8(wideLine, outLine)) {
                outLine.clear();
                return false;
            }
            return true;
        }
    }
#else
    (void)interactivePrompt;
#endif
    if (!std::getline(input, outLine)) {
        return false;
    }
    if (!outLine.empty() && outLine.back() == '\r') {
        outLine.pop_back();
    }
    return true;
}

bool IsStderrTty() noexcept {
#if defined(MOLESSH_OS_WINDOWS)
    return _isatty(_fileno(stderr)) != 0;
#else
    return isatty(STDERR_FILENO) != 0;
#endif
}

class Utf8ConsoleStream {
public:
    explicit Utf8ConsoleStream(bool isStderr) noexcept : m_isStderr(isStderr) {}
    ~Utf8ConsoleStream() { WriteConsoleUtf8(m_isStderr, m_oss.str()); }

    Utf8ConsoleStream(const Utf8ConsoleStream&) = delete;
    Utf8ConsoleStream& operator=(const Utf8ConsoleStream&) = delete;

    template <typename T>
    Utf8ConsoleStream& operator<<(const T& value) {
        m_oss << value;
        return *this;
    }

    Utf8ConsoleStream& operator<<(std::ostream& (*manip)(std::ostream&)) {
        m_oss << manip;
        return *this;
    }

private:
    bool m_isStderr;
    std::ostringstream m_oss;
};

Utf8ConsoleStream OutUtf8() {
    return Utf8ConsoleStream(false);
}

Utf8ConsoleStream ErrUtf8() {
    return Utf8ConsoleStream(true);
}

bool ParseStrictDecimalPort(std::string_view s, uint16_t& outPort) noexcept {
    if (s.empty() || s.size() > 5) {
        return false;
    }
    if (s.size() > 1 && s[0] == '0') {
        return false;
    }
    uint32_t v = 0;
    for (char ch : s) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        v = v * 10 + static_cast<uint32_t>(ch - '0');
    }
    if (v == 0 || v > 65535) {
        return false;
    }
    outPort = static_cast<uint16_t>(v);
    return true;
}

bool HasExplicitLocalPrefix(std::string_view arg) noexcept {
    if (arg.empty()) {
        return false;
    }
    if (arg.front() == '/' || arg.front() == '\\') {
        return true;
    }
    if (arg == "." || arg == ".." || arg == "~") {
        return true;
    }
    if (arg.size() >= 2 && arg[0] == '~' && (arg[1] == '/' || arg[1] == '\\')) {
        return true;
    }
    if (arg.size() >= 2 && arg[0] == '.' && (arg[1] == '/' || arg[1] == '\\')) {
        return true;
    }
    if (arg.size() >= 3 && arg[0] == '.' && arg[1] == '.' && (arg[2] == '/' || arg[2] == '\\')) {
        return true;
    }
    // Windows drive letter path: C:\... , D:/... , or bare C:
    if (arg.size() >= 2 && std::isalpha(static_cast<unsigned char>(arg[0])) && arg[1] == ':') {
        if (arg.size() == 2 || arg[2] == '\\' || arg[2] == '/') {
            return true;
        }
    }
    return false;
}

std::string FormatHumanBytes(uint64_t bytes) {
    static constexpr const char* kUnits[] = {"B", "KB", "MB", "GB", "TB"};
    double val = static_cast<double>(bytes);
    size_t unit = 0;
    while (val >= 1024.0 && unit + 1 < 5) {
        val /= 1024.0;
        ++unit;
    }
    std::ostringstream oss;
    if (unit == 0) {
        oss << bytes << " B";
    } else {
        oss << std::fixed << std::setprecision(1) << val << " " << kUnits[unit];
    }
    return oss.str();
}

void PrintProgressLine(std::string_view label, uint64_t doneBytes, uint64_t totalBytes, double elapsedSec, bool finalLine) {
    const double speed = elapsedSec > 0.05 ? (static_cast<double>(doneBytes) / elapsedSec) : 0.0;
    std::ostringstream oss;
    oss << "\r" << label << "   ";
    if (totalBytes > 0) {
        const double pct = std::min(100.0, (static_cast<double>(doneBytes) * 100.0) / static_cast<double>(totalBytes));
        oss << std::fixed << std::setprecision(1) << pct << "%   " << FormatHumanBytes(doneBytes) << " / "
            << FormatHumanBytes(totalBytes);
    } else {
        oss << FormatHumanBytes(doneBytes);
    }
    if (speed > 0.0) {
        oss << "   " << FormatHumanBytes(static_cast<uint64_t>(speed)) << "/s";
    }
    if (finalLine) {
        oss << "        \n";
    } else {
        oss << "   ";
    }
    WriteConsoleUtf8(true, oss.str());
}

std::string RemoteDirJoin(std::string_view dir, std::string_view child) {
    if (dir.empty() || dir == ".") {
        return std::string(child);
    }
    if (dir.back() == '/') {
        return std::string(dir) + std::string(child);
    }
    return std::string(dir) + "/" + std::string(child);
}

std::string RemoteBaseName(std::string_view remotePath) {
    while (remotePath.size() > 1 && remotePath.back() == '/') {
        remotePath.remove_suffix(1);
    }
    const size_t pos = remotePath.rfind('/');
    if (pos == std::string_view::npos) {
        return std::string(remotePath);
    }
    return std::string(remotePath.substr(pos + 1));
}

bool GetLocalFileStats(const std::filesystem::path& p, uint64_t& outSize, uint32_t& outMode, time_t& outMtime) {
#if defined(MOLESSH_OS_WINDOWS)
    struct _stat64 st {};
    if (_wstat64(p.wstring().c_str(), &st) != 0) {
        return false;
    }
    outSize = static_cast<uint64_t>(st.st_size);
    outMode = static_cast<uint32_t>(st.st_mode & 0777);
    outMtime = st.st_mtime;
    return true;
#else
    struct stat st {};
    if (::stat(p.c_str(), &st) != 0) {
        return false;
    }
    outSize = static_cast<uint64_t>(st.st_size);
    outMode = static_cast<uint32_t>(st.st_mode & 0777);
    outMtime = st.st_mtime;
    return true;
#endif
}

void ApplyLocalFileAttributes(const std::filesystem::path& p, unsigned long permissions, unsigned long mtimeSec,
                                unsigned long atimeSec) {
#if !defined(MOLESSH_OS_WINDOWS)
    if (permissions != 0) {
        ::chmod(p.c_str(), static_cast<mode_t>(permissions & 0777));
    }
    if (mtimeSec != 0) {
        struct utimbuf ut {};
        ut.actime = atimeSec != 0 ? static_cast<time_t>(atimeSec) : static_cast<time_t>(mtimeSec);
        ut.modtime = static_cast<time_t>(mtimeSec);
        ::utime(p.c_str(), &ut);
    }
#else
    (void)permissions;
    if (mtimeSec != 0) {
        struct _utimbuf ut {};
        ut.actime = atimeSec != 0 ? static_cast<time_t>(atimeSec) : static_cast<time_t>(mtimeSec);
        ut.modtime = static_cast<time_t>(mtimeSec);
        _wutime(p.wstring().c_str(), &ut);
    }
#endif
}

std::string FormatOctalMode(unsigned long perms) {
    std::ostringstream oss;
    oss << std::oct << std::setw(4) << std::setfill('0') << (perms & 07777UL);
    return oss.str();
}

const char* SftpStatusName(unsigned long code) noexcept {
    switch (code) {
        case LIBSSH2_FX_OK:
            return "OK";
        case LIBSSH2_FX_EOF:
            return "End of file";
        case LIBSSH2_FX_NO_SUCH_FILE:
            return "No such file or directory";
        case LIBSSH2_FX_PERMISSION_DENIED:
            return "Permission denied";
        case LIBSSH2_FX_FAILURE:
            return "Failure";
        case LIBSSH2_FX_BAD_MESSAGE:
            return "Bad message";
        case LIBSSH2_FX_OP_UNSUPPORTED:
            return "Operation not supported";
        case LIBSSH2_FX_NO_SUCH_PATH:
            return "No such path";
        case LIBSSH2_FX_INVALID_FILENAME:
            return "Invalid filename";
        case LIBSSH2_FX_FILE_ALREADY_EXISTS:
            return "File already exists";
        case LIBSSH2_FX_WRITE_PROTECT:
            return "Write protected";
        case LIBSSH2_FX_DIR_NOT_EMPTY:
            return "Directory not empty";
        case LIBSSH2_FX_NOT_A_DIRECTORY:
            return "Not a directory";
        case LIBSSH2_FX_LINK_LOOP:
            return "Too many levels of symbolic links";
        default:
            return "SFTP error";
    }
}

void PrintSftpHelp() {
    OutUtf8() << "Available SFTP commands:\n"
              << "  ls [-l] [path]                   List remote directory\n"
              << "  cd [path]                        Change remote working directory\n"
              << "  pwd                              Print remote working directory\n"
              << "  lls [path]                       List local directory\n"
              << "  lcd [path]                       Change local working directory\n"
              << "  lpwd                             Print local working directory\n"
              << "  get [-r] [-p] [--resume] <r> [l] Download file/directory from remote\n"
              << "  put [-r] [-p] [--resume] <l> [r] Upload file/directory to remote\n"
              << "  mkdir <path>                     Create remote directory\n"
              << "  rm <path>                        Delete remote file\n"
              << "  rmdir <path>                     Remove empty remote directory\n"
              << "  mv <old> <new>                   Rename/move remote file or directory\n"
              << "  rename <old> <new>               Alias for mv\n"
              << "  stat <path>                      Show remote file/directory metadata\n"
              << "  chmod <octal> <path>             Change remote file permissions\n"
              << "  help | ?                         Show this help\n"
              << "  exit | quit | bye                Exit SFTP session\n";
}

std::filesystem::path CreateUniqueStagingPath(const std::filesystem::path& destPath) {
    static std::atomic<uint64_t> counter{0};
    const std::filesystem::path parent = destPath.has_parent_path() ? destPath.parent_path() : std::filesystem::path(".");
    const std::filesystem::path::string_type baseName = destPath.filename().native();
    std::error_code ec;
    for (int attempt = 0; attempt < 16; ++attempt) {
        const uint64_t seq = counter.fetch_add(1, std::memory_order_relaxed);
        const uint64_t ticks = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
#if defined(MOLESSH_OS_WINDOWS)
        const std::wstring suffix = L".molessh.part." + std::to_wstring(ticks) + L"." + std::to_wstring(seq);
        const std::filesystem::path candidate = parent / std::filesystem::path(baseName + suffix);
#else
        const std::string suffix = ".molessh.part." + std::to_string(ticks) + "." + std::to_string(seq);
        const std::filesystem::path candidate = parent / std::filesystem::path(baseName + suffix);
#endif
        if (!std::filesystem::exists(candidate, ec)) {
            return candidate;
        }
    }
#if defined(MOLESSH_OS_WINDOWS)
    return parent / std::filesystem::path(baseName + L".molessh.part");
#else
    return parent / std::filesystem::path(baseName + ".molessh.part");
#endif
}

bool AtomicReplaceFile(const std::filesystem::path& stagingPath, const std::filesystem::path& destPath,
                       std::string& errOut) {
#if defined(MOLESSH_OS_WINDOWS)
    if (MoveFileExW(stagingPath.wstring().c_str(), destPath.wstring().c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
        errOut = "MoveFileExW failed with error " + std::to_string(GetLastError());
        return false;
    }
    return true;
#else
    std::error_code ec;
    std::filesystem::rename(stagingPath, destPath, ec);
    if (ec) {
        errOut = molessh::SystemErrorMessage(ec);
        return false;
    }
    return true;
#endif
}

class LocalDownloadFile {
public:
    LocalDownloadFile() = default;
    ~LocalDownloadFile() { closeIgnore(); }

    LocalDownloadFile(const LocalDownloadFile&) = delete;
    LocalDownloadFile& operator=(const LocalDownloadFile&) = delete;

    bool openExclusive(const std::filesystem::path& path, uint32_t mode, bool& outAlreadyExists, std::string& errOut) {
        outAlreadyExists = false;
        closeIgnore();
#if defined(MOLESSH_OS_WINDOWS)
        (void)mode;
        HANDLE h = CreateFileW(path.wstring().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                               nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            outAlreadyExists = (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS);
            errOut = "CreateFileW failed (error " + std::to_string(err) + ")";
            return false;
        }
        m_handle = h;
        return true;
#else
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, static_cast<mode_t>(mode));
        if (fd < 0) {
            outAlreadyExists = (errno == EEXIST);
            errOut = std::strerror(errno);
            return false;
        }
        m_fd = fd;
        return true;
#endif
    }

    bool openResume(const std::filesystem::path& path, uint64_t offset, std::string& errOut) {
        closeIgnore();
#if defined(MOLESSH_OS_WINDOWS)
        HANDLE h = CreateFileW(path.wstring().c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            errOut = "CreateFileW resume open failed (error " + std::to_string(GetLastError()) + ")";
            return false;
        }
        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) {
            errOut = "SetFilePointerEx failed (error " + std::to_string(GetLastError()) + ")";
            CloseHandle(h);
            return false;
        }
        m_handle = h;
        return true;
#else
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
        const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
        if (fd < 0) {
            errOut = std::strerror(errno);
            return false;
        }
        if (::lseek(fd, static_cast<off_t>(offset), SEEK_SET) == static_cast<off_t>(-1)) {
            errOut = std::strerror(errno);
            ::close(fd);
            return false;
        }
        m_fd = fd;
        return true;
#endif
    }

    bool writeAll(const char* data, size_t len, std::string& errOut) {
        size_t offset = 0;
        while (offset < len) {
#if defined(MOLESSH_OS_WINDOWS)
            const DWORD chunk = static_cast<DWORD>((std::min)(len - offset, static_cast<size_t>(0x7FFFFFFF)));
            DWORD written = 0;
            if (!WriteFile(m_handle, data + offset, chunk, &written, nullptr) || written == 0) {
                errOut = "WriteFile failed (error " + std::to_string(GetLastError()) + ")";
                return false;
            }
            offset += static_cast<size_t>(written);
#else
            const ssize_t n = ::write(m_fd, data + offset, len - offset);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                errOut = std::strerror(errno);
                return false;
            }
            if (n == 0) {
                errOut = "Unexpected zero-byte write";
                return false;
            }
            offset += static_cast<size_t>(n);
#endif
        }
        return true;
    }

    bool setPermissions(uint32_t mode, std::string& errOut) {
#if defined(MOLESSH_OS_WINDOWS)
        (void)mode;
        (void)errOut;
        return true;
#else
        if (m_fd < 0) {
            errOut = "File descriptor is closed";
            return false;
        }
        if (::fchmod(m_fd, static_cast<mode_t>(mode)) != 0) {
            errOut = std::strerror(errno);
            return false;
        }
        return true;
#endif
    }

    bool closeChecked(std::string& errOut) {
#if defined(MOLESSH_OS_WINDOWS)
        if (m_handle == INVALID_HANDLE_VALUE) {
            return true;
        }
        const bool flushOk = (FlushFileBuffers(m_handle) != 0);
        const DWORD flushErr = flushOk ? 0 : GetLastError();
        const bool closeOk = (CloseHandle(m_handle) != 0);
        const DWORD closeErr = closeOk ? 0 : GetLastError();
        m_handle = INVALID_HANDLE_VALUE;
        if (!flushOk || !closeOk) {
            errOut = "Flush/Close failed (error " + std::to_string(!flushOk ? flushErr : closeErr) + ")";
            return false;
        }
        return true;
#else
        if (m_fd < 0) {
            return true;
        }
        const int rc = ::close(m_fd);
        m_fd = -1;
        if (rc != 0) {
            errOut = std::strerror(errno);
            return false;
        }
        return true;
#endif
    }

    void closeIgnore() noexcept {
#if defined(MOLESSH_OS_WINDOWS)
        if (m_handle != INVALID_HANDLE_VALUE) {
            CloseHandle(m_handle);
            m_handle = INVALID_HANDLE_VALUE;
        }
#else
        if (m_fd >= 0) {
            ::close(m_fd);
            m_fd = -1;
        }
#endif
    }

private:
#if defined(MOLESSH_OS_WINDOWS)
    HANDLE m_handle{INVALID_HANDLE_VALUE};
#else
    int m_fd{-1};
#endif
};

}  // namespace

bool ExecuteSftpUploadTransfer(std::istream& input, uint64_t totalSize, uint64_t resumeOffset,
                               const std::atomic<bool>& running, const SftpUploadCallbacks& callbacks,
                               uint64_t& outTotalSent, std::string& errOut) {
    outTotalSent = resumeOffset;
    errOut.clear();
    if (!callbacks.writeChunk || !callbacks.closeRemote) {
        errOut = "Invalid SFTP upload callbacks";
        return false;
    }

    auto finishCloseOnly = [&]() {
        std::string ignoreErr;
        (void)callbacks.closeRemote(ignoreErr);
    };

    if (resumeOffset > 0) {
        input.seekg(static_cast<std::streamoff>(resumeOffset), std::ios::beg);
        if (!input.good()) {
            errOut = "Failed to seek local file to resume offset " + std::to_string(resumeOffset);
            finishCloseOnly();
            return false;
        }
    }

    std::vector<char> buf(kSftpChunkBytes);
    uint64_t totalSent = resumeOffset;
    const auto startTime = std::chrono::steady_clock::now();
    auto lastPrint = startTime;

    while (running.load() && input.good()) {
        input.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize nRead = input.gcount();
        if (nRead > 0) {
            size_t chunkOffset = 0;
            const size_t chunkLen = static_cast<size_t>(nRead);
            while (chunkOffset < chunkLen) {
                std::string writeErr;
                const int64_t wrote = callbacks.writeChunk(buf.data() + chunkOffset, chunkLen - chunkOffset, writeErr);
                if (wrote <= 0) {
                    errOut = writeErr.empty() ? "SFTP write failed" : writeErr;
                    finishCloseOnly();
                    outTotalSent = totalSent;
                    return false;
                }
                chunkOffset += static_cast<size_t>(wrote);
                totalSent += static_cast<uint64_t>(wrote);
            }

            if (callbacks.onProgress) {
                const auto now = std::chrono::steady_clock::now();
                if (now - lastPrint >= std::chrono::milliseconds(100)) {
                    const double elapsed = std::chrono::duration<double>(now - startTime).count();
                    callbacks.onProgress(totalSent, totalSize, elapsed, false);
                    lastPrint = now;
                }
            }
        }
        if (input.eof()) {
            break;
        }
        if (!input.good()) {
            break;
        }
    }

    outTotalSent = totalSent;

    if (!running.load()) {
        errOut = "Transfer cancelled";
        finishCloseOnly();
        return false;
    }

    // Distinguish normal EOF from local I/O read failure.
    if (input.bad() || (input.fail() && !input.eof())) {
        errOut = "Local file read I/O error";
        finishCloseOnly();
        return false;
    }

    std::string closeErr;
    if (!callbacks.closeRemote(closeErr)) {
        errOut = "Remote close failed: " + (closeErr.empty() ? "unknown error" : closeErr);
        return false;
    }

    if (callbacks.onProgress) {
        const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - startTime).count();
        callbacks.onProgress(totalSent, totalSize, elapsed, true);
    }
    return true;
}

bool ExecuteSftpDownloadTransfer(const std::filesystem::path& destPath, uint64_t totalSize, bool resume,
                                 const std::atomic<bool>& running, const SftpDownloadCallbacks& callbacks,
                                 uint64_t& outTotalRead, bool& outAlreadyComplete, std::string& errOut) {
    outTotalRead = 0;
    outAlreadyComplete = false;
    errOut.clear();

    if (!callbacks.openRemote || !callbacks.readChunk || !callbacks.closeRemote) {
        errOut = "Invalid SFTP download callbacks";
        return false;
    }

    std::error_code ec;
    bool useResumeInPlace = false;
    bool openDirectlyNew = false;
    uint64_t resumeOffset = 0;

    if (resume) {
        const bool exists = std::filesystem::exists(destPath, ec);
        if (!ec && exists && std::filesystem::is_regular_file(destPath, ec)) {
            const uint64_t existingSize = std::filesystem::file_size(destPath, ec);
            if (!ec && totalSize > 0 && existingSize == totalSize) {
                // Verify remote readability before reporting already-complete.
                if (!callbacks.openRemote(0, errOut)) {
                    if (errOut.empty()) {
                        errOut = "Failed to open remote file";
                    }
                    return false;
                }
                std::string closeErr;
                if (!callbacks.closeRemote(closeErr)) {
                    errOut = closeErr.empty() ? "Failed to close remote file" : closeErr;
                    return false;
                }
                outTotalRead = totalSize;
                outAlreadyComplete = true;
                return true;
            }
            if (!ec && existingSize > 0 && (totalSize == 0 || existingSize < totalSize)) {
                useResumeInPlace = true;
                resumeOffset = existingSize;
            }
        } else if (!ec && !exists) {
            openDirectlyNew = true;
        }
    }

    // 1. Open the remote file FIRST before creating/truncating anything locally.
    if (!callbacks.openRemote(resumeOffset, errOut)) {
        if (errOut.empty()) {
            errOut = "Failed to open remote file";
        }
        return false;
    }

    auto closeRemoteIgnore = [&]() {
        std::string ignoreErr;
        (void)callbacks.closeRemote(ignoreErr);
    };

    // 2. Ensure parent directories only after remote file is confirmed readable.
    if (destPath.has_parent_path()) {
        std::filesystem::create_directories(destPath.parent_path(), ec);
        if (ec) {
            errOut = "Failed to create local directory: " + molessh::SystemErrorMessage(ec);
            closeRemoteIgnore();
            return false;
        }
    }

    // 3. Capture existing target permissions (POSIX), then open partial file or explicit-mode staging temp file.
    bool hadExistingDest = false;
    uint32_t existingDestMode = 0600;
#if !defined(MOLESSH_OS_WINDOWS)
    struct stat existingSt {};
    if (::stat(destPath.c_str(), &existingSt) == 0 && S_ISREG(existingSt.st_mode)) {
        hadExistingDest = true;
        existingDestMode = static_cast<uint32_t>(existingSt.st_mode & 07777);
    }
#else
    (void)hadExistingDest;
    (void)existingDestMode;
#endif

    const bool useStagingFile = !useResumeInPlace && !openDirectlyNew;
    std::filesystem::path writePath = destPath;
    LocalDownloadFile localFile;

    if (useStagingFile) {
        bool opened = false;
        std::string openErr;
        for (int attempt = 0; attempt < 16; ++attempt) {
            writePath = CreateUniqueStagingPath(destPath);
            bool alreadyExists = false;
            if (localFile.openExclusive(writePath, 0600, alreadyExists, openErr)) {
                opened = true;
                break;
            }
            if (!alreadyExists) {
                break;
            }
        }
        if (!opened) {
            errOut = "Cannot create staging file '" + PathToUtf8(writePath) + "': " + openErr;
            closeRemoteIgnore();
            return false;
        }
    } else if (openDirectlyNew) {
        bool alreadyExists = false;
        std::string openErr;
        if (!localFile.openExclusive(writePath, 0600, alreadyExists, openErr)) {
            errOut = "Cannot create local file '" + PathToUtf8(writePath) + "': " + openErr;
            closeRemoteIgnore();
            return false;
        }
    } else {
        std::string openErr;
        if (!localFile.openResume(writePath, resumeOffset, openErr)) {
            errOut = "Cannot open local file '" + PathToUtf8(writePath) + "' for resume: " + openErr;
            closeRemoteIgnore();
            return false;
        }
    }

    auto abortCleanup = [&]() {
        localFile.closeIgnore();
        closeRemoteIgnore();
        if (useStagingFile) {
            std::filesystem::remove(writePath, ec);
        }
    };

    std::vector<char> buf(kSftpChunkBytes);
    uint64_t totalRead = resumeOffset;
    const auto startTime = std::chrono::steady_clock::now();
    auto lastPrint = startTime;

    while (running.load()) {
        std::string readErr;
        const int64_t nRead = callbacks.readChunk(buf.data(), buf.size(), readErr);
        if (nRead == 0) {
            break;  // EOF
        }
        if (nRead < 0) {
            errOut = readErr.empty() ? "SFTP read failed" : readErr;
            abortCleanup();
            outTotalRead = totalRead;
            return false;
        }

        std::string writeErr;
        if (!localFile.writeAll(buf.data(), static_cast<size_t>(nRead), writeErr)) {
            errOut = "Failed writing to local file '" + PathToUtf8(writePath) + "': " + writeErr;
            abortCleanup();
            outTotalRead = totalRead;
            return false;
        }
        totalRead += static_cast<uint64_t>(nRead);

        if (callbacks.onProgress) {
            const auto now = std::chrono::steady_clock::now();
            if (now - lastPrint >= std::chrono::milliseconds(100)) {
                const double elapsed = std::chrono::duration<double>(now - startTime).count();
                callbacks.onProgress(totalRead, totalSize, elapsed, false);
                lastPrint = now;
            }
        }
    }

    outTotalRead = totalRead;

    if (!running.load()) {
        errOut = "Transfer cancelled";
        abortCleanup();
        return false;
    }

    bool permOk = true;
    std::string permErr;
    if (useStagingFile && hadExistingDest) {
        permOk = localFile.setPermissions(existingDestMode, permErr);
    }

    std::string localCloseErr;
    const bool localCloseOk = localFile.closeChecked(localCloseErr);

    std::string remoteCloseErr;
    const bool remoteCloseOk = callbacks.closeRemote(remoteCloseErr);

    if (!permOk) {
        errOut = "Failed preserving permissions on staging file '" + PathToUtf8(writePath) + "': " + permErr;
        if (useStagingFile) {
            std::filesystem::remove(writePath, ec);
        }
        return false;
    }
    if (!localCloseOk) {
        errOut = "Failed closing local file '" + PathToUtf8(writePath) + "': " + localCloseErr;
        if (useStagingFile) {
            std::filesystem::remove(writePath, ec);
        }
        return false;
    }
    if (!remoteCloseOk) {
        errOut = "Remote close failed: " + (remoteCloseErr.empty() ? "unknown error" : remoteCloseErr);
        if (useStagingFile) {
            std::filesystem::remove(writePath, ec);
        }
        return false;
    }

    if (useStagingFile) {
        std::string replaceErr;
        if (!AtomicReplaceFile(writePath, destPath, replaceErr)) {
            errOut = "Failed replacing destination file '" + PathToUtf8(destPath) + "': " + replaceErr;
            std::filesystem::remove(writePath, ec);
            return false;
        }
    }

    if (callbacks.onProgress) {
        const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - startTime).count();
        callbacks.onProgress(totalRead, totalSize, elapsed, true);
    }
    return true;
}

bool ParseScpTarget(std::string_view arg, ScpEndpointSpec& out) {
    out = {};
    if (arg.empty()) {
        return false;
    }

    if (HasExplicitLocalPrefix(arg)) {
        out.isRemote = false;
        out.path = std::string(arg);
        return true;
    }

    // Check bracketed IPv6 remote: [user@][ipv6][:port]:path
    size_t scanPos = 0;
    std::string_view userPrefix;
    const size_t atPos = arg.find('@');
    const size_t slashBeforeAt = arg.find_first_of("/\\");
    const size_t colonBeforeAt = arg.find(':');
    if (atPos != std::string_view::npos &&
        (slashBeforeAt == std::string_view::npos || atPos < slashBeforeAt) &&
        (colonBeforeAt == std::string_view::npos || atPos < colonBeforeAt)) {
        userPrefix = arg.substr(0, atPos);
        scanPos = atPos + 1;
    }

    if (scanPos < arg.size() && arg[scanPos] == '[') {
        const size_t closeBracket = arg.find(']', scanPos + 1);
        if (closeBracket == std::string_view::npos) {
            out.isRemote = false;
            out.path = std::string(arg);
            return true;
        }
        if (closeBracket + 1 >= arg.size() || arg[closeBracket + 1] != ':') {
            out.isRemote = false;
            out.path = std::string(arg);
            return true;
        }

        const std::string_view bracketHost = arg.substr(scanPos, closeBracket - scanPos + 1);
        const size_t afterFirstColon = closeBracket + 2;
        const size_t secondColon = arg.find(':', afterFirstColon);
        const size_t nextSlash = arg.find_first_of("/\\", afterFirstColon);

        std::string target = std::string(bracketHost);
        std::string_view remotePath;
        uint16_t port = 0;
        if (secondColon != std::string_view::npos &&
            (nextSlash == std::string_view::npos || secondColon < nextSlash) &&
            ParseStrictDecimalPort(arg.substr(afterFirstColon, secondColon - afterFirstColon), port)) {
            target += ":" + std::string(arg.substr(afterFirstColon, secondColon - afterFirstColon));
            remotePath = arg.substr(secondColon + 1);
        } else {
            remotePath = arg.substr(afterFirstColon);
        }

        if (bracketHost.size() <= 2) {
            return false;
        }
        out.isRemote = true;
        out.user = std::string(userPrefix);
        out.target = std::move(target);
        out.path = remotePath.empty() ? "." : std::string(remotePath);
        return true;
    }

    // Scan for ':' before any '/' or '\'
    const size_t firstSlash = arg.find_first_of("/\\");
    const size_t firstColon = arg.find(':');
    if (firstColon == std::string_view::npos ||
        (firstSlash != std::string_view::npos && firstColon > firstSlash)) {
        out.isRemote = false;
        out.path = std::string(arg);
        return true;
    }

    std::string_view hostPart;
    std::string_view remotePath;
    const size_t secondColon = arg.find(':', firstColon + 1);
    uint16_t directPort = 0;
    if (secondColon != std::string_view::npos &&
        (firstSlash == std::string_view::npos || secondColon < firstSlash) &&
        ParseStrictDecimalPort(arg.substr(firstColon + 1, secondColon - firstColon - 1), directPort)) {
        hostPart = arg.substr(0, secondColon);
        remotePath = arg.substr(secondColon + 1);
    } else {
        hostPart = arg.substr(0, firstColon);
        remotePath = arg.substr(firstColon + 1);
    }

    std::string_view user;
    std::string_view target = hostPart;
    const size_t hostAt = hostPart.find('@');
    if (hostAt != std::string_view::npos) {
        user = hostPart.substr(0, hostAt);
        target = hostPart.substr(hostAt + 1);
    }
    if (target.empty()) {
        return false;
    }

    out.isRemote = true;
    out.user = std::string(user);
    out.target = std::string(target);
    out.path = remotePath.empty() ? "." : std::string(remotePath);
    return true;
}

bool PlanScpTransfer(std::string_view srcArg, std::string_view dstArg, ScpTransferPlan& outPlan, std::string& errMsg) {
    outPlan = {};
    ScpEndpointSpec srcSpec{};
    ScpEndpointSpec dstSpec{};
    if (!ParseScpTarget(srcArg, srcSpec)) {
        errMsg = "Invalid SCP source specification: '" + std::string(srcArg) + "'";
        return false;
    }
    if (!ParseScpTarget(dstArg, dstSpec)) {
        errMsg = "Invalid SCP destination specification: '" + std::string(dstArg) + "'";
        return false;
    }

    if (!srcSpec.isRemote && !dstSpec.isRemote) {
        errMsg = "Neither source nor destination specifies a remote host (use host:/path)";
        return false;
    }
    if (srcSpec.isRemote && dstSpec.isRemote) {
        errMsg = "Remote-to-remote SCP transfer is not supported";
        return false;
    }

    if (!srcSpec.isRemote && dstSpec.isRemote) {
        outPlan.direction = ScpDirection::kUpload;
        outPlan.remoteUser = std::move(dstSpec.user);
        outPlan.remoteTarget = std::move(dstSpec.target);
        outPlan.localPath = std::move(srcSpec.path);
        outPlan.remotePath = std::move(dstSpec.path);
    } else {
        outPlan.direction = ScpDirection::kDownload;
        outPlan.remoteUser = std::move(srcSpec.user);
        outPlan.remoteTarget = std::move(srcSpec.target);
        outPlan.remotePath = std::move(srcSpec.path);
        outPlan.localPath = std::move(dstSpec.path);
    }
    return true;
}

bool IsSafeRemoteEntryName(std::string_view name) noexcept {
    if (name.empty() || name == "." || name == "..") {
        return false;
    }
    for (char ch : name) {
        if (ch == '/' || ch == '\\' || ch == '\0') {
            return false;
        }
    }
    return true;
}

bool ResolveSafeLocalChildPath(const std::filesystem::path& baseDir, std::string_view entryName,
                               std::filesystem::path& outChild) {
    if (!IsSafeRemoteEntryName(entryName)) {
        return false;
    }
    const std::filesystem::path normBase = baseDir.lexically_normal();
    const std::filesystem::path candidate = (normBase / PathFromUtf8(entryName)).lexically_normal();
    const std::filesystem::path rel = candidate.lexically_relative(normBase);
    if (rel.empty() || rel == "." || rel == "..") {
        return false;
    }
    for (const auto& part : rel) {
        if (part == "..") {
            return false;
        }
    }
    outChild = candidate;
    return true;
}

std::string NormalizeRemotePath(std::string_view cwd, std::string_view input) {
    std::string combined;
    const bool isAbs = (!input.empty() && input.front() == '/');
    if (isAbs) {
        combined = std::string(input);
    } else if (!cwd.empty() && cwd != ".") {
        combined = RemoteDirJoin(cwd, input);
    } else {
        combined = std::string(input);
    }

    const bool leadingSlash = (!combined.empty() && combined.front() == '/');
    std::vector<std::string_view> parts;
    size_t i = 0;
    while (i < combined.size()) {
        while (i < combined.size() && combined[i] == '/') {
            ++i;
        }
        const size_t start = i;
        while (i < combined.size() && combined[i] != '/') {
            ++i;
        }
        if (i > start) {
            const std::string_view tok(combined.data() + start, i - start);
            if (tok == ".") {
                continue;
            }
            if (tok == "..") {
                if (!parts.empty() && parts.back() != "..") {
                    parts.pop_back();
                } else if (!leadingSlash) {
                    parts.push_back(tok);
                }
            } else {
                parts.push_back(tok);
            }
        }
    }

    if (parts.empty()) {
        return leadingSlash ? "/" : ".";
    }
    std::string result = leadingSlash ? "/" : "";
    for (size_t idx = 0; idx < parts.size(); ++idx) {
        if (idx > 0) {
            result.push_back('/');
        }
        result.append(parts[idx]);
    }
    return result;
}

bool TokenizeSftpCommand(std::string_view line, std::vector<std::string>& outTokens, std::string& errMsg) {
    outTokens.clear();
    errMsg.clear();

    if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
    }

    bool inToken = false;
    bool inSingle = false;
    bool inDouble = false;
    bool escaped = false;
    std::string current;

    for (size_t i = 0; i < line.size(); ++i) {
        const char ch = line[i];
        if (escaped) {
            current.push_back(ch);
            escaped = false;
            inToken = true;
            continue;
        }
        if (inSingle) {
            if (ch == '\'') {
                inSingle = false;
            } else {
                current.push_back(ch);
            }
            continue;
        }
        if (inDouble) {
            if (ch == '\\') {
                if (i + 1 < line.size() && (line[i + 1] == '"' || line[i + 1] == '\\')) {
                    escaped = true;
                } else {
                    current.push_back(ch);
                }
            } else if (ch == '"') {
                inDouble = false;
            } else {
                current.push_back(ch);
            }
            continue;
        }

        if (ch == '\\') {
            escaped = true;
            inToken = true;
            continue;
        }
        if (ch == '\'') {
            inSingle = true;
            inToken = true;
            continue;
        }
        if (ch == '"') {
            inDouble = true;
            inToken = true;
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(ch))) {
            if (inToken) {
                outTokens.push_back(std::move(current));
                current.clear();
                inToken = false;
            }
            continue;
        }
        current.push_back(ch);
        inToken = true;
    }

    if (escaped) {
        current.push_back('\\');
        inToken = true;
    }
    if (inSingle || inDouble) {
        errMsg = "Unclosed quote in SFTP command";
        return false;
    }
    if (inToken) {
        outTokens.push_back(std::move(current));
    }
    return true;
}

SshSftpClient::SshSftpClient(SshClient& sshClient, std::atomic<bool>& runningFlag)
    : m_sshClient(sshClient), m_running(runningFlag) {
    std::error_code ec;
    m_localCwd = std::filesystem::current_path(ec);
    if (ec || m_localCwd.empty()) {
        m_localCwd = ".";
    }
}

SshSftpClient::~SshSftpClient() {
    shutdown();
}

template <typename Fn>
int SshSftpClient::callBlockingRc(Fn&& fn) {
    int rc = 0;
    while (true) {
        const uint64_t gen = m_sshClient.activity().generation();
        rc = fn();
        if (rc != LIBSSH2_ERROR_EAGAIN) {
            break;
        }
        if (!m_running.load() || m_sshClient.streamClosed()) {
            return LIBSSH2_ERROR_SOCKET_DISCONNECT;
        }
        m_sshClient.activity().wait(gen, std::chrono::milliseconds(50));
    }
    return rc;
}

template <typename Ptr, typename Fn>
Ptr* SshSftpClient::callBlockingPtr(Fn&& fn) {
    Ptr* ptr = nullptr;
    while (true) {
        const uint64_t gen = m_sshClient.activity().generation();
        ptr = fn();
        if (ptr != nullptr) {
            break;
        }
        if (libssh2_session_last_errno(m_sshClient.session()) != LIBSSH2_ERROR_EAGAIN) {
            break;
        }
        if (!m_running.load() || m_sshClient.streamClosed()) {
            break;
        }
        m_sshClient.activity().wait(gen, std::chrono::milliseconds(50));
    }
    return ptr;
}

bool SshSftpClient::init() {
    if (m_sftp != nullptr) {
        return true;
    }
    LIBSSH2_SESSION* sess = m_sshClient.session();
    if (sess == nullptr) {
        return false;
    }

    m_sftp = callBlockingPtr<LIBSSH2_SFTP>([&]() { return libssh2_sftp_init(sess); });
    if (m_sftp == nullptr) {
        char* errMsg = nullptr;
        libssh2_session_last_error(sess, &errMsg, nullptr, 0);
        ErrUtf8() << "[molessh] Failed to initialize SFTP subsystem: "
                  << (errMsg ? errMsg : "unknown SSH error") << "\n";
        return false;
    }

    char pwdBuf[4096]{};
    const int rc = callBlockingRc([&]() {
        return libssh2_sftp_realpath(m_sftp, ".", pwdBuf, sizeof(pwdBuf) - 1);
    });
    if (rc > 0) {
        pwdBuf[rc] = '\0';
        m_remoteCwd = pwdBuf;
    } else {
        m_remoteCwd = "/";
    }
    return true;
}

void SshSftpClient::shutdown() {
    if (m_sftp != nullptr) {
        LIBSSH2_SESSION* sess = m_sshClient.session();
        if (sess != nullptr && !m_sshClient.streamClosed()) {
            // Best-effort non-blocking shutdown with bounded retries
            for (int i = 0; i < 40; ++i) {
                const uint64_t gen = m_sshClient.activity().generation();
                const int rc = libssh2_sftp_shutdown(m_sftp);
                if (rc != LIBSSH2_ERROR_EAGAIN) {
                    break;
                }
                m_sshClient.activity().wait(gen, std::chrono::milliseconds(25));
            }
        } else {
            libssh2_sftp_shutdown(m_sftp);
        }
        m_sftp = nullptr;
    }
}

std::string SshSftpClient::lastSftpErrorString() const {
    if (m_sftp != nullptr && libssh2_session_last_errno(m_sshClient.session()) == LIBSSH2_ERROR_SFTP_PROTOCOL) {
        const unsigned long code = libssh2_sftp_last_error(m_sftp);
        return std::string(SftpStatusName(code)) + " (SFTP code " + std::to_string(code) + ")";
    }
    char* errMsg = nullptr;
    libssh2_session_last_error(m_sshClient.session(), &errMsg, nullptr, 0);
    return (errMsg && *errMsg) ? std::string(errMsg) : "unknown SFTP error";
}

bool SshSftpClient::closeHandle(LIBSSH2_SFTP_HANDLE* handle) {
    if (handle == nullptr) {
        return true;
    }
    const int rc = callBlockingRc([&]() { return libssh2_sftp_close_handle(handle); });
    return rc == 0;
}

bool SshSftpClient::statRemote(const std::string& remotePath, LIBSSH2_SFTP_ATTRIBUTES& attrs, unsigned long* sftpErr) {
    attrs = {};
    const int rc = callBlockingRc([&]() { return libssh2_sftp_stat(m_sftp, remotePath.c_str(), &attrs); });
    if (rc != 0) {
        if (sftpErr != nullptr) {
            *sftpErr = (libssh2_session_last_errno(m_sshClient.session()) == LIBSSH2_ERROR_SFTP_PROTOCOL)
                           ? libssh2_sftp_last_error(m_sftp)
                           : 0;
        }
        return false;
    }
    return true;
}

bool SshSftpClient::ensureRemoteDir(const std::string& remoteDir, unsigned long mode) {
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    if (statRemote(remoteDir, attrs)) {
        if (LIBSSH2_SFTP_S_ISDIR(attrs.permissions)) {
            return true;
        }
        ErrUtf8() << "[molessh] Remote path exists and is not a directory: " << remoteDir << "\n";
        return false;
    }

    const int rc = callBlockingRc([&]() { return libssh2_sftp_mkdir(m_sftp, remoteDir.c_str(), static_cast<long>(mode)); });
    if (rc == 0) {
        return true;
    }
    if (statRemote(remoteDir, attrs) && LIBSSH2_SFTP_S_ISDIR(attrs.permissions)) {
        return true;
    }
    ErrUtf8() << "[molessh] Failed to create remote directory '" << remoteDir << "': " << lastSftpErrorString()
              << "\n";
    return false;
}

bool SshSftpClient::uploadFile(const std::filesystem::path& localFile, const std::string& remotePath, bool preserve,
                               bool resume, bool quiet) {
    std::error_code ec;
    if (!std::filesystem::exists(localFile, ec)) {
        ErrUtf8() << "[molessh] Local file not found: " << PathToUtf8(localFile) << "\n";
        return false;
    }
    if (std::filesystem::is_directory(localFile, ec)) {
        ErrUtf8() << "[molessh] '" << PathToUtf8(localFile) << "' is a directory (use -r to transfer recursively)\n";
        return false;
    }

    uint64_t localSize = 0;
    uint32_t localMode = 0644;
    time_t localMtime = 0;
    if (!GetLocalFileStats(localFile, localSize, localMode, localMtime)) {
        ErrUtf8() << "[molessh] Failed to stat local file: " << PathToUtf8(localFile) << "\n";
        return false;
    }

    const std::string localFileNameUtf8 = PathToUtf8(localFile.filename());
    std::string targetRemote = remotePath;
    if (!targetRemote.empty() && targetRemote.back() == '/') {
        targetRemote += localFileNameUtf8;
    } else {
        LIBSSH2_SFTP_ATTRIBUTES targetAttrs{};
        if (statRemote(targetRemote, targetAttrs) && LIBSSH2_SFTP_S_ISDIR(targetAttrs.permissions)) {
            targetRemote = RemoteDirJoin(targetRemote, localFileNameUtf8);
        }
    }

    std::ifstream ifs(localFile, std::ios::binary);
    if (!ifs.is_open()) {
        ErrUtf8() << "[molessh] Cannot open local file for reading: " << PathToUtf8(localFile) << "\n";
        return false;
    }

    uint64_t resumeOffset = 0;
    unsigned long openFlags = LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC;
    if (resume) {
        LIBSSH2_SFTP_ATTRIBUTES existing{};
        if (statRemote(targetRemote, existing) && !LIBSSH2_SFTP_S_ISDIR(existing.permissions) &&
            (existing.flags & LIBSSH2_SFTP_ATTR_SIZE) != 0) {
            if (existing.filesize == localSize) {
                if (!quiet) {
                    ErrUtf8() << "[molessh] Remote file already complete (" << localSize
                              << " bytes): " << targetRemote << "\n";
                }
                return true;
            }
            if (existing.filesize > 0 && existing.filesize < localSize) {
                resumeOffset = existing.filesize;
                openFlags = LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT;
            }
        }
    }

    const long createMode = preserve ? static_cast<long>(localMode & 0777) : 0644L;
    LIBSSH2_SFTP_HANDLE* handle = callBlockingPtr<LIBSSH2_SFTP_HANDLE>([&]() {
        return libssh2_sftp_open(m_sftp, targetRemote.c_str(), openFlags, createMode);
    });
    if (handle == nullptr) {
        ErrUtf8() << "[molessh] Failed to open remote file '" << targetRemote << "' for upload: "
                  << lastSftpErrorString() << "\n";
        return false;
    }

    const bool showTtyProgress = !quiet && IsStderrTty();
    const std::string displayName = localFileNameUtf8;

    SftpUploadCallbacks callbacks{};
    callbacks.writeChunk = [&](const char* data, size_t len, std::string& writeErr) -> int64_t {
        ssize_t wrote = 0;
        while (true) {
            const uint64_t gen = m_sshClient.activity().generation();
            wrote = libssh2_sftp_write(handle, data, len);
            if (wrote != LIBSSH2_ERROR_EAGAIN) {
                break;
            }
            if (!m_running.load() || m_sshClient.streamClosed()) {
                wrote = LIBSSH2_ERROR_SOCKET_DISCONNECT;
                break;
            }
            m_sshClient.activity().wait(gen, std::chrono::milliseconds(50));
        }
        if (wrote <= 0) {
            writeErr = lastSftpErrorString();
        }
        return static_cast<int64_t>(wrote);
    };
    callbacks.closeRemote = [&](std::string& closeErr) -> bool {
        if (!closeHandle(handle)) {
            closeErr = lastSftpErrorString();
            handle = nullptr;
            return false;
        }
        handle = nullptr;
        return true;
    };
    if (showTtyProgress) {
        callbacks.onProgress = [&](uint64_t sentBytes, uint64_t total, double elapsedSec, bool finalLine) {
            PrintProgressLine(displayName, sentBytes, total, elapsedSec, finalLine);
        };
    }

    uint64_t totalSent = resumeOffset;
    std::string xferErr;
    if (!ExecuteSftpUploadTransfer(ifs, localSize, resumeOffset, m_running, callbacks, totalSent, xferErr)) {
        ErrUtf8() << "\n[molessh] Failed uploading '" << PathToUtf8(localFile) << "' -> '" << targetRemote
                  << "': " << xferErr << "\n";
        return false;
    }

    if (preserve) {
        LIBSSH2_SFTP_ATTRIBUTES setAttrs{};
        setAttrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS | LIBSSH2_SFTP_ATTR_ACMODTIME;
        setAttrs.permissions = localMode & 0777;
        setAttrs.atime = static_cast<unsigned long>(localMtime);
        setAttrs.mtime = static_cast<unsigned long>(localMtime);
        (void)callBlockingRc([&]() { return libssh2_sftp_setstat(m_sftp, targetRemote.c_str(), &setAttrs); });
    }

    if (!showTtyProgress && !quiet) {
        ErrUtf8() << "[molessh] Uploaded " << PathToUtf8(localFile) << " -> " << targetRemote << " ("
                  << FormatHumanBytes(totalSent) << ")\n";
    }
    return true;
}

bool SshSftpClient::downloadFile(const std::string& remotePath, const std::filesystem::path& localTarget, bool preserve,
                                 bool resume, bool quiet) {
    LIBSSH2_SFTP_ATTRIBUTES remoteAttrs{};
    if (!statRemote(remotePath, remoteAttrs)) {
        ErrUtf8() << "[molessh] Failed to stat remote path '" << remotePath << "': " << lastSftpErrorString()
                  << "\n";
        return false;
    }
    if (LIBSSH2_SFTP_S_ISDIR(remoteAttrs.permissions)) {
        ErrUtf8() << "[molessh] Remote path '" << remotePath
                  << "' is a directory (use -r to download recursively)\n";
        return false;
    }

    const std::string remoteFileName = RemoteBaseName(remotePath);
    if (!IsSafeRemoteEntryName(remoteFileName)) {
        ErrUtf8() << "[molessh] Refusing unsafe remote filename '" << remoteFileName << "'\n";
        return false;
    }

    std::filesystem::path destPath = localTarget;
    std::error_code ec;
    const std::string targetStr = PathToUtf8(localTarget);
    const bool trailingSep = !targetStr.empty() && (targetStr.back() == '/' || targetStr.back() == '\\');
    if (std::filesystem::is_directory(localTarget, ec) || trailingSep) {
        if (!ResolveSafeLocalChildPath(localTarget, remoteFileName, destPath)) {
            ErrUtf8() << "[molessh] Refusing unsafe destination path for '" << remoteFileName << "'\n";
            return false;
        }
    }

    const uint64_t totalSize = (remoteAttrs.flags & LIBSSH2_SFTP_ATTR_SIZE) != 0 ? remoteAttrs.filesize : 0;
    const bool showTtyProgress = !quiet && IsStderrTty();

    LIBSSH2_SFTP_HANDLE* handle = nullptr;
    SftpDownloadCallbacks callbacks{};
    callbacks.openRemote = [&](uint64_t seekOffset, std::string& openErr) -> bool {
        handle = callBlockingPtr<LIBSSH2_SFTP_HANDLE>([&]() {
            return libssh2_sftp_open(m_sftp, remotePath.c_str(), LIBSSH2_FXF_READ, 0);
        });
        if (handle == nullptr) {
            openErr = "Failed to open remote file '" + remotePath + "': " + lastSftpErrorString();
            return false;
        }
        if (seekOffset > 0) {
            libssh2_sftp_seek64(handle, seekOffset);
        }
        return true;
    };
    callbacks.readChunk = [&](char* dst, size_t cap, std::string& readErr) -> int64_t {
        ssize_t nRead = 0;
        while (true) {
            const uint64_t gen = m_sshClient.activity().generation();
            nRead = libssh2_sftp_read(handle, dst, cap);
            if (nRead != LIBSSH2_ERROR_EAGAIN) {
                break;
            }
            if (!m_running.load() || m_sshClient.streamClosed()) {
                nRead = LIBSSH2_ERROR_SOCKET_DISCONNECT;
                break;
            }
            m_sshClient.activity().wait(gen, std::chrono::milliseconds(50));
        }
        if (nRead < 0) {
            readErr = "SFTP read failed for '" + remotePath + "': " + lastSftpErrorString();
        }
        return static_cast<int64_t>(nRead);
    };
    callbacks.closeRemote = [&](std::string& closeErr) -> bool {
        if (handle == nullptr) {
            return true;
        }
        if (!closeHandle(handle)) {
            closeErr = lastSftpErrorString();
            handle = nullptr;
            return false;
        }
        handle = nullptr;
        return true;
    };
    if (showTtyProgress) {
        callbacks.onProgress = [&](uint64_t readBytes, uint64_t total, double elapsedSec, bool finalLine) {
            PrintProgressLine(remoteFileName, readBytes, total, elapsedSec, finalLine);
        };
    }

    uint64_t totalRead = 0;
    bool alreadyComplete = false;
    std::string xferErr;
    if (!ExecuteSftpDownloadTransfer(destPath, totalSize, resume, m_running, callbacks, totalRead, alreadyComplete,
                                     xferErr)) {
        ErrUtf8() << "\n[molessh] " << xferErr << "\n";
        return false;
    }

    const std::filesystem::path absPath = std::filesystem::absolute(destPath, ec);
    const std::string displayPath = ec ? PathToUtf8(destPath) : PathToUtf8(absPath);
    if (alreadyComplete) {
        if (!quiet) {
            ErrUtf8() << "[molessh] Local file already complete (" << totalRead << " bytes): " << displayPath << "\n";
        }
        return true;
    }

    if (preserve) {
        const unsigned long perms = (remoteAttrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) ? remoteAttrs.permissions : 0;
        const unsigned long mtime = (remoteAttrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) ? remoteAttrs.mtime : 0;
        const unsigned long atime = (remoteAttrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) ? remoteAttrs.atime : 0;
        ApplyLocalFileAttributes(destPath, perms, mtime, atime);
    }

    if (showTtyProgress) {
        ErrUtf8() << "[molessh] Saved to " << displayPath << "\n";
    } else if (!quiet) {
        ErrUtf8() << "[molessh] Downloaded " << remotePath << " -> " << displayPath << " ("
                  << FormatHumanBytes(totalRead) << ")\n";
    }
    return true;
}

bool SshSftpClient::uploadRecursive(const std::filesystem::path& localDir, const std::string& remoteDir, bool preserve,
                                    bool resume, bool quiet, int depth) {
    if (depth > kMaxRecursionDepth) {
        ErrUtf8() << "[molessh] Maximum recursion depth exceeded at local directory: " << PathToUtf8(localDir) << "\n";
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::is_directory(localDir, ec)) {
        return uploadFile(localDir, remoteDir, preserve, resume, quiet);
    }

    unsigned long dirMode = 0755;
    uint64_t dummySize = 0;
    uint32_t localMode = 0755;
    time_t localMtime = 0;
    if (preserve && GetLocalFileStats(localDir, dummySize, localMode, localMtime)) {
        dirMode = localMode & 0777;
    }
    if (!ensureRemoteDir(remoteDir, dirMode)) {
        return false;
    }

    for (const auto& entry : std::filesystem::directory_iterator(localDir, ec)) {
        if (!m_running.load()) {
            return false;
        }
        if (entry.is_symlink(ec)) {
            continue;
        }
        const std::string name = PathToUtf8(entry.path().filename());
        const std::string childRemote = RemoteDirJoin(remoteDir, name);
        if (entry.is_directory(ec)) {
            if (!uploadRecursive(entry.path(), childRemote, preserve, resume, quiet, depth + 1)) {
                return false;
            }
        } else if (entry.is_regular_file(ec)) {
            if (!uploadFile(entry.path(), childRemote, preserve, resume, quiet)) {
                return false;
            }
        }
    }
    if (ec) {
        ErrUtf8() << "[molessh] Error enumerating local directory '" << PathToUtf8(localDir) << "': " << molessh::SystemErrorMessage(ec)
                  << "\n";
        return false;
    }
    return true;
}

bool SshSftpClient::downloadRecursive(const std::string& remoteDir, const std::filesystem::path& localDir,
                                      bool preserve, bool resume, bool quiet, int depth) {
    if (depth > kMaxRecursionDepth) {
        ErrUtf8() << "[molessh] Maximum recursion depth exceeded at remote directory: " << remoteDir << "\n";
        return false;
    }

    LIBSSH2_SFTP_ATTRIBUTES rootAttrs{};
    if (!statRemote(remoteDir, rootAttrs)) {
        ErrUtf8() << "[molessh] Failed to stat remote directory '" << remoteDir << "': " << lastSftpErrorString()
                  << "\n";
        return false;
    }
    if (!LIBSSH2_SFTP_S_ISDIR(rootAttrs.permissions)) {
        return downloadFile(remoteDir, localDir, preserve, resume, quiet);
    }

    std::error_code ec;
    std::filesystem::create_directories(localDir, ec);
    if (ec) {
        ErrUtf8() << "[molessh] Failed to create local directory '" << PathToUtf8(localDir) << "': " << molessh::SystemErrorMessage(ec)
                  << "\n";
        return false;
    }

    LIBSSH2_SFTP_HANDLE* dirHandle =
        callBlockingPtr<LIBSSH2_SFTP_HANDLE>([&]() { return libssh2_sftp_opendir(m_sftp, remoteDir.c_str()); });
    if (dirHandle == nullptr) {
        ErrUtf8() << "[molessh] Failed to open remote directory '" << remoteDir << "': " << lastSftpErrorString()
                  << "\n";
        return false;
    }

    struct RemoteEntry {
        std::string name;
        bool isDir{false};
        bool isSymlink{false};
    };
    std::vector<RemoteEntry> entries;

    char nameBuf[1024]{};
    char longEntry[2048]{};
    while (m_running.load()) {
        LIBSSH2_SFTP_ATTRIBUTES entryAttrs{};
        const int rc = callBlockingRc([&]() {
            return libssh2_sftp_readdir_ex(dirHandle, nameBuf, sizeof(nameBuf) - 1, longEntry, sizeof(longEntry) - 1,
                                           &entryAttrs);
        });
        if (rc == 0) {
            break;
        }
        if (rc < 0) {
            ErrUtf8() << "[molessh] Failed reading remote directory '" << remoteDir << "': " << lastSftpErrorString()
                      << "\n";
            closeHandle(dirHandle);
            return false;
        }

        const std::string entryName(nameBuf, static_cast<size_t>(rc));
        if (entryName == "." || entryName == "..") {
            continue;
        }
        if (!IsSafeRemoteEntryName(entryName)) {
            ErrUtf8() << "[molessh] Rejected unsafe remote entry name in '" << remoteDir << "': '" << entryName
                      << "'\n";
            closeHandle(dirHandle);
            return false;
        }

        RemoteEntry re{};
        re.name = entryName;
        re.isDir = LIBSSH2_SFTP_S_ISDIR(entryAttrs.permissions);
        re.isSymlink = LIBSSH2_SFTP_S_ISLNK(entryAttrs.permissions);
        entries.push_back(std::move(re));
    }

    closeHandle(dirHandle);

    for (const auto& entry : entries) {
        if (!m_running.load()) {
            return false;
        }
        if (entry.isSymlink) {
            continue;
        }
        std::filesystem::path localChild;
        if (!ResolveSafeLocalChildPath(localDir, entry.name, localChild)) {
            ErrUtf8() << "[molessh] Path traversal check blocked entry '" << entry.name << "'\n";
            return false;
        }
        const std::string remoteChild = RemoteDirJoin(remoteDir, entry.name);
        if (entry.isDir) {
            if (!downloadRecursive(remoteChild, localChild, preserve, resume, quiet, depth + 1)) {
                return false;
            }
        } else {
            if (!downloadFile(remoteChild, localChild, preserve, resume, quiet)) {
                return false;
            }
        }
    }
    return true;
}

bool SshSftpClient::runScp(const ScpTransferPlan& plan) {
    if (m_sftp == nullptr) {
        return false;
    }

    const std::filesystem::path expandedLocal = PathFromUtf8(ConfigManager::ExpandUserPath(plan.localPath));
    std::error_code ec;

    if (plan.direction == ScpDirection::kUpload) {
        if (!std::filesystem::exists(expandedLocal, ec)) {
            ErrUtf8() << "[molessh] Local path not found: " << PathToUtf8(expandedLocal) << "\n";
            return false;
        }
        const bool isDir = std::filesystem::is_directory(expandedLocal, ec);
        if (isDir) {
            if (!plan.recursive) {
                ErrUtf8() << "[molessh] '" << PathToUtf8(expandedLocal)
                          << "' is a directory (pass -r to upload recursively)\n";
                return false;
            }
            std::string remoteTarget = plan.remotePath;
            LIBSSH2_SFTP_ATTRIBUTES attrs{};
            if (remoteTarget == "." ||
                (!remoteTarget.empty() && remoteTarget.back() == '/') ||
                (statRemote(remoteTarget, attrs) && LIBSSH2_SFTP_S_ISDIR(attrs.permissions))) {
                const std::string base = PathToUtf8(expandedLocal.filename());
                if (!base.empty() && base != "." && base != "..") {
                    remoteTarget = RemoteDirJoin(remoteTarget, base);
                }
            }
            return uploadRecursive(expandedLocal, remoteTarget, plan.preserve, plan.resume, plan.quiet);
        }
        return uploadFile(expandedLocal, plan.remotePath, plan.preserve, plan.resume, plan.quiet);
    }

    // Download
    LIBSSH2_SFTP_ATTRIBUTES remoteAttrs{};
    if (!statRemote(plan.remotePath, remoteAttrs)) {
        ErrUtf8() << "[molessh] Remote path not found '" << plan.remotePath << "': " << lastSftpErrorString() << "\n";
        return false;
    }
    if (LIBSSH2_SFTP_S_ISDIR(remoteAttrs.permissions)) {
        if (!plan.recursive) {
            ErrUtf8() << "[molessh] '" << plan.remotePath
                      << "' is a directory (pass -r to download recursively)\n";
            return false;
        }
        std::filesystem::path targetLocalDir = expandedLocal;
        if (std::filesystem::is_directory(expandedLocal, ec) ||
            (!plan.localPath.empty() && (plan.localPath.back() == '/' || plan.localPath.back() == '\\'))) {
            const std::string base = RemoteBaseName(plan.remotePath);
            if (IsSafeRemoteEntryName(base)) {
                std::filesystem::path joined;
                if (!ResolveSafeLocalChildPath(expandedLocal, base, joined)) {
                    ErrUtf8() << "[molessh] Refusing unsafe local target directory name: '" << base << "'\n";
                    return false;
                }
                targetLocalDir = joined;
            }
        }
        return downloadRecursive(plan.remotePath, targetLocalDir, plan.preserve, plan.resume, plan.quiet);
    }

    return downloadFile(plan.remotePath, expandedLocal, plan.preserve, plan.resume, plan.quiet);
}

bool SshSftpClient::executeSftpCommand(const std::vector<std::string>& tokens, bool quiet, bool& shouldExit) {
    shouldExit = false;
    if (tokens.empty()) {
        return true;
    }

    std::string cmd = tokens[0];
    std::transform(cmd.begin(), cmd.end(), cmd.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    if (cmd == "exit" || cmd == "quit" || cmd == "bye") {
        shouldExit = true;
        return true;
    }
    if (cmd == "help" || cmd == "?") {
        PrintSftpHelp();
        return true;
    }
    if (cmd == "pwd") {
        OutUtf8() << "Remote working directory: " << m_remoteCwd << "\n";
        return true;
    }
    if (cmd == "lpwd") {
        std::error_code ec;
        OutUtf8() << "Local working directory: " << PathToUtf8(std::filesystem::absolute(m_localCwd, ec)) << "\n";
        return true;
    }
    if (cmd == "cd") {
        const std::string target = tokens.size() >= 2 ? NormalizeRemotePath(m_remoteCwd, tokens[1]) : ".";
        char resolvedBuf[4096]{};
        const int rc = callBlockingRc([&]() {
            return libssh2_sftp_realpath(m_sftp, target.c_str(), resolvedBuf, sizeof(resolvedBuf) - 1);
        });
        if (rc <= 0) {
            ErrUtf8() << "cd: '" << target << "': " << lastSftpErrorString() << "\n";
            return false;
        }
        resolvedBuf[rc] = '\0';
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        if (!statRemote(resolvedBuf, attrs)) {
            ErrUtf8() << "cd: '" << resolvedBuf << "': " << lastSftpErrorString() << "\n";
            return false;
        }
        if (!LIBSSH2_SFTP_S_ISDIR(attrs.permissions)) {
            ErrUtf8() << "cd: '" << resolvedBuf << "': Not a directory\n";
            return false;
        }
        m_remoteCwd = resolvedBuf;
        return true;
    }
    if (cmd == "lcd") {
        const std::string raw = tokens.size() >= 2 ? ConfigManager::ExpandUserPath(tokens[1]) : ConfigManager::ExpandUserPath("~");
        const std::filesystem::path rawPath = PathFromUtf8(raw);
        const std::filesystem::path candidate = rawPath.is_absolute() ? rawPath : (m_localCwd / rawPath);
        std::error_code ec;
        if (!std::filesystem::is_directory(candidate, ec)) {
            ErrUtf8() << "lcd: '" << PathToUtf8(candidate) << "': No such directory\n";
            return false;
        }
        m_localCwd = std::filesystem::weakly_canonical(candidate, ec);
        if (ec) {
            m_localCwd = candidate.lexically_normal();
        }
        return true;
    }
    if (cmd == "ls") {
        bool longFormat = false;
        std::string targetArg;
        for (size_t i = 1; i < tokens.size(); ++i) {
            if (tokens[i] == "-l" || tokens[i] == "-la" || tokens[i] == "-al") {
                longFormat = true;
            } else if (targetArg.empty()) {
                targetArg = tokens[i];
            } else {
                ErrUtf8() << "ls: too many arguments\n";
                return false;
            }
        }
        const std::string target = targetArg.empty() ? m_remoteCwd : NormalizeRemotePath(m_remoteCwd, targetArg);
        LIBSSH2_SFTP_HANDLE* dirHandle =
            callBlockingPtr<LIBSSH2_SFTP_HANDLE>([&]() { return libssh2_sftp_opendir(m_sftp, target.c_str()); });
        if (dirHandle == nullptr) {
            ErrUtf8() << "ls: cannot access '" << target << "': " << lastSftpErrorString() << "\n";
            return false;
        }

        struct EntryRow {
            std::string name;
            std::string longEntry;
            LIBSSH2_SFTP_ATTRIBUTES attrs{};
        };
        std::vector<EntryRow> rows;
        char nameBuf[1024]{};
        char longBuf[2048]{};
        while (m_running.load()) {
            LIBSSH2_SFTP_ATTRIBUTES attrs{};
            const int rc = callBlockingRc([&]() {
                return libssh2_sftp_readdir_ex(dirHandle, nameBuf, sizeof(nameBuf) - 1, longBuf, sizeof(longBuf) - 1,
                                               &attrs);
            });
            if (rc <= 0) {
                break;
            }
            EntryRow row;
            row.name.assign(nameBuf, static_cast<size_t>(rc));
            row.longEntry = longBuf;
            row.attrs = attrs;
            rows.push_back(std::move(row));
        }
        closeHandle(dirHandle);

        std::sort(rows.begin(), rows.end(), [](const EntryRow& a, const EntryRow& b) { return a.name < b.name; });
        for (const auto& r : rows) {
            if (longFormat) {
                if (!r.longEntry.empty()) {
                    OutUtf8() << r.longEntry << "\n";
                } else {
                    const char typeCh = LIBSSH2_SFTP_S_ISDIR(r.attrs.permissions) ? 'd' : '-';
                    OutUtf8() << typeCh << " " << FormatOctalMode(r.attrs.permissions) << " " << std::setw(12)
                              << r.attrs.filesize << " " << r.name << "\n";
                }
            } else if (r.name != "." && r.name != "..") {
                OutUtf8() << r.name << (LIBSSH2_SFTP_S_ISDIR(r.attrs.permissions) ? "/" : "") << "\n";
            }
        }
        return true;
    }
    if (cmd == "lls") {
        std::filesystem::path target =
            tokens.size() >= 2 ? PathFromUtf8(ConfigManager::ExpandUserPath(tokens[1])) : m_localCwd;
        if (!target.is_absolute()) {
            target = m_localCwd / target;
        }
        std::error_code ec;
        if (!std::filesystem::is_directory(target, ec)) {
            ErrUtf8() << "lls: '" << PathToUtf8(target) << "': No such directory\n";
            return false;
        }
        std::vector<std::string> names;
        for (const auto& entry : std::filesystem::directory_iterator(target, ec)) {
            std::string name = PathToUtf8(entry.path().filename());
            if (entry.is_directory(ec)) {
                name.push_back('/');
            }
            names.push_back(std::move(name));
        }
        std::sort(names.begin(), names.end());
        for (const auto& name : names) {
            OutUtf8() << name << "\n";
        }
        return true;
    }
    if (cmd == "mkdir") {
        if (tokens.size() < 2) {
            ErrUtf8() << "Usage: mkdir <remote_path>\n";
            return false;
        }
        const std::string target = NormalizeRemotePath(m_remoteCwd, tokens[1]);
        const int rc = callBlockingRc([&]() { return libssh2_sftp_mkdir(m_sftp, target.c_str(), 0755); });
        if (rc != 0) {
            ErrUtf8() << "mkdir: '" << target << "': " << lastSftpErrorString() << "\n";
            return false;
        }
        return true;
    }
    if (cmd == "rm") {
        if (tokens.size() < 2) {
            ErrUtf8() << "Usage: rm <remote_path>\n";
            return false;
        }
        const std::string target = NormalizeRemotePath(m_remoteCwd, tokens[1]);
        const int rc = callBlockingRc([&]() { return libssh2_sftp_unlink(m_sftp, target.c_str()); });
        if (rc != 0) {
            ErrUtf8() << "rm: '" << target << "': " << lastSftpErrorString() << "\n";
            return false;
        }
        return true;
    }
    if (cmd == "rmdir") {
        if (tokens.size() < 2) {
            ErrUtf8() << "Usage: rmdir <remote_path>\n";
            return false;
        }
        const std::string target = NormalizeRemotePath(m_remoteCwd, tokens[1]);
        const int rc = callBlockingRc([&]() { return libssh2_sftp_rmdir(m_sftp, target.c_str()); });
        if (rc != 0) {
            ErrUtf8() << "rmdir: '" << target << "': " << lastSftpErrorString() << "\n";
            return false;
        }
        return true;
    }
    if (cmd == "mv" || cmd == "rename") {
        if (tokens.size() < 3) {
            ErrUtf8() << "Usage: " << cmd << " <old_path> <new_path>\n";
            return false;
        }
        const std::string src = NormalizeRemotePath(m_remoteCwd, tokens[1]);
        const std::string dst = NormalizeRemotePath(m_remoteCwd, tokens[2]);
        const int rc = callBlockingRc([&]() { return libssh2_sftp_rename(m_sftp, src.c_str(), dst.c_str()); });
        if (rc != 0) {
            ErrUtf8() << cmd << ": " << lastSftpErrorString() << "\n";
            return false;
        }
        return true;
    }
    if (cmd == "stat") {
        if (tokens.size() < 2) {
            ErrUtf8() << "Usage: stat <remote_path>\n";
            return false;
        }
        const std::string target = NormalizeRemotePath(m_remoteCwd, tokens[1]);
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        if (!statRemote(target, attrs)) {
            ErrUtf8() << "stat: '" << target << "': " << lastSftpErrorString() << "\n";
            return false;
        }
        const std::string kind = LIBSSH2_SFTP_S_ISDIR(attrs.permissions)
                                     ? "directory"
                                     : (LIBSSH2_SFTP_S_ISLNK(attrs.permissions) ? "symlink" : "regular file");
        OutUtf8() << "  Path: " << target << "\n"
                  << "  Type: " << kind << "\n"
                  << "  Size: " << attrs.filesize << " bytes\n"
                  << "  Mode: " << FormatOctalMode(attrs.permissions) << "\n"
                  << "   UID: " << attrs.uid << "  GID: " << attrs.gid << "\n"
                  << " MTime: " << attrs.mtime << "\n";
        return true;
    }
    if (cmd == "chmod") {
        if (tokens.size() < 3) {
            ErrUtf8() << "Usage: chmod <octal_mode> <remote_path>\n";
            return false;
        }
        unsigned long mode = 0;
        for (char ch : tokens[1]) {
            if (ch < '0' || ch > '7') {
                ErrUtf8() << "chmod: invalid octal mode '" << tokens[1] << "'\n";
                return false;
            }
            mode = (mode << 3) + static_cast<unsigned long>(ch - '0');
        }
        if (mode > 07777UL) {
            ErrUtf8() << "chmod: mode out of range: '" << tokens[1] << "'\n";
            return false;
        }
        const std::string target = NormalizeRemotePath(m_remoteCwd, tokens[2]);
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        attrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
        attrs.permissions = mode;
        const int rc = callBlockingRc([&]() { return libssh2_sftp_setstat(m_sftp, target.c_str(), &attrs); });
        if (rc != 0) {
            ErrUtf8() << "chmod: '" << target << "': " << lastSftpErrorString() << "\n";
            return false;
        }
        return true;
    }
    if (cmd == "get" || cmd == "put") {
        bool recursive = false;
        bool preserve = false;
        bool resume = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < tokens.size(); ++i) {
            const std::string& arg = tokens[i];
            if (arg == "-r" || arg == "-R") {
                recursive = true;
            } else if (arg == "-p") {
                preserve = true;
            } else if (arg == "-rp" || arg == "-pr") {
                recursive = true;
                preserve = true;
            } else if (arg == "--resume") {
                resume = true;
            } else {
                pos.push_back(arg);
            }
        }
        if (pos.empty() || pos.size() > 2) {
            ErrUtf8() << "Usage: " << cmd << " [-r] [-p] [--resume] <src> [dst]\n";
            return false;
        }

        if (cmd == "get") {
            const std::string remoteSrc = NormalizeRemotePath(m_remoteCwd, pos[0]);
            std::filesystem::path localDst;
            if (pos.size() == 2) {
                localDst = PathFromUtf8(ConfigManager::ExpandUserPath(pos[1]));
                if (!localDst.is_absolute()) {
                    localDst = m_localCwd / localDst;
                }
            } else {
                const std::string base = RemoteBaseName(remoteSrc);
                if (!ResolveSafeLocalChildPath(m_localCwd, base, localDst)) {
                    ErrUtf8() << "get: unsafe remote filename '" << base << "'\n";
                    return false;
                }
            }
            if (recursive) {
                return downloadRecursive(remoteSrc, localDst, preserve, resume, quiet);
            }
            return downloadFile(remoteSrc, localDst, preserve, resume, quiet);
        } else {
            std::filesystem::path localSrc = PathFromUtf8(ConfigManager::ExpandUserPath(pos[0]));
            if (!localSrc.is_absolute()) {
                localSrc = m_localCwd / localSrc;
            }
            const std::string remoteDst =
                pos.size() == 2 ? NormalizeRemotePath(m_remoteCwd, pos[1])
                                : RemoteDirJoin(m_remoteCwd, PathToUtf8(localSrc.filename()));
            if (recursive) {
                return uploadRecursive(localSrc, remoteDst, preserve, resume, quiet);
            }
            return uploadFile(localSrc, remoteDst, preserve, resume, quiet);
        }
    }

    ErrUtf8() << "Invalid SFTP command '" << tokens[0] << "'. Type 'help' for available commands.\n";
    return false;
}

bool SshSftpClient::runSftpShell(const std::string& batchFile, bool quiet) {
    if (m_sftp == nullptr) {
        return false;
    }

    std::ifstream batchStream;
    std::istream* input = &std::cin;
    const bool isBatch = !batchFile.empty();
    if (isBatch && batchFile != "-") {
        const std::string expanded = ConfigManager::ExpandUserPath(batchFile);
        batchStream.open(PathFromUtf8(expanded));
        if (!batchStream.is_open()) {
            ErrUtf8() << "[molessh] Failed to open SFTP batch file: " << expanded << "\n";
            return false;
        }
        input = &batchStream;
    }

    const bool interactivePrompt = !isBatch && IsStdinTty();
    if (interactivePrompt && !quiet) {
        OutUtf8() << "Connected (SFTP). Type 'help' for commands.\n";
    }

    std::string line;
    bool overallOk = true;
    while (m_running.load()) {
        if (interactivePrompt) {
            OutUtf8() << "sftp> " << std::flush;
        }
        if (!ReadSftpCommandLine(*input, interactivePrompt, line)) {
            break;
        }

        std::string trimmed = line;
        const size_t first = trimmed.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) {
            continue;
        }
        trimmed = trimmed.substr(first);
        if (trimmed[0] == '#') {
            continue;
        }

        bool ignoreError = false;
        if (isBatch && trimmed[0] == '-') {
            ignoreError = true;
            trimmed.erase(trimmed.begin());
        }

        if (isBatch && !quiet) {
            OutUtf8() << "sftp> " << line << "\n";
        }

        std::vector<std::string> tokens;
        std::string tokErr;
        if (!TokenizeSftpCommand(trimmed, tokens, tokErr)) {
            ErrUtf8() << "[molessh] " << tokErr << "\n";
            if (isBatch && !ignoreError) {
                overallOk = false;
                break;
            }
            continue;
        }

        bool shouldExit = false;
        const bool cmdOk = executeSftpCommand(tokens, quiet, shouldExit);
        if (shouldExit) {
            break;
        }
        if (!cmdOk && isBatch && !ignoreError) {
            overallOk = false;
            break;
        }
    }

    return overallOk;
}

}  // namespace molessh
