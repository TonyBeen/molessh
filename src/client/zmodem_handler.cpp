#include "molessh/zmodem_handler.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <iostream>

#include "molessh/config.hpp"
#include "molessh/logger.hpp"
#include "molessh/utf8_path.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <io.h>
#include <process.h>
#else
#include <signal.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace molessh {

namespace {

// ZMODEM sync sequences:
// ZRQINIT: "**\x18B00" (Remote sz -> local rz)
// ZRINIT:  "**\x18B01" (Remote rz -> local sz)
// ZFIN:    "**\x18B08" (End of session)
// CAN:     "\x18\x18\x18\x18\x18\x08\x08\x08\x08\x08" (Abort)

static const char kZrqinitHex[] = "**\x18" "B00";
static const char kZrqinitBin[] = "*\x18" "A\x00";

static const char kZrinitHex[]  = "**\x18" "B01";
static const char kZrinitBin[]  = "*\x18" "A\x01";

static const uint8_t kZmodemCancelSeq[] = {
    0x18, 0x18, 0x18, 0x18, 0x18, 0x08, 0x08, 0x08, 0x08, 0x08
};

static size_t FindSequence(const std::vector<uint8_t>& buf, const char* seq, size_t seqLen) {
    if (buf.size() < seqLen) {
        return std::string::npos;
    }
    auto it = std::search(buf.begin(), buf.end(),
                          reinterpret_cast<const uint8_t*>(seq),
                          reinterpret_cast<const uint8_t*>(seq) + seqLen);
    if (it != buf.end()) {
        return static_cast<size_t>(std::distance(buf.begin(), it));
    }
    return std::string::npos;
}

bool ContainsSequence(const std::vector<uint8_t>& buf, const char* seq, size_t seqLen) {
    return FindSequence(buf, seq, seqLen) != std::string::npos;
}

void WriteConsoleStdout(const uint8_t* data, size_t len) {
    if (data == nullptr || len == 0) return;
#if defined(MOLESSH_OS_WINDOWS)
    DWORD written = 0;
    HANDLE hStdout = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hStdout != INVALID_HANDLE_VALUE && hStdout != NULL) {
        WriteFile(hStdout, data, static_cast<DWORD>(len), &written, NULL);
    }
#else
    ssize_t res = write(STDOUT_FILENO, data, len);
    (void)res;
#endif
}

void WriteConsoleStderr(const char* msg) {
    if (msg == nullptr) return;
    size_t len = strlen(msg);
#if defined(MOLESSH_OS_WINDOWS)
    WriteConsoleUtf8(true, std::string_view(msg, len));
#else
    ssize_t res = write(STDERR_FILENO, msg, len);
    (void)res;
#endif
}

void WriteConsoleStderr(const std::string& msg) {
    WriteConsoleStderr(msg.c_str());
}

bool IsStdinTerminalEchoEnabled() noexcept {
#if defined(MOLESSH_OS_WINDOWS)
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    return hIn != INVALID_HANDLE_VALUE && hIn != nullptr && GetConsoleMode(hIn, &mode) &&
           ((mode & ENABLE_ECHO_INPUT) != 0);
#else
    struct termios t {};
    return isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &t) == 0 && ((t.c_lflag & ECHO) != 0);
#endif
}

std::filesystem::path ResolveAbsNormPath(const std::filesystem::path& p) {
    std::error_code ec;
    std::filesystem::path abs = std::filesystem::absolute(p, ec);
    if (ec) {
        abs = p;
        ec.clear();
    }
    std::filesystem::path canon = std::filesystem::weakly_canonical(abs, ec);
    if (!ec && !canon.empty()) {
        return canon.lexically_normal();
    }
    return abs.lexically_normal();
}

enum class ZdleStep {
    kNeedMore = 0,
    kOk = 1,
    kFrameEnd = 2,
    kInvalid = 3
};

ZdleStep ReadZdleByte(const std::vector<uint8_t>& buf, size_t& pos, uint8_t& outByte) {
    if (pos >= buf.size()) {
        return ZdleStep::kNeedMore;
    }
    const uint8_t b = buf[pos++];
    if (b != 0x18) {
        outByte = b;
        return ZdleStep::kOk;
    }
    if (pos >= buf.size()) {
        --pos;
        return ZdleStep::kNeedMore;
    }
    const uint8_t esc = buf[pos++];
    if (esc == 'h' || esc == 'i' || esc == 'j' || esc == 'k') {
        return ZdleStep::kFrameEnd;
    }
    if (esc == 'l') {
        outByte = 0x7F;
        return ZdleStep::kOk;
    }
    if (esc == 'm') {
        outByte = 0xFF;
        return ZdleStep::kOk;
    }
    if ((esc & 0x60) == 0x40) {
        outByte = static_cast<uint8_t>(esc ^ 0x40);
        return ZdleStep::kOk;
    }
    return ZdleStep::kInvalid;
}

bool IsHexChar(uint8_t ch) noexcept {
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

}  // namespace

ZmodemHandler::ZmodemHandler() = default;

ZmodemHandler::~ZmodemHandler() {
    stopPipeSession(true);
}

void ZmodemHandler::setDownloadDir(const std::string& dir) {
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    m_downloadDir = dir;
}

std::string ZmodemHandler::effectiveDownloadDir() const {
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    return resolveDownloadDirForStart(nullptr);
}

std::string ZmodemHandler::resolveDownloadDirForStart(std::string* warnOut) const {
    namespace fs = std::filesystem;
    std::error_code ec;

    if (!m_downloadDir.empty()) {
        const std::string expanded = ConfigManager::ExpandUserPath(m_downloadDir);
        const fs::path target = ResolveAbsNormPath(PathFromUtf8(expanded));
        if (!fs::exists(target, ec)) {
            ec.clear();
            fs::create_directories(target, ec);
        }
        ec.clear();
        if (fs::exists(target, ec) && fs::is_directory(target, ec)) {
            return PathToUtf8(target);
        }
        if (warnOut != nullptr) {
            *warnOut = "[molessh] Warning: configured download_dir '" + expanded +
                       "' is unavailable; falling back to current working directory.\r\n";
        }
    }

    const fs::path cwd = fs::current_path(ec);
    if (!ec && !cwd.empty()) {
        return PathToUtf8(ResolveAbsNormPath(cwd));
    }
    return ".";
}

std::string ZmodemHandler::NormalizeUploadInputPath(std::string_view rawInput) {
    namespace fs = std::filesystem;
    size_t start = 0;
    size_t end = rawInput.size();
    while (start < end && (rawInput[start] == ' ' || rawInput[start] == '\t' ||
                           rawInput[start] == '\r' || rawInput[start] == '\n')) {
        ++start;
    }
    while (end > start && (rawInput[end - 1] == ' ' || rawInput[end - 1] == '\t' ||
                           rawInput[end - 1] == '\r' || rawInput[end - 1] == '\n')) {
        --end;
    }
    std::string path(rawInput.substr(start, end - start));
    if (path.size() >= 2 &&
        ((path.front() == '"' && path.back() == '"') || (path.front() == '\'' && path.back() == '\''))) {
        path = path.substr(1, path.size() - 2);
        while (!path.empty() && (path.front() == ' ' || path.front() == '\t')) {
            path.erase(path.begin());
        }
        while (!path.empty() && (path.back() == ' ' || path.back() == '\t')) {
            path.pop_back();
        }
    }
    if (path.empty()) {
        return {};
    }

    path = ConfigManager::ExpandUserPath(path);

#if !defined(MOLESSH_OS_WINDOWS)
    std::error_code ec;
    if (!fs::exists(fs::path(path), ec) && path.find('\\') != std::string::npos) {
        std::string unescaped;
        unescaped.reserve(path.size());
        for (size_t i = 0; i < path.size(); ++i) {
            if (path[i] == '\\' && i + 1 < path.size()) {
                unescaped.push_back(path[i + 1]);
                ++i;
            } else {
                unescaped.push_back(path[i]);
            }
        }
        ec.clear();
        if (fs::exists(fs::path(unescaped), ec)) {
            return unescaped;
        }
    }
#endif
    return path;
}

std::string ZmodemHandler::SanitizeDownloadFilename(std::string_view rawName) {
    const size_t lastSlash = rawName.find_last_of("/\\");
    std::string_view base = (lastSlash != std::string_view::npos) ? rawName.substr(lastSlash + 1) : rawName;
    std::string clean;
    clean.reserve(base.size());
    for (unsigned char c : base) {
        if (c >= 0x20 && c != 0x7F) {
            clean.push_back(static_cast<char>(c));
        }
    }
    if (clean.empty() || clean == "." || clean == "..") {
        return {};
    }
    return clean;
}

void ZmodemHandler::AppendUtf8EchoByte(std::string& pendingUtf8, uint8_t byte, std::string& outReadyUtf8) {
    auto expectedLen = [](uint8_t lead) noexcept -> size_t {
        if ((lead & 0x80) == 0) return 1;
        if ((lead & 0xE0) == 0xC0) return 2;
        if ((lead & 0xF0) == 0xE0) return 3;
        if ((lead & 0xF8) == 0xF0) return 4;
        return 0;
    };

    if ((byte & 0xC0) == 0x80) {
        if (pendingUtf8.empty()) {
            outReadyUtf8.push_back(static_cast<char>(byte));
            return;
        }
        pendingUtf8.push_back(static_cast<char>(byte));
        const size_t expected = expectedLen(static_cast<uint8_t>(pendingUtf8.front()));
        if (expected == 0 || pendingUtf8.size() >= expected) {
            outReadyUtf8.append(pendingUtf8);
            pendingUtf8.clear();
        }
        return;
    }

    if (!pendingUtf8.empty()) {
        outReadyUtf8.append(pendingUtf8);
        pendingUtf8.clear();
    }
    const size_t expected = expectedLen(byte);
    if (expected <= 1) {
        outReadyUtf8.push_back(static_cast<char>(byte));
    } else {
        pendingUtf8.push_back(static_cast<char>(byte));
    }
}

bool ZmodemHandler::PopLastUtf8Char(std::string& utf8) noexcept {
    if (utf8.empty()) {
        return false;
    }
    while (!utf8.empty() && (static_cast<unsigned char>(utf8.back()) & 0xC0) == 0x80) {
        utf8.pop_back();
    }
    if (!utf8.empty()) {
        utf8.pop_back();
    }
    return true;
}

void ZmodemHandler::ExtractZfileFilenames(std::vector<uint8_t>& buffer, std::vector<std::string>& outNames) {
    constexpr size_t kMaxRetainedTailBytes = 4096;
    size_t i = 0;
    size_t safeErasePos = 0;

    while (i < buffer.size()) {
        if (buffer[i] != 0x2A) {
            ++i;
            safeErasePos = i;
            continue;
        }
        if (i + 1 >= buffer.size()) {
            // Possible split ZPAD + ZDLE at end of chunk
            safeErasePos = i;
            break;
        }
        if (buffer[i + 1] == 0x2A) {
            ++i;
            safeErasePos = i;
            continue;
        }
        if (buffer[i + 1] != 0x18) {
            ++i;
            safeErasePos = i;
            continue;
        }

        // Found ZPAD (0x2A) + ZDLE (0x18) at index i
        size_t pos = i + 2;
        if (pos >= buffer.size()) {
            safeErasePos = i;
            break;
        }

        const uint8_t fmt = buffer[pos++];
        if (fmt == 'A' || fmt == 'C') {
            const size_t hdrLen = (fmt == 'A') ? 7 : 9;
            uint8_t hdr[9]{};
            ZdleStep step = ZdleStep::kOk;
            for (size_t k = 0; k < hdrLen; ++k) {
                step = ReadZdleByte(buffer, pos, hdr[k]);
                if (step != ZdleStep::kOk) {
                    break;
                }
            }
            if (step == ZdleStep::kNeedMore) {
                safeErasePos = i;
                break;
            }
            if (step != ZdleStep::kOk) {
                i += 2;
                safeErasePos = i;
                continue;
            }

            if (hdr[0] != 0x04) {  // Not ZFILE
                i = pos;
                safeErasePos = i;
                continue;
            }

            // ZFILE header matched: decode ZFILE payload up to NUL separator
            std::string rawName;
            bool complete = false;
            bool needMore = false;
            bool invalid = false;
            while (true) {
                uint8_t b = 0;
                const ZdleStep ps = ReadZdleByte(buffer, pos, b);
                if (ps == ZdleStep::kNeedMore) {
                    needMore = true;
                    break;
                }
                if (ps == ZdleStep::kInvalid) {
                    invalid = true;
                    break;
                }
                if (ps == ZdleStep::kFrameEnd || b == 0x00) {
                    complete = true;
                    break;
                }
                if (rawName.size() < 1024) {
                    rawName.push_back(static_cast<char>(b));
                }
            }
            if (needMore) {
                safeErasePos = i;
                break;
            }
            if (invalid || !complete) {
                i += 2;
                safeErasePos = i;
                continue;
            }
            std::string clean = SanitizeDownloadFilename(rawName);
            if (!clean.empty() && std::find(outNames.begin(), outNames.end(), clean) == outNames.end()) {
                outNames.push_back(std::move(clean));
            }
            i = pos;
            safeErasePos = i;
            continue;
        }

        if (fmt == 'B') {
            if (pos + 14 > buffer.size()) {
                safeErasePos = i;
                break;
            }
            bool allHex = true;
            for (size_t k = 0; k < 14; ++k) {
                if (!IsHexChar(buffer[pos + k])) {
                    allHex = false;
                    break;
                }
            }
            if (!allHex) {
                i += 2;
                safeErasePos = i;
                continue;
            }
            const bool isZfileHex = (buffer[pos] == '0' && buffer[pos + 1] == '4');
            pos += 14;
            if (!isZfileHex) {
                i = pos;
                safeErasePos = i;
                continue;
            }
            while (pos < buffer.size() &&
                   (buffer[pos] == '\r' || buffer[pos] == '\n' || buffer[pos] == 0x8A || buffer[pos] == 0x11 ||
                    buffer[pos] == 0x13)) {
                ++pos;
            }
            std::string rawName;
            bool complete = false;
            bool needMore = false;
            bool invalid = false;
            while (true) {
                uint8_t b = 0;
                const ZdleStep ps = ReadZdleByte(buffer, pos, b);
                if (ps == ZdleStep::kNeedMore) {
                    needMore = true;
                    break;
                }
                if (ps == ZdleStep::kInvalid) {
                    invalid = true;
                    break;
                }
                if (ps == ZdleStep::kFrameEnd || b == 0x00) {
                    complete = true;
                    break;
                }
                if (rawName.size() < 1024) {
                    rawName.push_back(static_cast<char>(b));
                }
            }
            if (needMore) {
                safeErasePos = i;
                break;
            }
            if (invalid || !complete) {
                i += 2;
                safeErasePos = i;
                continue;
            }
            std::string clean = SanitizeDownloadFilename(rawName);
            if (!clean.empty() && std::find(outNames.begin(), outNames.end(), clean) == outNames.end()) {
                outNames.push_back(std::move(clean));
            }
            i = pos;
            safeErasePos = i;
            continue;
        }

        i += 2;
        safeErasePos = i;
    }

    if (safeErasePos > 0) {
        buffer.erase(buffer.begin(), buffer.begin() + safeErasePos);
    }
    if (buffer.size() > kMaxRetainedTailBytes) {
        buffer.erase(buffer.begin(), buffer.begin() + (buffer.size() - kMaxRetainedTailBytes));
    }
}

void ZmodemHandler::sniffZfileFromIncoming(const uint8_t* data, size_t length) {
    if (data == nullptr || length == 0) {
        return;
    }
    m_zfileParseBuf.insert(m_zfileParseBuf.end(), data, data + length);
    ExtractZfileFilenames(m_zfileParseBuf, m_downloadedFiles);
}

bool ZmodemHandler::CheckExecutableInPath(const std::string& name) {
#if defined(MOLESSH_OS_WINDOWS)
    std::wstring wideName;
    if (!Utf8ToWide(name, wideName)) {
        return false;
    }
    wchar_t fullPath[MAX_PATH]{};
    DWORD res = SearchPathW(NULL, wideName.c_str(), L".exe", MAX_PATH, fullPath, NULL);
    return (res > 0 && res < MAX_PATH);
#else
    const char* pathEnv = getenv("PATH");
    if (!pathEnv) {
        pathEnv = "/bin:/usr/bin:/usr/local/bin";
    }
    std::string pathStr = pathEnv;
    size_t start = 0;
    while (start < pathStr.size()) {
        size_t end = pathStr.find(':', start);
        if (end == std::string::npos) {
            end = pathStr.size();
        }
        std::string dir = pathStr.substr(start, end - start);
        if (!dir.empty()) {
            std::string fullPath = dir + "/" + name;
            if (access(fullPath.c_str(), X_OK) == 0) {
                return true;
            }
        }
        start = end + 1;
    }
    return false;
#endif
}

bool ZmodemHandler::isZmodemActive() const noexcept {
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    return m_state != ZmodemState::kIdle;
}

bool ZmodemHandler::detectZmodemHeader(const uint8_t* data, size_t length,
                                      bool& isRemoteSz, std::vector<uint8_t>& triggerChunk,
                                      size_t& prefixLen) {
    prefixLen = 0;
    if (data == nullptr || length == 0) {
        return false;
    }

    const size_t oldSize = m_snoopBuffer.size();
    m_snoopBuffer.insert(m_snoopBuffer.end(), data, data + length);
    size_t trimmedFromFront = 0;
    if (m_snoopBuffer.size() > 512) {
        trimmedFromFront = m_snoopBuffer.size() - 512;
        m_snoopBuffer.erase(m_snoopBuffer.begin(), m_snoopBuffer.begin() + trimmedFromFront);
    }
    const size_t dataStartIndex = (oldSize >= trimmedFromFront) ? (oldSize - trimmedFromFront) : 0;

    // Remote sz -> local rz triggers
    size_t posHex = FindSequence(m_snoopBuffer, kZrqinitHex, sizeof(kZrqinitHex) - 1);
    size_t posBin = FindSequence(m_snoopBuffer, kZrqinitBin, sizeof(kZrqinitBin) - 1);
    if (posHex != std::string::npos || posBin != std::string::npos) {
        isRemoteSz = true;
        size_t matchPos = std::string::npos;
        if (posHex != std::string::npos && posBin != std::string::npos) {
            matchPos = std::min(posHex, posBin);
        } else if (posHex != std::string::npos) {
            matchPos = posHex;
        } else if (posBin != std::string::npos) {
            matchPos = posBin;
        }

        if (matchPos >= dataStartIndex) {
            prefixLen = matchPos - dataStartIndex;
        } else {
            prefixLen = 0;
        }

        // Only pass bytes starting from the matched ZMODEM header to the child process
        triggerChunk.assign(m_snoopBuffer.begin() + matchPos, m_snoopBuffer.end());
        m_snoopBuffer.clear();
        return true;
    }

    // Remote rz -> local sz triggers
    posHex = FindSequence(m_snoopBuffer, kZrinitHex, sizeof(kZrinitHex) - 1);
    posBin = FindSequence(m_snoopBuffer, kZrinitBin, sizeof(kZrinitBin) - 1);

    if (posHex != std::string::npos || posBin != std::string::npos) {
        isRemoteSz = false;
        size_t matchPos = (posHex != std::string::npos && posBin != std::string::npos)
                              ? std::min(posHex, posBin)
                              : ((posHex != std::string::npos) ? posHex : posBin);

        if (matchPos >= dataStartIndex) {
            prefixLen = matchPos - dataStartIndex;
        } else {
            prefixLen = 0;
        }

        // Only pass bytes starting from the matched ZMODEM header to the child process
        triggerChunk.assign(m_snoopBuffer.begin() + matchPos, m_snoopBuffer.end());
        m_snoopBuffer.clear();
        return true;
    }

    return false;
}

bool ZmodemHandler::startPipeSession(bool isRemoteSz, const std::vector<uint8_t>& initialData,
                                    DataWriter sendToRemote, const std::string& uploadFile) {
    const std::string toolName = isRemoteSz ? "rz" : "sz";
    if (!CheckExecutableInPath(toolName)) {
        std::string errMsg = "\r\n[molessh] Remote initiated ZMODEM " +
                             std::string(isRemoteSz ? "download (sz)" : "upload (rz)") +
                             ", but local '" + toolName + "' was not found in PATH.\r\n"
                             "[molessh] Please install lrzsz (e.g. 'sudo apt install lrzsz' or 'brew install lrzsz').\r\n";
        WriteConsoleStderr(errMsg.c_str());

        // Send abort sequence to remote to prevent remote session freeze
        if (sendToRemote) {
            sendToRemote(kZmodemCancelSeq, sizeof(kZmodemCancelSeq));
        }
        return false;
    }

    if (!isRemoteSz) {
#if defined(MOLESSH_OS_WINDOWS)
        if (_waccess(PathFromUtf8(uploadFile).wstring().c_str(), 04) != 0) {
#else
        if (access(uploadFile.c_str(), R_OK) != 0) {
#endif
            WriteConsoleStderr("[molessh] Specified file does not exist or is not readable.\r\n");
            if (sendToRemote) {
                sendToRemote(kZmodemCancelSeq, sizeof(kZmodemCancelSeq));
            }
            return false;
        }
    }

    m_state = isRemoteSz ? ZmodemState::kReceivingFile : ZmodemState::kSendingFile;
    m_sendToRemote = sendToRemote;
    m_activeIsDownload = isRemoteSz;
    m_activeDownloadDir.clear();
    m_activeUploadPath.clear();
    m_zfileParseBuf.clear();
    m_downloadedFiles.clear();
    m_lastTransferredFiles.clear();

    if (isRemoteSz) {
        std::string dirWarn;
        m_activeDownloadDir = resolveDownloadDirForStart(&dirWarn);
        if (!dirWarn.empty()) {
            WriteConsoleStderr(dirWarn);
        }
        WriteConsoleStderr("\r\n[molessh] ZMODEM download started, saving to: " + m_activeDownloadDir + "\r\n");
        sniffZfileFromIncoming(initialData.data(), initialData.size());
    } else {
        m_activeUploadPath = PathToUtf8(ResolveAbsNormPath(PathFromUtf8(uploadFile)));
        WriteConsoleStderr("\r\n[molessh] ZMODEM uploading: " + m_activeUploadPath + "\r\n");
    }

#if defined(MOLESSH_OS_WINDOWS)
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(SECURITY_ATTRIBUTES);
    sa.bInheritHandle = TRUE;
    sa.lpSecurityDescriptor = NULL;

    HANDLE hToChildRead = NULL, hToChildWrite = NULL;
    HANDLE hFromChildRead = NULL, hFromChildWrite = NULL;

    if (!CreatePipe(&hToChildRead, &hToChildWrite, &sa, 0) ||
        !CreatePipe(&hFromChildRead, &hFromChildWrite, &sa, 0)) {
        MOLE_LOG_ERROR("ZMODEM", "CreatePipe failed");
        m_state = ZmodemState::kIdle;
        return false;
    }

    SetHandleInformation(hToChildWrite, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(hFromChildRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdInput = hToChildRead;
    si.hStdOutput = hFromChildWrite;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    const auto uploadPath = isRemoteSz ? std::filesystem::path{} : PathFromUtf8(m_activeUploadPath);
    const std::string cmdLine = isRemoteSz ? "rz.exe -e -b"
                                           : ("sz.exe -e -b -y -- \"" + PathToUtf8(uploadPath.filename()) + "\"");
    std::wstring wideCmdLine;
    if (!Utf8ToWide(cmdLine, wideCmdLine)) {
        CloseHandle(hToChildRead);
        CloseHandle(hToChildWrite);
        CloseHandle(hFromChildRead);
        CloseHandle(hFromChildWrite);
        m_state = ZmodemState::kIdle;
        return false;
    }
    std::vector<wchar_t> cmdBuf(wideCmdLine.begin(), wideCmdLine.end());
    cmdBuf.push_back(L'\0');

    std::wstring wideChildCwd;
    const wchar_t* childCwd = NULL;
    if (isRemoteSz && !m_activeDownloadDir.empty()) {
        wideChildCwd = PathFromUtf8(m_activeDownloadDir).wstring();
        childCwd = wideChildCwd.c_str();
    } else if (!isRemoteSz) {
        wideChildCwd = uploadPath.parent_path().wstring();
        childCwd = wideChildCwd.c_str();
    }

    if (!CreateProcessW(NULL, cmdBuf.data(), NULL, NULL, TRUE, 0, NULL, childCwd, &si, &pi)) {
        MOLE_LOG_ERROR("ZMODEM", "CreateProcessW failed for: ", cmdLine);
        CloseHandle(hToChildRead);
        CloseHandle(hToChildWrite);
        CloseHandle(hFromChildRead);
        CloseHandle(hFromChildWrite);
        m_state = ZmodemState::kIdle;
        return false;
    }

    CloseHandle(hToChildRead);
    CloseHandle(hFromChildWrite);
    CloseHandle(pi.hThread);

    m_childProcess = pi.hProcess;
    m_pipeToChildWrite = hToChildWrite;
    m_pipeFromChildRead = hFromChildRead;

    // Start background reader thread from child stdout -> remote
    m_readerRunning = true;
    m_readerThread = std::thread([this, sendToRemote, isRemoteSz]() {
        uint8_t buf[4096];
        uint8_t cleanBuf[4096];
        DWORD bytesRead = 0;
        while (m_readerRunning) {
            if (ReadFile(m_pipeFromChildRead, buf, sizeof(buf), &bytesRead, NULL) && bytesRead > 0) {
                if (isRemoteSz) {
                    // Local child is rz: sends control frames (ZACK, ZFIN).
                    // Replace 0x8a with \n in hex headers so remote shell doesn't receive \x8a residue.
                    size_t cleanLen = 0;
                    for (DWORD i = 0; i < bytesRead; ++i) {
                        cleanBuf[cleanLen++] = (buf[i] == 0x8a) ? '\n' : buf[i];
                    }
                    if (sendToRemote && cleanLen > 0) {
                        sendToRemote(cleanBuf, cleanLen);
                    }
                } else {
                    // Local child is sz: uploading file payload. Transmit raw binary without alteration.
                    if (sendToRemote) {
                        sendToRemote(buf, bytesRead);
                    }
                }
            } else {
                break;
            }
        }
        m_readerRunning = false;
    });

    // Write initial trigger handshake bytes into child stdin
    if (!initialData.empty()) {
        DWORD bytesWritten = 0;
        WriteFile(m_pipeToChildWrite, initialData.data(), static_cast<DWORD>(initialData.size()), &bytesWritten, NULL);
    }

#else
    int to_child[2];
    int from_child[2];

    if (pipe(to_child) != 0 || pipe(from_child) != 0) {
        MOLE_LOG_ERROR("ZMODEM", "pipe() failed: ", strerror(errno));
        m_state = ZmodemState::kIdle;
        return false;
    }

    const char* downloadDirCstr = m_activeDownloadDir.empty() ? nullptr : m_activeDownloadDir.c_str();
    const char* uploadFileCstr = m_activeUploadPath.empty() ? uploadFile.c_str() : m_activeUploadPath.c_str();

    pid_t pid = fork();
    if (pid < 0) {
        MOLE_LOG_ERROR("ZMODEM", "fork() failed: ", strerror(errno));
        close(to_child[0]); close(to_child[1]);
        close(from_child[0]); close(from_child[1]);
        m_state = ZmodemState::kIdle;
        return false;
    }

    if (pid == 0) {
        // Child process
        close(to_child[1]);
        close(from_child[0]);

        dup2(to_child[0], STDIN_FILENO);
        dup2(from_child[1], STDOUT_FILENO);
        // Inherit parent STDERR so rz/sz progress bar prints cleanly onto the console

        close(to_child[0]);
        close(from_child[1]);

        if (isRemoteSz) {
            if (downloadDirCstr != nullptr && chdir(downloadDirCstr) != 0) {
                _exit(126);
            }
            execlp("rz", "rz", "-e", "-b", (char*)nullptr);
        } else {
            execlp("sz", "sz", "-v", "-e", "-b", "-y", uploadFileCstr, (char*)nullptr);
        }
        _exit(127);
    }

    // Parent process
    close(to_child[0]);
    close(from_child[1]);

    m_childPid = pid;
    m_pipeToChildWrite = to_child[1];
    m_pipeFromChildRead = from_child[0];

    // Start background reader thread from child stdout -> remote
    m_readerRunning = true;
    m_readerThread = std::thread([this, sendToRemote, isRemoteSz]() {
        uint8_t buf[4096];
        uint8_t cleanBuf[4096];
        while (m_readerRunning) {
            ssize_t n = read(m_pipeFromChildRead, buf, sizeof(buf));
            if (n > 0) {
                if (isRemoteSz) {
                    // Local child is rz: sends control frames (ZACK, ZFIN).
                    // Replace 0x8a with \n in hex headers so remote shell doesn't receive \x8a residue.
                    size_t cleanLen = 0;
                    for (ssize_t i = 0; i < n; ++i) {
                        cleanBuf[cleanLen++] = (buf[i] == 0x8a) ? '\n' : buf[i];
                    }
                    if (sendToRemote && cleanLen > 0) {
                        sendToRemote(cleanBuf, cleanLen);
                    }
                } else {
                    // Local child is sz: uploading file payload. Transmit raw binary without alteration.
                    if (sendToRemote) {
                        sendToRemote(buf, static_cast<size_t>(n));
                    }
                }
            } else if (n == 0) {
                break;  // Child closed stdout (completed or exited)
            } else {
                if (errno == EINTR) continue;
                break;
            }
        }
        m_readerRunning = false;
    });

    // Write initial trigger handshake bytes into child stdin
    if (!initialData.empty()) {
        ssize_t written = 0;
        const ssize_t total = static_cast<ssize_t>(initialData.size());
        while (written < total) {
            ssize_t n = write(m_pipeToChildWrite, initialData.data() + written, total - written);
            if (n > 0) {
                written += n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
    }
#endif

    MOLE_LOG_INFO("ZMODEM", "Started local pipe session for: ", toolName);
    return true;
}

void ZmodemHandler::checkChildExit() {
#if defined(MOLESSH_OS_WINDOWS)
    if (m_childProcess != NULL) {
        DWORD res = WaitForSingleObject(m_childProcess, 0);
        if (res == WAIT_OBJECT_0) {
            DWORD exitCode = 1;
            if (!GetExitCodeProcess(m_childProcess, &exitCode) || exitCode != 0) {
                MOLE_LOG_WARN("ZMODEM", "Transfer process failed (exit code: ", exitCode, ")");
                abortTransfer(m_sendToRemote);
            } else {
                stopPipeSession();
            }
        }
    }
#else
    if (m_childPid > 0) {
        int status = 0;
        pid_t res = waitpid(m_childPid, &status, WNOHANG);
        if (res == m_childPid || (res < 0 && errno == ECHILD)) {
            m_childPid = -1;
            if (res < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                MOLE_LOG_WARN("ZMODEM", "Transfer process failed (status: ", status, ")");
                abortTransfer(m_sendToRemote);
            } else {
                stopPipeSession();
            }
        }
    }
#endif
}

void ZmodemHandler::stopPipeSession(bool aborted) {
    if (m_state == ZmodemState::kIdle) {
        return;
    }

#if defined(MOLESSH_OS_WINDOWS)
    if (m_pipeToChildWrite != NULL) {
        CloseHandle(m_pipeToChildWrite);
        m_pipeToChildWrite = NULL;
    }
    if (m_readerThread.joinable()) {
        m_readerThread.join();
    }
    m_readerRunning = false;
    if (m_pipeFromChildRead != NULL) {
        CloseHandle(m_pipeFromChildRead);
        m_pipeFromChildRead = NULL;
    }
    if (m_childProcess != NULL) {
        WaitForSingleObject(m_childProcess, 5000);
        CloseHandle(m_childProcess);
        m_childProcess = NULL;
    }
#else
    if (m_pipeToChildWrite >= 0) {
        close(m_pipeToChildWrite);
        m_pipeToChildWrite = -1;
    }
    if (m_readerThread.joinable()) {
        m_readerThread.join();
    }
    m_readerRunning = false;
    if (m_pipeFromChildRead >= 0) {
        close(m_pipeFromChildRead);
        m_pipeFromChildRead = -1;
    }
    if (m_childPid > 0) {
        int status = 0;
        waitpid(m_childPid, &status, 0);
        m_childPid = -1;
    }
#endif

    enterPostTransferDrain(aborted);
    m_snoopBuffer.clear();

    m_lastTransferredFiles.clear();
    if (!aborted) {
        if (m_activeIsDownload) {
            if (!m_downloadedFiles.empty()) {
                for (const auto& name : m_downloadedFiles) {
                    const std::string fullPath =
                        PathToUtf8(ResolveAbsNormPath(PathFromUtf8(m_activeDownloadDir) / PathFromUtf8(name)));
                    m_lastTransferredFiles.push_back(fullPath);
                }
                if (m_lastTransferredFiles.size() == 1) {
                    WriteConsoleStderr("\r\n[molessh] ZMODEM download finished: " +
                                       m_lastTransferredFiles.front() + "\r\n");
                } else {
                    std::string msg = "\r\n[molessh] ZMODEM download finished (" +
                                      std::to_string(m_lastTransferredFiles.size()) + " files):\r\n";
                    for (const auto& p : m_lastTransferredFiles) {
                        msg += "  -> " + p + "\r\n";
                    }
                    WriteConsoleStderr(msg);
                }
            } else {
                WriteConsoleStderr("\r\n[molessh] ZMODEM download finished (saved in: " +
                                   m_activeDownloadDir + ")\r\n");
            }
        } else if (!m_activeUploadPath.empty()) {
            m_lastTransferredFiles.push_back(m_activeUploadPath);
            WriteConsoleStderr("\r\n[molessh] ZMODEM upload finished: " + m_activeUploadPath + "\r\n");
        } else {
            WriteConsoleStderr("\r\n[molessh] ZMODEM transfer session finished.\r\n");
        }
    } else {
        WriteConsoleStderr("\r\n[molessh] ZMODEM transfer aborted.\r\n");
    }

    m_zfileParseBuf.clear();
    m_downloadedFiles.clear();
    m_activeDownloadDir.clear();
    m_activeUploadPath.clear();
    m_activeIsDownload = false;

    // Prompt remote shell to redraw clean prompt
    if (m_sendToRemote) {
        const uint8_t cr[] = {'\r'};
        m_sendToRemote(cr, sizeof(cr));
        m_sendToRemote = nullptr;
    }
}

void ZmodemHandler::abortTransfer(DataWriter sendToRemote) {
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    if (m_state == ZmodemState::kIdle) {
        return;
    }

    if (m_rawModeHandler && m_state == ZmodemState::kWaitingForUploadPath) {
        m_rawModeHandler(true);
    }
    m_uploadPathBuffer.clear();
    m_uploadEchoUtf8Pending.clear();
    m_localUploadEchoEnabled = false;
    m_pendingTriggerChunk.clear();

#if defined(MOLESSH_OS_WINDOWS)
    if (m_childProcess != NULL) {
        TerminateProcess(m_childProcess, 1);
    }
#else
    if (m_childPid > 0) {
        kill(m_childPid, SIGTERM);
    }
#endif

    if (sendToRemote) {
        sendToRemote(kZmodemCancelSeq, sizeof(kZmodemCancelSeq));
    }

    stopPipeSession(true);
}

namespace {

bool IsAsciiHex(uint8_t ch) noexcept {
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

enum class ZfinMatch {
    kMismatch = 0,
    kNeedMore = 1,
    kComplete = 2
};

// Matches exact 18-byte canonical ZMODEM ZFIN hex header: "**\x18B08" + 12 hex digits (8 flag + 4 CRC16).
// Optional trailer bytes (\r, \n|0x8a, \x11, OO) are consumed across chunks by m_postZfinPhase.
ZfinMatch MatchZfinHexHeader(const std::vector<uint8_t>& buf, size_t start, size_t& outEnd) {
    static constexpr uint8_t kPrefix[6] = {'*', '*', 0x18, 'B', '0', '8'};
    static constexpr size_t kZfinHeaderLen = 18;
    const size_t avail = buf.size() - start;
    const size_t checkLen = (std::min)(avail, kZfinHeaderLen);
    for (size_t k = 0; k < checkLen; ++k) {
        const uint8_t b = buf[start + k];
        if (k < 6) {
            if (b != kPrefix[k]) {
                return ZfinMatch::kMismatch;
            }
        } else {
            if (!IsAsciiHex(b)) {
                return ZfinMatch::kMismatch;
            }
        }
    }
    if (avail < kZfinHeaderLen) {
        return ZfinMatch::kNeedMore;
    }
    outEnd = start + kZfinHeaderLen;
    return ZfinMatch::kComplete;
}

}  // namespace

void ZmodemHandler::enterPostTransferDrain(bool aborted) {
    (void)aborted;
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    m_state = ZmodemState::kIdle;
    m_lastFinishTime = std::chrono::steady_clock::now();
    m_drainHoldStart = {};
    m_residueActive = true;
    // Only strip optional trailer / "OO" after a confirmed ZFIN protocol frame.
    m_postZfinPhase = PostZfinPhase::kNone;
    m_drainBuffer.clear();
    m_pendingPassthrough.clear();
}

bool ZmodemHandler::flushPendingOutput(std::vector<uint8_t>& outPassThrough, bool force) {
    outPassThrough.clear();
    std::lock_guard<std::recursive_mutex> lock(m_mutex);

    checkChildExit();

    if (!m_pendingPassthrough.empty()) {
        outPassThrough.swap(m_pendingPassthrough);
    }

    if (m_state == ZmodemState::kIdle && !m_drainBuffer.empty()) {
        const auto now = std::chrono::steady_clock::now();
        const bool windowExpired = !m_residueActive || m_lastFinishTime.time_since_epoch().count() == 0 ||
                                   std::chrono::duration_cast<std::chrono::milliseconds>(now - m_lastFinishTime).count() >
                                       2500;
        const bool holdExpired =
            m_drainHoldStart.time_since_epoch().count() != 0 &&
            std::chrono::duration_cast<std::chrono::milliseconds>(now - m_drainHoldStart).count() > 200;

        if (force || windowExpired || holdExpired) {
            outPassThrough.insert(outPassThrough.end(), m_drainBuffer.begin(), m_drainBuffer.end());
            m_drainBuffer.clear();
            m_drainHoldStart = {};
            m_postZfinPhase = PostZfinPhase::kNone;
            if (force || windowExpired) {
                m_residueActive = false;
            }
        }
    }
    return !outPassThrough.empty();
}

void ZmodemHandler::filterZmodemResidue(const uint8_t* data, size_t length, std::vector<uint8_t>& outClean) {
    outClean.clear();
    if (!m_pendingPassthrough.empty()) {
        outClean.swap(m_pendingPassthrough);
    }

    const auto now = std::chrono::steady_clock::now();
    const bool expired = !m_residueActive || m_lastFinishTime.time_since_epoch().count() == 0 ||
                         std::chrono::duration_cast<std::chrono::milliseconds>(now - m_lastFinishTime).count() > 2500;
    if (expired) {
        if (!m_drainBuffer.empty()) {
            outClean.insert(outClean.end(), m_drainBuffer.begin(), m_drainBuffer.end());
            m_drainBuffer.clear();
        }
        m_drainHoldStart = {};
        m_residueActive = false;
        m_postZfinPhase = PostZfinPhase::kNone;
        if (data != nullptr && length > 0) {
            outClean.insert(outClean.end(), data, data + length);
        }
        return;
    }

    if (data != nullptr && length > 0) {
        m_drainBuffer.insert(m_drainBuffer.end(), data, data + length);
    }
    if (m_drainBuffer.empty()) {
        m_drainHoldStart = {};
        return;
    }

    outClean.reserve(outClean.size() + m_drainBuffer.size());

    size_t i = 0;
    const size_t total = m_drainBuffer.size();
    while (i < total) {
        const uint8_t b = m_drainBuffer[i];

        // 0. Cross-chunk optional ZFIN trailer parser (\r, \n|0x8a, \x11, OO).
        if (m_postZfinPhase == PostZfinPhase::kExpectCr) {
            if (b == '\r') {
                ++i;
                m_postZfinPhase = PostZfinPhase::kExpectLf;
                continue;
            }
            if (b == '\n' || b == 0x8a) {
                ++i;
                m_postZfinPhase = PostZfinPhase::kExpectXon;
                continue;
            }
            if (b == 0x11) {
                ++i;
                m_postZfinPhase = PostZfinPhase::kExpectOverAndOut;
                continue;
            }
            m_postZfinPhase = PostZfinPhase::kExpectOverAndOut;
            continue;
        }
        if (m_postZfinPhase == PostZfinPhase::kExpectLf) {
            if (b == '\n' || b == 0x8a) {
                ++i;
                m_postZfinPhase = PostZfinPhase::kExpectXon;
                continue;
            }
            if (b == 0x11) {
                ++i;
                m_postZfinPhase = PostZfinPhase::kExpectOverAndOut;
                continue;
            }
            m_postZfinPhase = PostZfinPhase::kExpectOverAndOut;
            continue;
        }
        if (m_postZfinPhase == PostZfinPhase::kExpectXon) {
            m_postZfinPhase = PostZfinPhase::kExpectOverAndOut;
            if (b == 0x11) {
                ++i;
            }
            continue;
        }
        if (m_postZfinPhase == PostZfinPhase::kExpectOverAndOut) {
            if (b == 'O') {
                if (i + 1 >= total) {
                    break;  // Wait for second byte to decide if this is "OO"
                }
                if (m_drainBuffer[i + 1] == 'O') {
                    i += 2;
                    m_postZfinPhase = PostZfinPhase::kNone;
                    continue;
                }
            }
            m_postZfinPhase = PostZfinPhase::kNone;
            // Fall through to inspect m_drainBuffer[i] normally
        }

        // 1. Canonical 18-byte ZMODEM ZFIN hex header (**\x18B08 + 12 hex digits).
        if (b == '*') {
            size_t headerEnd = 0;
            const ZfinMatch match = MatchZfinHexHeader(m_drainBuffer, i, headerEnd);
            if (match == ZfinMatch::kComplete) {
                i = headerEnd;
                m_postZfinPhase = PostZfinPhase::kExpectCr;
                continue;
            }
            if (match == ZfinMatch::kNeedMore) {
                break;  // Hold only the partial ZFIN prefix for the next chunk
            }
        }

        // 2. Genuine ZMODEM CAN abort burst (5+ consecutive 0x18 followed by optional BS/NUL).
        if (b == 0x18) {
            size_t canCount = 1;
            while (i + canCount < total && m_drainBuffer[i + canCount] == 0x18) {
                ++canCount;
            }
            if (canCount >= 5) {
                size_t pos = i + canCount;
                while (pos < total && (m_drainBuffer[pos] == 0x08 || m_drainBuffer[pos] == 0x00)) {
                    ++pos;
                }
                i = pos;
                continue;
            }
            if (i + canCount == total) {
                break;  // Hold at most 4 trailing CAN bytes to see if 5+ CAN burst completes
            }
        }

        outClean.push_back(b);
        m_postZfinPhase = PostZfinPhase::kNone;
        ++i;
    }

    m_drainBuffer.erase(m_drainBuffer.begin(), m_drainBuffer.begin() + static_cast<std::ptrdiff_t>(i));
    // Defensive cap: never retain more than one partial ZFIN prefix (< 18 bytes) in drain buffer.
    if (m_drainBuffer.size() > 32) {
        outClean.insert(outClean.end(), m_drainBuffer.begin(), m_drainBuffer.end());
        m_drainBuffer.clear();
    }
    if (m_drainBuffer.empty()) {
        m_drainHoldStart = {};
    } else if (m_drainHoldStart.time_since_epoch().count() == 0) {
        m_drainHoldStart = now;
    }
}

bool ZmodemHandler::processIncoming(const uint8_t* data, size_t length, std::vector<uint8_t>& outPassThrough,
                                    DataWriter sendToRemote) {
    outPassThrough.clear();
    std::lock_guard<std::recursive_mutex> lock(m_mutex);

    if (m_state == ZmodemState::kIdle) {
        filterZmodemResidue(data, length, outPassThrough);
        if (outPassThrough.empty()) {
            return true;  // Entire chunk was consumed/held as ZMODEM residue
        }

        bool isRemoteSz = false;
        std::vector<uint8_t> triggerChunk;
        size_t prefixLen = 0;
        if (detectZmodemHeader(outPassThrough.data(), outPassThrough.size(), isRemoteSz, triggerChunk, prefixLen)) {
            if (prefixLen > 0) {
                WriteConsoleStdout(outPassThrough.data(), prefixLen);
            }
            if (isRemoteSz) {
                if (startPipeSession(true, triggerChunk, sendToRemote)) {
                    outPassThrough.clear();
                    return true;
                }
            } else {
                if (!CheckExecutableInPath("sz")) {
                    std::string errMsg =
                        "\r\n[molessh] Remote initiated ZMODEM upload (rz), but local 'sz' was not found in PATH.\r\n"
                        "[molessh] Please install lrzsz (e.g. 'sudo apt install lrzsz' or 'brew install lrzsz').\r\n";
                    WriteConsoleStderr(errMsg.c_str());
                    if (sendToRemote) {
                        sendToRemote(kZmodemCancelSeq, sizeof(kZmodemCancelSeq));
                    }
                    return false;
                }
                m_state = ZmodemState::kWaitingForUploadPath;
                m_pendingTriggerChunk = triggerChunk;
                m_uploadPathBuffer.clear();
                m_uploadEchoUtf8Pending.clear();
                m_sendToRemote = sendToRemote;
                if (m_rawModeHandler) {
                    m_rawModeHandler(false);
                }
                m_localUploadEchoEnabled = !IsStdinTerminalEchoEnabled();
                std::error_code cwdEc;
                const std::filesystem::path cwd = std::filesystem::current_path(cwdEc);
                const std::string cwdStr = (!cwdEc && !cwd.empty()) ? PathToUtf8(cwd) : ".";
                WriteConsoleStderr(
                    "\r\n[molessh] Remote initiated ZMODEM upload (rz).\r\n"
                    "[molessh] Local directory: " +
                    cwdStr +
                    "\r\n[molessh] Enter local file path to upload (supports ~/ and relative paths, Enter to cancel): ");
                outPassThrough.clear();
                return true;
            }
        }
        return false;
    }

    if (m_state == ZmodemState::kWaitingForUploadPath) {
        return true;
    }

    // In active ZMODEM transfer: sniff downloaded filenames (ZFILE) and forward bytes to child STDIN
    if (data && length > 0) {
        if (m_state == ZmodemState::kReceivingFile) {
            sniffZfileFromIncoming(data, length);
        }
#if defined(MOLESSH_OS_WINDOWS)
        if (m_pipeToChildWrite != NULL) {
            DWORD written = 0;
            WriteFile(m_pipeToChildWrite, data, static_cast<DWORD>(length), &written, NULL);
        }
#else
        if (m_pipeToChildWrite >= 0) {
            ssize_t written = 0;
            const ssize_t total = static_cast<ssize_t>(length);
            while (written < total) {
                ssize_t n = write(m_pipeToChildWrite, data + written, total - written);
                if (n > 0) {
                    written += n;
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
        }
#endif
    }

    checkChildExit();
    return true;  // Data consumed by ZMODEM session, do not print to terminal!
}

bool ZmodemHandler::processIncoming(uint8_t* data, size_t& length, DataWriter sendToRemote) {
    if (data == nullptr || length == 0) {
        std::lock_guard<std::recursive_mutex> lock(m_mutex);
        std::vector<uint8_t> clean;
        const bool consumed = processIncoming(nullptr, 0, clean, std::move(sendToRemote));
        (void)consumed;
        if (!clean.empty()) {
            m_pendingPassthrough.insert(m_pendingPassthrough.end(), clean.begin(), clean.end());
        }
        length = 0;
        return true;
    }

    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    const size_t capacity = length;
    std::vector<uint8_t> clean;
    const bool consumed = processIncoming(data, length, clean, std::move(sendToRemote));
    if (consumed || clean.empty()) {
        length = 0;
        return true;
    }

    const size_t toCopy = (std::min)(capacity, clean.size());
    std::memcpy(data, clean.data(), toCopy);
    if (clean.size() > toCopy) {
        m_pendingPassthrough.insert(m_pendingPassthrough.end(), clean.begin() + static_cast<std::ptrdiff_t>(toCopy),
                                    clean.end());
    }
    length = toCopy;
    return false;
}

bool ZmodemHandler::processIncoming(const uint8_t* data, size_t length, DataWriter sendToRemote) {
    std::vector<uint8_t> passthrough;
    return processIncoming(data, length, passthrough, std::move(sendToRemote));
}

bool ZmodemHandler::processOutgoing(const uint8_t* data, size_t length, DataWriter sendToRemote) {
    std::lock_guard<std::recursive_mutex> lock(m_mutex);

    if (m_state == ZmodemState::kIdle) {
        return false;
    }

    if (m_state == ZmodemState::kWaitingForUploadPath) {
        std::string echoBatch;
        auto flushEcho = [&]() {
            if (!echoBatch.empty()) {
                WriteConsoleStderr(echoBatch);
                echoBatch.clear();
            }
        };
        for (size_t i = 0; i < length; ++i) {
            char ch = static_cast<char>(data[i]);
            if (ch == '\r' || ch == '\n') {
                flushEcho();
                if (m_rawModeHandler) {
                    m_rawModeHandler(true);
                }
                const std::string path = NormalizeUploadInputPath(m_uploadPathBuffer);
                m_uploadPathBuffer.clear();
                m_uploadEchoUtf8Pending.clear();
                const bool needManualEcho = m_localUploadEchoEnabled;
                m_localUploadEchoEnabled = false;

                if (path.empty()) {
                    WriteConsoleStderr("\r\n[molessh] File upload cancelled.\r\n");
                    abortTransfer(sendToRemote);
                    return true;
                }
                const std::filesystem::path absFsPath = ResolveAbsNormPath(PathFromUtf8(path));
                const std::string absPath = PathToUtf8(absFsPath);
                std::error_code fsEc;
                if (std::filesystem::is_directory(absFsPath, fsEc)) {
                    WriteConsoleStderr("\r\n[molessh] Upload path is a directory, not a file: " + absPath + "\r\n");
                    abortTransfer(sendToRemote);
                    return true;
                }
#if defined(MOLESSH_OS_WINDOWS)
                if (_waccess(absFsPath.wstring().c_str(), 04) != 0) {
#else
                if (access(absPath.c_str(), R_OK) != 0) {
#endif
                    WriteConsoleStderr("\r\n[molessh] Specified file does not exist or is not readable: " + absPath +
                                       "\r\n");
                    abortTransfer(sendToRemote);
                    return true;
                }

                if (needManualEcho) {
                    WriteConsoleStderr("\r\n");
                }
                startPipeSession(false, m_pendingTriggerChunk, sendToRemote, absPath);
                return true;
            } else if (ch == 0x03) {  // Ctrl+C
                flushEcho();
                if (m_rawModeHandler) {
                    m_rawModeHandler(true);
                }
                m_uploadPathBuffer.clear();
                m_uploadEchoUtf8Pending.clear();
                m_localUploadEchoEnabled = false;
                WriteConsoleStderr("\r\n[molessh] File upload cancelled.\r\n");
                abortTransfer(sendToRemote);
                return true;
            } else if (ch == '\b' || ch == 0x7f) {
                flushEcho();
                if (!m_uploadEchoUtf8Pending.empty()) {
                    const size_t drop = (std::min)(m_uploadEchoUtf8Pending.size(), m_uploadPathBuffer.size());
                    m_uploadPathBuffer.resize(m_uploadPathBuffer.size() - drop);
                    m_uploadEchoUtf8Pending.clear();
                } else if (PopLastUtf8Char(m_uploadPathBuffer) && m_localUploadEchoEnabled) {
                    WriteConsoleStderr("\b \b");
                }
            } else {
                m_uploadPathBuffer.push_back(ch);
                if (m_localUploadEchoEnabled) {
                    AppendUtf8EchoByte(m_uploadEchoUtf8Pending, data[i], echoBatch);
                }
            }
        }
        flushEcho();
        return true;
    }

    // If user presses Ctrl+C (0x03), cancel transfer
    for (size_t i = 0; i < length; ++i) {
        if (data[i] == 0x03) {
            WriteConsoleStderr("\r\n[molessh] ZMODEM transfer cancelled by user.\r\n");
            abortTransfer(sendToRemote);
            return true;
        }
    }

    // Suppress all keyboard inputs during ZMODEM transfer
    return true;
}

}  // namespace molessh
