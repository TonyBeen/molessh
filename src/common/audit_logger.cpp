#include "molessh/audit_logger.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <system_error>

#include "molessh/config.hpp"
#include "molessh/logger.hpp"
#include "molessh/utf8_path.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace molessh {

namespace {

std::string ToLowerTrimmed(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
        --end;
    }
    std::string out(sv.substr(start, end - start));
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

bool AppendLineAtomic(const std::string& path, const std::string& line) {
    const std::string payload = line + "\n";
#if defined(MOLESSH_OS_WINDOWS)
    const std::wstring widePath = PathFromUtf8(path).wstring();
    HANDLE h = CreateFileW(widePath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    size_t writtenTotal = 0;
    bool ok = true;
    while (writtenTotal < payload.size()) {
        const DWORD chunk = static_cast<DWORD>(payload.size() - writtenTotal);
        DWORD written = 0;
        if (!WriteFile(h, payload.data() + writtenTotal, chunk, &written, nullptr) || written == 0) {
            ok = false;
            break;
        }
        writtenTotal += static_cast<size_t>(written);
    }
    CloseHandle(h);
    return ok;
#else
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (fd < 0) {
        return false;
    }
    size_t written = 0;
    bool ok = true;
    while (written < payload.size()) {
        const ssize_t n = ::write(fd, payload.data() + written, payload.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        written += static_cast<size_t>(n);
    }
    ::close(fd);
    return ok;
#endif
}

std::string FormatBodyAuthFailure(std::string_view remoteIp, uint16_t remotePort, std::string_view transport,
                                  std::string_view reason) {
    return "[AUTH] Failed authentication from " + AuthAuditLogger::SanitizeField(remoteIp) + " port " +
           std::to_string(remotePort) + " transport=" + AuthAuditLogger::SanitizeField(transport) +
           " reason=" + AuthAuditLogger::SanitizeField(reason);
}

std::string FormatBodySessionAccepted(std::string_view remoteIp, uint16_t remotePort, std::string_view transport,
                                      std::string_view mode, std::string_view target, std::string_view localBridge) {
    std::string body = "[AUTH] Accepted session from " + AuthAuditLogger::SanitizeField(remoteIp) + " port " +
                       std::to_string(remotePort) + " transport=" + AuthAuditLogger::SanitizeField(transport) +
                       " mode=" + AuthAuditLogger::SanitizeField(mode) +
                       " target=" + AuthAuditLogger::SanitizeField(target);
    if (!localBridge.empty()) {
        body += " local_bridge=" + AuthAuditLogger::SanitizeField(localBridge);
    }
    return body;
}

}  // namespace

std::string AuthAuditLogger::ResolveAuditLogPath(const std::string& configuredPath, const std::string& logDir) {
    const std::string lowered = ToLowerTrimmed(configuredPath);
    if (lowered == "none" || lowered == "off" || lowered == "false" || lowered == "disabled") {
        return {};
    }
    if (!configuredPath.empty()) {
        std::string trimmed = configuredPath;
        const size_t first = trimmed.find_first_not_of(" \t\r\n");
        const size_t last = trimmed.find_last_not_of(" \t\r\n");
        if (first != std::string::npos) {
            trimmed = trimmed.substr(first, last - first + 1);
            return ConfigManager::ExpandUserPath(trimmed);
        }
    }

    std::filesystem::path baseDir =
        logDir.empty() ? (PathFromUtf8(ConfigManager::GetDefaultConfigDir()) / "logs")
                       : PathFromUtf8(ConfigManager::ExpandUserPath(logDir));
    return PathToUtf8(baseDir / "auth.log");
}

std::string AuthAuditLogger::SanitizeField(std::string_view input) {
    if (input.empty()) {
        return "unknown";
    }
    std::string out;
    out.reserve(input.size());
    for (unsigned char ch : input) {
        if (ch < 0x20 || ch == 0x7F || ch == ' ') {
            out.push_back('_');
        } else {
            out.push_back(static_cast<char>(ch));
        }
    }
    return out;
}

std::string AuthAuditLogger::FormatTimestampNow() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t nowSec = std::chrono::system_clock::to_time_t(now);
    std::tm tmBuf{};
#if defined(MOLESSH_OS_WINDOWS)
    localtime_s(&tmBuf, &nowSec);
#else
    localtime_r(&nowSec, &tmBuf);
#endif
    char buf[32]{};
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmBuf) == 0) {
        return "1970-01-01 00:00:00";
    }
    return std::string(buf);
}

std::string AuthAuditLogger::FormatAuthFailureLine(std::string_view timestamp, std::string_view remoteIp,
                                                   uint16_t remotePort, std::string_view transport,
                                                   std::string_view reason) {
    return std::string(timestamp) + " [WARN] " + FormatBodyAuthFailure(remoteIp, remotePort, transport, reason);
}

std::string AuthAuditLogger::FormatSessionAcceptedLine(std::string_view timestamp, std::string_view remoteIp,
                                                       uint16_t remotePort, std::string_view transport,
                                                       std::string_view mode, std::string_view target,
                                                       std::string_view localBridge) {
    return std::string(timestamp) + " [INFO] " +
           FormatBodySessionAccepted(remoteIp, remotePort, transport, mode, target, localBridge);
}

bool AuthAuditLogger::init(const std::string& auditLogPath) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_fileEnabled = false;
    m_filePath.clear();
    if (auditLogPath.empty()) {
        return true;
    }

    std::filesystem::path target = PathFromUtf8(auditLogPath);
    std::error_code ec;
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec) {
            return false;
        }
    }

#if defined(MOLESSH_OS_WINDOWS)
    const HANDLE h = CreateFileW(target.wstring().c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    CloseHandle(h);
#else
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
    const int fd = ::open(auditLogPath.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (fd < 0) {
        return false;
    }
    ::close(fd);
#endif

    m_filePath = auditLogPath;
    m_fileEnabled = true;
    return true;
}

void AuthAuditLogger::writeLineToFile(const std::string& line) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_fileEnabled || m_filePath.empty()) {
        return;
    }
    if (!AppendLineAtomic(m_filePath, line)) {
        // Recreate parent directory if needed and retry once (handles removed/rotated parent cases).
        std::error_code ec;
        const std::filesystem::path p = PathFromUtf8(m_filePath);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path(), ec);
        }
        AppendLineAtomic(m_filePath, line);
    }
}

void AuthAuditLogger::logAuthFailure(std::string_view remoteIp, uint16_t remotePort, std::string_view transport,
                                     std::string_view reason) {
    const std::string body = FormatBodyAuthFailure(remoteIp, remotePort, transport, reason);
    MOLE_LOG_WARN("AUTH", body);
    writeLineToFile(FormatTimestampNow() + " [WARN] " + body);
}

void AuthAuditLogger::logSessionAccepted(std::string_view remoteIp, uint16_t remotePort, std::string_view transport,
                                         std::string_view mode, std::string_view target, std::string_view localBridge) {
    const std::string body = FormatBodySessionAccepted(remoteIp, remotePort, transport, mode, target, localBridge);
    MOLE_LOG_INFO("AUTH", body);
    writeLineToFile(FormatTimestampNow() + " [INFO] " + body);
}

}  // namespace molessh
