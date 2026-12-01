#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>

#include "molessh/common.hpp"

namespace molessh {

/**
 * Thread-safe, logrotate-resilient security audit logger emitting standardized
 * single-line [AUTH] records for Fail2Ban and host correlation.
 */
class AuthAuditLogger {
public:
    AuthAuditLogger() = default;
    ~AuthAuditLogger() = default;

    AuthAuditLogger(const AuthAuditLogger&) = delete;
    AuthAuditLogger& operator=(const AuthAuditLogger&) = delete;

    /**
     * Resolve effective audit log path from config/CLI and log directory.
     * Returns empty string when explicitly disabled ("none", "off", "false", "disabled").
     */
    [[nodiscard]] static std::string ResolveAuditLogPath(const std::string& configuredPath,
                                                           const std::string& logDir);

    /**
     * Sanitize an arbitrary field so log injection / line splitting is impossible.
     */
    [[nodiscard]] static std::string SanitizeField(std::string_view input);

    [[nodiscard]] static std::string FormatTimestampNow();

    [[nodiscard]] static std::string FormatAuthFailureLine(std::string_view timestamp, std::string_view remoteIp,
                                                             uint16_t remotePort, std::string_view transport,
                                                             std::string_view reason);

    [[nodiscard]] static std::string FormatSessionAcceptedLine(std::string_view timestamp, std::string_view remoteIp,
                                                                 uint16_t remotePort, std::string_view transport,
                                                                 std::string_view mode, std::string_view target,
                                                                 std::string_view localBridge = {});

    /**
     * Initialize separate audit log file at auditLogPath (creates parent directories and tests write access).
     * Passing an empty path keeps separate file output disabled while still emitting to MOLE_LOG_*.
     */
    bool init(const std::string& auditLogPath);

    [[nodiscard]] const std::string& filePath() const noexcept { return m_filePath; }
    [[nodiscard]] bool isFileEnabled() const noexcept { return m_fileEnabled; }

    void logAuthFailure(std::string_view remoteIp, uint16_t remotePort, std::string_view transport,
                        std::string_view reason);

    void logSessionAccepted(std::string_view remoteIp, uint16_t remotePort, std::string_view transport,
                            std::string_view mode, std::string_view target, std::string_view localBridge = {});

private:
    void writeLineToFile(const std::string& line);

    std::mutex m_mutex;
    std::string m_filePath;
    bool m_fileEnabled{false};
};

}  // namespace molessh
