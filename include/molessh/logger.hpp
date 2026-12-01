#pragma once

#include <mutex>
#include <sstream>
#include <string>
#include <string_view>

#include "molessh/common.hpp"

namespace molessh {

enum class LogLevel : uint8_t { kDebug = 0, kInfo = 1, kWarn = 2, kError = 3, kOff = 4 };

class Logger {
public:
    static Logger& GetInstance() noexcept;

    // Initializes log2 backend. By default enableConsole is false to prevent
    // any collision with interactive SSH / PTY / ProxyCommand streams.
    void init(const std::string& logDir = "", LogLevel level = LogLevel::kInfo, bool enableConsole = false);

    void setLevel(LogLevel level) noexcept;
    [[nodiscard]] LogLevel level() const noexcept;

    void log(LogLevel level, std::string_view moduleTag, std::string_view message);

    template <typename... Args>
    void logFormat(LogLevel level, std::string_view moduleTag, Args&&... args) {
        if (level < m_level) {
            return;
        }
        std::ostringstream oss;
        (oss << ... << std::forward<Args>(args));
        log(level, moduleTag, oss.str());
    }

private:
    Logger();
    ~Logger() = default;
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    LogLevel m_level;
    bool m_initialized{false};
    std::mutex m_mutex;
};

#define MOLE_LOG_DEBUG(tag, ...) \
    ::molessh::Logger::GetInstance().logFormat(::molessh::LogLevel::kDebug, tag, __VA_ARGS__)

#define MOLE_LOG_INFO(tag, ...) ::molessh::Logger::GetInstance().logFormat(::molessh::LogLevel::kInfo, tag, __VA_ARGS__)

#define MOLE_LOG_WARN(tag, ...) ::molessh::Logger::GetInstance().logFormat(::molessh::LogLevel::kWarn, tag, __VA_ARGS__)

#define MOLE_LOG_ERROR(tag, ...) \
    ::molessh::Logger::GetInstance().logFormat(::molessh::LogLevel::kError, tag, __VA_ARGS__)

}  // namespace molessh
