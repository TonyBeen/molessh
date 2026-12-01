#include "molessh/logger.hpp"

#include <log2/log.h>
#include <spdlog/spdlog.h>
#include <sys/stat.h>

#include <cstring>
#include <filesystem>

#include "molessh/config.hpp"
#include "molessh/utf8_path.hpp"

namespace molessh {

namespace {

void EnsureDir(const std::string& path) {
    std::error_code ec;
    std::filesystem::create_directories(PathFromUtf8(path), ec);
}

log_level_t ConvertLevel(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::kDebug:
            return LEVEL_DEBUG;
        case LogLevel::kInfo:
            return LEVEL_INFO;
        case LogLevel::kWarn:
            return LEVEL_WARN;
        case LogLevel::kError:
            return LEVEL_ERROR;
        default:
            return LEVEL_INFO;
    }
}

}  // namespace

Logger& Logger::GetInstance() noexcept {
    static Logger s_instance;
    return s_instance;
}

Logger::Logger() : m_level(LogLevel::kInfo), m_initialized(false) {}

void Logger::init(const std::string& logDir, LogLevel level, bool enableConsole) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_level = level;

    // Never output to stdout/stderr in interactive or proxy mode unless explicitly requested
    if (!enableConsole) {
        LogOutputDel(OUTPUT_STD);
    } else {
        LogOutputAppend(OUTPUT_STD);
    }

    std::string dir = logDir;
    if (dir.empty()) {
        dir = ConfigManager::GetDefaultConfigDir() +
#if defined(MOLESSH_OS_WINDOWS)
              "\\logs\\";
#else
              "/logs/";
#endif
    } else {
        if (dir.back() != '/' && dir.back() != '\\') {
            dir += '/';
        }
    }

    EnsureDir(dir);
    LogSetLogPath(dir.c_str());
    LogOutputAppend(OUTPUT_FILE);

    LogSetFormatPattern("[%m-%d %H:%M:%S.%e] [%L] %v");
    LogSetLevel(ConvertLevel(level));

    // Ensure logs are flushed to disk immediately on INFO or higher
    spdlog::apply_all([](const std::shared_ptr<spdlog::logger>& logger) {
        if (logger) {
            logger->flush_on(spdlog::level::info);
        }
    });

    m_initialized = true;
}

void Logger::setLevel(LogLevel level) noexcept {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_level = level;
    LogSetLevel(ConvertLevel(level));
}

LogLevel Logger::level() const noexcept {
    return m_level;
}

void Logger::log(LogLevel level, std::string_view moduleTag, std::string_view message) {
    if (level < m_level || level == LogLevel::kOff) {
        return;
    }

    if (!m_initialized) {
        init("", m_level, false);
    }

    const log_level_t l2Level = ConvertLevel(level);
    std::string tag(moduleTag);
    std::string msg(message);

    LogWrite(l2Level, tag.c_str(), "%s", msg.c_str());
}

}  // namespace molessh
