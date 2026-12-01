#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include "molessh/common.hpp"

namespace molessh {

/**
 * Convert UTF-8 string to UTF-16 wstring (used on Windows before calling *W Win32 APIs).
 */
bool Utf8ToWide(std::string_view utf8, std::wstring& out);

/**
 * Convert UTF-16 wstring to UTF-8 string.
 */
bool WideToUtf8(std::wstring_view wide, std::string& out);

/**
 * Build std::filesystem::path from a UTF-8 encoded string on all platforms.
 * On Windows, explicitly decodes UTF-8 to UTF-16 instead of interpreting bytes via system ACP.
 */
[[nodiscard]] std::filesystem::path PathFromUtf8(std::string_view utf8);

/**
 * Convert a std::filesystem::path back to a UTF-8 encoded string on all platforms.
 * On Windows, explicitly encodes UTF-16 wstring to UTF-8 instead of losing non-ACP characters.
 */
[[nodiscard]] std::string PathToUtf8(const std::filesystem::path& p);

/**
 * Write UTF-8 text to stdout or stderr.
 * On Windows, converts to UTF-16 and uses WriteConsoleW when the destination handle is a real console;
 * when redirected to a pipe or file (or on POSIX), writes raw UTF-8 bytes directly.
 */
void WriteConsoleUtf8(bool isStderr, std::string_view utf8);

}  // namespace molessh
