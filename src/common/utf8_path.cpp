#include "molessh/utf8_path.hpp"

#include <algorithm>
#include <iostream>
#include <system_error>

#if defined(MOLESSH_OS_WINDOWS)
#include <windows.h>
#endif

namespace molessh {

bool Utf8ToWide(std::string_view utf8, std::wstring& out) {
    out.clear();
    if (utf8.empty()) {
        return true;
    }
#if defined(MOLESSH_OS_WINDOWS)
    const int needed =
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    out.resize(static_cast<size_t>(needed));
    const int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                            static_cast<int>(utf8.size()), out.data(), needed);
    if (written != needed) {
        out.clear();
        return false;
    }
    return true;
#else
    out.reserve(utf8.size());
    for (unsigned char ch : utf8) {
        out.push_back(static_cast<wchar_t>(ch));
    }
    return true;
#endif
}

bool WideToUtf8(std::wstring_view wide, std::string& out) {
    out.clear();
    if (wide.empty()) {
        return true;
    }
#if defined(MOLESSH_OS_WINDOWS)
    const int needed =
        WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return false;
    }
    out.resize(static_cast<size_t>(needed));
    const int written = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed,
                                            nullptr, nullptr);
    if (written != needed) {
        out.clear();
        return false;
    }
    return true;
#else
    out.reserve(wide.size());
    for (wchar_t ch : wide) {
        out.push_back(static_cast<char>(ch));
    }
    return true;
#endif
}

std::filesystem::path PathFromUtf8(std::string_view utf8) {
#if defined(MOLESSH_OS_WINDOWS)
    if (utf8.empty()) {
        return {};
    }
    std::wstring wide;
    if (Utf8ToWide(utf8, wide)) {
        return std::filesystem::path(wide);
    }
    // Fallback to ACP only if caller supplied legacy non-UTF-8 bytes (e.g., OEM/ANSI env var).
    const int needed = MultiByteToWideChar(CP_ACP, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed > 0) {
        wide.resize(static_cast<size_t>(needed));
        if (MultiByteToWideChar(CP_ACP, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), needed) == needed) {
            return std::filesystem::path(wide);
        }
    }
    return std::filesystem::path(std::string(utf8));
#else
    return std::filesystem::path(std::string(utf8));
#endif
}

std::string PathToUtf8(const std::filesystem::path& p) {
#if defined(MOLESSH_OS_WINDOWS)
    if (p.empty()) {
        return {};
    }
    std::string utf8;
    if (WideToUtf8(p.wstring(), utf8)) {
        return utf8;
    }
    return p.string();
#else
    return p.string();
#endif
}

void WriteConsoleUtf8(bool isStderr, std::string_view utf8) {
    if (utf8.empty()) {
        return;
    }
    std::ostream& stream = isStderr ? std::cerr : std::cout;
#if defined(MOLESSH_OS_WINDOWS)
    HANDLE h = GetStdHandle(isStderr ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (h != INVALID_HANDLE_VALUE && h != nullptr && GetConsoleMode(h, &mode)) {
        stream.flush();
        const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
        if (needed > 0) {
            std::wstring wide(static_cast<size_t>(needed), L'\0');
            const int converted =
                MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), &wide[0], needed);
            if (converted > 0) {
                size_t offset = 0;
                const size_t total = static_cast<size_t>(converted);
                constexpr size_t kMaxWriteChunk = 16384;
                while (offset < total) {
                    const DWORD chunkLen = static_cast<DWORD>((std::min)(kMaxWriteChunk, total - offset));
                    DWORD written = 0;
                    if (!WriteConsoleW(h, wide.data() + offset, chunkLen, &written, nullptr) || written == 0) {
                        break;
                    }
                    offset += static_cast<size_t>(written);
                }
                return;
            }
        }
    }
#endif
    stream.write(utf8.data(), static_cast<std::streamsize>(utf8.size()));
    stream.flush();
}

}  // namespace molessh
