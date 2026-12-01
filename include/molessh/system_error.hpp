#pragma once

#include "molessh/common.hpp"

#include <string>
#include <system_error>

#if defined(MOLESSH_OS_WINDOWS)
#include <winsock2.h>
#include <windows.h>
#endif

namespace molessh {

#if defined(MOLESSH_OS_WINDOWS)
inline std::string WindowsErrorMessage(unsigned long error) {
    wchar_t message[1024] = {};
    const DWORD length = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS |
                                            FORMAT_MESSAGE_MAX_WIDTH_MASK,
                                        nullptr, static_cast<DWORD>(error),
                                        MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), message,
                                        static_cast<DWORD>(sizeof(message) / sizeof(message[0])), nullptr);
    std::string result;
    result.reserve(length);
    for (DWORD i = 0; i < length; ++i) {
        if (message[i] > 0x7f) return "Windows error " + std::to_string(error);
        result.push_back(static_cast<char>(message[i]));
    }
    while (!result.empty() && (result.back() == '\r' || result.back() == '\n')) result.pop_back();
    if (!result.empty()) return result;
    return "Windows error " + std::to_string(error);
}
#endif

inline std::string SystemErrorMessage(const std::error_code& error) {
#if defined(MOLESSH_OS_WINDOWS)
    if (error.category() == std::system_category()) {
        return WindowsErrorMessage(static_cast<unsigned long>(error.value()));
    }
    return std::string(error.category().name()) + " error " + std::to_string(error.value());
#else
    return error.message();
#endif
}

}  // namespace molessh
