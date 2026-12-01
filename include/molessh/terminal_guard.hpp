#pragma once

#include <cstdint>
#include <functional>
#include <string>

#include "molessh/common.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <windows.h>
#else
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace molessh {

class TerminalGuard {
public:
    using ResizeCallback = std::function<void(uint16_t rows, uint16_t cols)>;

    TerminalGuard();
    ~TerminalGuard();

    TerminalGuard(const TerminalGuard&) = delete;
    TerminalGuard& operator=(const TerminalGuard&) = delete;

    bool enableRawMode();
    bool enableLineInputMode();
    void disableRawMode();

    void setResizeCallback(ResizeCallback cb);
    static void GetWindowSize(uint16_t& outRows, uint16_t& outCols) noexcept;
    static std::string ReadMaskedPassword(const std::string& prompt);
    static bool PopLastUtf8Char(std::string& utf8) noexcept;
    static bool PopLastUtf16Char(std::wstring& wide) noexcept;
    static bool AppendPasswordUtf8Byte(std::string& password, unsigned char byte, bool& outEchoStar);

    [[nodiscard]] bool isRawMode() const noexcept { return m_mode == Mode::kRaw; }

private:
    enum class Mode {
        kOriginal = 0,
        kRaw = 1,
        kLineInput = 2
    };
#if defined(MOLESSH_OS_WINDOWS)
    DWORD m_origInMode{0};
    DWORD m_origOutMode{0};
    unsigned int m_origInputCodePage{0};
    unsigned int m_origOutputCodePage{0};
#else
    struct termios m_origTermios {};
#endif
    Mode m_mode{Mode::kOriginal};
    ResizeCallback m_resizeCallback;
};

}  // namespace molessh
