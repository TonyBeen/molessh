#include "molessh/terminal_guard.hpp"

#include <csignal>
#include <cstring>
#include <iostream>
#include <string>

#include "molessh/utf8_path.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <io.h>
#endif

namespace molessh {

namespace {

TerminalGuard* g_activeTerminalGuard = nullptr;

#if !defined(MOLESSH_OS_WINDOWS)
void SigwinchHandler(int signum) {
    (void)signum;
    if (g_activeTerminalGuard != nullptr) {
        uint16_t rows = 24;
        uint16_t cols = 80;
        TerminalGuard::GetWindowSize(rows, cols);
        // Dispatch window resize callback
    }
}
#endif

}  // namespace

TerminalGuard::TerminalGuard() {
    g_activeTerminalGuard = this;
}

TerminalGuard::~TerminalGuard() {
    disableRawMode();
    if (g_activeTerminalGuard == this) {
        g_activeTerminalGuard = nullptr;
    }
}

bool TerminalGuard::enableRawMode() {
    if (m_mode == Mode::kRaw) {
        return true;
    }

#if defined(MOLESSH_OS_WINDOWS)
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hIn == INVALID_HANDLE_VALUE || hOut == INVALID_HANDLE_VALUE) {
        return false;
    }

    if (m_mode == Mode::kOriginal) {
        if (!GetConsoleMode(hIn, &m_origInMode) || !GetConsoleMode(hOut, &m_origOutMode)) {
            return false;
        }
        m_origInputCodePage = GetConsoleCP();
        m_origOutputCodePage = GetConsoleOutputCP();
    }

    DWORD rawInMode = m_origInMode;
    rawInMode &= ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    rawInMode |= ENABLE_VIRTUAL_TERMINAL_INPUT;

    DWORD rawOutMode = m_origOutMode;
    rawOutMode |= (ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);

    if (!SetConsoleMode(hIn, rawInMode) || !SetConsoleMode(hOut, rawOutMode) ||
        !SetConsoleCP(CP_UTF8) || !SetConsoleOutputCP(CP_UTF8)) {
        SetConsoleMode(hIn, m_origInMode);
        SetConsoleMode(hOut, m_origOutMode);
        if (m_origInputCodePage) SetConsoleCP(m_origInputCodePage);
        if (m_origOutputCodePage) SetConsoleOutputCP(m_origOutputCodePage);
        m_mode = Mode::kOriginal;
        return false;
    }
    m_mode = Mode::kRaw;
    return true;
#else
    if (!isatty(STDIN_FILENO)) {
        return false;
    }

    if (m_mode == Mode::kOriginal && tcgetattr(STDIN_FILENO, &m_origTermios) < 0) {
        return false;
    }

    struct termios raw = m_origTermios;
    cfmakeraw(&raw);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;

    const int action = (m_mode == Mode::kOriginal) ? TCSAFLUSH : TCSANOW;
    if (tcsetattr(STDIN_FILENO, action, &raw) < 0) {
        return false;
    }

    signal(SIGWINCH, SigwinchHandler);
    m_mode = Mode::kRaw;
    return true;
#endif
}

bool TerminalGuard::enableLineInputMode() {
    if (m_mode == Mode::kLineInput) {
        return true;
    }

#if defined(MOLESSH_OS_WINDOWS)
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hIn == INVALID_HANDLE_VALUE || hOut == INVALID_HANDLE_VALUE) {
        return false;
    }

    if (m_mode == Mode::kOriginal) {
        if (!GetConsoleMode(hIn, &m_origInMode) || !GetConsoleMode(hOut, &m_origOutMode)) {
            return false;
        }
        m_origInputCodePage = GetConsoleCP();
        m_origOutputCodePage = GetConsoleOutputCP();
    }

    const DWORD lineInMode =
        m_origInMode & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
    if (!SetConsoleMode(hIn, lineInMode)) {
        return false;
    }
    m_mode = Mode::kLineInput;
    return true;
#else
    if (!isatty(STDIN_FILENO)) {
        return false;
    }

    if (m_mode == Mode::kOriginal && tcgetattr(STDIN_FILENO, &m_origTermios) < 0) {
        return false;
    }

    struct termios line = m_origTermios;
    line.c_lflag &= ~static_cast<tcflag_t>(ISIG);
    line.c_cc[VEOL] = 0x03;

    if (tcsetattr(STDIN_FILENO, TCSANOW, &line) < 0) {
        return false;
    }

    m_mode = Mode::kLineInput;
    return true;
#endif
}

void TerminalGuard::disableRawMode() {
    if (m_mode == Mode::kOriginal) {
        return;
    }

#if defined(MOLESSH_OS_WINDOWS)
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hIn != INVALID_HANDLE_VALUE) {
        SetConsoleMode(hIn, m_origInMode);
    }
    if (hOut != INVALID_HANDLE_VALUE) {
        SetConsoleMode(hOut, m_origOutMode);
    }
    if (m_origInputCodePage) SetConsoleCP(m_origInputCodePage);
    if (m_origOutputCodePage) SetConsoleOutputCP(m_origOutputCodePage);
#else
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &m_origTermios);
    signal(SIGWINCH, SIG_DFL);
#endif
    m_mode = Mode::kOriginal;
}

void TerminalGuard::setResizeCallback(ResizeCallback cb) {
    m_resizeCallback = std::move(cb);
}

void TerminalGuard::GetWindowSize(uint16_t& outRows, uint16_t& outCols) noexcept {
    outRows = 24;
    outCols = 80;

#if defined(MOLESSH_OS_WINDOWS)
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi)) {
        outRows = static_cast<uint16_t>(csbi.srWindow.Bottom - csbi.srWindow.Top + 1);
        outCols = static_cast<uint16_t>(csbi.srWindow.Right - csbi.srWindow.Left + 1);
    }
#else
    struct winsize ws {};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
        outRows = ws.ws_row;
        outCols = ws.ws_col;
    }
#endif
}

bool TerminalGuard::PopLastUtf8Char(std::string& utf8) noexcept {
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

bool TerminalGuard::PopLastUtf16Char(std::wstring& wide) noexcept {
    if (wide.empty()) {
        return false;
    }
    const wchar_t last = wide.back();
    wide.pop_back();
    if (last >= 0xDC00 && last <= 0xDFFF && !wide.empty() && wide.back() >= 0xD800 && wide.back() <= 0xDBFF) {
        wide.pop_back();
    }
    return true;
}

bool TerminalGuard::AppendPasswordUtf8Byte(std::string& password, unsigned char byte, bool& outEchoStar) {
    outEchoStar = false;
    if (byte < 0x20 || byte == 0x7F) {
        return false;
    }
    password.push_back(static_cast<char>(byte));
    // Echo one '*' per UTF-8 code point (leading byte or ASCII), skipping continuation bytes (10xxxxxx).
    outEchoStar = ((byte & 0xC0) != 0x80);
    return true;
}

std::string TerminalGuard::ReadMaskedPassword(const std::string& prompt) {
    std::string password;

#if defined(MOLESSH_OS_WINDOWS)
    if (!_isatty(_fileno(stdin))) {
        if (std::getline(std::cin, password)) {
            if (!password.empty() && password.back() == '\r') {
                password.pop_back();
            }
        }
        return password;
    }

    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD origMode = 0;
    if (hIn == INVALID_HANDLE_VALUE || hIn == nullptr || !GetConsoleMode(hIn, &origMode)) {
        if (std::getline(std::cin, password)) {
            if (!password.empty() && password.back() == '\r') {
                password.pop_back();
            }
        }
        return password;
    }

    std::cout << prompt;
    std::cout.flush();

    struct ConsoleModeRestorer {
        HANDLE handle;
        DWORD mode;
        bool active{true};
        void restore() noexcept {
            if (active && handle != INVALID_HANDLE_VALUE && handle != nullptr) {
                SetConsoleMode(handle, mode);
                active = false;
            }
        }
        ~ConsoleModeRestorer() { restore(); }
    } restorer{hIn, origMode};

    const DWORD rawMode =
        origMode & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
    SetConsoleMode(hIn, rawMode);

    std::wstring widePassword;
    wchar_t wch = 0;
    DWORD nRead = 0;
    while (ReadConsoleW(hIn, &wch, 1, &nRead, nullptr) && nRead == 1) {
        if (wch == L'\r' || wch == L'\n') {
            std::cout << "\r\n";
            std::cout.flush();
            break;
        }
        if (wch == L'\b' || wch == 0x7F) {
            if (PopLastUtf16Char(widePassword)) {
                std::cout << "\b \b";
                std::cout.flush();
            }
        } else if (wch == 3) {  // Ctrl+C
            std::cout << "^C\r\n";
            std::cout.flush();
            if (!widePassword.empty()) {
                SecureZeroMemory(&widePassword[0], widePassword.size() * sizeof(wchar_t));
                widePassword.clear();
            }
            restorer.restore();
            std::raise(SIGINT);
            return "";
        } else if (wch == 4 || wch == 26) {  // Ctrl+D / Ctrl+Z
            std::cout << "\r\n";
            std::cout.flush();
            break;
        } else if (wch >= 0x20) {
            widePassword.push_back(wch);
            // Echo one '*' per code point; defer until high surrogate or BMP scalar, skip lone low surrogate echo.
            if (!(wch >= 0xDC00 && wch <= 0xDFFF)) {
                std::cout << '*';
                std::cout.flush();
            }
        }
    }

    if (!WideToUtf8(widePassword, password)) {
        password.clear();
    }
    if (!widePassword.empty()) {
        SecureZeroMemory(&widePassword[0], widePassword.size() * sizeof(wchar_t));
        widePassword.clear();
    }
    return password;
#else
    if (!isatty(STDIN_FILENO)) {
        if (std::getline(std::cin, password)) {
            if (!password.empty() && password.back() == '\r') {
                password.pop_back();
            }
        }
        return password;
    }

    std::cout << prompt;
    std::cout.flush();

    struct termios origTermios {};
    if (tcgetattr(STDIN_FILENO, &origTermios) != 0) {
        if (std::getline(std::cin, password)) {
            if (!password.empty() && password.back() == '\r') {
                password.pop_back();
            }
        }
        return password;
    }

    struct termios raw = origTermios;
    raw.c_lflag &= ~(ECHO | ICANON | ISIG);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSANOW, &raw);

    struct Restorer {
        struct termios t;
        ~Restorer() {
            tcsetattr(STDIN_FILENO, TCSANOW, &t);
        }
    } restorer{origTermios};

    char ch = 0;
    while (read(STDIN_FILENO, &ch, 1) == 1) {
        if (ch == '\r' || ch == '\n') {
            std::cout << "\r\n";
            std::cout.flush();
            break;
        }
        if (ch == 127 || ch == 8) {  // Backspace / DEL
            if (PopLastUtf8Char(password)) {
                std::cout << "\b \b";
                std::cout.flush();
            }
        } else if (ch == 3) {  // Ctrl+C
            std::cout << "^C\r\n";
            std::cout.flush();
            for (volatile char* p = password.data(); p < password.data() + password.size(); ++p) {
                *p = 0;
            }
            password.clear();
            std::raise(SIGINT);
            return "";
        } else if (ch == 4) {  // Ctrl+D (EOF)
            std::cout << "\r\n";
            std::cout.flush();
            break;
        } else if (ch == 27) {  // ESC sequence (e.g. arrow keys)
            struct termios peek = raw;
            peek.c_cc[VMIN] = 0;
            peek.c_cc[VTIME] = 1;  // 100ms timeout
            tcsetattr(STDIN_FILENO, TCSANOW, &peek);
            char seq[8];
            while (read(STDIN_FILENO, seq, sizeof(seq)) > 0) {
            }
            tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        } else {
            bool echoStar = false;
            if (AppendPasswordUtf8Byte(password, static_cast<unsigned char>(ch), echoStar) && echoStar) {
                std::cout << '*';
                std::cout.flush();
            }
        }
    }
    return password;
#endif
}

}  // namespace molessh
