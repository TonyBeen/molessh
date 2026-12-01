#pragma once

#if defined(_WIN32)
#include <io.h>
#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <thread>

#include "molessh/windows_encoding.hpp"

namespace molessh {

inline void CancelWindowsInputAndJoin(std::thread& thread) {
    if (!thread.joinable()) return;
    while (WaitForSingleObject(thread.native_handle(), 0) == WAIT_TIMEOUT) {
        CancelSynchronousIo(thread.native_handle());
        WaitForSingleObject(thread.native_handle(), 50);
    }
    thread.join();
}

inline int ReadConsoleInputUtf8(int fd, void* buffer, unsigned int capacity) {
    const intptr_t native = _get_osfhandle(fd);
    DWORD mode = 0;
    if (native == -1 || !GetConsoleMode(reinterpret_cast<HANDLE>(native), &mode)) {
        return _read(fd, buffer, capacity);
    }
    if (capacity < 8) return -1;

    wchar_t input[256];
    static thread_local wchar_t pending = 0;
    DWORD count = 0;
    const DWORD prefix = pending ? 1 : 0;
    if (pending) input[0] = pending;
    const DWORD limit = static_cast<DWORD>((std::min)(size_t{255}, size_t{capacity / 4 - 1}));
    if (!ReadConsoleW(reinterpret_cast<HANDLE>(native), input + prefix, limit, &count, nullptr)) return -1;
    count += prefix;
    pending = 0;
    if (count && input[count - 1] >= 0xD800 && input[count - 1] <= 0xDBFF) pending = input[--count];
    if (!count) return pending ? ReadConsoleInputUtf8(fd, buffer, capacity) : 0;
    std::string output;
    if (!ConvertWindowsEncoding("UTF-16LE", "UTF-8", input, count * sizeof(wchar_t), output) ||
        output.size() > capacity) return -1;
    std::memcpy(buffer, output.data(), output.size());
    return static_cast<int>(output.size());
}

}  // namespace molessh
#endif
