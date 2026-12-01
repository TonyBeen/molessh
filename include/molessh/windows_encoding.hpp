#pragma once

#if defined(_WIN32)
#include <iconv.h>

#include <cerrno>
#include <cstddef>
#include <string>

namespace molessh {

inline bool ConvertWindowsEncoding(const char* from, const char* to, const void* data, size_t size,
                                   std::string& result) {
    result.clear();
    if (size == 0) return true;
    iconv_t converter = iconv_open(to, from);
    if (converter == (iconv_t)-1) return false;
    char* input = const_cast<char*>(static_cast<const char*>(data));
    size_t remaining = size;
    bool success = true;
    while (remaining != 0) {
        char buffer[1024];
        char* output = buffer;
        size_t available = sizeof(buffer);
        const size_t status = iconv(converter, &input, &remaining, &output, &available);
        result.append(buffer, sizeof(buffer) - available);
        if (status == static_cast<size_t>(-1) && errno != E2BIG) {
            success = false;
            break;
        }
    }
    iconv_close(converter);
    if (!success) result.clear();
    return success;
}

}  // namespace molessh
#endif
