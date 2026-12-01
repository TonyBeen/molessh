#include "molessh/socket_runtime.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#endif

namespace molessh {

int InitializeSocketRuntime() noexcept {
#if defined(_WIN32)
    struct Runtime {
        WSADATA data{};
        int error{WSAStartup(MAKEWORD(2, 2), &data)};
        ~Runtime() { if (error == 0) WSACleanup(); }
    };
    static Runtime runtime;
    return runtime.error;
#else
    return 0;
#endif
}

}  // namespace molessh
