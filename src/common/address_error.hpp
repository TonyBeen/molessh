#pragma once

#include "molessh/system_error.hpp"

#include <string>

#if defined(MOLESSH_OS_WINDOWS)
#include <ws2tcpip.h>
#else
#include <netdb.h>
#endif

namespace molessh {

// getaddrinfo uses Winsock error codes on Windows and EAI_* codes on POSIX.
inline std::string AddressResolutionError(int error) {
    if (error == 0) {
        return "no addresses returned";
    }
#if defined(MOLESSH_OS_WINDOWS)
    return WindowsErrorMessage(static_cast<unsigned long>(static_cast<unsigned int>(error)));
#else
    const char* message = gai_strerror(error);
    if (message != nullptr) return message;
    return "address resolution error " + std::to_string(error);
#endif
}

}  // namespace molessh
