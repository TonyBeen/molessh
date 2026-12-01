#include "molessh/socket_runtime.hpp"

#include <cstdlib>

namespace {
struct SocketRuntimeForTests {
    SocketRuntimeForTests() {
        if (molessh::InitializeSocketRuntime() != 0) std::abort();
    }
};
SocketRuntimeForTests socketRuntimeForTests;
}
