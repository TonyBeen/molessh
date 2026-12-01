#include "molessh/common.hpp"

namespace molessh {

std::string DefaultNtrsHost() { return {}; }
std::string DefaultNatHost() { return {}; }
std::string DefaultTrackerUrl() { return {}; }

#undef MOLESSH_ENDPOINT
}  // namespace molessh
