#pragma once

namespace molessh {

// Initializes Winsock once for the process and releases it at process exit.
// Returns the Winsock error code, or zero on success and non-Windows systems.
int InitializeSocketRuntime() noexcept;

}  // namespace molessh
