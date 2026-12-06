#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace molessh {

struct ForwardSpec {
    std::string bindAddress;
    uint16_t localPort{0};
    std::string targetHost;
    uint16_t targetPort{0};
};

// Parse [bind_address:]local_port:target_host:target_port; IPv6 uses brackets.
[[nodiscard]] bool ParseForwardSpec(std::string_view input, ForwardSpec& result, std::string& error);

}  // namespace molessh
