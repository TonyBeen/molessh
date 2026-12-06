#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include <event2/util.h>

namespace molessh {

class ForwardAcl {
public:
    [[nodiscard]] bool configure(const std::vector<std::string>& networks,
                                 const std::vector<std::string>& ports, std::string& error);
    [[nodiscard]] bool permits(const sockaddr* address, uint16_t port) const noexcept;
    [[nodiscard]] bool permitsPort(uint16_t port) const noexcept;
private:
    struct Network { int family; std::array<uint8_t, 16> address; unsigned prefix; };
    struct PortRange { uint16_t first; uint16_t last; };
    std::vector<Network> m_networks;
    std::vector<PortRange> m_ports;
};

}  // namespace molessh
