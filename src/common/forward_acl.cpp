#include "molessh/forward_acl.hpp"

#include <algorithm>
#include <charconv>
#include <string_view>

namespace molessh {
namespace {
bool Number(std::string_view text, unsigned& result) {
    if (text.empty()) return false;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
}
}

bool ForwardAcl::configure(const std::vector<std::string>& networks, const std::vector<std::string>& ports,
                           std::string& error) {
    // An invalid update must never leave an older permissive policy active.
    m_networks.clear(); m_ports.clear();
    std::vector<Network> parsedNetworks;
    std::vector<PortRange> parsedPorts;
    for (const auto& entry : networks) {
        if (entry == "*") {
            parsedNetworks.push_back({AF_INET, {}, 0});
            parsedNetworks.push_back({AF_INET6, {}, 0});
            continue;
        }
        const auto slash = entry.find('/');
        const auto address = entry.substr(0, slash);
        Network network{};
        if (evutil_inet_pton(AF_INET, address.c_str(), network.address.data()) == 1) network.family = AF_INET;
        else if (evutil_inet_pton(AF_INET6, address.c_str(), network.address.data()) == 1) network.family = AF_INET6;
        else { error = "invalid forwarding network: " + entry; return false; }
        const unsigned maximum = network.family == AF_INET ? 32 : 128;
        network.prefix = maximum;
        if (slash != std::string::npos && (!Number(std::string_view(entry).substr(slash + 1), network.prefix) ||
                                           network.prefix > maximum)) {
            error = "invalid forwarding network prefix: " + entry; return false;
        }
        parsedNetworks.push_back(network);
    }
    for (const auto& entry : ports) {
        if (entry == "*") { parsedPorts.push_back({1, 65535}); continue; }
        const auto dash = entry.find('-');
        unsigned first = 0, last = 0;
        if (!Number(std::string_view(entry).substr(0, dash), first) || first == 0 || first > 65535 ||
            (dash != std::string::npos && (!Number(std::string_view(entry).substr(dash + 1), last) ||
                                           last < first || last > 65535))) {
            error = "invalid forwarding port range: " + entry; return false;
        }
        if (dash == std::string::npos) last = first;
        parsedPorts.push_back({static_cast<uint16_t>(first), static_cast<uint16_t>(last)});
    }
    m_networks = std::move(parsedNetworks); m_ports = std::move(parsedPorts);
    error.clear(); return true;
}

bool ForwardAcl::permitsPort(uint16_t port) const noexcept {
    return port && std::any_of(m_ports.begin(), m_ports.end(), [port](const PortRange& r) {
        return port >= r.first && port <= r.last;
    });
}

bool ForwardAcl::permits(const sockaddr* address, uint16_t port) const noexcept {
    if (!address || !permitsPort(port)) return false;
    const uint8_t* bytes = nullptr;
    int family = address->sa_family;
    if (family == AF_INET) bytes = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in*>(address)->sin_addr);
    else if (family == AF_INET6) {
        bytes = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr);
        // IPv4-mapped IPv6 must obey IPv4 rules; do not let ::/0 bypass IPv4 policy.
        static constexpr uint8_t mapped[] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (std::equal(mapped, mapped + sizeof(mapped), bytes)) { family = AF_INET; bytes += 12; }
    } else return false;
    for (const auto& network : m_networks) {
        if (network.family != family) continue;
        const unsigned full = network.prefix / 8, bits = network.prefix % 8;
        if (!std::equal(bytes, bytes + full, network.address.begin())) continue;
        if (!bits || ((bytes[full] ^ network.address[full]) & (0xffu << (8 - bits))) == 0) return true;
    }
    return false;
}
}  // namespace molessh
