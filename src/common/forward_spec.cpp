#include "molessh/forward_spec.hpp"

#include <vector>

#include <event2/util.h>

#include "molessh/protocol.hpp"

namespace molessh {
namespace {

bool ParsePort(std::string_view text, uint16_t& port) {
    if (text.empty() || text.size() > 5) return false;
    uint32_t value = 0;
    for (const unsigned char ch : text) {
        if (ch < '0' || ch > '9') return false;
        value = value * 10 + (ch - '0');
    }
    if (value == 0 || value > 65535) return false;
    port = static_cast<uint16_t>(value);
    return true;
}

bool SplitFields(std::string_view input, std::vector<std::string>& fields) {
    size_t pos = 0;
    while (pos < input.size()) {
        const size_t begin = pos;
        if (input[pos] == '[') {
            const size_t end = input.find(']', pos + 1);
            if (end == std::string_view::npos || end == pos + 1 ||
                (end + 1 < input.size() && input[end + 1] != ':')) return false;
            std::string address(input.substr(pos + 1, end - pos - 1));
            in6_addr parsedAddress{};
            if (evutil_inet_pton(AF_INET6, address.c_str(), &parsedAddress) != 1) return false;
            fields.push_back(std::move(address));
            pos = end + 1;
        } else {
            while (pos < input.size() && input[pos] != ':') {
                if (input[pos] == '[' || input[pos] == ']') return false;
                ++pos;
            }
            if (pos == begin) return false;
            fields.emplace_back(input.substr(begin, pos - begin));
        }
        if (pos < input.size()) {
            ++pos;
            if (pos == input.size()) return false;
        }
    }
    return true;
}

}  // namespace

bool ParseForwardSpec(std::string_view input, ForwardSpec& result, std::string& error) {
    std::vector<std::string> fields;
    if (!SplitFields(input, fields) || (fields.size() != 3 && fields.size() != 4)) {
        error = "expected [bind_address:]local_port:target_host:target_port (bracket IPv6 addresses)";
        return false;
    }
    ForwardSpec parsed;
    const size_t offset = fields.size() == 4 ? 1 : 0;
    parsed.bindAddress = offset ? fields[0] : "127.0.0.1";
    parsed.targetHost = fields[offset + 1];
    if (parsed.bindAddress.size() > kMaxHandshakeHostLen || parsed.targetHost.size() > kMaxHandshakeHostLen ||
        parsed.bindAddress.find_first_of(" \t\r\n") != std::string::npos ||
        parsed.targetHost.find_first_of(" \t\r\n") != std::string::npos ||
        parsed.bindAddress.find('\0') != std::string::npos || parsed.targetHost.find('\0') != std::string::npos ||
        !ParsePort(fields[offset], parsed.localPort) || !ParsePort(fields[offset + 2], parsed.targetPort)) {
        error = "invalid address or port in local forwarding specification";
        return false;
    }
    result = std::move(parsed);
    error.clear();
    return true;
}

}  // namespace molessh
