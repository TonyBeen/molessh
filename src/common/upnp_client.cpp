#include "molessh/upnp_client.hpp"

#include <event/loop.h>
#include <event/timer.h>
#include <event2/event.h>
#include <upnp/gateway_discovery.h>
#include <upnp/mapper.h>
#include <upnp/unmapper.h>
#include <socket_utils.h>

#include <algorithm>
#include <array>
#include <cstring>

#include "molessh/logger.hpp"
#include "molessh/crypto_util.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace molessh {

namespace {

bool IsPublicIpv4Address(uint32_t netIp) {
    const uint32_t hostIp = ntohl(netIp);
    const uint8_t b1 = (hostIp >> 24) & 0xFF;
    const uint8_t b2 = (hostIp >> 16) & 0xFF;
    const uint8_t b3 = (hostIp >> 8) & 0xFF;

    // Loopback: 127.0.0.0/8
    if (b1 == 127)
        return false;
    // Private 10.0.0.0/8
    if (b1 == 10)
        return false;
    // Private 172.16.0.0/12
    if (b1 == 172 && (b2 >= 16 && b2 <= 31))
        return false;
    // Private 192.168.0.0/16
    if (b1 == 192 && b2 == 168)
        return false;
    // Carrier-grade NAT 100.64.0.0/10
    if (b1 == 100 && (b2 >= 64 && b2 <= 127))
        return false;
    // Link-local 169.254.0.0/16
    if (b1 == 169 && b2 == 254)
        return false;
    // Benchmarking 198.18.0.0/15
    if (b1 == 198 && (b2 == 18 || b2 == 19))
        return false;
    // IETF Protocol Assignments / TEST-NET-1: 192.0.0.0/24, 192.0.2.0/24
    if (b1 == 192 && b2 == 0 && (b3 == 0 || b3 == 2))
        return false;
    // 6to4 Relay Anycast 192.88.99.0/24
    if (b1 == 192 && b2 == 88 && b3 == 99)
        return false;
    // TEST-NET-2 198.51.100.0/24
    if (b1 == 198 && b2 == 51 && b3 == 100)
        return false;
    // TEST-NET-3 203.0.113.0/24
    if (b1 == 203 && b2 == 0 && b3 == 113)
        return false;
    // Multicast & Reserved 224.0.0.0/4
    if (b1 >= 224)
        return false;
    // 0.0.0.0/8
    if (b1 == 0)
        return false;

    return true;
}

}  // namespace

bool UpnpManager::IsPublicIpv4(std::string_view ip) {
    if (ip.empty() || ip.find('\0') != std::string_view::npos) {
        return false;
    }
    const std::string ipStr(ip);
    struct in_addr addr {};
    if (inet_pton(AF_INET, ipStr.c_str(), &addr) != 1) {
        return false;
    }
    uint32_t netIp = 0;
    std::memcpy(&netIp, &addr, 4);
    return IsPublicIpv4Address(netIp);
}

UpnpManager::UpnpManager(ev::EventLoop* loop, uint32_t leaseSeconds, uint32_t checkIntervalSeconds)
    : m_loop(loop), m_leaseSeconds(leaseSeconds), m_checkIntervalSeconds(checkIntervalSeconds) {}

UpnpManager::~UpnpManager() = default;

void UpnpManager::requestMapping(uint16_t udpPort, uint16_t tcpPort, MappingCallback callback) {
    m_callback = std::move(callback);
    m_udpPort = udpPort;
    m_tcpPort = tcpPort;
    if (!m_loop || (udpPort == 0 && tcpPort == 0) || m_checkIntervalSeconds == 0 ||
        m_leaseSeconds < 10 || m_checkIntervalSeconds > m_leaseSeconds / 2) {
        complete();
        return;
    }
    std::array<uint8_t, 8> id{};
    if (!CryptoUtil::RandomBytes(id.data(), id.size())) {
        MOLE_LOG_WARN("UPNP", "Could not generate a mapping ownership identifier");
        complete();
        return;
    }
    static constexpr char hex[] = "0123456789abcdef";
    m_mappingId.reserve(id.size() * 2);
    for (uint8_t byte : id) {
        m_mappingId.push_back(hex[byte >> 4]);
        m_mappingId.push_back(hex[byte & 15]);
    }
    m_checkTimer = std::make_unique<ev::EventTimer>();
    if (!m_checkTimer->reset(m_loop->loop(), [this] { checkMappings(); }) ||
        !m_checkTimer->start(static_cast<uint64_t>(m_checkIntervalSeconds) * 1000,
                             static_cast<uint64_t>(m_checkIntervalSeconds) * 1000)) {
        MOLE_LOG_WARN("UPNP", "Failed to start mapping check timer");
        complete();
        return;
    }
    beginDiscovery();
}

void UpnpManager::beginDiscovery() {
    std::vector<eular::upnp::NetInterface> interfaces;
    if (!eular::upnp::GetActiveIPv4Interfaces(interfaces)) {
        MOLE_LOG_WARN("UPNP", "No active IPv4 interface available for UPnP discovery");
        complete();
        return;
    }
    std::vector<std::string> localIps;
    for (const auto& interface : interfaces) {
        if (!interface.ip.empty() && std::find(localIps.begin(), localIps.end(), interface.ip) == localIps.end())
            localIps.push_back(interface.ip);
    }
    if (localIps.empty()) {
        MOLE_LOG_WARN("UPNP", "No local IPv4 address available for UPnP discovery");
        complete();
        return;
    }
    MOLE_LOG_INFO("UPNP", "Starting UPnP gateway discovery (UDP port ", m_udpPort, ", TCP port ", m_tcpPort, ")...");
    m_discovery = std::make_unique<eular::upnp::GatewayDiscovery>(m_loop);
    m_discovery->setDiscoverTimeout(3000);
    m_discovering = true;
    m_discovery->discover(localIps, [this](int32_t code) { onDiscoveryDone(code); });
}

void UpnpManager::onDiscoveryDone(int32_t code) {
    m_discovering = false;
    if (code != static_cast<int32_t>(eular::upnp::UpnpCode::OK) || m_discovery->gateways().empty()) {
        MOLE_LOG_WARN("UPNP", "No UPnP IGD gateway discovered (code: ", code, ")");
        complete();
        return;
    }
    const auto& gateway = m_discovery->gateways().front();
    MOLE_LOG_INFO("UPNP", "Discovered IGD gateway at ", gateway.location, ", paths count: ", gateway.paths.size());
    if (m_udpPort) m_udpMapper = std::make_unique<eular::upnp::Mapper>(m_loop, gateway);
    if (m_tcpPort) m_tcpMapper = std::make_unique<eular::upnp::Mapper>(m_loop, gateway);
    checkMappings();
}

void UpnpManager::checkMappings() {
    if (m_discovering || m_pendingMappings) return;
    if (!m_udpMapper && !m_tcpMapper) {
        beginDiscovery();
        return;
    }
    m_pendingMappings = (m_udpMapper ? 1U : 0U) + (m_tcpMapper ? 1U : 0U);
    if (m_udpMapper) startMapping(false);
    if (m_tcpMapper) startMapping(true);
}

void UpnpManager::startMapping(bool tcp) {
    auto& mapper = tcp ? m_tcpMapper : m_udpMapper;
    auto& previous = tcp ? m_tcpStatus : m_udpStatus;
    auto& renewAt = tcp ? m_tcpRenewAt : m_udpRenewAt;
    auto& renewing = tcp ? m_tcpRenewing : m_udpRenewing;
    const uint16_t localPort = tcp ? m_tcpPort : m_udpPort;
    const std::string description = (tcp ? "molessh-tcp-" : "molessh-utp-") + m_mappingId;
    eular::upnp::MappedInfo task(tcp ? eular::upnp::Protocol::TCP : eular::upnp::Protocol::UDP,
                                 localPort, previous ? previous->externalPort : localPort,
                                 m_leaseSeconds, description, previous ? previous->internalIp : "");
    renewing = !previous || std::chrono::steady_clock::now() >= renewAt;
    task.renewExisting = renewing;
    mapper->mapPorts({task}, [this, tcp](int32_t code) { onMapDone(code, tcp); });
}

void UpnpManager::onMapDone(int32_t code, bool tcp) {
    const auto& mapper = tcp ? m_tcpMapper : m_udpMapper;
    const auto& entries = mapper->getMappedPorts();
    auto& status = tcp ? m_tcpStatus : m_udpStatus;
    auto& renewAt = tcp ? m_tcpRenewAt : m_udpRenewAt;
    const bool renewing = tcp ? m_tcpRenewing : m_udpRenewing;
    const char* protocol = tcp ? "TCP" : "UDP";
    if (code != static_cast<int32_t>(eular::upnp::UpnpCode::OK) || entries.empty() ||
        entries.front().status != eular::upnp::UpnpCode::OK) {
        MOLE_LOG_WARN("UPNP", protocol, " mapping check failed (code: ", code, ")");
        if (tcp) m_mappings.tcp.reset(); else m_mappings.udp.reset();
    } else {
        const auto& entry = entries.front();
        const bool first = !status;
        status = entry; // Preserve ownership information even for a non-public gateway.
        in_addr local{}, external{};
        if (inet_pton(AF_INET, entry.internalIp.c_str(), &local) != 1 ||
            inet_pton(AF_INET, entry.externalIp.c_str(), &external) != 1 ||
            !IsPublicIpv4(entry.externalIp) || entry.internalPort == 0 || entry.externalPort == 0) {
            MOLE_LOG_WARN("UPNP", protocol, " mapping has an invalid or non-public endpoint");
            if (tcp) m_mappings.tcp.reset(); else m_mappings.udp.reset();
        } else {
            if (first || renewing) {
                MOLE_LOG_INFO("UPNP", protocol, " mapping created or renewed: external ", entry.externalIp, ":",
                              entry.externalPort, " -> internal ", entry.internalIp, ":", entry.internalPort);
                renewAt = std::chrono::steady_clock::now() + std::chrono::seconds(m_leaseSeconds / 2);
            }
            if (tcp) {
                tcppunch_upnp_mapping_t mapping{};
                mapping.local_endpoint.family = TCPPUNCH_AF_INET;
                mapping.public_endpoint.family = TCPPUNCH_AF_INET;
                mapping.local_endpoint.port = entry.internalPort;
                mapping.public_endpoint.port = entry.externalPort;
                std::memcpy(mapping.local_endpoint.ip, entry.internalIp.c_str(), entry.internalIp.size() + 1);
                std::memcpy(mapping.public_endpoint.ip, entry.externalIp.c_str(), entry.externalIp.size() + 1);
                m_mappings.tcp = mapping;
            } else {
                utp_ntrs_upnp_mapping_t mapping{};
                mapping.local_endpoint.family = 4;
                mapping.public_endpoint.family = 4;
                mapping.local_endpoint.port = entry.internalPort;
                mapping.public_endpoint.port = entry.externalPort;
                std::memcpy(mapping.local_endpoint.address.ipv4, &local, 4);
                std::memcpy(mapping.public_endpoint.address.ipv4, &external, 4);
                m_mappings.udp = mapping;
            }
        }
    }
    if (--m_pendingMappings == 0) complete();
}

void UpnpManager::complete() {
    const auto sameUdp = [](const utp_ntrs_upnp_mapping_t& a, const utp_ntrs_upnp_mapping_t& b) {
        const auto same = [](const utp_endpoint_t& x, const utp_endpoint_t& y) {
            return x.family == y.family && x.port == y.port && x.scope_id == y.scope_id &&
                   std::memcmp(x.address.ipv4, y.address.ipv4, 4) == 0;
        };
        return same(a.local_endpoint, b.local_endpoint) && same(a.public_endpoint, b.public_endpoint);
    };
    const auto sameTcp = [](const tcppunch_upnp_mapping_t& a, const tcppunch_upnp_mapping_t& b) {
        const auto same = [](const tcppunch_endpoint_t& x, const tcppunch_endpoint_t& y) {
            return x.family == y.family && x.port == y.port && std::strcmp(x.ip, y.ip) == 0;
        };
        return same(a.local_endpoint, b.local_endpoint) && same(a.public_endpoint, b.public_endpoint);
    };
    const bool changed = m_mappings.udp.has_value() != m_publishedMappings.udp.has_value() ||
        m_mappings.tcp.has_value() != m_publishedMappings.tcp.has_value() ||
        (m_mappings.udp && m_publishedMappings.udp &&
         !sameUdp(*m_mappings.udp, *m_publishedMappings.udp)) ||
        (m_mappings.tcp && m_publishedMappings.tcp &&
         !sameTcp(*m_mappings.tcp, *m_publishedMappings.tcp));
    const bool notify = !m_initialComplete || changed;
    m_initialComplete = true;
    m_publishedMappings = m_mappings;
    if (notify && m_callback) m_callback(m_mappings);
}

void UpnpManager::shutdown() {
    m_callback = nullptr;
    if (m_checkTimer) m_checkTimer->stop();
    m_discovery.reset();
    m_udpMapper.reset();
    m_tcpMapper.reset();
    std::vector<eular::upnp::MappingStatus> mappings;
    if (m_udpStatus) mappings.push_back(*m_udpStatus);
    if (m_tcpStatus) mappings.push_back(*m_tcpStatus);
    if (mappings.empty()) return;

    // Cleanup runs on a separate event base so stopping cannot dispatch transport
    // callbacks after its sockets have been destroyed. Bound the shutdown wait.
    ev::EventLoop cleanupLoop;
    ev::EventTimer timeout;
    unsigned pending = static_cast<unsigned>(mappings.size());
    std::vector<std::unique_ptr<eular::upnp::UnMapper>> unmappers;
    if (!timeout.reset(cleanupLoop.loop(), [&cleanupLoop] { cleanupLoop.breakLoop(); }) || !timeout.start(5000)) {
        MOLE_LOG_WARN("UPNP", "Could not start the mapping cleanup timeout");
        return;
    }
    for (const auto& mapping : mappings) {
        unmappers.push_back(std::make_unique<eular::upnp::UnMapper>(&cleanupLoop,
            [&cleanupLoop, &pending](eular::upnp::UnMapper* unmapper, int32_t code) {
                const auto& results = unmapper->getTasksStatus();
                if (code != static_cast<int32_t>(eular::upnp::UpnpCode::OK) || results.empty() ||
                    (results.front().status != eular::upnp::UpnpCode::OK &&
                     results.front().status != eular::upnp::UpnpCode::NotFound)) {
                    MOLE_LOG_WARN("UPNP", "Mapping cleanup failed or ownership changed (code: ", code, ")");
                } else {
                    MOLE_LOG_INFO("UPNP", "Stopped mapping cleaned up or already absent");
                }
                if (--pending == 0) cleanupLoop.breakLoop();
            }));
        unmappers.back()->cleanMappedPorts(std::vector<eular::upnp::MappingStatus>{mapping});
    }
    if (pending) cleanupLoop.dispatch();
    if (pending) MOLE_LOG_WARN("UPNP", "Mapping cleanup timed out");
}

}  // namespace molessh
