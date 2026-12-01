#pragma once

#include <utp/context.h>
#include <tcppunch/tcppunch.h>
#include <upnp/base.h>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "molessh/common.hpp"

namespace ev {
class EventLoop;
class EventTimer;
}
namespace eular {
namespace upnp {
class GatewayDiscovery;
class Mapper;
}  // namespace upnp
}  // namespace eular

namespace molessh {

class UpnpManager {
public:
    struct Mappings {
        std::optional<utp_ntrs_upnp_mapping_t> udp;
        std::optional<tcppunch_upnp_mapping_t> tcp;
    };
    using MappingCallback = std::function<void(const Mappings& mappings)>;

    explicit UpnpManager(ev::EventLoop* loop, uint32_t leaseSeconds = 3600, uint32_t checkIntervalSeconds = 10);
    ~UpnpManager();

    UpnpManager(const UpnpManager&) = delete;
    UpnpManager& operator=(const UpnpManager&) = delete;

    void requestMapping(uint16_t udpPort, uint16_t tcpPort, MappingCallback callback);
    void shutdown();

    [[nodiscard]] static bool IsPublicIpv4(std::string_view ip);

private:
    void beginDiscovery();
    void onDiscoveryDone(int32_t code);
    void checkMappings();
    void startMapping(bool tcp);
    void onMapDone(int32_t code, bool tcp);
    void complete();

    ev::EventLoop* m_loop;
    std::unique_ptr<eular::upnp::GatewayDiscovery> m_discovery;
    std::unique_ptr<eular::upnp::Mapper> m_udpMapper;
    std::unique_ptr<eular::upnp::Mapper> m_tcpMapper;
    std::unique_ptr<ev::EventTimer> m_checkTimer;
    MappingCallback m_callback;
    Mappings m_mappings;
    Mappings m_publishedMappings;
    std::optional<eular::upnp::MappingStatus> m_udpStatus;
    std::optional<eular::upnp::MappingStatus> m_tcpStatus;
    std::chrono::steady_clock::time_point m_udpRenewAt{};
    std::chrono::steady_clock::time_point m_tcpRenewAt{};
    uint32_t m_leaseSeconds;
    uint32_t m_checkIntervalSeconds;
    uint16_t m_udpPort{0};
    uint16_t m_tcpPort{0};
    std::string m_mappingId;
    unsigned m_pendingMappings{0};
    bool m_discovering{false};
    bool m_initialComplete{false};
    bool m_udpRenewing{false};
    bool m_tcpRenewing{false};
};

}  // namespace molessh
