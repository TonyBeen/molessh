#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "molessh/protocol.hpp"

namespace molessh {

// Mux v1 frames use a 10-byte header: type, flags, channel id, payload length.
inline constexpr size_t kMuxHeaderSize = 10;
inline constexpr size_t kMuxMaxPayloadSize = 32 * 1024;

enum class MuxFrameType : uint8_t {
    kHello = 1, kHelloAck = 2, kOpenForward = 3, kOpenOk = 4, kOpenError = 5,
    kData = 6, kWindowUpdate = 7, kEof = 8, kClose = 9
};

struct MuxFrame {
    MuxFrameType type{MuxFrameType::kHello};
    uint32_t channelId{0};
    std::vector<uint8_t> payload;

    [[nodiscard]] std::vector<uint8_t> serialize() const;
    // Checks payload structure independently of channel state and negotiated limits.
    [[nodiscard]] bool validPayload() const;
    [[nodiscard]] static ProtocolParseStatus Parse(const uint8_t* data, size_t length,
                                                    MuxFrame& frame, size_t& consumed);
};

}  // namespace molessh
