#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "molessh/common.hpp"

namespace molessh {

enum class ProtocolParseStatus {
    kNeedMoreData = 0,
    kOk = 1,
    kInvalid = 2
};

inline constexpr size_t kMaxHandshakeHostLen = 255;
inline constexpr size_t kMaxHandshakeTokenLen = 1024;

struct HandshakeRequest {
    ChannelMode mode{ChannelMode::kAuto};
    uint16_t rows{24};
    uint16_t cols{80};
    uint16_t targetPort{22};
    std::string targetHost{"127.0.0.1"};
    std::string authToken;

    // Returns an empty vector if the host or token exceeds the protocol limit.
    [[nodiscard]] std::vector<uint8_t> serialize() const;
    [[nodiscard]] static ProtocolParseStatus Parse(const uint8_t* data, size_t length, HandshakeRequest& outRequest,
                                                   size_t& outConsumed);
    [[nodiscard]] static bool Deserialize(const uint8_t* data, size_t length, HandshakeRequest& outRequest,
                                          size_t& outConsumed);
};

struct HandshakeResponse {
    HandshakeStatus status{HandshakeStatus::kSuccess};
    ChannelMode negotiatedMode{ChannelMode::kSsh};
    std::string message;

    [[nodiscard]] std::vector<uint8_t> serialize() const;
    [[nodiscard]] static std::string SshPortMessage(uint16_t port);
    [[nodiscard]] bool sshPort(uint16_t& outPort) const;
    [[nodiscard]] static bool Deserialize(const uint8_t* data, size_t length, HandshakeResponse& outResponse,
                                          size_t& outConsumed);
    [[nodiscard]] static bool DeserializeWithTrailing(const std::vector<uint8_t>& data,
                                                      HandshakeResponse& outResponse,
                                                      std::vector<uint8_t>& outTrailing);
};

struct PtyResizePayload {
    uint16_t rows{24};
    uint16_t cols{80};

    [[nodiscard]] std::vector<uint8_t> serialize() const;
    [[nodiscard]] static bool Deserialize(const uint8_t* data, size_t length, PtyResizePayload& outPayload);
};

class PtyFrame {
public:
    static std::vector<uint8_t> EncodeData(const uint8_t* data, size_t length);
    static std::vector<uint8_t> EncodeResize(uint16_t rows, uint16_t cols);

    // Attempts to parse one PTY frame from buffer. Returns true if a full frame is decoded.
    static bool Decode(const uint8_t* data, size_t length, PtyFrameType& outType, std::vector<uint8_t>& outPayload,
                       size_t& outConsumed);
};

}  // namespace molessh
