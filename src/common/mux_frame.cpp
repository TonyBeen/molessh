#include "molessh/mux_frame.hpp"

#include <algorithm>

namespace molessh {
namespace {

uint32_t Read32(const uint8_t* p) {
    return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | p[3];
}

uint16_t Read16(const uint8_t* p) {
    return static_cast<uint16_t>((uint16_t{p[0]} << 8) | p[1]);
}

void Write32(uint8_t* p, uint32_t value) {
    p[0] = static_cast<uint8_t>(value >> 24);
    p[1] = static_cast<uint8_t>(value >> 16);
    p[2] = static_cast<uint8_t>(value >> 8);
    p[3] = static_cast<uint8_t>(value);
}

bool ValidHeader(uint8_t type, uint32_t channel, uint32_t size) {
    if (type < 1 || type > 9 || size > kMuxMaxPayloadSize) return false;
    if (type == 1 || type == 2) return channel == 0 && size == 12;
    if (channel == 0 || (channel & 1u) == 0) return false;
    switch (static_cast<MuxFrameType>(type)) {
        case MuxFrameType::kOpenForward: return size >= 9 && size <= 8 + kMaxHandshakeHostLen;
        case MuxFrameType::kOpenOk:
        case MuxFrameType::kWindowUpdate: return size == 4;
        case MuxFrameType::kOpenError: return size >= 3;
        case MuxFrameType::kData: return size != 0;
        case MuxFrameType::kEof: return size == 0;
        case MuxFrameType::kClose: return size == 1;
        default: return false;
    }
}

}  // namespace

bool MuxFrame::validPayload() const {
    if (payload.size() > kMuxMaxPayloadSize ||
        !ValidHeader(static_cast<uint8_t>(type), channelId, static_cast<uint32_t>(payload.size()))) return false;
    switch (type) {
        case MuxFrameType::kHello:
        case MuxFrameType::kHelloAck:
            return Read16(payload.data()) == 1 && Read16(payload.data() + 6) != 0 &&
                   Read32(payload.data() + 8) != 0;
        case MuxFrameType::kOpenForward: {
            const size_t hostLength = Read16(payload.data() + 6);
            return Read16(payload.data()) != 0 && Read32(payload.data() + 2) != 0 &&
                   hostLength > 0 && hostLength == payload.size() - 8 &&
                   std::find(payload.begin() + 8, payload.end(), uint8_t{0}) == payload.end();
        }
        case MuxFrameType::kOpenOk:
        case MuxFrameType::kWindowUpdate:
            return Read32(payload.data()) != 0;
        case MuxFrameType::kOpenError:
            return Read16(payload.data() + 1) == payload.size() - 3;
        case MuxFrameType::kData:
        case MuxFrameType::kEof:
        case MuxFrameType::kClose:
            return true;
    }
    return false;
}

std::vector<uint8_t> MuxFrame::serialize() const {
    if (!validPayload()) return {};
    std::vector<uint8_t> bytes(kMuxHeaderSize + payload.size());
    bytes[0] = static_cast<uint8_t>(type);
    bytes[1] = 0;
    Write32(bytes.data() + 2, channelId);
    Write32(bytes.data() + 6, static_cast<uint32_t>(payload.size()));
    std::copy(payload.begin(), payload.end(), bytes.begin() + kMuxHeaderSize);
    return bytes;
}

ProtocolParseStatus MuxFrame::Parse(const uint8_t* data, size_t length, MuxFrame& frame, size_t& consumed) {
    consumed = 0;
    if (length == 0) return ProtocolParseStatus::kNeedMoreData;
    if (data == nullptr) return ProtocolParseStatus::kInvalid;
    if (length < kMuxHeaderSize) return ProtocolParseStatus::kNeedMoreData;
    const uint32_t channel = Read32(data + 2);
    const uint32_t payloadSize = Read32(data + 6);
    if (data[1] != 0 || !ValidHeader(data[0], channel, payloadSize)) return ProtocolParseStatus::kInvalid;
    if (length < kMuxHeaderSize + payloadSize) return ProtocolParseStatus::kNeedMoreData;
    MuxFrame parsed;
    parsed.type = static_cast<MuxFrameType>(data[0]);
    parsed.channelId = channel;
    parsed.payload.assign(data + kMuxHeaderSize, data + kMuxHeaderSize + payloadSize);
    if (!parsed.validPayload()) return ProtocolParseStatus::kInvalid;
    frame = std::move(parsed);
    consumed = kMuxHeaderSize + payloadSize;
    return ProtocolParseStatus::kOk;
}

}  // namespace molessh
