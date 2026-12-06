#include "molessh/protocol.hpp"

#include <cstring>

#if defined(MOLESSH_OS_WINDOWS)
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

namespace molessh {

namespace {

inline uint16_t HostToNet16(uint16_t val) {
    return htons(val);
}

inline uint16_t NetToHost16(uint16_t val) {
    return ntohs(val);
}

}  // namespace

std::vector<uint8_t> HandshakeRequest::serialize() const {
    if (targetHost.size() > kMaxHandshakeHostLen || authToken.size() > kMaxHandshakeTokenLen) return {};
    const uint16_t hostLen = static_cast<uint16_t>(targetHost.size());
    const uint16_t tokenLen = static_cast<uint16_t>(authToken.size());
    std::vector<uint8_t> buf(14 + hostLen + tokenLen);

    const uint16_t magicBe = HostToNet16(kProtocolMagic);
    std::memcpy(&buf[0], &magicBe, 2);
    buf[2] = kProtocolVersion;
    buf[3] = static_cast<uint8_t>(mode);

    const uint16_t rowsBe = HostToNet16(rows);
    std::memcpy(&buf[4], &rowsBe, 2);

    const uint16_t colsBe = HostToNet16(cols);
    std::memcpy(&buf[6], &colsBe, 2);

    const uint16_t portBe = HostToNet16(targetPort);
    std::memcpy(&buf[8], &portBe, 2);

    const uint16_t lenBe = HostToNet16(hostLen);
    std::memcpy(&buf[10], &lenBe, 2);

    if (hostLen > 0) {
        std::memcpy(&buf[12], targetHost.data(), hostLen);
    }

    const uint16_t tokenLenBe = HostToNet16(tokenLen);
    std::memcpy(&buf[12 + hostLen], &tokenLenBe, 2);
    if (tokenLen > 0) {
        std::memcpy(&buf[14 + hostLen], authToken.data(), tokenLen);
    }

    return buf;
}

ProtocolParseStatus HandshakeRequest::Parse(const uint8_t* data, size_t length, HandshakeRequest& outRequest,
                                            size_t& outConsumed) {
    outConsumed = 0;
    if (length == 0) {
        return ProtocolParseStatus::kNeedMoreData;
    }
    if (data == nullptr) {
        return ProtocolParseStatus::kInvalid;
    }
    if (length < 2) {
        return ProtocolParseStatus::kNeedMoreData;
    }

    uint16_t magic = 0;
    std::memcpy(&magic, &data[0], 2);
    magic = NetToHost16(magic);
    if (magic != kProtocolMagic) {
        return ProtocolParseStatus::kInvalid;
    }

    if (length < 3) {
        return ProtocolParseStatus::kNeedMoreData;
    }
    const uint8_t version = data[2];
    if (version != kProtocolVersion && version != kProtocolVersionDraft) {
        return ProtocolParseStatus::kInvalid;
    }

    if (length < 12) {
        return ProtocolParseStatus::kNeedMoreData;
    }

    uint16_t payloadLen = 0;
    std::memcpy(&payloadLen, &data[10], 2);
    payloadLen = NetToHost16(payloadLen);
    if (payloadLen > kMaxHandshakeHostLen) {
        return ProtocolParseStatus::kInvalid;
    }

    if (length < 12 + static_cast<size_t>(payloadLen)) {
        return ProtocolParseStatus::kNeedMoreData;
    }

    std::string host;
    if (payloadLen > 0) {
        host.assign(reinterpret_cast<const char*>(&data[12]), payloadLen);
    }

    const size_t afterHost = 12 + static_cast<size_t>(payloadLen);
    std::string token;
    size_t consumed = afterHost;

    {
        if (length < afterHost + 2) {
            return ProtocolParseStatus::kNeedMoreData;
        }
        uint16_t tokenLen = 0;
        std::memcpy(&tokenLen, &data[afterHost], 2);
        tokenLen = NetToHost16(tokenLen);
        if (tokenLen > kMaxHandshakeTokenLen) {
            return ProtocolParseStatus::kInvalid;
        }
        if (length < afterHost + 2 + static_cast<size_t>(tokenLen)) {
            return ProtocolParseStatus::kNeedMoreData;
        }
        if (tokenLen > 0) {
            token.assign(reinterpret_cast<const char*>(&data[afterHost + 2]), tokenLen);
        }
        consumed = afterHost + 2 + static_cast<size_t>(tokenLen);
    }

    outRequest.mode = static_cast<ChannelMode>(data[3]);

    uint16_t rows = 0;
    std::memcpy(&rows, &data[4], 2);
    outRequest.rows = NetToHost16(rows);

    uint16_t cols = 0;
    std::memcpy(&cols, &data[6], 2);
    outRequest.cols = NetToHost16(cols);

    uint16_t port = 0;
    std::memcpy(&port, &data[8], 2);
    outRequest.targetPort = NetToHost16(port);

    outRequest.targetHost = std::move(host);
    outRequest.authToken = std::move(token);
    outConsumed = consumed;
    return ProtocolParseStatus::kOk;
}

bool HandshakeRequest::Deserialize(const uint8_t* data, size_t length, HandshakeRequest& outRequest,
                                   size_t& outConsumed) {
    return Parse(data, length, outRequest, outConsumed) == ProtocolParseStatus::kOk;
}

namespace {
constexpr char kSshPortPrefix[] = "Connected to SSH target; port=";
}

std::string HandshakeResponse::SshPortMessage(uint16_t port) {
    return std::string(kSshPortPrefix) + std::to_string(port);
}

bool HandshakeResponse::sshPort(uint16_t& outPort) const {
    const std::string prefix(kSshPortPrefix);
    if (status != HandshakeStatus::kSuccess || negotiatedMode != ChannelMode::kSsh ||
        message.compare(0, prefix.size(), prefix) != 0) return false;
    const auto digits = message.substr(prefix.size());
    if (digits.empty() || digits.size() > 5) return false;
    uint32_t value = 0;
    for (unsigned char c : digits) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + (c - '0');
    }
    if (value == 0 || value > 65535) return false;
    outPort = static_cast<uint16_t>(value);
    return true;
}

std::vector<uint8_t> HandshakeResponse::serialize() const {
    const uint16_t payloadLen = static_cast<uint16_t>(message.size());
    std::vector<uint8_t> buf(8 + payloadLen);

    const uint16_t magicBe = HostToNet16(kProtocolMagic);
    std::memcpy(&buf[0], &magicBe, 2);
    buf[2] = kProtocolVersion;
    buf[3] = static_cast<uint8_t>(status);
    buf[4] = static_cast<uint8_t>(negotiatedMode);
    buf[5] = 0x00;  // Reserved

    const uint16_t lenBe = HostToNet16(payloadLen);
    std::memcpy(&buf[6], &lenBe, 2);

    if (payloadLen > 0) {
        std::memcpy(&buf[8], message.data(), payloadLen);
    }
    return buf;
}

bool HandshakeResponse::Deserialize(const uint8_t* data, size_t length, HandshakeResponse& outResponse,
                                    size_t& outConsumed) {
    outConsumed = 0;
    if (length < 8) {
        return false;
    }

    uint16_t magic = 0;
    std::memcpy(&magic, &data[0], 2);
    magic = NetToHost16(magic);
    if (magic != kProtocolMagic) {
        return false;
    }

    if (data[2] != kProtocolVersion && data[2] != kProtocolVersionDraft) {
        return false;
    }

    outResponse.status = static_cast<HandshakeStatus>(data[3]);
    outResponse.negotiatedMode = static_cast<ChannelMode>(data[4]);

    uint16_t payloadLen = 0;
    std::memcpy(&payloadLen, &data[6], 2);
    payloadLen = NetToHost16(payloadLen);

    if (length < 8 + payloadLen) {
        return false;
    }

    if (payloadLen > 0) {
        outResponse.message.assign(reinterpret_cast<const char*>(&data[8]), payloadLen);
    } else {
        outResponse.message.clear();
    }

    outConsumed = 8 + payloadLen;
    return true;
}

bool HandshakeResponse::DeserializeWithTrailing(const std::vector<uint8_t>& data, HandshakeResponse& outResponse,
                                                std::vector<uint8_t>& outTrailing) {
    size_t consumed = 0;
    if (!Deserialize(data.data(), data.size(), outResponse, consumed)) return false;
    outTrailing.assign(data.begin() + consumed, data.end());
    return true;
}

std::vector<uint8_t> PtyResizePayload::serialize() const {
    std::vector<uint8_t> buf(4);
    const uint16_t rowsBe = HostToNet16(rows);
    const uint16_t colsBe = HostToNet16(cols);
    std::memcpy(&buf[0], &rowsBe, 2);
    std::memcpy(&buf[2], &colsBe, 2);
    return buf;
}

bool PtyResizePayload::Deserialize(const uint8_t* data, size_t length, PtyResizePayload& outPayload) {
    if (length < 4) {
        return false;
    }
    uint16_t rows = 0;
    uint16_t cols = 0;
    std::memcpy(&rows, &data[0], 2);
    std::memcpy(&cols, &data[2], 2);
    outPayload.rows = NetToHost16(rows);
    outPayload.cols = NetToHost16(cols);
    return true;
}

std::vector<uint8_t> PtyFrame::EncodeData(const uint8_t* data, size_t length) {
    const uint16_t len = static_cast<uint16_t>(length);
    std::vector<uint8_t> frame(3 + len);
    frame[0] = static_cast<uint8_t>(PtyFrameType::kData);
    const uint16_t lenBe = HostToNet16(len);
    std::memcpy(&frame[1], &lenBe, 2);
    if (len > 0 && data != nullptr) {
        std::memcpy(&frame[3], data, len);
    }
    return frame;
}

std::vector<uint8_t> PtyFrame::EncodeResize(uint16_t rows, uint16_t cols) {
    std::vector<uint8_t> frame(7);
    frame[0] = static_cast<uint8_t>(PtyFrameType::kResize);
    const uint16_t lenBe = HostToNet16(4);
    std::memcpy(&frame[1], &lenBe, 2);

    const uint16_t rowsBe = HostToNet16(rows);
    const uint16_t colsBe = HostToNet16(cols);
    std::memcpy(&frame[3], &rowsBe, 2);
    std::memcpy(&frame[5], &colsBe, 2);
    return frame;
}

bool PtyFrame::Decode(const uint8_t* data, size_t length, PtyFrameType& outType, std::vector<uint8_t>& outPayload,
                      size_t& outConsumed) {
    outConsumed = 0;
    if (length < 3) {
        return false;
    }

    outType = static_cast<PtyFrameType>(data[0]);
    uint16_t payloadLen = 0;
    std::memcpy(&payloadLen, &data[1], 2);
    payloadLen = NetToHost16(payloadLen);

    if (length < 3 + payloadLen) {
        return false;
    }

    outPayload.resize(payloadLen);
    if (payloadLen > 0) {
        std::memcpy(outPayload.data(), &data[3], payloadLen);
    }
    outConsumed = 3 + payloadLen;
    return true;
}

}  // namespace molessh
