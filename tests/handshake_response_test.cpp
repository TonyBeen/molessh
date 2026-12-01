#include "molessh/protocol.hpp"
#include <catch2/catch.hpp>

#include <cstdint>
#include <vector>

TEST_CASE("handshake_response_test", "[regression]") {
    const molessh::HandshakeResponse expected{molessh::HandshakeStatus::kSuccess, molessh::ChannelMode::kPty, "ok"};
    const auto frame = expected.serialize();
    const std::vector<uint8_t> trailing{0, 10, 13, 26, 255};
    auto input = frame;
    input.insert(input.end(), trailing.begin(), trailing.end());

    molessh::HandshakeResponse parsed{};
    std::vector<uint8_t> remaining;
    REQUIRE(molessh::HandshakeResponse::DeserializeWithTrailing(input, parsed, remaining));
    REQUIRE(parsed.status == expected.status);
    REQUIRE(parsed.negotiatedMode == expected.negotiatedMode);
    REQUIRE(parsed.message == expected.message);
    REQUIRE(remaining == trailing);

    input.assign(frame.begin(), frame.end() - 1);
    REQUIRE_FALSE(molessh::HandshakeResponse::DeserializeWithTrailing(input, parsed, remaining));
    input = frame;
    REQUIRE(molessh::HandshakeResponse::DeserializeWithTrailing(input, parsed, remaining));
    REQUIRE(remaining.empty());

    // Test HandshakeRequest v2 with token
    molessh::HandshakeRequest reqExpected{};
    reqExpected.mode = molessh::ChannelMode::kPty;
    reqExpected.rows = 40;
    reqExpected.cols = 120;
    reqExpected.targetHost = "127.0.0.1";
    reqExpected.targetPort = 22;
    reqExpected.authToken = "secret_token_abc123";

    const auto reqFrame = reqExpected.serialize();
    REQUIRE(reqFrame[2] == molessh::kProtocolVersion);

    molessh::HandshakeRequest reqParsed{};
    size_t consumed = 0;
    REQUIRE(molessh::HandshakeRequest::Deserialize(reqFrame.data(), reqFrame.size(), reqParsed, consumed));
    REQUIRE(consumed == reqFrame.size());
    REQUIRE(reqParsed.mode == reqExpected.mode);
    REQUIRE(reqParsed.rows == reqExpected.rows);
    REQUIRE(reqParsed.cols == reqExpected.cols);
    REQUIRE(reqParsed.targetHost == reqExpected.targetHost);
    REQUIRE(reqParsed.authToken == reqExpected.authToken);

    // Fragmentation safety: every truncated prefix (including right after hostLen or partial tokenLen) must NOT parse!
    for (size_t prefixLen = 0; prefixLen < reqFrame.size(); ++prefixLen) {
        molessh::HandshakeRequest partial{};
        size_t partialConsumed = 999;
        REQUIRE(molessh::HandshakeRequest::Parse(reqFrame.data(), prefixLen, partial, partialConsumed) ==
                molessh::ProtocolParseStatus::kNeedMoreData);
        REQUIRE(partialConsumed == 0);
    }

    // Both supported versions contain the token length field.
    std::vector<uint8_t> legacyFrame = reqFrame;
    legacyFrame[2] = molessh::kProtocolVersionDraft;
    molessh::HandshakeRequest legacyParsed{};
    consumed = 0;
    REQUIRE(molessh::HandshakeRequest::Parse(legacyFrame.data(), legacyFrame.size(), legacyParsed, consumed) ==
            molessh::ProtocolParseStatus::kOk);
    REQUIRE(consumed == legacyFrame.size());
    REQUIRE(legacyParsed.authToken == reqExpected.authToken);
    REQUIRE(legacyParsed.targetHost == reqExpected.targetHost);

    // Invalid frames must return kInvalid immediately
    {
        auto badMagic = reqFrame;
        badMagic[0] = 0x00;
        REQUIRE(molessh::HandshakeRequest::Parse(badMagic.data(), badMagic.size(), reqParsed, consumed) ==
                molessh::ProtocolParseStatus::kInvalid);

        auto badVer = reqFrame;
        badVer[2] = 0x7F;
        REQUIRE(molessh::HandshakeRequest::Parse(badVer.data(), badVer.size(), reqParsed, consumed) ==
                molessh::ProtocolParseStatus::kInvalid);

        auto hugeHost = reqFrame;
        hugeHost[10] = 0x01;
        hugeHost[11] = 0x00;  // 256 > kMaxHandshakeHostLen (255)
        REQUIRE(molessh::HandshakeRequest::Parse(hugeHost.data(), hugeHost.size(), reqParsed, consumed) ==
                molessh::ProtocolParseStatus::kInvalid);
    }
}
