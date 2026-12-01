#include "../src/common/address_error.hpp"
#include "molessh/common.hpp"
#include "molessh/console_input.hpp"
#include "molessh/windows_encoding.hpp"
#include "molessh/utf8_path.hpp"
#include "molessh/socket_runtime.hpp"
#include "molessh/transport.hpp"
#include <catch2/catch.hpp>

#include <atomic>
#include <string>
#include <thread>

TEST_CASE("Winsock remains available after transport destruction", "[windows][network]") {
    REQUIRE(molessh::InitializeSocketRuntime() == 0);
    REQUIRE(molessh::InitializeSocketRuntime() == 0);
    {
        molessh::CommonConfig config;
        config.upnpEnabled = false;
        config.enableIpv6 = false;
        molessh::TransportManager manager(config, "socket-runtime-test");
        REQUIRE(manager.init(false));
    }
    const SOCKET fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(fd != INVALID_SOCKET);
    REQUIRE(closesocket(fd) == 0);
}

TEST_CASE("Windows address errors are UTF-8", "[windows][network]") {
    std::string converted;
    REQUIRE(molessh::WideToUtf8(L"\x4e2d\xd83d\xde00", converted));
    REQUIRE(converted == "\xE4\xB8\xAD\xF0\x9F\x98\x80");
    const std::string message = molessh::AddressResolutionError(WSAHOST_NOT_FOUND);
    std::wstring wide;
    REQUIRE_FALSE(message.empty());
    for (unsigned char ch : message) REQUIRE(ch < 0x80);
    REQUIRE(molessh::Utf8ToWide(message, wide));
    std::string roundtrip;
    REQUIRE(molessh::WideToUtf8(wide, roundtrip));
    REQUIRE(roundtrip == message);
    REQUIRE(molessh::AddressResolutionError(0) == "no addresses returned");
    REQUIRE_FALSE(molessh::AddressResolutionError(-1).empty());
}

TEST_CASE("windows_io_test", "[regression]") {
    const std::string utf8 = "A\xE4\xB8\xAD\xF0\x9F\x98\x80";
    std::string utf16;
    std::string roundtrip;
    REQUIRE(molessh::ConvertWindowsEncoding("UTF-8", "UTF-16LE", utf8.data(), utf8.size(), utf16));
    REQUIRE(molessh::ConvertWindowsEncoding("UTF-16LE", "UTF-8", utf16.data(), utf16.size(), roundtrip));
    REQUIRE(roundtrip == utf8);
    const char invalid[] = {static_cast<char>(0xff)};
    REQUIRE_FALSE(molessh::ConvertWindowsEncoding("UTF-8", "UTF-16LE", invalid, sizeof(invalid), utf16));

    HANDLE readPipe = nullptr;
    HANDLE writePipe = nullptr;
    REQUIRE(CreatePipe(&readPipe, &writePipe, nullptr, 0));
    HANDLE started = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    REQUIRE(started != nullptr);
    std::atomic_bool running{true};
    std::thread reader([&] {
        SetEvent(started);
        while (running) {
            char byte;
            DWORD count = 0;
            if (!ReadFile(readPipe, &byte, 1, &count, nullptr)) break;
        }
    });
    WaitForSingleObject(started, INFINITE);
    running = false;
    molessh::CancelWindowsInputAndJoin(reader);
    CloseHandle(started);
    CloseHandle(readPipe);
    CloseHandle(writePipe);
}
