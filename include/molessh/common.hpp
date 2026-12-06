#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#if defined(_WIN32) || defined(_WIN64)
#define MOLESSH_OS_WINDOWS 1
#elif defined(__APPLE__) && defined(__MACH__)
#define MOLESSH_OS_DARWIN 1
#elif defined(__linux__)
#define MOLESSH_OS_LINUX 1
#else
#define MOLESSH_OS_UNKNOWN 1
#endif

namespace molessh {

enum class TransportPreference : uint8_t { kAuto, kTcp, kUtp };

[[nodiscard]] inline bool ParseTransportPreference(std::string_view value, TransportPreference& out) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) return false;
    value = value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
    std::string lower(value);
    for (char& c : lower) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    if (lower == "auto") out = TransportPreference::kAuto;
    else if (lower == "tcp") out = TransportPreference::kTcp;
    else if (lower == "utp") out = TransportPreference::kUtp;
    else return false;
    return true;
}

[[nodiscard]] inline std::string_view TransportPreferenceToString(TransportPreference value) noexcept {
    switch (value) {
        case TransportPreference::kTcp: return "tcp";
        case TransportPreference::kUtp: return "utp";
        default: return "auto";
    }
}

// Magic bytes: 'M' 'S' (MoleSSH)
inline constexpr uint16_t kProtocolMagic = 0x4D53;
inline constexpr uint8_t kProtocolVersion = 0x01;
inline constexpr uint8_t kProtocolVersionDraft = 0x02;

// Default server endpoints
[[nodiscard]] std::string DefaultNtrsHost();
inline constexpr uint16_t kDefaultNtrsPort = 6600;
inline constexpr uint16_t kDefaultNtrsTcpPort = 7802;

[[nodiscard]] std::string DefaultNatHost();
[[nodiscard]] std::string DefaultTrackerUrl();
inline constexpr uint16_t kDefaultNatPort = 7800;

// Default direct TCP listen/connect port
inline constexpr uint16_t kDefaultDirectPort = 20022;

// Default SSH port
inline constexpr uint16_t kDefaultSshPort = 22;

// Operating Modes requested during handshake
enum class ChannelMode : uint8_t {
    kAuto = 0x00,   // Auto negotiate (try SSH then PTY)
    kSsh = 0x01,    // TCP bridge to the daemon host SSH service
    kPty = 0x02,    // Remote PTY shell
    kCustom = 0x03, // Custom raw stream
    kMux = 0x04     // Authenticated local TCP forwarding
};

// Handshake response status codes
enum class HandshakeStatus : uint8_t {
    kSuccess = 0x00,
    kModeNotSupported = 0x01,
    kTargetUnreachable = 0x02,
    kAuthFailed = 0x03,
    kInternalError = 0xFF
};

// PTY Data framing types
enum class PtyFrameType : uint8_t { kData = 0x00, kResize = 0x01 };

// Comprehensive MoleStatus error codes
enum class MoleStatus : int32_t {
    kOk = 0,
    kErrorGeneric = -1,
    kInvalidParam = -2,
    kTimeout = -3,
    kNotFound = -4,
    kAlreadyExists = -5,
    kConnectionRefused = -6,
    kConnectionReset = -7,
    kNetworkDown = -8,
    kNatProbeFailed = -10,
    kUpnpFailed = -11,
    kNtrsRegisterFailed = -12,
    kNtrsDisconnected = -13,
    kPunchFailed = -14,
    kHandshakeFailed = -15,
    kModeNotSupported = -16,
    kTargetUnreachable = -17,
    kSshAuthFailed = -18,
    kPtySpawnFailed = -19,
    kWouldBlock = -20,
    kEof = -21
};

[[nodiscard]] inline std::string_view StatusToString(MoleStatus status) noexcept {
    switch (status) {
        case MoleStatus::kOk:
            return "Success";
        case MoleStatus::kErrorGeneric:
            return "Generic error";
        case MoleStatus::kInvalidParam:
            return "Invalid parameter";
        case MoleStatus::kTimeout:
            return "Operation timed out";
        case MoleStatus::kNotFound:
            return "Resource not found";
        case MoleStatus::kAlreadyExists:
            return "Resource already exists";
        case MoleStatus::kConnectionRefused:
            return "Connection refused";
        case MoleStatus::kConnectionReset:
            return "Connection reset";
        case MoleStatus::kNetworkDown:
            return "Network unreachable";
        case MoleStatus::kNatProbeFailed:
            return "NAT probe failed";
        case MoleStatus::kUpnpFailed:
            return "UPnP port mapping failed";
        case MoleStatus::kNtrsRegisterFailed:
            return "NTRS registration failed";
        case MoleStatus::kNtrsDisconnected:
            return "NTRS disconnected";
        case MoleStatus::kPunchFailed:
            return "P2P hole-punch failed";
        case MoleStatus::kHandshakeFailed:
            return "Protocol handshake failed";
        case MoleStatus::kModeNotSupported:
            return "Channel mode not supported";
        case MoleStatus::kTargetUnreachable:
            return "Target host unreachable";
        case MoleStatus::kSshAuthFailed:
            return "SSH authentication failed";
        case MoleStatus::kPtySpawnFailed:
            return "PTY process spawn failed";
        case MoleStatus::kWouldBlock:
            return "Operation would block";
        case MoleStatus::kEof:
            return "End of stream";
        default:
            return "Unknown error";
    }
}

}  // namespace molessh
