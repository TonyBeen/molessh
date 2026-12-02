#include "molessh/system_error.hpp"
#include "molessh/crypto_util.hpp"
#include "molessh/obfuscation.hpp"

#include "molessh/common.hpp"
#include <mbedtls/sha256.h>
#include <monocypher-ed25519.h>
#include <monocypher.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

#if defined(MOLESSH_OS_WINDOWS)
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>
#elif defined(MOLESSH_OS_DARWIN)
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace molessh {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";
constexpr char kBase64UrlAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr char kCrockfordAlphabet[] = "0123456789abcdefghjkmnpqrstvwxyz";

int DecodeHexChar(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

int DecodeBase64UrlChar(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return 26 + (c - 'a');
    }
    if (c >= '0' && c <= '9') {
        return 52 + (c - '0');
    }
    if (c == '-') {
        return 62;
    }
    if (c == '_') {
        return 63;
    }
    return -1;
}

bool IsCrockfordLowerChar(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return true;
    }
    if (c >= 'a' && c <= 'z') {
        return c != 'i' && c != 'l' && c != 'o' && c != 'u';
    }
    return false;
}

void AppendUint32BE(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void AppendUint64BE(std::vector<uint8_t>& out, uint64_t v) {
    out.push_back(static_cast<uint8_t>((v >> 56) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 48) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 40) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 32) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void AppendLengthPrefixed(std::vector<uint8_t>& out, std::string_view s) {
    AppendUint32BE(out, static_cast<uint32_t>(s.size()));
    out.insert(out.end(), reinterpret_cast<const uint8_t*>(s.data()),
               reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

std::string_view TrimAsciiWhitespace(std::string_view s) noexcept {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        --end;
    }
    return s.substr(start, end - start);
}

class ScopedWipeString {
public:
    explicit ScopedWipeString(std::string& s) noexcept : m_s(s) {}
    ~ScopedWipeString() {
        if (!m_s.empty()) {
            crypto_wipe(m_s.data(), m_s.size());
        }
    }
    ScopedWipeString(const ScopedWipeString&) = delete;
    ScopedWipeString& operator=(const ScopedWipeString&) = delete;

private:
    std::string& m_s;
};

#if defined(MOLESSH_OS_WINDOWS)
bool Utf8ToWide(const std::string& utf8, std::wstring& out) {
    out.clear();
    if (utf8.empty()) {
        return true;
    }
    const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    out.resize(static_cast<size_t>(needed));
    const int written = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return written == needed;
}
#endif

bool WriteRestrictedFile(const std::string& filePath, std::string_view payload, bool createExclusive,
                         bool& outAlreadyExists, std::string* errOut) {
    outAlreadyExists = false;
#if defined(MOLESSH_OS_WINDOWS)
    std::wstring widePath;
    if (!Utf8ToWide(filePath, widePath)) {
        if (errOut) {
            *errOut = "failed to convert path to UTF-16";
        }
        return false;
    }
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    LPSECURITY_ATTRIBUTES psa = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
        psa = &sa;
    }
    const DWORD disp = createExclusive ? CREATE_NEW : CREATE_NEW;
    (void)disp;
    HANDLE h = CreateFileW(widePath.c_str(), GENERIC_WRITE, 0, psa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sd != nullptr) {
        LocalFree(sd);
    }
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD lastErr = GetLastError();
        if (createExclusive && (lastErr == ERROR_FILE_EXISTS || lastErr == ERROR_ALREADY_EXISTS)) {
            outAlreadyExists = true;
        }
        if (errOut) {
            *errOut = "CreateFileW failed for identity key file (err=" + std::to_string(lastErr) + ")";
        }
        return false;
    }
    size_t written = 0;
    while (written < payload.size()) {
        DWORD chunk = 0;
        const DWORD toWrite = static_cast<DWORD>(payload.size() - written);
        if (!WriteFile(h, payload.data() + written, toWrite, &chunk, nullptr)) {
            CloseHandle(h);
            DeleteFileW(widePath.c_str());
            if (errOut) {
                *errOut = "WriteFile failed for identity key file";
            }
            return false;
        }
        written += chunk;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    return true;
#else
    (void)createExclusive;
    const int fd = open(filePath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        if (errno == EEXIST) {
            outAlreadyExists = true;
        }
        if (errOut) {
            *errOut = std::string("failed to create identity key file: ") + std::strerror(errno);
        }
        return false;
    }
    size_t written = 0;
    while (written < payload.size()) {
        const ssize_t n = write(fd, payload.data() + written, payload.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(filePath.c_str());
            if (errOut) {
                *errOut = std::string("failed to write identity key file: ") + std::strerror(errno);
            }
            return false;
        }
        written += static_cast<size_t>(n);
    }
    fchmod(fd, 0600);
    (void)fsync(fd);
    if (close(fd) != 0) {
        unlink(filePath.c_str());
        if (errOut) {
            *errOut = std::string("failed to close identity key file: ") + std::strerror(errno);
        }
        return false;
    }
    return true;
#endif
}

#if !defined(MOLESSH_OS_WINDOWS) && !defined(MOLESSH_OS_DARWIN)
bool ReadDevUrandom(uint8_t* out, size_t len) noexcept {
    const int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return false;
    }
    size_t offset = 0;
    while (offset < len) {
        const ssize_t n = read(fd, out + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            close(fd);
            return false;
        }
        offset += static_cast<size_t>(n);
    }
    close(fd);
    return true;
}
#endif

}  // namespace

bool CryptoUtil::RandomBytes(uint8_t* out, size_t len) noexcept {
    if (len == 0) {
        return true;
    }
    if (out == nullptr) {
        return false;
    }
#if defined(MOLESSH_OS_WINDOWS)
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#elif defined(MOLESSH_OS_DARWIN)
    arc4random_buf(out, len);
    return true;
#else
    size_t offset = 0;
    while (offset < len) {
        const ssize_t n = getrandom(out + offset, len - offset, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ENOSYS) {
                return ReadDevUrandom(out + offset, len - offset);
            }
            return false;
        }
        offset += static_cast<size_t>(n);
    }
    return true;
#endif
}

std::string CryptoUtil::RandomHex(size_t numBytes) {
    std::vector<uint8_t> buf(numBytes);
    if (!RandomBytes(buf.data(), buf.size())) {
        return "";
    }
    return HexEncodeLower(buf.data(), buf.size());
}

std::array<uint8_t, 32> CryptoUtil::Sha256(const uint8_t* data, size_t len) noexcept {
    std::array<uint8_t, 32> out{};
    static const uint8_t kEmpty = 0;
    const unsigned char* ptr = (data != nullptr && len > 0) ? data : &kEmpty;
    mbedtls_sha256(ptr, len, out.data(), 0);
    return out;
}

std::array<uint8_t, 32> CryptoUtil::Sha256(std::string_view data) noexcept {
    return Sha256(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

std::string CryptoUtil::Sha256Hex(const uint8_t* data, size_t len) {
    const auto digest = Sha256(data, len);
    return HexEncodeLower(digest.data(), digest.size());
}

std::string CryptoUtil::Sha256Hex(std::string_view data) {
    return Sha256Hex(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

std::string CryptoUtil::HexEncodeLower(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHexDigits[(data[i] >> 4) & 0x0F]);
        out.push_back(kHexDigits[data[i] & 0x0F]);
    }
    return out;
}

bool CryptoUtil::HexDecode(std::string_view hex, std::vector<uint8_t>& out) {
    out.clear();
    if (hex.size() % 2 != 0) {
        return false;
    }
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = DecodeHexChar(hex[i]);
        const int lo = DecodeHexChar(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            out.clear();
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string CryptoUtil::Base64UrlEncode(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        const uint32_t n = (static_cast<uint32_t>(data[i]) << 16) | (static_cast<uint32_t>(data[i + 1]) << 8) |
                           static_cast<uint32_t>(data[i + 2]);
        out.push_back(kBase64UrlAlphabet[(n >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(n >> 12) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(n >> 6) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[n & 0x3F]);
        i += 3;
    }
    const size_t rem = len - i;
    if (rem == 1) {
        const uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kBase64UrlAlphabet[(n >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(n >> 12) & 0x3F]);
    } else if (rem == 2) {
        const uint32_t n = (static_cast<uint32_t>(data[i]) << 16) | (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kBase64UrlAlphabet[(n >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(n >> 12) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(n >> 6) & 0x3F]);
    }
    return out;
}

bool CryptoUtil::Base64UrlDecode(std::string_view encoded, std::vector<uint8_t>& out) {
    out.clear();
    const size_t rem = encoded.size() % 4;
    if (rem == 1) {
        return false;
    }
    out.reserve((encoded.size() / 4) * 3 + (rem > 0 ? rem - 1 : 0));

    size_t i = 0;
    while (i + 4 <= encoded.size()) {
        const int a = DecodeBase64UrlChar(encoded[i]);
        const int b = DecodeBase64UrlChar(encoded[i + 1]);
        const int c = DecodeBase64UrlChar(encoded[i + 2]);
        const int d = DecodeBase64UrlChar(encoded[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) {
            out.clear();
            return false;
        }
        const uint32_t n = (static_cast<uint32_t>(a) << 18) | (static_cast<uint32_t>(b) << 12) |
                           (static_cast<uint32_t>(c) << 6) | static_cast<uint32_t>(d);
        out.push_back(static_cast<uint8_t>((n >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(n & 0xFF));
        i += 4;
    }

    if (rem == 2) {
        const int a = DecodeBase64UrlChar(encoded[i]);
        const int b = DecodeBase64UrlChar(encoded[i + 1]);
        if (a < 0 || b < 0 || (b & 0x0F) != 0) {
            out.clear();
            return false;
        }
        const uint32_t n = (static_cast<uint32_t>(a) << 18) | (static_cast<uint32_t>(b) << 12);
        out.push_back(static_cast<uint8_t>((n >> 16) & 0xFF));
    } else if (rem == 3) {
        const int a = DecodeBase64UrlChar(encoded[i]);
        const int b = DecodeBase64UrlChar(encoded[i + 1]);
        const int c = DecodeBase64UrlChar(encoded[i + 2]);
        if (a < 0 || b < 0 || c < 0 || (c & 0x03) != 0) {
            out.clear();
            return false;
        }
        const uint32_t n =
            (static_cast<uint32_t>(a) << 18) | (static_cast<uint32_t>(b) << 12) | (static_cast<uint32_t>(c) << 6);
        out.push_back(static_cast<uint8_t>((n >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
    }
    return true;
}

std::string CryptoUtil::CrockfordBase32EncodeLower(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve((len * 8 + 4) / 5);
    uint32_t buffer = 0;
    int bitsLeft = 0;
    for (size_t i = 0; i < len; ++i) {
        buffer = (buffer << 8) | data[i];
        bitsLeft += 8;
        while (bitsLeft >= 5) {
            bitsLeft -= 5;
            out.push_back(kCrockfordAlphabet[(buffer >> bitsLeft) & 0x1F]);
        }
    }
    if (bitsLeft > 0) {
        out.push_back(kCrockfordAlphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
    }
    return out;
}

MOLESSH_PROTECTED_FLOW bool CryptoUtil::IsValidCrockfordBase32Fingerprint(std::string_view s) noexcept {
    if (s.size() != kNodeFingerprintLength) {
        return false;
    }
    for (char c : s) {
        if (!IsCrockfordLowerChar(c)) {
            return false;
        }
    }
    return true;
}

bool CryptoUtil::GenerateEd25519KeyPair(Ed25519KeyPair& out) noexcept {
    std::array<uint8_t, 32> seed{};
    if (!RandomBytes(seed.data(), seed.size())) {
        return false;
    }
    Ed25519KeyPairFromSeed(seed, out);
    crypto_wipe(seed.data(), seed.size());
    return true;
}

void CryptoUtil::Ed25519KeyPairFromSeed(const std::array<uint8_t, 32>& seed, Ed25519KeyPair& out) noexcept {
    // crypto_ed25519_key_pair wipes the seed argument, so pass a local copy.
    std::array<uint8_t, 32> seedCopy = seed;
    out.seed = seed;
    crypto_ed25519_key_pair(out.secretKey.data(), out.publicKey.data(), seedCopy.data());
    crypto_wipe(seedCopy.data(), seedCopy.size());
}

std::array<uint8_t, 64> CryptoUtil::Ed25519Sign(const Ed25519KeyPair& kp, const uint8_t* msg, size_t len) noexcept {
    std::array<uint8_t, 64> sig{};
    static const uint8_t kEmpty = 0;
    const uint8_t* ptr = (msg != nullptr && len > 0) ? msg : &kEmpty;
    crypto_ed25519_sign(sig.data(), kp.secretKey.data(), ptr, len);
    return sig;
}

std::array<uint8_t, 64> CryptoUtil::Ed25519Sign(const Ed25519KeyPair& kp, std::string_view msg) noexcept {
    return Ed25519Sign(kp, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
}

bool CryptoUtil::Ed25519Verify(const std::array<uint8_t, 32>& publicKey, const uint8_t* msg, size_t len,
                               const std::array<uint8_t, 64>& signature) noexcept {
    static const uint8_t kEmpty = 0;
    const uint8_t* ptr = (msg != nullptr && len > 0) ? msg : &kEmpty;
    return crypto_ed25519_check(signature.data(), publicKey.data(), ptr, len) == 0;
}

bool CryptoUtil::Ed25519Verify(const std::array<uint8_t, 32>& publicKey, std::string_view msg,
                               const std::array<uint8_t, 64>& signature) noexcept {
    return Ed25519Verify(publicKey, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), signature);
}

bool CryptoUtil::SaveIdentityKeyFile(const std::string& path, const Ed25519KeyPair& kp, std::string* errOut) {
    std::error_code ec;
    const std::filesystem::path targetPath(path);
    if (targetPath.has_parent_path()) {
        std::filesystem::create_directories(targetPath.parent_path(), ec);
        if (ec) {
            if (errOut) {
                *errOut = "failed to create parent directory: " + molessh::SystemErrorMessage(ec);
            }
            return false;
        }
    }

    const std::string suffix = RandomHex(6);
    if (suffix.empty()) {
        if (errOut) {
            *errOut = "OS CSPRNG failed generating temp file suffix";
        }
        return false;
    }
    std::string encoded = Base64UrlEncode(kp.seed.data(), kp.seed.size());
    ScopedWipeString wipeEncoded(encoded);
    std::string payload = std::string(kIdentityKeyHeader) + encoded + "\n";
    ScopedWipeString wipePayload(payload);

    const std::string tmpPath = path + ".tmp." + suffix;
    bool unusedExists = false;
    if (!WriteRestrictedFile(tmpPath, payload, false, unusedExists, errOut)) {
        return false;
    }

#if defined(MOLESSH_OS_WINDOWS)
    std::wstring wideTmp;
    std::wstring wideDst;
    if (!Utf8ToWide(tmpPath, wideTmp) || !Utf8ToWide(path, wideDst) ||
        !MoveFileExW(wideTmp.c_str(), wideDst.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        std::filesystem::remove(tmpPath, ec);
        if (errOut) {
            *errOut = "failed to atomically replace identity key file";
        }
        return false;
    }
#else
    if (std::rename(tmpPath.c_str(), path.c_str()) != 0) {
        unlink(tmpPath.c_str());
        if (errOut) {
            *errOut = std::string("failed to rename temp identity key file: ") + std::strerror(errno);
        }
        return false;
    }
#endif
    return true;
}

bool CryptoUtil::LoadIdentityKeyFile(const std::string& path, Ed25519KeyPair& out, std::string* errOut) {
    char rawBuf[1025]{};
    size_t rawLen = 0;

#if defined(MOLESSH_OS_WINDOWS)
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        if (errOut) {
            *errOut = "failed to open identity key file: " + path;
        }
        return false;
    }
    in.read(rawBuf, sizeof(rawBuf));
    rawLen = static_cast<size_t>(in.gcount());
    in.close();
#else
    const int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        if (errOut) {
            *errOut = "failed to open identity key file: " + path + " (" + std::strerror(errno) + ")";
        }
        return false;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0) {
        close(fd);
        if (errOut) {
            *errOut = "failed to stat identity key file: " + path;
        }
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        if (errOut) {
            *errOut = "identity key path is not a regular file: " + path;
        }
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        close(fd);
        if (errOut) {
            *errOut = "identity key file permissions are too permissive (require chmod 0600): " + path;
        }
        return false;
    }
    if (st.st_size > 1024) {
        close(fd);
        if (errOut) {
            *errOut = "identity key file is unexpectedly large";
        }
        return false;
    }
    while (rawLen < sizeof(rawBuf)) {
        const ssize_t n = read(fd, rawBuf + rawLen, sizeof(rawBuf) - rawLen);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            crypto_wipe(rawBuf, sizeof(rawBuf));
            if (errOut) {
                *errOut = "failed to read identity key file: " + path;
            }
            return false;
        }
        if (n == 0) {
            break;
        }
        rawLen += static_cast<size_t>(n);
    }
    close(fd);
#endif

    if (rawLen > 1024) {
        crypto_wipe(rawBuf, sizeof(rawBuf));
        if (errOut) {
            *errOut = "identity key file is unexpectedly large";
        }
        return false;
    }

    const std::string_view rawView(rawBuf, rawLen);
    const std::string_view trimmed = TrimAsciiWhitespace(rawView);
    if (trimmed.size() <= kIdentityKeyHeader.size() ||
        trimmed.compare(0, kIdentityKeyHeader.size(), kIdentityKeyHeader) != 0) {
        crypto_wipe(rawBuf, sizeof(rawBuf));
        if (errOut) {
            *errOut = "invalid identity key header (expected molessh-ed25519-v1:)";
        }
        return false;
    }

    const std::string_view encodedSeed = trimmed.substr(kIdentityKeyHeader.size());
    std::vector<uint8_t> seedBytes;
    const bool decodedOk = Base64UrlDecode(encodedSeed, seedBytes) && seedBytes.size() == 32;
    crypto_wipe(rawBuf, sizeof(rawBuf));
    if (!decodedOk) {
        if (!seedBytes.empty()) {
            crypto_wipe(seedBytes.data(), seedBytes.size());
        }
        if (errOut) {
            *errOut = "invalid identity key seed encoding or length";
        }
        return false;
    }

    std::array<uint8_t, 32> seed{};
    std::memcpy(seed.data(), seedBytes.data(), 32);
    crypto_wipe(seedBytes.data(), seedBytes.size());

    Ed25519KeyPairFromSeed(seed, out);
    crypto_wipe(seed.data(), seed.size());
    return true;
}

bool CryptoUtil::LoadOrCreateIdentityKeyFile(const std::string& path, Ed25519KeyPair& out, bool& outCreated,
                                             std::string* errOut) {
    outCreated = false;
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        if (errOut) {
            *errOut = "failed to access identity key path '" + path + "': " + molessh::SystemErrorMessage(ec);
        }
        return false;
    }
    if (exists) {
        return LoadIdentityKeyFile(path, out, errOut);
    }

    const std::filesystem::path targetPath(path);
    if (targetPath.has_parent_path()) {
        std::filesystem::create_directories(targetPath.parent_path(), ec);
        if (ec) {
            if (errOut) {
                *errOut = "failed to create parent directory: " + molessh::SystemErrorMessage(ec);
            }
            return false;
        }
    }

    if (!GenerateEd25519KeyPair(out)) {
        if (errOut) {
            *errOut = "OS CSPRNG failed to generate Ed25519 key pair";
        }
        return false;
    }

    std::string encoded = Base64UrlEncode(out.seed.data(), out.seed.size());
    ScopedWipeString wipeEncoded(encoded);
    std::string payload = std::string(kIdentityKeyHeader) + encoded + "\n";
    ScopedWipeString wipePayload(payload);

#if defined(MOLESSH_OS_WINDOWS)
    bool alreadyExists = false;
    if (!WriteRestrictedFile(path, payload, true, alreadyExists, errOut)) {
        if (alreadyExists) {
            crypto_wipe(out.seed.data(), out.seed.size());
            crypto_wipe(out.secretKey.data(), out.secretKey.size());
            return LoadIdentityKeyFile(path, out, errOut);
        }
        return false;
    }
    outCreated = true;
    return true;
#else
    const std::string suffix = RandomHex(6);
    if (suffix.empty()) {
        if (errOut) {
            *errOut = "OS CSPRNG failed generating temp file suffix";
        }
        return false;
    }
    const std::string tmpPath = path + ".tmp." + suffix;
    bool unusedExists = false;
    if (!WriteRestrictedFile(tmpPath, payload, false, unusedExists, errOut)) {
        return false;
    }
    if (link(tmpPath.c_str(), path.c_str()) != 0) {
        const int linkErr = errno;
        unlink(tmpPath.c_str());
        if (linkErr == EEXIST) {
            crypto_wipe(out.seed.data(), out.seed.size());
            crypto_wipe(out.secretKey.data(), out.secretKey.size());
            return LoadIdentityKeyFile(path, out, errOut);
        }
        if (errOut) {
            *errOut = std::string("failed to atomically create identity key file: ") + std::strerror(linkErr);
        }
        return false;
    }
    unlink(tmpPath.c_str());
    outCreated = true;
    return true;
#endif
}

std::string CryptoUtil::DeriveNodeFingerprint(const std::array<uint8_t, 32>& publicKey) {
    static constexpr std::string_view kDomain("molessh/node-id/v1\0", 19);
    std::array<uint8_t, 19 + 32> buf{};
    std::memcpy(buf.data(), kDomain.data(), kDomain.size());
    std::memcpy(buf.data() + kDomain.size(), publicKey.data(), publicKey.size());
    const auto digest = Sha256(buf.data(), buf.size());
    return CrockfordBase32EncodeLower(digest.data(), 16);
}

std::string CryptoUtil::SanitizeNodePrefix(std::string_view raw) {
    std::string cleaned;
    cleaned.reserve(std::min(raw.size(), kMaxNodePrefixLength));
    bool prevDash = false;
    for (char ch : raw) {
        unsigned char uch = static_cast<unsigned char>(ch);
        char mapped = '-';
        if (uch >= 'A' && uch <= 'Z') {
            mapped = static_cast<char>(uch - 'A' + 'a');
        } else if ((uch >= 'a' && uch <= 'z') || (uch >= '0' && uch <= '9') || uch == '_') {
            mapped = static_cast<char>(uch);
        } else if (uch == '-') {
            mapped = '-';
        }

        if (mapped == '-') {
            if (cleaned.empty() || prevDash) {
                continue;
            }
            prevDash = true;
        } else {
            prevDash = false;
        }
        cleaned.push_back(mapped);
    }

    while (!cleaned.empty() && cleaned.back() == '-') {
        cleaned.pop_back();
    }
    if (cleaned.size() > kMaxNodePrefixLength) {
        cleaned.resize(kMaxNodePrefixLength);
        while (!cleaned.empty() && cleaned.back() == '-') {
            cleaned.pop_back();
        }
    }
    if (cleaned.empty()) {
        return "mole";
    }
    return cleaned;
}

bool CryptoUtil::BuildFullNodeId(std::string_view input, const std::array<uint8_t, 32>& localPublicKey,
                                 bool trackerStrictMode, std::string& outFullNodeId, std::string* errOut) {
    const std::string localFingerprint = DeriveNodeFingerprint(localPublicKey);
    std::string_view prefixInput = input;
    std::string suffix = localFingerprint;

    if (input.size() >= 1 + kNodeFingerprintLength) {
        const size_t sepPos = input.size() - kNodeFingerprintLength - 1;
        if (input[sepPos] == '-') {
            const std::string_view candidate = input.substr(sepPos + 1);
            char lowerCand[kNodeFingerprintLength]{};
            for (size_t i = 0; i < kNodeFingerprintLength; ++i) {
                const char ch = candidate[i];
                lowerCand[i] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
            }
            const std::string_view lowerView(lowerCand, kNodeFingerprintLength);
            if (IsValidCrockfordBase32Fingerprint(lowerView)) {
                if (trackerStrictMode && lowerView != localFingerprint) {
                    if (errOut) {
                        *errOut = "node_id fingerprint does not match the configured identity_key";
                    }
                    return false;
                }
                prefixInput = input.substr(0, sepPos);
                suffix.assign(lowerCand, kNodeFingerprintLength);
            }
        }
    }

    const std::string prefix = SanitizeNodePrefix(prefixInput);
    outFullNodeId = prefix + "-" + suffix;
    return true;
}

std::string CryptoUtil::DerivePeerId(std::string_view fullNodeId) {
    if (fullNodeId.size() <= kNodeFingerprintLength ||
        fullNodeId[fullNodeId.size() - kNodeFingerprintLength - 1] != '-' ||
        !IsValidCrockfordBase32Fingerprint(fullNodeId.substr(fullNodeId.size() - kNodeFingerprintLength))) {
        return {};
    }
    const size_t sep = fullNodeId.size() - kNodeFingerprintLength - 1;
    const auto fingerprint = fullNodeId.substr(sep + 1);
    static constexpr char kDomain[] = "molessh/peer-fingerprint/v1\0";
    std::vector<uint8_t> buf;
    buf.insert(buf.end(), kDomain, kDomain + sizeof(kDomain) - 1);
    buf.insert(buf.end(), fingerprint.begin(), fingerprint.end());
    const auto digest = Sha256(buf.data(), buf.size());
    return "molesshd-" + std::string(fullNodeId.substr(0, sep)) + "-" + CrockfordBase32EncodeLower(digest.data(), 16);
}

std::string CryptoUtil::GenerateEphemeralClientPeerId(std::string_view nodeId,
                                                       const std::array<uint8_t, 32>& publicKey) {
    std::array<uint8_t, 13> randBytes{};
    if (!RandomBytes(randBytes.data(), randBytes.size())) {
        return "";
    }
    const std::string name = nodeId.empty() ? CrockfordBase32EncodeLower(randBytes.data(), 5)
                                            : SanitizeNodePrefix(nodeId);
    const std::string fullNodeId = name + "-" + DeriveNodeFingerprint(publicKey);
    const std::string serverId = DerivePeerId(fullNodeId);
    return "molessh-" + serverId.substr(9) + "-" + CrockfordBase32EncodeLower(randBytes.data() + 5, 8);
}

std::vector<uint8_t> CryptoUtil::BuildTrackerRequestSignInput(std::string_view method, std::string_view requestUri,
                                                              int64_t issuedAtUnixMs,
                                                              const std::array<uint8_t, 16>& nonceRaw,
                                                              const std::array<uint8_t, 32>& bodySha256) {
    static constexpr std::string_view kDomain("libtracker/request/v1\0", 22);
    std::string upperMethod;
    upperMethod.reserve(method.size());
    for (char c : method) {
        if (c >= 'a' && c <= 'z') {
            upperMethod.push_back(static_cast<char>(c - 'a' + 'A'));
        } else {
            upperMethod.push_back(c);
        }
    }

    std::vector<uint8_t> out;
    out.reserve(kDomain.size() + 8 + upperMethod.size() + requestUri.size() + 8 + 16 + 32);
    out.insert(out.end(), reinterpret_cast<const uint8_t*>(kDomain.data()),
               reinterpret_cast<const uint8_t*>(kDomain.data()) + kDomain.size());
    AppendLengthPrefixed(out, upperMethod);
    AppendLengthPrefixed(out, requestUri);
    AppendUint64BE(out, static_cast<uint64_t>(issuedAtUnixMs));
    out.insert(out.end(), nonceRaw.begin(), nonceRaw.end());
    out.insert(out.end(), bodySha256.begin(), bodySha256.end());
    return out;
}

}  // namespace molessh
