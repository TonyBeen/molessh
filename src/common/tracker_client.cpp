#include "molessh/tracker_client.hpp"
#include "molessh/obfuscation.hpp"
#include "string_obfuscation.hpp"

#include "molessh/common.hpp"
#include "molessh/config.hpp"
#include "molessh/json.hpp"

#include <c4core.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <thread>

#if defined(MOLESSH_OS_WINDOWS)
#include <windows.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace molessh {

namespace {

std::string TrackerSeedsPath() { return MOLESSH_ENDPOINT("/api/v1/seeds/current"); }
std::string TrackerClaimPath() { return MOLESSH_ENDPOINT("/api/v1/identity/claim"); }
std::string TrackerSessionCurrentPath() { return MOLESSH_ENDPOINT("/api/v1/sessions/current"); }
std::string TrackerSessionOpenPath() { return MOLESSH_ENDPOINT("/api/v1/sessions/open"); }
std::string TrackerPublishPath() { return MOLESSH_ENDPOINT("/api/v1/routes/publish"); }
std::string TrackerUpdatePath() { return MOLESSH_ENDPOINT("/api/v1/routes/update"); }
std::string TrackerHeartbeatPath() { return MOLESSH_ENDPOINT("/api/v1/routes/heartbeat"); }
std::string TrackerDeletePath() { return MOLESSH_ENDPOINT("/api/v1/routes/delete"); }
std::string TrackerTokenPath() { return MOLESSH_ENDPOINT("/api/v1/clients/token"); }
std::string TrackerResolvePath() { return MOLESSH_ENDPOINT("/api/v1/routes/resolve"); }
std::string TrackerOwnedPath() { return MOLESSH_ENDPOINT("/api/v1/routes/owned"); }
std::string TrackerKeysPath() { return MOLESSH_ENDPOINT("/.well-known/libtracker/tracker-keys.json"); }

constexpr std::string_view kNamespaceMolessh = "molessh";
constexpr std::string_view kTrackerIssuer = "libtracker";
constexpr std::string_view kRouteSigType = "route-response-v1";
constexpr int64_t kTokenRefreshMarginMs = 5LL * 60 * 1000;
constexpr int64_t kJwksMaxCacheTtlMs = 24LL * 60 * 60 * 1000;
constexpr int64_t kJwksForceRefreshCooldownMs = 60LL * 1000;
constexpr int64_t kRouteSigMaxFutureSkewMs = 30LL * 1000;
constexpr size_t kMaxRoutesPerNode = 16;

int64_t LocalWallNowMs() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string NormalizeBaseUrl(std::string_view url) {
    while (!url.empty() && url.back() == '/') {
        url.remove_suffix(1);
    }
    return std::string(url);
}

std::string UrlEncodeQueryComponent(std::string_view s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        const bool isUnreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                                  c == '-' || c == '_' || c == '.' || c == '~';
        if (isUnreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0F]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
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

bool IsFailoverStatus(int statusCode) noexcept {
    return statusCode == 500 || statusCode == 502 || statusCode == 503 || statusCode == 504;
}

bool ParseStrictDecUint(std::string_view s, uint64_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    for (char ch : s) {
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    const c4::csubstr cs(s.data(), s.size());
    if (c4::overflows<uint64_t>(cs)) {
        return false;
    }
    return c4::atou(cs, &out);
}

#if defined(MOLESSH_OS_WINDOWS)
bool Utf8ToWideStr(const std::string& utf8, std::wstring& out) {
    out.clear();
    if (utf8.empty()) {
        return true;
    }
    const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    out.resize(static_cast<size_t>(needed));
    return MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed) == needed;
}
#endif

class ScopedFileLock {
public:
    explicit ScopedFileLock(const std::string& lockPath) {
        std::error_code ec;
        const std::filesystem::path p(lockPath);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path(), ec);
        }
#if defined(MOLESSH_OS_WINDOWS)
        std::wstring wideLock;
        if (!Utf8ToWideStr(lockPath, wideLock)) {
            return;
        }
        m_handle = CreateFileW(wideLock.c_str(), GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (m_handle != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov{};
            m_locked = (LockFileEx(m_handle, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &ov) != 0);
        }
#else
        m_fd = open(lockPath.c_str(), O_CREAT | O_RDWR, 0600);
        if (m_fd >= 0) {
            while (flock(m_fd, LOCK_EX) != 0) {
                if (errno != EINTR) {
                    close(m_fd);
                    m_fd = -1;
                    return;
                }
            }
            m_locked = true;
        }
#endif
    }

    ~ScopedFileLock() {
#if defined(MOLESSH_OS_WINDOWS)
        if (m_handle != INVALID_HANDLE_VALUE) {
            if (m_locked) {
                OVERLAPPED ov{};
                UnlockFileEx(m_handle, 0, MAXDWORD, MAXDWORD, &ov);
            }
            CloseHandle(m_handle);
        }
#else
        if (m_fd >= 0) {
            if (m_locked) {
                (void)flock(m_fd, LOCK_UN);
            }
            close(m_fd);
        }
#endif
    }

    ScopedFileLock(const ScopedFileLock&) = delete;
    ScopedFileLock& operator=(const ScopedFileLock&) = delete;

private:
#if defined(MOLESSH_OS_WINDOWS)
    HANDLE m_handle{INVALID_HANDLE_VALUE};
#else
    int m_fd{-1};
#endif
    bool m_locked{false};
};

bool WriteFileAtomically(const std::string& path, std::string_view content, bool restricted0600) {
    std::error_code ec;
    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec) {
            return false;
        }
    }
    const std::string randSuffix = CryptoUtil::RandomHex(6);
    if (randSuffix.empty()) {
        return false;
    }
    const std::string tmpPath = path + ".tmp." + randSuffix;
#if defined(MOLESSH_OS_WINDOWS)
    std::wstring wideTmp;
    std::wstring wideDst;
    if (!Utf8ToWideStr(tmpPath, wideTmp) || !Utf8ToWideStr(path, wideDst)) {
        return false;
    }
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    LPSECURITY_ATTRIBUTES psa = nullptr;
    if (restricted0600 &&
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
        psa = &sa;
    }
    HANDLE h = CreateFileW(wideTmp.c_str(), GENERIC_WRITE, 0, psa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sd != nullptr) {
        LocalFree(sd);
    }
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    size_t written = 0;
    while (written < content.size()) {
        DWORD chunk = 0;
        const DWORD toWrite = static_cast<DWORD>(content.size() - written);
        if (!WriteFile(h, content.data() + written, toWrite, &chunk, nullptr)) {
            CloseHandle(h);
            DeleteFileW(wideTmp.c_str());
            return false;
        }
        written += chunk;
    }
    FlushFileBuffers(h);
    CloseHandle(h);

    for (int attempt = 0; attempt < 5; ++attempt) {
        if (MoveFileExW(wideTmp.c_str(), wideDst.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            return true;
        }
        const DWORD err = GetLastError();
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) {
            break;
        }
        Sleep(10);
    }
    DeleteFileW(wideTmp.c_str());
    return false;
#else
    const mode_t mode = restricted0600 ? 0600 : 0644;
    const int fd = open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (fd < 0) {
        return false;
    }
    size_t written = 0;
    while (written < content.size()) {
        const ssize_t n = write(fd, content.data() + written, content.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(tmpPath.c_str());
            return false;
        }
        written += static_cast<size_t>(n);
    }
    if (restricted0600) {
        fchmod(fd, 0600);
    }
    (void)fsync(fd);
    if (close(fd) != 0) {
        unlink(tmpPath.c_str());
        return false;
    }
    if (std::rename(tmpPath.c_str(), path.c_str()) != 0) {
        unlink(tmpPath.c_str());
        return false;
    }
    return true;
#endif
}

bool ReadFileToString(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    out.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return true;
}

bool GenerateNonce16(std::array<uint8_t, 16>& outRaw, std::string& outHex) {
    if (!CryptoUtil::RandomBytes(outRaw.data(), outRaw.size())) {
        return false;
    }
    outHex = CryptoUtil::HexEncodeLower(outRaw.data(), outRaw.size());
    return true;
}

std::string SignTrackerRequest(const Ed25519KeyPair& kp, std::string_view method, std::string_view requestUri,
                               int64_t issuedAtUnixMs, const std::array<uint8_t, 16>& nonceRaw,
                               std::string_view body) {
    const auto bodySha = CryptoUtil::Sha256(body);
    const auto signInput = CryptoUtil::BuildTrackerRequestSignInput(method, requestUri, issuedAtUnixMs, nonceRaw, bodySha);
    const auto sig = CryptoUtil::Ed25519Sign(kp, signInput.data(), signInput.size());
    return CryptoUtil::Base64UrlEncode(sig.data(), sig.size());
}

void ParseTrackerError(const HttpResponse& resp, TrackerError& err) {
    err = TrackerError{};
    err.httpStatus = resp.statusCode;
    err.isTlsCertError = resp.tlsCertError;
    if (!resp.error.empty()) {
        err.isNetworkError = !resp.tlsCertError;
        err.message = resp.error;
        return;
    }

    const std::string retryAfterStr = resp.getHeader("retry-after");
    if (!retryAfterStr.empty()) {
        uint64_t sec = 0;
        if (ParseStrictDecUint(retryAfterStr, sec)) {
            if (sec > 3600ULL) {
                sec = 3600ULL;
            }
            err.retryAfterSec = static_cast<int>(sec);
        }
    }

    JsonDoc doc;
    if (JsonDoc::Parse(resp.body, doc) && doc.root().isObject()) {
        int64_t code = 0;
        if (doc["code"].getInt64(code)) {
            err.code = static_cast<int>(code);
        }
        (void)doc["error"].getString(err.key);
        (void)doc["message"].getString(err.message);
    }
    if (err.message.empty()) {
        err.message = "HTTP status " + std::to_string(resp.statusCode);
    }
}

void PopulateMutationFields(JsonDoc& req, std::string_view peerId, const MutationContext& mut, int64_t issuedAtMs,
                            std::string_view nonceHex, bool clockSkewRetry = false) {
    req["namespace"] = kNamespaceMolessh;
    req["node_id"] = peerId;
    req["binding_epoch"] = JsonDoc::Uint64Str(mut.bindingEpoch);
    req["service_epoch"] = JsonDoc::Uint64Str(mut.serviceEpoch);
    req["service_session_id"] = mut.serviceSessionId;
    req["lease_id"] = mut.leaseId;
    req["mutation_seq"] = JsonDoc::Uint64Str(mut.mutationSeq);
    req["base_seq"] = JsonDoc::Uint64Str(mut.baseSeq);
    req["mutation_id"] = mut.mutationId;
    req["mutation_at_unix_ms"] = clockSkewRetry ? issuedAtMs : mut.mutationAtUnixMs;
    req["issued_at_unix_ms"] = issuedAtMs;
    req["request_nonce"] = nonceHex;
}

void PopulateMutRouteEntry(JsonMutVal& obj, const ResolvedRoute& rt, int ttlSeconds) {
    obj["route_id"] = rt.routeId;
    obj["transport"] = rt.transport;
    obj["address_family"] = rt.addressFamily;
    obj["peer_id"] = rt.peerId;
    obj["ntrs_endpoint"] = rt.ntrsEndpoint;
    if (ttlSeconds > 0) {
        obj["ttl_seconds"] = ttlSeconds;
    }
}

bool ParseRouteEntry(JsonVal item, ResolvedRoute& out, bool forbidNonZeroTtl) {
    if (!item.isObject()) {
        return false;
    }
    if (!item["route_id"].getString(out.routeId) || !item["transport"].getString(out.transport) ||
        !item["address_family"].getString(out.addressFamily) || !item["peer_id"].getString(out.peerId) ||
        !item["ntrs_endpoint"].getString(out.ntrsEndpoint)) {
        return false;
    }
    if (forbidNonZeroTtl && item.contains("ttl_seconds")) {
        int64_t ttl = 0;
        if (!item["ttl_seconds"].getInt64(ttl) || ttl != 0) {
            return false;
        }
    }
    if (item.contains("expires_at_unix_ms") && !item["expires_at_unix_ms"].getInt64(out.expiresAtMs)) {
        return false;
    }
    return true;
}

bool ParseResolveResultJson(JsonVal root, ResolveResult& out) {
    if (!root.isObject()) {
        return false;
    }
    if (!root["namespace"].getString(out.namespaceName) || !root["node_id"].getString(out.nodeId) ||
        !root["status"].getString(out.status) || !root["binding_epoch"].getUint64String(out.bindingEpoch) ||
        !root["service_epoch"].getUint64String(out.serviceEpoch) ||
        !root["device_public_key"].getString(out.devicePublicKey) ||
        !root["server_time_unix_ms"].getInt64(out.serverTimeMs)) {
        return false;
    }
    JsonVal routesVal = root["routes"];
    if (!routesVal.isArray()) {
        return false;
    }
    out.routes.clear();
    for (JsonVal item : routesVal.array()) {
        ResolvedRoute rt;
        if (!ParseRouteEntry(item, rt, true)) {
            return false;
        }
        out.routes.push_back(std::move(rt));
    }

    JsonVal sigVal = root["signature"];
    if (sigVal.isObject()) {
        out.hasSignature = true;
        if (!sigVal["issuer"].getString(out.signature.issuer) || !sigVal["kid"].getString(out.signature.kid) ||
            !sigVal["type"].getString(out.signature.type) ||
            !sigVal["issued_at_unix_ms"].getInt64(out.signature.issuedAtUnixMs) ||
            !sigVal["expires_at_unix_ms"].getInt64(out.signature.expiresAtUnixMs) ||
            !sigVal["value"].getString(out.signature.value)) {
            return false;
        }
    } else {
        out.hasSignature = false;
    }
    return true;
}

bool ParseMutationResponse(const HttpResponse& resp, MutationResult& out, TrackerError& err) {
    if (resp.statusCode != 200) {
        ParseTrackerError(resp, err);
        return false;
    }
    JsonDoc doc;
    if (!JsonDoc::Parse(resp.body, doc) || !doc.root().isObject()) {
        err.httpStatus = resp.statusCode;
        err.message = "invalid JSON in mutation response";
        return false;
    }
    out = MutationResult{};
    if (!doc["status"].getString(out.status) || !doc["server_time_unix_ms"].getInt64(out.serverTimeMs)) {
        err.httpStatus = resp.statusCode;
        err.message = "missing status or server_time_unix_ms in mutation response";
        return false;
    }
    if (doc.root().contains("confirmed_seq")) {
        if (!doc["confirmed_seq"].getUint64String(out.confirmedSeq)) {
            err.httpStatus = resp.statusCode;
            err.message = "invalid confirmed_seq in mutation response";
            return false;
        }
    }
    if (doc.root().contains("routes") && doc["routes"].isArray()) {
        for (JsonVal item : doc["routes"].array()) {
            ResolvedRoute rt;
            if (ParseRouteEntry(item, rt, false)) {
                out.routes.push_back(std::move(rt));
            }
        }
    }
    return true;
}

HttpRequest BuildSignedPostRequest(const Ed25519KeyPair& kp, const std::string& baseUrl, std::string_view path,
                                   const std::string& body, uint32_t timeoutMs, const std::string& caPath,
                                   bool allowHttp) {
    HttpRequest req;
    req.method = "POST";
    req.url = baseUrl + std::string(path);
    req.body = body;
    req.timeoutMs = timeoutMs;
    req.caPath = caPath;
    req.allowHttp = allowHttp;

    // Extract timestamp & nonce from JSON body or pass explicitly; here caller signs via BuildSignedPostFromDoc
    (void)kp;
    return req;
}

}  // namespace

TrackerClient::TrackerClient(TrackerClientConfig config)
    : m_config(std::move(config)), m_alive(std::make_shared<std::atomic<bool>>(true)) {
    m_config.primaryUrl = NormalizeBaseUrl(m_config.primaryUrl);
    for (auto& fb : m_config.fallbackUrls) {
        fb = NormalizeBaseUrl(fb);
    }
    if (m_config.cacheDir.empty()) {
        m_config.cacheDir = ConfigManager::GetDefaultConfigDir();
    }
    m_activeBaseUrl = m_config.primaryUrl;
    (void)loadCachedJwks(LocalWallNowMs());
}

TrackerClient::~TrackerClient() {
    if (m_alive) {
        m_alive->store(false);
    }
    std::vector<std::shared_ptr<HttpRequestHandle>> toCancel;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& wk : m_activeHandles) {
            if (auto h = wk.lock()) {
                toCancel.push_back(std::move(h));
            }
        }
        m_activeHandles.clear();
    }
    for (const auto& h : toCancel) {
        h->cancel();
    }
}

void TrackerClient::trackHandle(const std::shared_ptr<HttpRequestHandle>& handle) {
    if (!handle) {
        return;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    m_activeHandles.erase(
        std::remove_if(m_activeHandles.begin(), m_activeHandles.end(),
                       [](const std::weak_ptr<HttpRequestHandle>& w) { return w.expired(); }),
        m_activeHandles.end());
    m_activeHandles.push_back(handle);
}

bool TrackerClient::ParseAndValidateJwks(std::string_view rawJson, JwksKeyMap& outKeys, std::string* errOut) {
    outKeys.clear();
    JsonDoc doc;
    if (!JsonDoc::Parse(rawJson, doc) || !doc.root().isObject()) {
        if (errOut) {
            *errOut = "JWKS payload is not a JSON object";
        }
        return false;
    }

    int64_t version = 0;
    if (!doc["version"].getInt64(version) || version != 1) {
        if (errOut) {
            *errOut = "unsupported tracker JWKS version";
        }
        return false;
    }
    if (doc["issuer"].asStringView() != kTrackerIssuer) {
        if (errOut) {
            *errOut = "unexpected tracker JWKS issuer";
        }
        return false;
    }
    JsonVal keysVal = doc["keys"];
    if (!keysVal.isArray() || keysVal.empty()) {
        if (errOut) {
            *errOut = "tracker JWKS keys must be a non-empty array";
        }
        return false;
    }

    for (JsonVal k : keysVal.array()) {
        if (!k.isObject()) {
            if (errOut) {
                *errOut = "JWKS entry is not an object";
            }
            outKeys.clear();
            return false;
        }
        if (k.contains("d")) {
            if (errOut) {
                *errOut = "JWKS entry must not contain private key field d";
            }
            outKeys.clear();
            return false;
        }

        std::string kid;
        std::string kty;
        std::string crv;
        std::string alg;
        std::string use;
        std::string status;
        std::string x;
        if (!k["kid"].getString(kid) || kid.empty() || kid.size() > 128) {
            if (errOut) {
                *errOut = "JWKS entry has invalid kid";
            }
            outKeys.clear();
            return false;
        }
        if (outKeys.find(kid) != outKeys.end()) {
            if (errOut) {
                *errOut = "duplicate kid in tracker JWKS: " + kid;
            }
            outKeys.clear();
            return false;
        }
        if (!k["kty"].getString(kty) || !k["crv"].getString(crv) || !k["alg"].getString(alg) ||
            !k["use"].getString(use) || kty != "OKP" || crv != "Ed25519" || alg != "EdDSA" || use != "sig") {
            if (errOut) {
                *errOut = "JWKS entry has invalid algorithm parameters for kid: " + kid;
            }
            outKeys.clear();
            return false;
        }
        if (!k["status"].getString(status) || (status != "active" && status != "retiring")) {
            if (errOut) {
                *errOut = "JWKS entry has unsupported status for kid: " + kid;
            }
            outKeys.clear();
            return false;
        }
        if (!k["x"].getString(x)) {
            if (errOut) {
                *errOut = "JWKS entry missing x public key for kid: " + kid;
            }
            outKeys.clear();
            return false;
        }
        std::vector<uint8_t> pubBytes;
        if (!CryptoUtil::Base64UrlDecode(x, pubBytes) || pubBytes.size() != 32) {
            if (errOut) {
                *errOut = "JWKS entry has invalid Base64URL Ed25519 public key for kid: " + kid;
            }
            outKeys.clear();
            return false;
        }
        std::array<uint8_t, 32> pubArr{};
        std::memcpy(pubArr.data(), pubBytes.data(), 32);
        outKeys.emplace(std::move(kid), pubArr);
    }
    return true;
}

bool TrackerClient::BuildRouteResponseSignInput(const ResolveResult& resp, std::vector<uint8_t>& out,
                                                std::string* errOut) {
    out.clear();
    if (!resp.hasSignature) {
        if (errOut) {
            *errOut = "resolve response missing signature metadata";
        }
        return false;
    }
    if (resp.namespaceName.empty() || resp.nodeId.empty()) {
        if (errOut) {
            *errOut = "resolve response missing namespace or node_id";
        }
        return false;
    }
    if (resp.status != "ONLINE") {
        if (errOut) {
            *errOut = "invalid resolve status: " + resp.status;
        }
        return false;
    }
    if (resp.signature.issuer != kTrackerIssuer) {
        if (errOut) {
            *errOut = "invalid signature issuer";
        }
        return false;
    }
    if (resp.signature.kid.empty() || resp.signature.kid.size() > 128) {
        if (errOut) {
            *errOut = "invalid signature kid";
        }
        return false;
    }
    if (resp.signature.type != kRouteSigType) {
        if (errOut) {
            *errOut = "invalid signature type";
        }
        return false;
    }
    if (resp.signature.issuedAtUnixMs < 0 || resp.serverTimeMs < 0 ||
        resp.signature.expiresAtUnixMs <= resp.signature.issuedAtUnixMs) {
        if (errOut) {
            *errOut = "invalid signature timestamps";
        }
        return false;
    }

    std::vector<uint8_t> devPubRaw;
    if (!CryptoUtil::Base64UrlDecode(resp.devicePublicKey, devPubRaw) || devPubRaw.size() != 32) {
        if (errOut) {
            *errOut = "invalid device_public_key in resolve response";
        }
        return false;
    }
    if (resp.routes.empty() || resp.routes.size() > kMaxRoutesPerNode) {
        if (errOut) {
            *errOut = "routes count must be 1..16";
        }
        return false;
    }

    static constexpr std::string_view kDomain("libtracker/route-response/v1\0", 29);
    out.reserve(512);
    out.insert(out.end(), reinterpret_cast<const uint8_t*>(kDomain.data()),
               reinterpret_cast<const uint8_t*>(kDomain.data()) + kDomain.size());
    AppendLengthPrefixed(out, resp.signature.issuer);
    AppendLengthPrefixed(out, resp.signature.kid);
    AppendLengthPrefixed(out, resp.signature.type);
    AppendUint64BE(out, static_cast<uint64_t>(resp.signature.issuedAtUnixMs));
    AppendUint64BE(out, static_cast<uint64_t>(resp.signature.expiresAtUnixMs));
    AppendLengthPrefixed(out, resp.namespaceName);
    AppendLengthPrefixed(out, resp.nodeId);
    AppendLengthPrefixed(out, resp.status);
    AppendUint64BE(out, resp.bindingEpoch);
    AppendUint64BE(out, resp.serviceEpoch);
    out.insert(out.end(), devPubRaw.begin(), devPubRaw.end());
    AppendUint64BE(out, static_cast<uint64_t>(resp.serverTimeMs));
    AppendUint32BE(out, static_cast<uint32_t>(resp.routes.size()));

    std::string prevRouteId;
    for (size_t i = 0; i < resp.routes.size(); ++i) {
        const auto& rt = resp.routes[i];
        if (rt.routeId.empty() || rt.routeId.size() > 32) {
            if (errOut) {
                *errOut = "invalid route_id";
            }
            return false;
        }
        if (i > 0 && rt.routeId <= prevRouteId) {
            if (errOut) {
                *errOut = "routes must be strictly ascending by route_id ASCII";
            }
            return false;
        }
        prevRouteId = rt.routeId;
        if (rt.expiresAtMs < 0) {
            if (errOut) {
                *errOut = "negative route expires_at_unix_ms";
            }
            return false;
        }
        AppendLengthPrefixed(out, rt.routeId);
        AppendLengthPrefixed(out, rt.transport);
        AppendLengthPrefixed(out, rt.addressFamily);
        AppendLengthPrefixed(out, rt.peerId);
        AppendLengthPrefixed(out, rt.ntrsEndpoint);
        AppendUint64BE(out, static_cast<uint64_t>(rt.expiresAtMs));
    }
    return true;
}

bool TrackerClient::ParseObfuscationKeyset(std::string_view rawJson, ObfuscationKeyset& out, std::string* errOut) {
    out = ObfuscationKeyset{};
    const auto setParseErr = [errOut](std::string msg) {
        if (errOut != nullptr) {
            *errOut = std::move(msg);
        }
    };
    JsonDoc doc;
    if (!JsonDoc::Parse(rawJson, doc) || !doc.root().isObject()) {
        setParseErr("invalid JSON in seeds/current response");
        return false;
    }

    uint64_t epoch = 0;
    if (!doc["epoch"].getUint64(epoch) && !doc["epoch"].getUint64String(epoch)) {
        setParseErr("missing or invalid 'epoch' in seeds/current response");
        return false;
    }
    out.epoch = epoch;

    (void)doc["effective_at"].getInt64(out.effectiveAtSec);
    (void)doc["expires_at"].getInt64(out.expiresAtSec);
    (void)doc["server_time"].getInt64(out.serverTimeSec);
    (void)doc["ttl_seconds"].getInt64(out.ttlSeconds);
    int64_t rotSec = 0;
    if (doc["rotation_interval_sec"].getInt64(rotSec) && rotSec > 0) {
        out.rotationIntervalSec = rotSec;
    }

    JsonVal seedsVal = doc["seeds"];
    if (!seedsVal.isArray() || seedsVal.size() != ObfuscationKeyset::kSlotCount) {
        setParseErr("'seeds' must be a 16-element array");
        return false;
    }

    size_t idx = 0;
    for (JsonVal item : seedsVal.array()) {
        std::string hexStr;
        if (!item.getString(hexStr) || hexStr.size() != ObfuscationKeyset::kSeedSize * 2) {
            setParseErr("each seed entry must be a 32-char hex string");
            return false;
        }
        std::vector<uint8_t> decoded;
        if (!CryptoUtil::HexDecode(hexStr, decoded) || decoded.size() != ObfuscationKeyset::kSeedSize) {
            setParseErr("invalid hex encoding in seed slot");
            return false;
        }
        std::memcpy(out.seeds[idx].data(), decoded.data(), ObfuscationKeyset::kSeedSize);
        ++idx;
    }
    return idx == ObfuscationKeyset::kSlotCount;
}

MOLESSH_PROTECTED bool TrackerClient::VerifyRouteResponseSignature(const ResolveResult& resp, const JwksKeyMap& keys,
                                                 std::string_view expectedNamespace, std::string_view expectedNodeId,
                                                 int64_t nowMs, std::vector<ResolvedRoute>& outValidRoutes,
                                                 bool& outUnknownKid, std::string* errOut) {
    outValidRoutes.clear();
    outUnknownKid = false;

    if (!resp.hasSignature) {
        if (errOut) {
            *errOut = "missing resolve response signature";
        }
        return false;
    }
    if (!expectedNamespace.empty() && resp.namespaceName != expectedNamespace) {
        if (errOut) {
            *errOut = "response namespace mismatch";
        }
        return false;
    }
    if (!expectedNodeId.empty() && resp.nodeId != expectedNodeId) {
        if (errOut) {
            *errOut = "response node_id mismatch";
        }
        return false;
    }
    if (resp.signature.issuer != kTrackerIssuer || resp.signature.type != kRouteSigType) {
        if (errOut) {
            *errOut = "invalid signature issuer or type";
        }
        return false;
    }
    if (resp.serverTimeMs != resp.signature.issuedAtUnixMs) {
        if (errOut) {
            *errOut = "server_time_unix_ms does not match signature issued_at_unix_ms";
        }
        return false;
    }
    if (resp.signature.issuedAtUnixMs > nowMs + kRouteSigMaxFutureSkewMs) {
        if (errOut) {
            *errOut = "signature issued_at_unix_ms exceeds allowed future clock skew";
        }
        return false;
    }
    if (nowMs >= resp.signature.expiresAtUnixMs) {
        if (errOut) {
            *errOut = "tracker route response signature expired";
        }
        return false;
    }

    std::vector<uint8_t> sigVec;
    if (!CryptoUtil::Base64UrlDecode(resp.signature.value, sigVec) || sigVec.size() != 64) {
        if (errOut) {
            *errOut = "malformed ed25519 signature value";
        }
        return false;
    }
    std::array<uint8_t, 64> sigArr{};
    std::memcpy(sigArr.data(), sigVec.data(), 64);

    auto keyIt = keys.find(resp.signature.kid);
    if (keyIt == keys.end()) {
        outUnknownKid = true;
        if (errOut) {
            *errOut = "unknown tracker signing kid: " + resp.signature.kid;
        }
        return false;
    }

    std::vector<uint8_t> signInput;
    if (!BuildRouteResponseSignInput(resp, signInput, errOut)) {
        return false;
    }
    if (!CryptoUtil::Ed25519Verify(keyIt->second, signInput.data(), signInput.size(), sigArr)) {
        if (errOut) {
            *errOut = "tracker route response signature verification failed";
        }
        return false;
    }

    for (const auto& rt : resp.routes) {
        if (rt.expiresAtMs > nowMs) {
            outValidRoutes.push_back(rt);
        }
    }
    if (outValidRoutes.empty()) {
        if (errOut) {
            *errOut = "all routes in resolve response are expired";
        }
        return false;
    }
    return true;
}

int64_t TrackerClient::calibratedNowMs() const noexcept {
    return LocalWallNowMs() + m_clockOffsetMs.load(std::memory_order_relaxed);
}

void TrackerClient::setClockOffsetMs(int64_t offsetMs) noexcept {
    m_clockOffsetMs.store(offsetMs, std::memory_order_relaxed);
}

int64_t TrackerClient::clockOffsetMs() const noexcept {
    return m_clockOffsetMs.load(std::memory_order_relaxed);
}

void TrackerClient::updateClockOffsetFromServerTime(int64_t serverTimeMs) noexcept {
    if (serverTimeMs > 0) {
        m_clockOffsetMs.store(serverTimeMs - LocalWallNowMs(), std::memory_order_relaxed);
    }
}

std::vector<std::string> TrackerClient::candidateBaseUrls() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<std::string> list;
    auto pushUnique = [&list](const std::string& url) {
        if (url.empty()) {
            return;
        }
        for (const auto& existing : list) {
            if (existing == url) {
                return;
            }
        }
        list.push_back(url);
    };
    pushUnique(m_activeBaseUrl);
    pushUnique(m_config.primaryUrl);
    for (const auto& fb : m_config.fallbackUrls) {
        pushUnique(fb);
    }
    return list;
}

void TrackerClient::recordSuccessfulBaseUrl(const std::string& baseUrl) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_activeBaseUrl = baseUrl;
}

bool TrackerClient::calibrateClockViaSeedsSync(const std::string& baseUrl) {
    HttpRequest req;
    req.method = "GET";
    req.url = baseUrl + TrackerSeedsPath();
    req.timeoutMs = m_config.requestTimeoutMs;
    req.caPath = m_config.caPath;
    req.allowHttp = m_config.allowHttp;
    HttpResponse resp = HttpClient::SendSync(req);
    if (!resp.ok() || resp.statusCode != 200) {
        return false;
    }
    JsonDoc doc;
    if (!JsonDoc::Parse(resp.body, doc) || !doc.root().isObject()) {
        return false;
    }
    int64_t serverSec = 0;
    if (doc["server_time"].getInt64(serverSec) && serverSec > 0) {
        updateClockOffsetFromServerTime(serverSec * 1000LL);
        return true;
    }
    return false;
}

HttpResponse TrackerClient::executeWithRetriesSync(const SignedRequestBuilder& builder, TrackerError& outErr) {
    outErr = TrackerError{};
    const auto urls = candidateBaseUrls();
    if (urls.empty()) {
        outErr.isNetworkError = true;
        outErr.message = "tracker URL is empty";
        return HttpResponse{};
    }

    HttpResponse lastResp;
    for (const auto& baseUrl : urls) {
        int clockRetries = 0;
        int replayRetries = 0;
        for (;;) {
            const HttpRequest req = builder(baseUrl, calibratedNowMs(), clockRetries > 0);
            lastResp = HttpClient::SendSync(req);
            if (!lastResp.ok()) {
                ParseTrackerError(lastResp, outErr);
                if (lastResp.tlsCertError) {
                    return lastResp;  // Never silently switch or bypass TLS cert errors
                }
                break;  // try next fallback URL
            }

            if (lastResp.statusCode >= 200 && lastResp.statusCode < 300) {
                recordSuccessfulBaseUrl(baseUrl);
                return lastResp;
            }

            ParseTrackerError(lastResp, outErr);
            if (outErr.code == 40002 && clockRetries < 3) {
                ++clockRetries;
                if (calibrateClockViaSeedsSync(baseUrl)) {
                    continue;
                }
            } else if (outErr.code == 40104 && replayRetries < 2) {
                ++replayRetries;
                continue;
            }

            if (IsFailoverStatus(lastResp.statusCode) && urls.size() > 1) {
                break;  // node draining / gateway unavailable: try next candidate
            }
            if (lastResp.statusCode < 500) {
                recordSuccessfulBaseUrl(baseUrl);
            }
            return lastResp;
        }
    }
    return lastResp;
}

void TrackerClient::executeWithRetriesAsync(struct event_base* base, SignedRequestBuilder builder,
                                            std::function<void(HttpResponse, TrackerError)> cb) {
    struct AsyncState {
        TrackerClient* client{nullptr};
        std::shared_ptr<std::atomic<bool>> alive;
        struct event_base* base{nullptr};
        SignedRequestBuilder builder;
        std::function<void(HttpResponse, TrackerError)> cb;
        std::vector<std::string> urls;
        size_t urlIndex{0};
        int clockRetries{0};
        int replayRetries{0};
    };

    auto state = std::make_shared<AsyncState>();
    state->client = this;
    state->alive = m_alive;
    state->base = base;
    state->builder = std::move(builder);
    state->cb = std::move(cb);
    state->urls = candidateBaseUrls();

    if (state->urls.empty()) {
        TrackerError err;
        err.isNetworkError = true;
        err.message = "tracker URL is empty";
        if (state->cb) {
            state->cb(HttpResponse{}, err);
        }
        return;
    }

    auto step = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weakStep = step;
    *step = [state, weakStep]() {
        if (!*state->alive) {
            return;
        }
        auto selfStep = weakStep.lock();
        if (!selfStep) {
            return;
        }
        if (state->urlIndex >= state->urls.size()) {
            TrackerError err;
            err.isNetworkError = true;
            err.message = "all tracker endpoints failed";
            auto doneCb = std::move(state->cb);
            if (doneCb) {
                doneCb(HttpResponse{}, err);
            }
            return;
        }
        const std::string baseUrl = state->urls[state->urlIndex];
        const HttpRequest req = state->builder(baseUrl, state->client->calibratedNowMs(), state->clockRetries > 0);
        auto handle = HttpClient::SendAsync(
            state->base, req, [state, step = std::move(selfStep), baseUrl](HttpResponse resp) mutable {
                if (!*state->alive) {
                    return;
                }
                TrackerError err;
                if (!resp.ok()) {
                    ParseTrackerError(resp, err);
                    if (resp.tlsCertError || state->urlIndex + 1 >= state->urls.size()) {
                        auto doneCb = std::move(state->cb);
                        if (doneCb) {
                            doneCb(std::move(resp), err);
                        }
                        return;
                    }
                    ++state->urlIndex;
                    state->clockRetries = 0;
                    state->replayRetries = 0;
                    (*step)();
                    return;
                }

                if (resp.statusCode >= 200 && resp.statusCode < 300) {
                    state->client->recordSuccessfulBaseUrl(baseUrl);
                    auto doneCb = std::move(state->cb);
                    if (doneCb) {
                        doneCb(std::move(resp), err);
                    }
                    return;
                }

                ParseTrackerError(resp, err);
                if (err.code == 40002 && state->clockRetries < 3) {
                    ++state->clockRetries;
                    HttpRequest seedReq;
                    seedReq.method = "GET";
                    seedReq.url = baseUrl + TrackerSeedsPath();
                    seedReq.timeoutMs = state->client->m_config.requestTimeoutMs;
                    seedReq.caPath = state->client->m_config.caPath;
                    seedReq.allowHttp = state->client->m_config.allowHttp;
                    auto seedHandle = HttpClient::SendAsync(
                        state->base, seedReq, [state, step = std::move(step), resp, err](HttpResponse seedResp) mutable {
                            if (!*state->alive) {
                                return;
                            }
                            JsonDoc seedDoc;
                            int64_t serverSec = 0;
                            if (seedResp.ok() && seedResp.statusCode == 200 &&
                                JsonDoc::Parse(seedResp.body, seedDoc) &&
                                seedDoc["server_time"].getInt64(serverSec) && serverSec > 0) {
                                state->client->updateClockOffsetFromServerTime(serverSec * 1000LL);
                                (*step)();
                                return;
                            }
                            auto doneCb = std::move(state->cb);
                            if (doneCb) {
                                doneCb(std::move(resp), err);
                            }
                        });
                    state->client->trackHandle(seedHandle);
                    return;
                }

                if (err.code == 40104 && state->replayRetries < 2) {
                    ++state->replayRetries;
                    (*step)();
                    return;
                }

                if (IsFailoverStatus(resp.statusCode) && state->urlIndex + 1 < state->urls.size()) {
                    ++state->urlIndex;
                    state->clockRetries = 0;
                    state->replayRetries = 0;
                    (*step)();
                    return;
                }

                if (resp.statusCode < 500) {
                    state->client->recordSuccessfulBaseUrl(baseUrl);
                }
                auto doneCb = std::move(state->cb);
                if (doneCb) {
                    doneCb(std::move(resp), err);
                }
            });
        state->client->trackHandle(handle);
    };

    (*step)();
}

bool TrackerClient::claim(const Ed25519KeyPair& kp, std::string_view peerId, ClaimResult& out, TrackerError& err) {
    const std::string pubB64 = CryptoUtil::Base64UrlEncode(kp.publicKey.data(), kp.publicKey.size());
    const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        doc["namespace"] = kNamespaceMolessh;
        doc["node_id"] = peerId;
        doc["device_public_key"] = pubB64;
        doc["issued_at_unix_ms"] = tsMs;
        doc["request_nonce"] = nonceHex;

        const std::string path = TrackerClaimPath();
        HttpRequest req = BuildSignedPostRequest(kp, baseUrl, path, doc.dump(),
                                                 m_config.requestTimeoutMs, m_config.caPath, m_config.allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    const HttpResponse resp = executeWithRetriesSync(builder, err);
    if (!resp.ok() || (resp.statusCode != 200 && resp.statusCode != 201)) {
        if (resp.ok()) {
            ParseTrackerError(resp, err);
        }
        return false;
    }

    JsonDoc parsed;
    if (!JsonDoc::Parse(resp.body, parsed) || !parsed["binding_epoch"].getUint64String(out.bindingEpoch)) {
        err.httpStatus = resp.statusCode;
        err.message = "invalid JSON in claim response";
        return false;
    }
    out.newlyCreated = (resp.statusCode == 201);
    return true;
}

bool TrackerClient::sessionCurrent(const Ed25519KeyPair& kp, std::string_view peerId, SessionCurrentResult& out,
                                   TrackerError& err) {
    const std::string uri =
        TrackerSessionCurrentPath() + "?namespace=" + std::string(kNamespaceMolessh) + "&node_id=" + UrlEncodeQueryComponent(peerId);
    const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        HttpRequest req;
        req.method = "GET";
        req.url = baseUrl + uri;
        req.timeoutMs = m_config.requestTimeoutMs;
        req.caPath = m_config.caPath;
        req.allowHttp = m_config.allowHttp;
        const std::string sig = SignTrackerRequest(kp, "GET", uri, tsMs, nonceRaw, "");
        req.headers = {
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Timestamp", std::to_string(tsMs)},
            {"Tracker-Nonce", nonceHex},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    const HttpResponse resp = executeWithRetriesSync(builder, err);
    if (!resp.ok() || resp.statusCode != 200) {
        if (resp.ok()) {
            ParseTrackerError(resp, err);
        }
        return false;
    }

    JsonDoc doc;
    if (!JsonDoc::Parse(resp.body, doc) || !doc["binding_epoch"].getUint64String(out.bindingEpoch) ||
        !doc["service_epoch"].getUint64String(out.serviceEpoch) || !doc["closed"].getBool(out.closed) ||
        !doc["server_time_unix_ms"].getInt64(out.serverTimeMs)) {
        err.httpStatus = resp.statusCode;
        err.message = "invalid JSON in sessions/current response";
        return false;
    }
    updateClockOffsetFromServerTime(out.serverTimeMs);
    return true;
}

bool TrackerClient::sessionOpen(const Ed25519KeyPair& kp, std::string_view peerId, uint64_t bindingEpoch,
                                uint64_t expectedServiceEpoch, std::string_view sessionId,
                                std::string_view openRequestId, SessionOpenResult& out, TrackerError& err) {
    const std::string pubB64 = CryptoUtil::Base64UrlEncode(kp.publicKey.data(), kp.publicKey.size());
    const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        doc["namespace"] = kNamespaceMolessh;
        doc["node_id"] = peerId;
        doc["device_public_key"] = pubB64;
        doc["binding_epoch"] = JsonDoc::Uint64Str(bindingEpoch);
        doc["expected_service_epoch"] = JsonDoc::Uint64Str(expectedServiceEpoch);
        doc["service_session_id"] = sessionId;
        doc["open_request_id"] = openRequestId;
        doc["issued_at_unix_ms"] = tsMs;
        doc["request_nonce"] = nonceHex;

        const std::string path = TrackerSessionOpenPath();
        HttpRequest req = BuildSignedPostRequest(kp, baseUrl, path, doc.dump(),
                                                 m_config.requestTimeoutMs, m_config.caPath, m_config.allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    const HttpResponse resp = executeWithRetriesSync(builder, err);
    if (!resp.ok() || resp.statusCode != 200) {
        if (resp.ok()) {
            ParseTrackerError(resp, err);
        }
        return false;
    }

    JsonDoc doc;
    if (!JsonDoc::Parse(resp.body, doc) || !doc["binding_epoch"].getUint64String(out.bindingEpoch) ||
        !doc["service_epoch"].getUint64String(out.serviceEpoch) ||
        !doc["service_session_id"].getString(out.serviceSessionId) || !doc["lease_id"].getString(out.leaseId) ||
        !doc["server_time_unix_ms"].getInt64(out.serverTimeMs)) {
        err.httpStatus = resp.statusCode;
        err.message = "invalid JSON in sessions/open response";
        return false;
    }
    updateClockOffsetFromServerTime(out.serverTimeMs);
    return true;
}

bool TrackerClient::publish(const Ed25519KeyPair& kp, std::string_view peerId, const MutationContext& mut,
                            const std::vector<ResolvedRoute>& routes, int ttlSeconds, MutationResult& out,
                            TrackerError& err) {
    const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool clockSkewRetry) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        PopulateMutationFields(doc, peerId, mut, tsMs, nonceHex, clockSkewRetry);
        auto arr = doc.addArray("routes");
        for (const auto& rt : routes) {
            auto obj = arr.appendObject();
            PopulateMutRouteEntry(obj, rt, ttlSeconds);
        }

        const std::string path = TrackerPublishPath();
        HttpRequest req = BuildSignedPostRequest(kp, baseUrl, path, doc.dump(),
                                                 m_config.requestTimeoutMs, m_config.caPath, m_config.allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    const HttpResponse resp = executeWithRetriesSync(builder, err);
    if (!resp.ok()) {
        return false;
    }
    if (!ParseMutationResponse(resp, out, err)) {
        return false;
    }
    updateClockOffsetFromServerTime(out.serverTimeMs);
    return true;
}

bool TrackerClient::updateRoute(const Ed25519KeyPair& kp, std::string_view peerId, const MutationContext& mut,
                                const ResolvedRoute& route, int ttlSeconds, MutationResult& out, TrackerError& err) {
    const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool clockSkewRetry) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        PopulateMutationFields(doc, peerId, mut, tsMs, nonceHex, clockSkewRetry);
        auto routeObj = doc.addObject("route");
        PopulateMutRouteEntry(routeObj, route, ttlSeconds);

        const std::string path = TrackerUpdatePath();
        HttpRequest req = BuildSignedPostRequest(kp, baseUrl, path, doc.dump(),
                                                 m_config.requestTimeoutMs, m_config.caPath, m_config.allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    const HttpResponse resp = executeWithRetriesSync(builder, err);
    if (!resp.ok()) {
        return false;
    }
    if (!ParseMutationResponse(resp, out, err)) {
        return false;
    }
    updateClockOffsetFromServerTime(out.serverTimeMs);
    return true;
}

bool TrackerClient::heartbeat(const Ed25519KeyPair& kp, std::string_view peerId, const MutationContext& mut,
                              const std::vector<std::string>& routeIds, int renewTtlSeconds, MutationResult& out,
                              TrackerError& err) {
    const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool clockSkewRetry) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        PopulateMutationFields(doc, peerId, mut, tsMs, nonceHex, clockSkewRetry);
        auto arr = doc.addArray("route_ids");
        for (const auto& id : routeIds) {
            arr.append(id);
        }
        doc["renew_ttl_seconds"] = renewTtlSeconds;

        const std::string path = TrackerHeartbeatPath();
        HttpRequest req = BuildSignedPostRequest(kp, baseUrl, path, doc.dump(),
                                                 m_config.requestTimeoutMs, m_config.caPath, m_config.allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    const HttpResponse resp = executeWithRetriesSync(builder, err);
    if (!resp.ok()) {
        return false;
    }
    if (!ParseMutationResponse(resp, out, err)) {
        return false;
    }
    updateClockOffsetFromServerTime(out.serverTimeMs);
    return true;
}

bool TrackerClient::deleteRoute(const Ed25519KeyPair& kp, std::string_view peerId, const MutationContext& mut,
                                std::string_view routeId, MutationResult& out, TrackerError& err) {
    const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool clockSkewRetry) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        PopulateMutationFields(doc, peerId, mut, tsMs, nonceHex, clockSkewRetry);
        if (!routeId.empty()) {
            doc["route_id"] = routeId;
        }

        const std::string path = TrackerDeletePath();
        HttpRequest req = BuildSignedPostRequest(kp, baseUrl, path, doc.dump(),
                                                 m_config.requestTimeoutMs, m_config.caPath, m_config.allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    const HttpResponse resp = executeWithRetriesSync(builder, err);
    if (!resp.ok()) {
        return false;
    }
    if (!ParseMutationResponse(resp, out, err)) {
        return false;
    }
    updateClockOffsetFromServerTime(out.serverTimeMs);
    return true;
}

bool TrackerClient::issueClientToken(const Ed25519KeyPair& kp, std::string& outToken, int64_t& outExpiresAtMs,
                                     TrackerError& err) {
    const std::string pubB64 = CryptoUtil::Base64UrlEncode(kp.publicKey.data(), kp.publicKey.size());
    const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        doc["namespace"] = kNamespaceMolessh;
        doc["client_public_key"] = pubB64;
        doc["issued_at_unix_ms"] = tsMs;
        doc["request_nonce"] = nonceHex;

        const std::string path = TrackerTokenPath();
        HttpRequest req = BuildSignedPostRequest(kp, baseUrl, path, doc.dump(),
                                                 m_config.requestTimeoutMs, m_config.caPath, m_config.allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    const HttpResponse resp = executeWithRetriesSync(builder, err);
    if (!resp.ok() || resp.statusCode != 200) {
        if (resp.ok()) {
            ParseTrackerError(resp, err);
        }
        return false;
    }

    JsonDoc doc;
    int64_t expiresInSec = 0;
    if (!JsonDoc::Parse(resp.body, doc) || !doc["access_token"].getString(outToken) || outToken.empty() ||
        !doc["expires_in"].getInt64(expiresInSec)) {
        err.httpStatus = resp.statusCode;
        err.message = "invalid JSON in clients/token response";
        return false;
    }
    outExpiresAtMs = LocalWallNowMs() + expiresInSec * 1000LL;
    return true;
}

bool TrackerClient::getOrRefreshToken(const Ed25519KeyPair& kp, std::string& outToken, TrackerError& err) {
    const std::string pubSha = CryptoUtil::Sha256Hex(kp.publicKey.data(), kp.publicKey.size());
    const std::string bucketKey = m_config.primaryUrl + "|" + pubSha;
    const int64_t nowMs = LocalWallNowMs();

    CachedToken cached;
    if (loadCachedToken(bucketKey, cached) && cached.expiresAtMs - nowMs > kTokenRefreshMarginMs) {
        outToken = cached.accessToken;
        return true;
    }

    int64_t expiresAtMs = 0;
    if (issueClientToken(kp, outToken, expiresAtMs, err)) {
        (void)saveCachedToken(bucketKey, CachedToken{outToken, expiresAtMs});
        return true;
    }

    // Reuse valid unexpired cached token on 42901 rate limit
    if ((err.code == 42901 || err.httpStatus == 429) && !cached.accessToken.empty() && cached.expiresAtMs > nowMs) {
        outToken = cached.accessToken;
        err = TrackerError{};
        return true;
    }
    return false;
}

bool TrackerClient::fetchJwks(bool forceRefresh, TrackerError& err) {
    const int64_t nowWallMs = LocalWallNowMs();
    std::string cachedEtag;
    std::string cachedRaw;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!forceRefresh && !m_jwksTlsCertFailed && !m_jwksKeys.empty() && m_jwksFetchedAtMs > 0 &&
            (nowWallMs - m_jwksFetchedAtMs) < 3600LL * 1000) {
            return true;
        }
        if (forceRefresh && m_lastForcedJwksRefreshMs > 0 &&
            (nowWallMs - m_lastForcedJwksRefreshMs) < kJwksForceRefreshCooldownMs) {
            err.message = "JWKS forced refresh cooldown active";
            return false;
        }
        if (forceRefresh) {
            m_lastForcedJwksRefreshMs = nowWallMs;
        }
        cachedEtag = m_jwksEtag;
        cachedRaw = m_jwksRawJson;
    }

    const auto urls = candidateBaseUrls();
    for (const auto& baseUrl : urls) {
        HttpRequest req;
        req.method = "GET";
        req.url = baseUrl + TrackerKeysPath();
        req.timeoutMs = m_config.requestTimeoutMs;
        req.caPath = m_config.caPath;
        req.allowHttp = m_config.allowHttp;
        if (!cachedEtag.empty()) {
            req.headers.emplace_back("If-None-Match", cachedEtag);
        }

        const HttpResponse resp = HttpClient::SendSync(req);
        if (!resp.ok()) {
            ParseTrackerError(resp, err);
            if (resp.tlsCertError) {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_jwksTlsCertFailed = true;
                return false;  // Never update or accept cached keys after TLS cert failure
            }
            continue;
        }

        if (resp.statusCode == 304) {
            const int64_t fetchedMs = LocalWallNowMs();
            bool hasKeys = false;
            std::string rawToSave;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                if (!m_jwksKeys.empty()) {
                    m_jwksFetchedAtMs = fetchedMs;
                    m_jwksTlsCertFailed = false;
                    m_activeBaseUrl = baseUrl;
                    rawToSave = m_jwksRawJson;
                    hasKeys = true;
                }
            }
            if (hasKeys) {
                if (!rawToSave.empty()) {
                    (void)saveCachedJwks(cachedEtag, fetchedMs, rawToSave);
                }
                return true;
            }
        }

        if (resp.statusCode == 200) {
            JwksKeyMap parsedKeys;
            std::string parseErr;
            if (!ParseAndValidateJwks(resp.body, parsedKeys, &parseErr)) {
                err.httpStatus = 200;
                err.message = parseErr;
                return false;
            }
            const std::string newEtag = resp.getHeader("etag");
            const int64_t fetchedMs = LocalWallNowMs();
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_jwksKeys = std::move(parsedKeys);
                m_jwksEtag = newEtag;
                m_jwksRawJson = resp.body;
                m_jwksFetchedAtMs = fetchedMs;
                m_jwksTlsCertFailed = false;
                m_activeBaseUrl = baseUrl;
            }
            (void)saveCachedJwks(newEtag, fetchedMs, resp.body);
            return true;
        }

        ParseTrackerError(resp, err);
        if (!IsFailoverStatus(resp.statusCode)) {
            return false;
        }
    }
    return false;
}

bool TrackerClient::ensureJwksReady(bool forceRefresh, TrackerError& err) {
    const int64_t nowWallMs = LocalWallNowMs();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const bool withinSoftTtl = m_jwksFetchedAtMs > 0 && (nowWallMs - m_jwksFetchedAtMs) < 3600LL * 1000;
        if (!forceRefresh && !m_jwksTlsCertFailed && !m_jwksKeys.empty() && withinSoftTtl) {
            return true;
        }
    }
    if (fetchJwks(forceRefresh, err)) {
        return true;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!forceRefresh && !err.isTlsCertError && !m_jwksTlsCertFailed && !m_jwksKeys.empty() && m_jwksFetchedAtMs > 0 &&
        (LocalWallNowMs() - m_jwksFetchedAtMs) < kJwksMaxCacheTtlMs) {
        err = TrackerError{};
        return true;
    }
    return false;
}

bool TrackerClient::verifyAndFilterResolveResult(const Ed25519KeyPair& kp, std::string_view expectedPeerId,
                                                 ResolveResult& result, TrackerError& err) {
    const std::string expectedPubB64 = CryptoUtil::Base64UrlEncode(kp.publicKey.data(), kp.publicKey.size());
    if (result.devicePublicKey != expectedPubB64) {
        err.code = 40307;
        err.key = "NODE_KEY_MISMATCH";
        err.message = "resolved device_public_key does not match local identity_key";
        return false;
    }

    if (!ensureJwksReady(false, err)) {
        return false;
    }

    auto verifyWithCurrentKeys = [&](bool& outUnknownKid) -> bool {
        JwksKeyMap keysSnapshot;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            keysSnapshot = m_jwksKeys;
        }
        std::vector<ResolvedRoute> validRoutes;
        std::string verifyErr;
        if (VerifyRouteResponseSignature(result, keysSnapshot, kNamespaceMolessh, expectedPeerId, calibratedNowMs(),
                                         validRoutes, outUnknownKid, &verifyErr)) {
            result.routes = std::move(validRoutes);
            return true;
        }
        err.message = verifyErr;
        return false;
    };

    bool unknownKid = false;
    if (verifyWithCurrentKeys(unknownKid)) {
        return true;
    }
    if (unknownKid && fetchJwks(true, err)) {
        bool stillUnknown = false;
        if (verifyWithCurrentKeys(stillUnknown)) {
            return true;
        }
    }
    return false;
}

bool TrackerClient::resolve(const Ed25519KeyPair& kp, std::string_view peerId, ResolveResult& out, TrackerError& err) {
    std::string token;
    if (!getOrRefreshToken(kp, token, err)) {
        return false;
    }

    const std::string uri =
        TrackerResolvePath() + "?namespace=" + std::string(kNamespaceMolessh) + "&node_id=" + UrlEncodeQueryComponent(peerId);

    for (int attempt = 0; attempt < 2; ++attempt) {
        bool refreshedTokenOn401 = false;
        for (int tokAttempt = 0; tokAttempt < 2; ++tokAttempt) {
            const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool) -> HttpRequest {
                std::array<uint8_t, 16> nonceRaw{};
                std::string nonceHex;
                GenerateNonce16(nonceRaw, nonceHex);

                HttpRequest req;
                req.method = "GET";
                req.url = baseUrl + uri;
                req.timeoutMs = m_config.requestTimeoutMs;
                req.caPath = m_config.caPath;
                req.allowHttp = m_config.allowHttp;
                const std::string sig = SignTrackerRequest(kp, "GET", uri, tsMs, nonceRaw, "");
                req.headers = {
                    {"Authorization", "Bearer " + token},
                    {"Tracker-Signature-Version", "1"},
                    {"Tracker-Timestamp", std::to_string(tsMs)},
                    {"Tracker-Nonce", nonceHex},
                    {"Tracker-Request-Signature", sig},
                };
                return req;
            };

            const HttpResponse resp = executeWithRetriesSync(builder, err);
            if (!resp.ok()) {
                return false;
            }
            if (resp.statusCode == 401 && !refreshedTokenOn401 && (err.code == 40101 || err.code == 0)) {
                refreshedTokenOn401 = true;
                int64_t expMs = 0;
                if (issueClientToken(kp, token, expMs, err)) {
                    const std::string pubSha = CryptoUtil::Sha256Hex(kp.publicKey.data(), kp.publicKey.size());
                    (void)saveCachedToken(m_config.primaryUrl + "|" + pubSha, CachedToken{token, expMs});
                    continue;
                }
                return false;
            }
            if (resp.statusCode == 404 && attempt == 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                break;  // brief retry once for async cross-node replication
            }
            if (resp.statusCode != 200) {
                ParseTrackerError(resp, err);
                return false;
            }

            JsonDoc doc;
            if (!JsonDoc::Parse(resp.body, doc) || !ParseResolveResultJson(doc.root(), out)) {
                err.httpStatus = 200;
                err.message = "invalid JSON in routes/resolve response";
                return false;
            }
            if (!verifyAndFilterResolveResult(kp, peerId, out, err)) {
                return false;
            }
            updateClockOffsetFromServerTime(out.serverTimeMs);
            return true;
        }
    }
    return false;
}

bool TrackerClient::listOwned(const Ed25519KeyPair& kp, int limit, std::string_view cursor, OwnedPage& out,
                              TrackerError& err) {
    out = OwnedPage{};
    std::string token;
    if (!getOrRefreshToken(kp, token, err)) {
        return false;
    }

    const int effectiveLimit = (limit <= 0) ? 50 : (limit > 100 ? 100 : limit);
    const std::string pubB64 = CryptoUtil::Base64UrlEncode(kp.publicKey.data(), kp.publicKey.size());
    std::string uri = TrackerOwnedPath() + "?namespace=" + std::string(kNamespaceMolessh) +
                      "&device_public_key=" + UrlEncodeQueryComponent(pubB64) +
                      "&limit=" + std::to_string(effectiveLimit);
    if (!cursor.empty()) {
        uri += "&cursor=" + UrlEncodeQueryComponent(cursor);
    }

    bool refreshedTokenOn401 = false;
    for (int tokAttempt = 0; tokAttempt < 2; ++tokAttempt) {
        const SignedRequestBuilder builder = [&](const std::string& baseUrl, int64_t tsMs, bool) -> HttpRequest {
            std::array<uint8_t, 16> nonceRaw{};
            std::string nonceHex;
            GenerateNonce16(nonceRaw, nonceHex);

            HttpRequest req;
            req.method = "GET";
            req.url = baseUrl + uri;
            req.timeoutMs = m_config.requestTimeoutMs;
            req.caPath = m_config.caPath;
            req.allowHttp = m_config.allowHttp;
            const std::string sig = SignTrackerRequest(kp, "GET", uri, tsMs, nonceRaw, "");
            req.headers = {
                {"Authorization", "Bearer " + token},
                {"Tracker-Signature-Version", "1"},
                {"Tracker-Timestamp", std::to_string(tsMs)},
                {"Tracker-Nonce", nonceHex},
                {"Tracker-Request-Signature", sig},
            };
            return req;
        };

        const HttpResponse resp = executeWithRetriesSync(builder, err);
        if (!resp.ok()) {
            return false;
        }
        if (resp.statusCode == 401 && !refreshedTokenOn401 && (err.code == 40101 || err.code == 0)) {
            refreshedTokenOn401 = true;
            int64_t expMs = 0;
            if (issueClientToken(kp, token, expMs, err)) {
                const std::string pubSha = CryptoUtil::Sha256Hex(kp.publicKey.data(), kp.publicKey.size());
                (void)saveCachedToken(m_config.primaryUrl + "|" + pubSha, CachedToken{token, expMs});
                continue;
            }
            return false;
        }
        if (resp.statusCode != 200) {
            ParseTrackerError(resp, err);
            return false;
        }

        JsonDoc doc;
        if (!JsonDoc::Parse(resp.body, doc) || !doc.root().isObject() ||
            doc["namespace"].asStringView() != kNamespaceMolessh || !doc["items"].isArray() ||
            !doc["server_time_unix_ms"].getInt64(out.serverTimeMs)) {
            err.httpStatus = 200;
            err.message = "invalid JSON in routes/owned response";
            return false;
        }
        (void)doc["next_cursor"].getString(out.nextCursor);

        for (JsonVal itemVal : doc["items"].array()) {
            ResolveResult item;
            if (!ParseResolveResultJson(itemVal, item)) {
                err.httpStatus = 200;
                err.message = "malformed item in routes/owned response";
                return false;
            }
            if (!verifyAndFilterResolveResult(kp, item.nodeId, item, err)) {
                return false;
            }
            out.items.push_back(std::move(item));
        }
        if (!out.items.empty()) {
            updateClockOffsetFromServerTime(out.items.back().serverTimeMs);
        }
        return true;
    }
    return false;
}

bool TrackerClient::fetchCurrentSeeds(ObfuscationKeyset& out, TrackerError& err) {
    out = ObfuscationKeyset{};
    err = TrackerError{};

    const auto urls = candidateBaseUrls();
    if (urls.empty()) {
        err.isNetworkError = true;
        err.message = "tracker URL is empty";
        return false;
    }

    for (const auto& baseUrl : urls) {
        HttpRequest req;
        req.method = "GET";
        req.url = baseUrl + TrackerSeedsPath();
        req.timeoutMs = m_config.requestTimeoutMs;
        req.caPath = m_config.caPath;
        req.allowHttp = m_config.allowHttp;

        const HttpResponse resp = HttpClient::SendSync(req);
        if (!resp.ok()) {
            ParseTrackerError(resp, err);
            if (resp.tlsCertError) {
                return false;
            }
            continue;
        }

        if (resp.statusCode != 200) {
            ParseTrackerError(resp, err);
            if (IsFailoverStatus(resp.statusCode) && urls.size() > 1) {
                continue;
            }
            return false;
        }

        std::string parseErr;
        if (!ParseObfuscationKeyset(resp.body, out, &parseErr)) {
            err = TrackerError{};
            err.httpStatus = 200;
            err.message = std::move(parseErr);
            return false;
        }

        recordSuccessfulBaseUrl(baseUrl);
        if (out.serverTimeSec > 0) {
            updateClockOffsetFromServerTime(out.serverTimeSec * 1000LL);
        }
        return true;
    }
    return false;
}

void TrackerClient::fetchCurrentSeedsAsync(struct event_base* base,
                                           std::function<void(bool, ObfuscationKeyset, TrackerError)> cb) {
    struct SeedAsyncState {
        TrackerClient* client{nullptr};
        std::shared_ptr<std::atomic<bool>> alive;
        struct event_base* base{nullptr};
        std::function<void(bool, ObfuscationKeyset, TrackerError)> cb;
        std::vector<std::string> urls;
        size_t urlIndex{0};
        TrackerError lastErr{};
    };

    auto state = std::make_shared<SeedAsyncState>();
    state->client = this;
    state->alive = m_alive;
    state->base = base;
    state->cb = std::move(cb);
    state->urls = candidateBaseUrls();

    if (state->urls.empty()) {
        TrackerError err;
        err.isNetworkError = true;
        err.message = "tracker URL is empty";
        if (state->cb) {
            state->cb(false, ObfuscationKeyset{}, err);
        }
        return;
    }

    auto step = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weakStep = step;
    *step = [state, weakStep]() {
        if (!*state->alive) {
            return;
        }
        auto selfStep = weakStep.lock();
        if (!selfStep) {
            return;
        }
        if (state->urlIndex >= state->urls.size()) {
            auto doneCb = std::move(state->cb);
            if (doneCb) {
                doneCb(false, ObfuscationKeyset{}, state->lastErr);
            }
            return;
        }

        const std::string baseUrl = state->urls[state->urlIndex];
        HttpRequest req;
        req.method = "GET";
        req.url = baseUrl + TrackerSeedsPath();
        req.timeoutMs = state->client->m_config.requestTimeoutMs;
        req.caPath = state->client->m_config.caPath;
        req.allowHttp = state->client->m_config.allowHttp;

        auto handle = HttpClient::SendAsync(
            state->base, req, [state, step = std::move(selfStep), baseUrl](HttpResponse resp) mutable {
                if (!*state->alive) {
                    return;
                }
                TrackerError err;
                if (!resp.ok()) {
                    ParseTrackerError(resp, err);
                    state->lastErr = err;
                    if (resp.tlsCertError || state->urlIndex + 1 >= state->urls.size()) {
                        auto doneCb = std::move(state->cb);
                        if (doneCb) {
                            doneCb(false, ObfuscationKeyset{}, err);
                        }
                        return;
                    }
                    ++state->urlIndex;
                    (*step)();
                    return;
                }

                if (resp.statusCode != 200) {
                    ParseTrackerError(resp, err);
                    state->lastErr = err;
                    if (IsFailoverStatus(resp.statusCode) && state->urlIndex + 1 < state->urls.size()) {
                        ++state->urlIndex;
                        (*step)();
                        return;
                    }
                    auto doneCb = std::move(state->cb);
                    if (doneCb) {
                        doneCb(false, ObfuscationKeyset{}, err);
                    }
                    return;
                }

                ObfuscationKeyset keyset{};
                std::string parseErr;
                if (!ParseObfuscationKeyset(resp.body, keyset, &parseErr)) {
                    err.httpStatus = 200;
                    err.message = std::move(parseErr);
                    auto doneCb = std::move(state->cb);
                    if (doneCb) {
                        doneCb(false, ObfuscationKeyset{}, err);
                    }
                    return;
                }

                state->client->recordSuccessfulBaseUrl(baseUrl);
                if (keyset.serverTimeSec > 0) {
                    state->client->updateClockOffsetFromServerTime(keyset.serverTimeSec * 1000LL);
                }
                auto doneCb = std::move(state->cb);
                if (doneCb) {
                    doneCb(true, keyset, TrackerError{});
                }
            });
        state->client->trackHandle(handle);
    };
    (*step)();
}

void TrackerClient::claimAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                               std::function<void(bool, ClaimResult, TrackerError)> cb) {
    const std::string peerCopy(peerId);
    const std::string pubB64 = CryptoUtil::Base64UrlEncode(kp.publicKey.data(), kp.publicKey.size());
    const uint32_t timeoutMs = m_config.requestTimeoutMs;
    const std::string caPath = m_config.caPath;
    const bool allowHttp = m_config.allowHttp;

    SignedRequestBuilder builder = [kp, peerCopy, pubB64, timeoutMs, caPath, allowHttp](const std::string& baseUrl,
                                                                                        int64_t tsMs, bool) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        doc["namespace"] = kNamespaceMolessh;
        doc["node_id"] = peerCopy;
        doc["device_public_key"] = pubB64;
        doc["issued_at_unix_ms"] = tsMs;
        doc["request_nonce"] = nonceHex;

        const std::string path = TrackerClaimPath();
        HttpRequest req =
            BuildSignedPostRequest(kp, baseUrl, path, doc.dump(), timeoutMs, caPath, allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    auto alive = m_alive;
    executeWithRetriesAsync(base, std::move(builder), [alive, cb = std::move(cb)](HttpResponse resp, TrackerError err) {
        if (!*alive) {
            return;
        }
        ClaimResult out;
        if (!resp.ok() || (resp.statusCode != 200 && resp.statusCode != 201)) {
            if (resp.ok()) {
                ParseTrackerError(resp, err);
            }
            if (cb) {
                cb(false, out, err);
            }
            return;
        }
        JsonDoc parsed;
        if (!JsonDoc::Parse(resp.body, parsed) || !parsed["binding_epoch"].getUint64String(out.bindingEpoch)) {
            err.httpStatus = resp.statusCode;
            err.message = "invalid JSON in claim response";
            if (cb) {
                cb(false, out, err);
            }
            return;
        }
        out.newlyCreated = (resp.statusCode == 201);
        if (cb) {
            cb(true, out, err);
        }
    });
}

void TrackerClient::sessionCurrentAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                                        std::function<void(bool, SessionCurrentResult, TrackerError)> cb) {
    const std::string uri =
        TrackerSessionCurrentPath() + "?namespace=" + std::string(kNamespaceMolessh) + "&node_id=" + UrlEncodeQueryComponent(peerId);
    const uint32_t timeoutMs = m_config.requestTimeoutMs;
    const std::string caPath = m_config.caPath;
    const bool allowHttp = m_config.allowHttp;

    SignedRequestBuilder builder = [kp, uri, timeoutMs, caPath, allowHttp](const std::string& baseUrl,
                                                                           int64_t tsMs, bool) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        HttpRequest req;
        req.method = "GET";
        req.url = baseUrl + uri;
        req.timeoutMs = timeoutMs;
        req.caPath = caPath;
        req.allowHttp = allowHttp;
        const std::string sig = SignTrackerRequest(kp, "GET", uri, tsMs, nonceRaw, "");
        req.headers = {
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Timestamp", std::to_string(tsMs)},
            {"Tracker-Nonce", nonceHex},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    auto alive = m_alive;
    executeWithRetriesAsync(
        base, std::move(builder), [this, alive, cb = std::move(cb)](HttpResponse resp, TrackerError err) {
            if (!*alive) {
                return;
            }
            SessionCurrentResult out;
            if (!resp.ok() || resp.statusCode != 200) {
                if (resp.ok()) {
                    ParseTrackerError(resp, err);
                }
                if (cb) {
                    cb(false, out, err);
                }
                return;
            }
            JsonDoc doc;
            if (!JsonDoc::Parse(resp.body, doc) || !doc["binding_epoch"].getUint64String(out.bindingEpoch) ||
                !doc["service_epoch"].getUint64String(out.serviceEpoch) || !doc["closed"].getBool(out.closed) ||
                !doc["server_time_unix_ms"].getInt64(out.serverTimeMs)) {
                err.httpStatus = resp.statusCode;
                err.message = "invalid JSON in sessions/current response";
                if (cb) {
                    cb(false, out, err);
                }
                return;
            }
            updateClockOffsetFromServerTime(out.serverTimeMs);
            if (cb) {
                cb(true, out, err);
            }
        });
}

void TrackerClient::sessionOpenAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                                     uint64_t bindingEpoch, uint64_t expectedServiceEpoch, std::string_view sessionId,
                                     std::string_view openRequestId,
                                     std::function<void(bool, SessionOpenResult, TrackerError)> cb) {
    const std::string peerCopy(peerId);
    const std::string sessCopy(sessionId);
    const std::string openReqCopy(openRequestId);
    const std::string pubB64 = CryptoUtil::Base64UrlEncode(kp.publicKey.data(), kp.publicKey.size());
    const uint32_t timeoutMs = m_config.requestTimeoutMs;
    const std::string caPath = m_config.caPath;
    const bool allowHttp = m_config.allowHttp;

    SignedRequestBuilder builder = [kp, peerCopy, pubB64, bindingEpoch, expectedServiceEpoch, sessCopy, openReqCopy,
                                    timeoutMs, caPath,
                                    allowHttp](const std::string& baseUrl, int64_t tsMs, bool) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        doc["namespace"] = kNamespaceMolessh;
        doc["node_id"] = peerCopy;
        doc["device_public_key"] = pubB64;
        doc["binding_epoch"] = JsonDoc::Uint64Str(bindingEpoch);
        doc["expected_service_epoch"] = JsonDoc::Uint64Str(expectedServiceEpoch);
        doc["service_session_id"] = sessCopy;
        doc["open_request_id"] = openReqCopy;
        doc["issued_at_unix_ms"] = tsMs;
        doc["request_nonce"] = nonceHex;

        const std::string path = TrackerSessionOpenPath();
        HttpRequest req =
            BuildSignedPostRequest(kp, baseUrl, path, doc.dump(), timeoutMs, caPath, allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    auto alive = m_alive;
    executeWithRetriesAsync(
        base, std::move(builder), [this, alive, cb = std::move(cb)](HttpResponse resp, TrackerError err) {
            if (!*alive) {
                return;
            }
            SessionOpenResult out;
            if (!resp.ok() || resp.statusCode != 200) {
                if (resp.ok()) {
                    ParseTrackerError(resp, err);
                }
                if (cb) {
                    cb(false, out, err);
                }
                return;
            }
            JsonDoc doc;
            if (!JsonDoc::Parse(resp.body, doc) || !doc["binding_epoch"].getUint64String(out.bindingEpoch) ||
                !doc["service_epoch"].getUint64String(out.serviceEpoch) ||
                !doc["service_session_id"].getString(out.serviceSessionId) || !doc["lease_id"].getString(out.leaseId) ||
                !doc["server_time_unix_ms"].getInt64(out.serverTimeMs)) {
                err.httpStatus = resp.statusCode;
                err.message = "invalid JSON in sessions/open response";
                if (cb) {
                    cb(false, out, err);
                }
                return;
            }
            updateClockOffsetFromServerTime(out.serverTimeMs);
            if (cb) {
                cb(true, out, err);
            }
        });
}

void TrackerClient::publishAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                                 const MutationContext& mut, const std::vector<ResolvedRoute>& routes, int ttlSeconds,
                                 std::function<void(bool, MutationResult, TrackerError)> cb) {
    const std::string peerCopy(peerId);
    const uint32_t timeoutMs = m_config.requestTimeoutMs;
    const std::string caPath = m_config.caPath;
    const bool allowHttp = m_config.allowHttp;

    SignedRequestBuilder builder = [kp, peerCopy, mut, routes, ttlSeconds, timeoutMs, caPath, allowHttp](
                                       const std::string& baseUrl, int64_t tsMs, bool clockSkewRetry) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        PopulateMutationFields(doc, peerCopy, mut, tsMs, nonceHex, clockSkewRetry);
        auto arr = doc.addArray("routes");
        for (const auto& rt : routes) {
            auto obj = arr.appendObject();
            PopulateMutRouteEntry(obj, rt, ttlSeconds);
        }

        const std::string path = TrackerPublishPath();
        HttpRequest req =
            BuildSignedPostRequest(kp, baseUrl, path, doc.dump(), timeoutMs, caPath, allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    auto alive = m_alive;
    executeWithRetriesAsync(
        base, std::move(builder), [this, alive, cb = std::move(cb)](HttpResponse resp, TrackerError err) {
            if (!*alive) {
                return;
            }
            MutationResult out;
            const bool ok = resp.ok() && ParseMutationResponse(resp, out, err);
            if (ok) {
                updateClockOffsetFromServerTime(out.serverTimeMs);
            }
            if (cb) {
                cb(ok, out, err);
            }
        });
}

void TrackerClient::updateRouteAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                                     const MutationContext& mut, const ResolvedRoute& route, int ttlSeconds,
                                     std::function<void(bool, MutationResult, TrackerError)> cb) {
    const std::string peerCopy(peerId);
    const uint32_t timeoutMs = m_config.requestTimeoutMs;
    const std::string caPath = m_config.caPath;
    const bool allowHttp = m_config.allowHttp;

    SignedRequestBuilder builder = [kp, peerCopy, mut, route, ttlSeconds, timeoutMs, caPath, allowHttp](
                                       const std::string& baseUrl, int64_t tsMs, bool clockSkewRetry) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        PopulateMutationFields(doc, peerCopy, mut, tsMs, nonceHex, clockSkewRetry);
        auto routeObj = doc.addObject("route");
        PopulateMutRouteEntry(routeObj, route, ttlSeconds);

        const std::string path = TrackerUpdatePath();
        HttpRequest req =
            BuildSignedPostRequest(kp, baseUrl, path, doc.dump(), timeoutMs, caPath, allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    auto alive = m_alive;
    executeWithRetriesAsync(
        base, std::move(builder), [this, alive, cb = std::move(cb)](HttpResponse resp, TrackerError err) {
            if (!*alive) {
                return;
            }
            MutationResult out;
            const bool ok = resp.ok() && ParseMutationResponse(resp, out, err);
            if (ok) {
                updateClockOffsetFromServerTime(out.serverTimeMs);
            }
            if (cb) {
                cb(ok, out, err);
            }
        });
}

void TrackerClient::heartbeatAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                                   const MutationContext& mut, const std::vector<std::string>& routeIds,
                                   int renewTtlSeconds, std::function<void(bool, MutationResult, TrackerError)> cb) {
    const std::string peerCopy(peerId);
    const uint32_t timeoutMs = m_config.requestTimeoutMs;
    const std::string caPath = m_config.caPath;
    const bool allowHttp = m_config.allowHttp;

    SignedRequestBuilder builder = [kp, peerCopy, mut, routeIds, renewTtlSeconds, timeoutMs, caPath, allowHttp](
                                       const std::string& baseUrl, int64_t tsMs, bool clockSkewRetry) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        PopulateMutationFields(doc, peerCopy, mut, tsMs, nonceHex, clockSkewRetry);
        auto arr = doc.addArray("route_ids");
        for (const auto& id : routeIds) {
            arr.append(id);
        }
        doc["renew_ttl_seconds"] = renewTtlSeconds;

        const std::string path = TrackerHeartbeatPath();
        HttpRequest req =
            BuildSignedPostRequest(kp, baseUrl, path, doc.dump(), timeoutMs, caPath, allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    auto alive = m_alive;
    executeWithRetriesAsync(
        base, std::move(builder), [this, alive, cb = std::move(cb)](HttpResponse resp, TrackerError err) {
            if (!*alive) {
                return;
            }
            MutationResult out;
            const bool ok = resp.ok() && ParseMutationResponse(resp, out, err);
            if (ok) {
                updateClockOffsetFromServerTime(out.serverTimeMs);
            }
            if (cb) {
                cb(ok, out, err);
            }
        });
}

void TrackerClient::deleteRouteAsync(struct event_base* base, const Ed25519KeyPair& kp, std::string_view peerId,
                                     const MutationContext& mut, std::string_view routeId,
                                     std::function<void(bool, MutationResult, TrackerError)> cb) {
    const std::string peerCopy(peerId);
    const std::string routeCopy(routeId);
    const uint32_t timeoutMs = m_config.requestTimeoutMs;
    const std::string caPath = m_config.caPath;
    const bool allowHttp = m_config.allowHttp;

    SignedRequestBuilder builder = [kp, peerCopy, mut, routeCopy, timeoutMs, caPath, allowHttp](
                                       const std::string& baseUrl, int64_t tsMs, bool clockSkewRetry) -> HttpRequest {
        std::array<uint8_t, 16> nonceRaw{};
        std::string nonceHex;
        GenerateNonce16(nonceRaw, nonceHex);

        JsonDoc doc = JsonDoc::Object();
        PopulateMutationFields(doc, peerCopy, mut, tsMs, nonceHex, clockSkewRetry);
        if (!routeCopy.empty()) {
            doc["route_id"] = routeCopy;
        }

        const std::string path = TrackerDeletePath();
        HttpRequest req =
            BuildSignedPostRequest(kp, baseUrl, path, doc.dump(), timeoutMs, caPath, allowHttp);
        const std::string sig = SignTrackerRequest(kp, "POST", path, tsMs, nonceRaw, req.body);
        req.headers = {
            {"Content-Type", "application/json"},
            {"Tracker-Signature-Version", "1"},
            {"Tracker-Request-Signature", sig},
        };
        return req;
    };

    auto alive = m_alive;
    executeWithRetriesAsync(
        base, std::move(builder), [this, alive, cb = std::move(cb)](HttpResponse resp, TrackerError err) {
            if (!*alive) {
                return;
            }
            MutationResult out;
            const bool ok = resp.ok() && ParseMutationResponse(resp, out, err);
            if (ok) {
                updateClockOffsetFromServerTime(out.serverTimeMs);
            }
            if (cb) {
                cb(ok, out, err);
            }
        });
}

bool TrackerClient::loadCachedToken(const std::string& bucketKey, CachedToken& out) const {
    const std::string path = (std::filesystem::path(m_config.cacheDir) / "tracker_token.json").string();
    ScopedFileLock lock(path + ".lock");
    std::string raw;
    if (!ReadFileToString(path, raw)) {
        return false;
    }
    JsonDoc doc;
    if (!JsonDoc::Parse(raw, doc) || !doc.root().isObject()) {
        return false;
    }
    JsonVal entry = doc["tokens"][bucketKey];
    if (!entry.isObject()) {
        return false;
    }
    return entry["access_token"].getString(out.accessToken) && !out.accessToken.empty() &&
           entry["expires_at_ms"].getInt64(out.expiresAtMs);
}

bool TrackerClient::saveCachedToken(const std::string& bucketKey, const CachedToken& tok) const {
    const std::string path = (std::filesystem::path(m_config.cacheDir) / "tracker_token.json").string();
    ScopedFileLock lock(path + ".lock");
    const int64_t nowMs = LocalWallNowMs();

    JsonDoc outDoc = JsonDoc::Object();
    auto tokensObj = outDoc.addObject("tokens");

    std::string existingRaw;
    JsonDoc existingDoc;
    if (ReadFileToString(path, existingRaw) && JsonDoc::Parse(existingRaw, existingDoc) &&
        existingDoc["tokens"].isObject()) {
        for (const auto& entry : existingDoc["tokens"].object()) {
            if (entry.key == bucketKey || !entry.value.isObject()) {
                continue;
            }
            std::string existingTok;
            int64_t existingExp = 0;
            if (entry.value["access_token"].getString(existingTok) &&
                entry.value["expires_at_ms"].getInt64(existingExp) && existingExp > nowMs) {
                auto obj = tokensObj.addObject(entry.key);
                obj["access_token"] = existingTok;
                obj["expires_at_ms"] = existingExp;
            }
        }
    }

    auto newObj = tokensObj.addObject(bucketKey);
    newObj["access_token"] = tok.accessToken;
    newObj["expires_at_ms"] = tok.expiresAtMs;
    return WriteFileAtomically(path, outDoc.dump(), true);
}

bool TrackerClient::loadCachedJwks(int64_t nowWallMs) {
    const std::string path = (std::filesystem::path(m_config.cacheDir) / "tracker_jwks_cache.json").string();
    ScopedFileLock lock(path + ".lock");
    std::string raw;
    if (!ReadFileToString(path, raw)) {
        return false;
    }
    JsonDoc doc;
    if (!JsonDoc::Parse(raw, doc) || !doc.root().isObject() || !doc["trackers"].isObject()) {
        return false;
    }
    JsonVal bucket = doc["trackers"][m_config.primaryUrl];
    if (!bucket.isObject()) {
        return false;
    }
    std::string etag;
    std::string jwksRaw;
    int64_t fetchedAtMs = 0;
    (void)bucket["etag"].getString(etag);
    if (!bucket["fetched_at_ms"].getInt64(fetchedAtMs) || !bucket["raw_jwks"].getString(jwksRaw)) {
        return false;
    }
    if (fetchedAtMs <= 0 || fetchedAtMs > nowWallMs + 60000LL || (nowWallMs - fetchedAtMs) >= kJwksMaxCacheTtlMs) {
        return false;
    }
    JwksKeyMap parsedKeys;
    if (!ParseAndValidateJwks(jwksRaw, parsedKeys)) {
        return false;
    }
    std::lock_guard<std::mutex> mutexLock(m_mutex);
    m_jwksKeys = std::move(parsedKeys);
    m_jwksEtag = std::move(etag);
    m_jwksRawJson = std::move(jwksRaw);
    m_jwksFetchedAtMs = fetchedAtMs;
    return true;
}

bool TrackerClient::saveCachedJwks(const std::string& etag, int64_t fetchedAtMs, const std::string& rawJson) const {
    const std::string path = (std::filesystem::path(m_config.cacheDir) / "tracker_jwks_cache.json").string();
    ScopedFileLock lock(path + ".lock");
    const int64_t nowMs = LocalWallNowMs();

    JsonDoc outDoc = JsonDoc::Object();
    auto trackersObj = outDoc.addObject("trackers");

    std::string existingRaw;
    JsonDoc existingDoc;
    if (ReadFileToString(path, existingRaw) && JsonDoc::Parse(existingRaw, existingDoc) &&
        existingDoc["trackers"].isObject()) {
        for (const auto& entry : existingDoc["trackers"].object()) {
            if (entry.key == m_config.primaryUrl || !entry.value.isObject()) {
                continue;
            }
            std::string exEtag;
            std::string exRaw;
            int64_t exFetched = 0;
            (void)entry.value["etag"].getString(exEtag);
            if (entry.value["fetched_at_ms"].getInt64(exFetched) && entry.value["raw_jwks"].getString(exRaw) &&
                exFetched > 0 && (nowMs - exFetched) < kJwksMaxCacheTtlMs) {
                auto bObj = trackersObj.addObject(entry.key);
                bObj["etag"] = exEtag;
                bObj["fetched_at_ms"] = exFetched;
                bObj["raw_jwks"] = exRaw;
            }
        }
    }

    auto curObj = trackersObj.addObject(m_config.primaryUrl);
    curObj["etag"] = etag;
    curObj["fetched_at_ms"] = fetchedAtMs;
    curObj["raw_jwks"] = rawJson;
    return WriteFileAtomically(path, outDoc.dump(), false);
}

}  // namespace molessh
