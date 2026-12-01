#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

struct event_base;

namespace molessh {

struct ParsedUrl {
    std::string scheme;
    std::string host;
    uint16_t port{0};
    std::string pathAndQuery{"/"};
    bool isHttps{false};
    bool isLoopback{false};
};

struct HttpRequest {
    std::string method{"GET"};
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    uint32_t timeoutMs{5000};
    std::string caPath;
    std::vector<std::string> overrideIps;
    bool allowHttp{false};
};

struct HttpResponse {
    int statusCode{0};
    std::unordered_map<std::string, std::string> headers;  // lowercase keys
    std::string body;
    std::string error;
    bool tlsCertError{false};

    [[nodiscard]] bool ok() const noexcept { return error.empty() && statusCode > 0; }
    [[nodiscard]] std::string getHeader(std::string_view lowerName) const;
};

class HttpRequestHandle {
public:
    struct State;
    explicit HttpRequestHandle(std::shared_ptr<State> state) noexcept : m_state(std::move(state)) {}

    void cancel();

private:
    std::shared_ptr<State> m_state;
};

class HttpClient {
public:
    using Callback = std::function<void(HttpResponse)>;

    [[nodiscard]] static bool ParseUrl(std::string_view url, ParsedUrl& out, std::string* errOut = nullptr);
    static std::shared_ptr<HttpRequestHandle> SendAsync(struct event_base* base, const HttpRequest& req, Callback cb);
    [[nodiscard]] static HttpResponse SendSync(const HttpRequest& req);
};

}  // namespace molessh
