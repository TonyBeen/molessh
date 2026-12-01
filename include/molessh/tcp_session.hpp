#pragma once

#include <event2/bufferevent.h>
#include <event2/event.h>

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "molessh/session.hpp"
#include "molessh/stream.hpp"

namespace molessh {

class TcpSession : public Session, public std::enable_shared_from_this<TcpSession> {
public:
    using ConnectCallback = std::function<void(bool connected, const std::string& reason)>;

    TcpSession(struct event_base* base, std::shared_ptr<IMoleStream> stream, std::string targetHost, uint16_t targetPort,
               CloseCallback closeCallback);
    ~TcpSession() override;

    void setConnectCallback(ConnectCallback cb) { m_connectCallback = std::move(cb); }
    void setConnectTimeoutMs(uint32_t timeoutMs) noexcept { m_connectTimeoutMs = timeoutMs; }

    bool start() override;
    void stop() override;
    void handleUtpData(const uint8_t* data, size_t length) override;
    void handleInputEof() override;
    [[nodiscard]] bool isAlive() const noexcept override { return m_isAlive; }
    [[nodiscard]] const std::string& localBridgeEndpoint() const noexcept { return m_localBridgeEndpoint; }
    void setCloseCallback(CloseCallback cb) override { m_closeCallback = std::move(cb); }

private:
    static void OnBevRead(struct bufferevent* bev, void* ctx);
    static void OnBevWrite(struct bufferevent* bev, void* ctx);
    static void OnBevEvent(struct bufferevent* bev, short events, void* ctx);
    void onStreamWritable();

    void onTcpRead();
    void onTcpEvent(short events);
    void finishTargetWrite();

    struct event_base* m_base;
    std::shared_ptr<IMoleStream> m_stream;
    std::string m_targetHost;
    uint16_t m_targetPort;
    uint32_t m_connectTimeoutMs{3000};
    ConnectCallback m_connectCallback;
    CloseCallback m_closeCallback;
    struct bufferevent* m_bev{nullptr};
    std::string m_localBridgeEndpoint;
    bool m_isAlive{false};
    bool m_isConnected{false};
    bool m_inputEof{false};
    bool m_targetWriteShutdown{false};
    bool m_targetReadEof{false};
    std::vector<uint8_t> m_pendingUtpData;
};

}  // namespace molessh
