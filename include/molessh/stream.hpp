#pragma once

#include <event2/bufferevent.h>
#include <event2/buffer.h>
#include <event2/event.h>
#include <event2/util.h>
#include <utp/utp.h>

#include "molessh/common.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace molessh {

enum class StreamTransportType {
    kUtp = 0,
    kTcp = 1
};

class IMoleStream {
public:
    virtual ~IMoleStream() = default;

    [[nodiscard]] virtual StreamTransportType transportType() const noexcept = 0;
    [[nodiscard]] virtual uint32_t streamId() const noexcept = 0;

    virtual utp_status_t read(void* buffer, size_t capacity, size_t* outLength) = 0;
    virtual utp_status_t write(const void* data, size_t length) = 0;

    virtual void setOnReadable(std::function<void()> cb) = 0;
    virtual void setOnWritable(std::function<void()> cb) = 0;
    virtual void setOnClosed(std::function<void()> cb) = 0;

    virtual void shutdown(bool writeOnly = false) = 0;
    virtual void close() = 0;
    [[nodiscard]] virtual bool isClosed() const noexcept = 0;

    [[nodiscard]] virtual bool isDirect() const noexcept { return false; }
    [[nodiscard]] virtual std::string remoteAddress() const { return {}; }
    [[nodiscard]] virtual uint16_t remotePort() const noexcept { return 0; }
};

class UtpStreamWrapper : public IMoleStream {
public:
    explicit UtpStreamWrapper(utp_stream_t* stream, std::string remoteAddr = {}, uint16_t remotePort = 0)
        : m_stream(stream), m_remoteAddr(std::move(remoteAddr)), m_remotePort(remotePort) {
        if (m_stream != nullptr) {
            utp_stream_set_on_readable(m_stream, &UtpStreamWrapper::OnUtpReadable, this);
            utp_stream_set_on_closed(m_stream, &UtpStreamWrapper::OnUtpClosed, this);
        }
    }

    ~UtpStreamWrapper() override {
        close();
    }

    [[nodiscard]] StreamTransportType transportType() const noexcept override {
        return StreamTransportType::kUtp;
    }

    [[nodiscard]] uint32_t streamId() const noexcept override {
        return m_stream != nullptr ? utp_stream_id(m_stream) : 0;
    }

    utp_status_t read(void* buffer, size_t capacity, size_t* outLength) override {
        if (m_stream == nullptr || m_closed) {
            if (outLength != nullptr) *outLength = 0;
            return UTP_STATUS_CLOSED;
        }
        return utp_stream_read(m_stream, buffer, capacity, outLength);
    }

    utp_status_t write(const void* data, size_t length) override {
        if (m_stream == nullptr || m_closed) return UTP_STATUS_CLOSED;
        const auto status = utp_stream_write(m_stream, data, length);
        if (status == UTP_STATUS_WOULD_BLOCK && m_stream != nullptr && !m_closed) {
            utp_stream_set_on_writable(m_stream, &UtpStreamWrapper::OnUtpWritable, this);
        }
        return status;
    }

    void setOnReadable(std::function<void()> cb) override { m_onReadable = std::move(cb); }
    void setOnWritable(std::function<void()> cb) override { m_onWritable = std::move(cb); }
    void setOnClosed(std::function<void()> cb) override { m_onClosed = std::move(cb); }

    void shutdown(bool writeOnly = false) override {
        if (m_stream != nullptr && !m_closed) {
            utp_stream_shutdown(m_stream, writeOnly ? UTP_STREAM_SHUTDOWN_WRITE : UTP_STREAM_SHUTDOWN_BOTH);
        }
    }

    void close() override {
        m_closed = true;
        m_onReadable = nullptr;
        m_onWritable = nullptr;
        m_onClosed = nullptr;
        if (m_stream != nullptr) {
            utp_stream_set_on_readable(m_stream, nullptr, nullptr);
            utp_stream_set_on_writable(m_stream, nullptr, nullptr);
            utp_stream_set_on_closed(m_stream, nullptr, nullptr);
            utp_stream_shutdown(m_stream, UTP_STREAM_SHUTDOWN_BOTH);
            m_stream = nullptr;
        }
    }

    [[nodiscard]] bool isClosed() const noexcept override { return m_closed; }
    [[nodiscard]] std::string remoteAddress() const override { return m_remoteAddr; }
    [[nodiscard]] uint16_t remotePort() const noexcept override { return m_remotePort; }
    [[nodiscard]] utp_stream_t* rawUtpStream() noexcept { return m_stream; }

private:
    static void OnUtpReadable(utp_stream_t*, void* ctx) {
        auto* self = static_cast<UtpStreamWrapper*>(ctx);
        if (self != nullptr && self->m_onReadable) {
            auto cb = self->m_onReadable;
            cb();
        }
    }
    static void OnUtpWritable(utp_stream_t* stream, void* ctx) {
        auto* self = static_cast<UtpStreamWrapper*>(ctx);
        // 可写通知是持续触发的，仅在写入阻塞后等待一次，避免空闲时反复唤醒。
        utp_stream_set_on_writable(stream, nullptr, nullptr);
        if (self != nullptr && self->m_onWritable) {
            auto cb = self->m_onWritable;
            cb();
        }
    }
    static void OnUtpClosed(utp_stream_t*, void* ctx) {
        auto* self = static_cast<UtpStreamWrapper*>(ctx);
        if (self != nullptr) {
            self->m_closed = true;
            // The underlying stream is only guaranteed to exist during this callback.
            if (self->m_stream != nullptr) {
                utp_stream_set_on_readable(self->m_stream, nullptr, nullptr);
                utp_stream_set_on_writable(self->m_stream, nullptr, nullptr);
                utp_stream_set_on_closed(self->m_stream, nullptr, nullptr);
                self->m_stream = nullptr;
            }
            if (self->m_onClosed) {
                auto cb = self->m_onClosed;
                cb();
            }
        }
    }

    utp_stream_t* m_stream{nullptr};
    std::string m_remoteAddr;
    uint16_t m_remotePort{0};
    bool m_closed{false};
    std::function<void()> m_onReadable;
    std::function<void()> m_onWritable;
    std::function<void()> m_onClosed;
};

class TcpStreamWrapper : public IMoleStream, public std::enable_shared_from_this<TcpStreamWrapper> {
public:
    TcpStreamWrapper(struct event_base* base, evutil_socket_t sock, uint32_t streamId = 1,
                     bool isDirect = false, std::string remoteAddr = {}, uint16_t remotePort = 0)
        : m_base(base),
          m_sock(sock),
          m_streamId(streamId),
          m_isDirect(isDirect),
          m_remoteAddr(std::move(remoteAddr)),
          m_remotePort(remotePort) {
        if (m_sock != -1 && m_base != nullptr) {
            evutil_make_socket_nonblocking(m_sock);
            int one = 1;
#if defined(MOLESSH_OS_WINDOWS)
            setsockopt(m_sock, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
#else
            setsockopt(m_sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#endif

            m_bev = bufferevent_socket_new(m_base, m_sock, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
            if (m_bev != nullptr) {
                bufferevent_setcb(m_bev, OnBevRead, OnBevWrite, OnBevEvent, this);
                bufferevent_setwatermark(m_bev, EV_READ, 0, 128 * 1024);
                bufferevent_enable(m_bev, EV_READ | EV_WRITE);
            }
        }
    }

    ~TcpStreamWrapper() override {
        close();
    }

    [[nodiscard]] StreamTransportType transportType() const noexcept override {
        return StreamTransportType::kTcp;
    }

    [[nodiscard]] uint32_t streamId() const noexcept override {
        return m_streamId;
    }

    utp_status_t read(void* buffer, size_t capacity, size_t* outLength) override {
        if (outLength != nullptr) *outLength = 0;
        if (m_bev == nullptr) return UTP_STATUS_CLOSED;

        struct evbuffer* input = bufferevent_get_input(m_bev);
        size_t available = evbuffer_get_length(input);
        if (available == 0) {
            return (m_closed || m_readEof) ? UTP_STATUS_CLOSED : UTP_STATUS_WOULD_BLOCK;
        }

        size_t n = bufferevent_read(m_bev, buffer, capacity);
        if (outLength != nullptr) *outLength = n;
        return UTP_STATUS_OK;
    }

    utp_status_t write(const void* data, size_t length) override {
        if (m_bev == nullptr || m_closed || m_writeShutdownPending || m_writeShutdown) return UTP_STATUS_CLOSED;

        struct evbuffer* output = bufferevent_get_output(m_bev);
        if (evbuffer_get_length(output) >= 2 * 1024 * 1024) {
            return UTP_STATUS_WOULD_BLOCK;
        }

        if (bufferevent_write(m_bev, data, length) != 0) {
            return UTP_STATUS_IO;
        }
        return UTP_STATUS_OK;
    }

    void setOnReadable(std::function<void()> cb) override { m_onReadable = std::move(cb); }
    void setOnWritable(std::function<void()> cb) override { m_onWritable = std::move(cb); }
    void setOnClosed(std::function<void()> cb) override { m_onClosed = std::move(cb); }

    void shutdown(bool writeOnly = false) override {
        if (m_sock != -1 && !m_closed) {
            if (writeOnly && m_writeShutdown) return;
            if (writeOnly && m_bev && evbuffer_get_length(bufferevent_get_output(m_bev)) != 0) {
                m_writeShutdownPending = true;
                return;
            }
            m_writeShutdownPending = false;
            m_writeShutdown = true;
#if defined(MOLESSH_OS_WINDOWS)
            ::shutdown(m_sock, writeOnly ? SD_SEND : SD_BOTH);
#else
            ::shutdown(m_sock, writeOnly ? SHUT_WR : SHUT_RDWR);
#endif
            if (writeOnly && m_readEof && m_onClosed) {
                auto pin = weak_from_this().lock();
                m_closed = true;
                auto cb = m_onClosed;
                cb();
            }
        }
    }

    void close() override {
        m_closed = true;
        m_onReadable = nullptr;
        m_onWritable = nullptr;
        m_onClosed = nullptr;
        if (m_bev != nullptr) {
            bufferevent_disable(m_bev, EV_READ | EV_WRITE);
            bufferevent_setcb(m_bev, nullptr, nullptr, nullptr, nullptr);
            if (m_sock != -1 && bufferevent_setfd(m_bev, -1) == 0) {
                evutil_closesocket(m_sock);
            }
            bufferevent_free(m_bev);
            m_bev = nullptr;
            m_sock = -1;  // BEV_OPT_CLOSE_ON_FREE automatically closes socket
        } else if (m_sock != -1) {
            evutil_closesocket(m_sock);
            m_sock = -1;
        }
    }

    [[nodiscard]] bool isClosed() const noexcept override { return m_closed; }
    [[nodiscard]] bool isDirect() const noexcept override { return m_isDirect; }
    [[nodiscard]] std::string remoteAddress() const override { return m_remoteAddr; }
    [[nodiscard]] uint16_t remotePort() const noexcept override { return m_remotePort; }
    [[nodiscard]] evutil_socket_t socket() const noexcept { return m_sock; }

private:
    static void OnBevRead(struct bufferevent*, void* ctx) {
        auto* self = static_cast<TcpStreamWrapper*>(ctx);
        if (self != nullptr && self->m_onReadable) {
            auto cb = self->m_onReadable;
            cb();
        }
    }
    static void OnBevWrite(struct bufferevent*, void* ctx) {
        auto* self = static_cast<TcpStreamWrapper*>(ctx);
        if (self != nullptr && self->m_writeShutdownPending && self->m_bev != nullptr &&
            evbuffer_get_length(bufferevent_get_output(self->m_bev)) == 0) {
            self->shutdown(true);
            return;
        }
        if (self != nullptr && self->m_onWritable) {
            auto cb = self->m_onWritable;
            cb();
        }
    }
    static void OnBevEvent(struct bufferevent*, short events, void* ctx) {
        auto* self = static_cast<TcpStreamWrapper*>(ctx);
        if (self == nullptr) return;
        if (events & BEV_EVENT_ERROR) {
            self->m_closed = true;
            if (self->m_onClosed) {
                auto cb = self->m_onClosed;
                cb();
            }
        } else if (events & BEV_EVENT_EOF) {
            auto pin = self->weak_from_this().lock();
            self->m_readEof = true;
            if (!self->m_onReadable) {
                self->m_closed = true;
                if (self->m_onClosed) {
                    auto cb = self->m_onClosed;
                    cb();
                }
                return;
            }
            auto cb = self->m_onReadable;
            cb();
            if (!self->m_closed && self->m_writeShutdown && self->m_onClosed) {
                self->m_closed = true;
                auto closed = self->m_onClosed;
                closed();
            }
        }
    }

    struct event_base* m_base{nullptr};
    evutil_socket_t m_sock{-1};
    uint32_t m_streamId{1};
    bool m_isDirect{false};
    std::string m_remoteAddr;
    uint16_t m_remotePort{0};
    struct bufferevent* m_bev{nullptr};
    bool m_closed{false};
    bool m_readEof{false};
    bool m_writeShutdownPending{false};
    bool m_writeShutdown{false};
    std::function<void()> m_onReadable;
    std::function<void()> m_onWritable;
    std::function<void()> m_onClosed;
};

}  // namespace molessh
