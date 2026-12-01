#include "molessh/tcp_session.hpp"

#include <cstring>

#include <event2/buffer.h>
#include <event2/util.h>

#include "molessh/logger.hpp"

namespace molessh {

TcpSession::TcpSession(struct event_base* base, std::shared_ptr<IMoleStream> stream, std::string targetHost, uint16_t targetPort,
                       CloseCallback closeCallback)
    : m_base(base),
      m_stream(std::move(stream)),
      m_targetHost(std::move(targetHost)),
      m_targetPort(targetPort),
      m_closeCallback(std::move(closeCallback)) {}

TcpSession::~TcpSession() {
    stop();
}

bool TcpSession::start() {
    if (m_base == nullptr || m_stream == nullptr) {
        return false;
    }

    MOLE_LOG_INFO("TCP_SESSION", "Initiating TCP bridge connection to target: ", m_targetHost, ":", m_targetPort);

    m_bev = bufferevent_socket_new(m_base, -1, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    if (m_bev == nullptr) {
        MOLE_LOG_ERROR("TCP_SESSION", "Failed to create bufferevent socket");
        return false;
    }

    bufferevent_setcb(m_bev, OnBevRead, OnBevWrite, OnBevEvent, this);
    // Defer EV_READ until BEV_EVENT_CONNECTED so server banner is not forwarded before HandshakeResponse.
    bufferevent_enable(m_bev, EV_WRITE);

    if (m_connectTimeoutMs > 0) {
        const struct timeval tv{static_cast<long>(m_connectTimeoutMs / 1000),
                                static_cast<int>((m_connectTimeoutMs % 1000) * 1000)};
        bufferevent_set_timeouts(m_bev, &tv, &tv);
    }

    const int rc = bufferevent_socket_connect_hostname(m_bev, nullptr, AF_UNSPEC, m_targetHost.c_str(), m_targetPort);
    if (rc != 0) {
        MOLE_LOG_ERROR("TCP_SESSION", "bufferevent_socket_connect_hostname failed (code: ", rc, ")");
        bufferevent_setcb(m_bev, nullptr, nullptr, nullptr, nullptr);
        bufferevent_free(m_bev);
        m_bev = nullptr;
        return false;
    }

    m_isAlive = true;
    m_isConnected = false;
    return true;
}

void TcpSession::onStreamWritable() {
    onTcpRead();
}

void TcpSession::OnBevRead(struct bufferevent* bev, void* ctx) {
    (void)bev;
    auto* self = static_cast<TcpSession*>(ctx);
    if (self != nullptr) {
        self->onTcpRead();
    }
}

void TcpSession::OnBevWrite(struct bufferevent* bev, void* ctx) {
    (void)bev;
    auto* self = static_cast<TcpSession*>(ctx);
    if (self) self->finishTargetWrite();
}

void TcpSession::finishTargetWrite() {
    if (!m_inputEof || m_targetWriteShutdown || !m_isConnected || !m_bev ||
        evbuffer_get_length(bufferevent_get_output(m_bev)) != 0) return;
    const auto fd = bufferevent_getfd(m_bev);
    if (fd == -1) return;
    m_targetWriteShutdown = true;
#if defined(MOLESSH_OS_WINDOWS)
    ::shutdown(fd, SD_SEND);
#else
    ::shutdown(fd, SHUT_WR);
#endif
}

void TcpSession::handleInputEof() {
    m_inputEof = true;
    finishTargetWrite();
}

void TcpSession::OnBevEvent(struct bufferevent* bev, short events, void* ctx) {
    (void)bev;
    auto* self = static_cast<TcpSession*>(ctx);
    if (self != nullptr) {
        self->onTcpEvent(events);
    }
}

void TcpSession::onTcpRead() {
    auto keepAlive = weak_from_this().lock();
    if (!m_isAlive || !m_isConnected || m_stream == nullptr || m_bev == nullptr) {
        return;
    }

    struct evbuffer* input = bufferevent_get_input(m_bev);
    const size_t available = evbuffer_get_length(input);
    if (available == 0) {
        if (m_targetReadEof) m_stream->shutdown(true);
        return;
    }

    uint8_t buffer[8192];
    while (evbuffer_get_length(input) > 0) {
        const int n = static_cast<int>(evbuffer_copyout(input, buffer, sizeof(buffer)));
        if (n <= 0) {
            break;
        }

        const utp_status_t status = m_stream->write(buffer, static_cast<size_t>(n));
        if (status == UTP_STATUS_WOULD_BLOCK) {
            bufferevent_disable(m_bev, EV_READ);
            return;
        }
        if (status != UTP_STATUS_OK) {
            MOLE_LOG_WARN("TCP_SESSION", "utp_stream_write failed: ", status);
            stop();
            return;
        }
        evbuffer_drain(input, static_cast<size_t>(n));
    }
    if (m_targetReadEof) {
        m_stream->shutdown(true);
    } else {
        bufferevent_enable(m_bev, EV_READ);
    }
}

void TcpSession::onTcpEvent(short events) {
    auto keepAlive = weak_from_this().lock();
    if (events & BEV_EVENT_CONNECTED) {
        m_isConnected = true;
        m_localBridgeEndpoint.clear();
        if (m_bev != nullptr) {
            const evutil_socket_t fd = bufferevent_getfd(m_bev);
            if (fd != -1) {
                struct sockaddr_storage ss {};
                ev_socklen_t len = sizeof(ss);
                if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&ss), &len) == 0) {
                    char ipBuf[INET6_ADDRSTRLEN] = {0};
                    if (ss.ss_family == AF_INET) {
                        const auto* s4 = reinterpret_cast<const struct sockaddr_in*>(&ss);
                        if (evutil_inet_ntop(AF_INET, &s4->sin_addr, ipBuf, sizeof(ipBuf)) != nullptr) {
                            m_localBridgeEndpoint = std::string(ipBuf) + ":" + std::to_string(ntohs(s4->sin_port));
                        }
                    } else if (ss.ss_family == AF_INET6) {
                        const auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(&ss);
                        if (evutil_inet_ntop(AF_INET6, &s6->sin6_addr, ipBuf, sizeof(ipBuf)) != nullptr) {
                            m_localBridgeEndpoint =
                                "[" + std::string(ipBuf) + "]:" + std::to_string(ntohs(s6->sin6_port));
                        }
                    }
                }
            }
            bufferevent_set_timeouts(m_bev, nullptr, nullptr);
        }
        MOLE_LOG_INFO("TCP_SESSION", "TCP bridge connected to ", m_targetHost, ":", m_targetPort);
        if (m_stream != nullptr) {
            m_stream->setOnWritable([weakSelf = weak_from_this()] {
                if (auto self = weakSelf.lock()) self->onTcpRead();
            });
        }

        if (m_connectCallback) {
            auto cb = std::move(m_connectCallback);
            m_connectCallback = nullptr;
            cb(true, "");
        }
        if (!m_isAlive || m_bev == nullptr) {
            return;
        }

        if (!m_pendingUtpData.empty()) {
            bufferevent_write(m_bev, m_pendingUtpData.data(), m_pendingUtpData.size());
            m_pendingUtpData.clear();
        }
        bufferevent_enable(m_bev, EV_READ | EV_WRITE);
        finishTargetWrite();
        onTcpRead();
    } else if (events & (BEV_EVENT_ERROR | BEV_EVENT_EOF | BEV_EVENT_TIMEOUT)) {
        if (!m_isConnected) {
            std::string reason = "TCP connection failed";
            if (events & BEV_EVENT_TIMEOUT) {
                reason = "TCP connection timed out";
            } else {
                const int err = EVUTIL_SOCKET_ERROR();
                if (err != 0) {
                    const char* msg = evutil_socket_error_to_string(err);
                    if (msg != nullptr && *msg != '\0') {
                        reason = msg;
                    }
                }
            }
            MOLE_LOG_INFO("TCP_SESSION", "TCP bridge initial connect failed for ", m_targetHost, ":", m_targetPort,
                          " (", reason, ")");

            m_isAlive = false;
            if (m_bev != nullptr) {
                bufferevent_disable(m_bev, EV_READ | EV_WRITE);
                bufferevent_setcb(m_bev, nullptr, nullptr, nullptr, nullptr);
                bufferevent_free(m_bev);
                m_bev = nullptr;
            }
            m_pendingUtpData.clear();

            if (m_connectCallback) {
                auto cb = std::move(m_connectCallback);
                m_connectCallback = nullptr;
                cb(false, reason);
            }
            return;
        }

        if (events & BEV_EVENT_ERROR) {
            MOLE_LOG_WARN("TCP_SESSION", "TCP bridge connection error on ", m_targetHost, ":", m_targetPort);
        } else if (events & BEV_EVENT_TIMEOUT) {
            MOLE_LOG_WARN("TCP_SESSION", "TCP bridge connection timed out on ", m_targetHost, ":", m_targetPort);
        } else {
            MOLE_LOG_INFO("TCP_SESSION", "TCP bridge connection closed by peer");
            m_targetReadEof = true;
            onTcpRead();
            return;
        }
        stop();
    }
}

void TcpSession::handleUtpData(const uint8_t* data, size_t length) {
    if (!m_isAlive || data == nullptr || length == 0) {
        return;
    }

    if (m_isConnected && m_bev != nullptr) {
        bufferevent_write(m_bev, data, length);
    } else {
        m_pendingUtpData.insert(m_pendingUtpData.end(), data, data + length);
    }
}

void TcpSession::stop() {
    auto keepAlive = weak_from_this().lock();
    if (!m_isAlive) {
        return;
    }
    m_isAlive = false;
    m_isConnected = false;
    m_connectCallback = nullptr;

    if (m_bev != nullptr) {
        bufferevent_disable(m_bev, EV_READ | EV_WRITE);
        bufferevent_setcb(m_bev, nullptr, nullptr, nullptr, nullptr);
        bufferevent_free(m_bev);
        m_bev = nullptr;
    }

    if (m_stream != nullptr) {
        m_stream->setOnWritable(nullptr);
        m_stream->shutdown();
    }

    if (m_closeCallback) {
        auto cb = std::move(m_closeCallback);
        m_closeCallback = nullptr;
        cb(this);
    }
}

}  // namespace molessh
