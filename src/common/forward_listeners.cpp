#include "molessh/forward_listeners.hpp"

#include <event2/listener.h>

#include <cstring>
#include <utility>

#include "molessh/direct_transport.hpp"

namespace molessh {

struct ForwardListeners::Entry {
    ForwardListeners* owner;
    size_t index;
    evconnlistener* listener{nullptr};
    ~Entry() { if (listener) evconnlistener_free(listener); }
};

ForwardListeners::ForwardListeners(event_base* base) : m_base(base) {}
ForwardListeners::~ForwardListeners() { stop(); }

bool ForwardListeners::start(const std::vector<ForwardSpec>& specs, AcceptCallback accept,
                             ErrorCallback onError, std::string& error) {
    if (!m_entries.empty() || !m_base || !accept || specs.empty() || specs.size() > 32) {
        error = "invalid listener setup";
        return false;
    }
    m_accept = std::move(accept);
    m_error = std::move(onError);
    for (size_t i = 0; i < specs.size(); ++i) {
        const auto& spec = specs[i];
        sockaddr_storage address{};
        socklen_t length = 0;
        auto* a4 = reinterpret_cast<sockaddr_in*>(&address);
        auto* a6 = reinterpret_cast<sockaddr_in6*>(&address);
        int family = AF_INET;
        if (evutil_inet_pton(AF_INET, spec.bindAddress.c_str(), &a4->sin_addr) == 1) {
            a4->sin_family = AF_INET;
            a4->sin_port = htons(spec.localPort);
            length = sizeof(*a4);
        } else if (evutil_inet_pton(AF_INET6, spec.bindAddress.c_str(), &a6->sin6_addr) == 1) {
            family = AF_INET6;
            a6->sin6_family = AF_INET6;
            a6->sin6_port = htons(spec.localPort);
            length = sizeof(*a6);
        } else {
            error = "listener address must be an IPv4 or IPv6 literal: " + spec.bindAddress;
            stop();
            return false;
        }
        if (!spec.localPort) {
            error = "listener port must be nonzero";
            stop();
            return false;
        }
        auto fd = socket(family, SOCK_STREAM, IPPROTO_TCP);
        if (fd == EVUTIL_INVALID_SOCKET) {
            error = "cannot create local listener: " + std::string(evutil_socket_error_to_string(EVUTIL_SOCKET_ERROR()));
            stop();
            return false;
        }
        bool ok = evutil_make_socket_nonblocking(fd) == 0;
#if !defined(MOLESSH_OS_WINDOWS)
        ok = ok && evutil_make_listen_socket_reuseable(fd) == 0;
#else
        int exclusive = 1;
        ok = ok && setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                              reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) == 0;
#endif
        if (family == AF_INET6) {
            int v6only = 1;
            ok = ok && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY,
                                  reinterpret_cast<const char*>(&v6only), sizeof(v6only)) == 0;
        }
        ok = ok && bind(fd, reinterpret_cast<sockaddr*>(&address), length) == 0 && listen(fd, 128) == 0;
        if (!ok) {
            error = "cannot bind " + FormatDirectEndpoint(spec.bindAddress, spec.localPort) + ": " +
                    evutil_socket_error_to_string(EVUTIL_SOCKET_ERROR());
            evutil_closesocket(fd);
            stop();
            return false;
        }
        auto entry = std::make_unique<Entry>();
        entry->owner = this;
        entry->index = i;
        entry->listener = evconnlistener_new(m_base, &OnAccept, entry.get(), LEV_OPT_CLOSE_ON_FREE, -1, fd);
        if (!entry->listener) {
            evutil_closesocket(fd);
            error = "cannot create listener event";
            stop();
            return false;
        }
        evconnlistener_set_error_cb(entry->listener, &OnError);
        m_entries.push_back(std::move(entry));
    }
    error.clear();
    return true;
}

void ForwardListeners::stop() noexcept {
    m_entries.clear();
    m_accept = nullptr;
    m_error = nullptr;
}

void ForwardListeners::OnAccept(evconnlistener*, evutil_socket_t fd, sockaddr*, int, void* arg) {
    auto* entry = static_cast<Entry*>(arg);
    auto cb = entry->owner->m_accept;
    const auto index = entry->index;
    if (cb) cb(index, fd);
    else evutil_closesocket(fd);
}

void ForwardListeners::OnError(evconnlistener*, void* arg) {
    auto* entry = static_cast<Entry*>(arg);
    auto cb = entry->owner->m_error;
    const std::string error = evutil_socket_error_to_string(EVUTIL_SOCKET_ERROR());
    if (cb) cb(error);
}

}  // namespace molessh
