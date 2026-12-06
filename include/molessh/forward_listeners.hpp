#pragma once

#include <event2/util.h>

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "molessh/forward_spec.hpp"

struct event_base;
struct evconnlistener;

namespace molessh {

// All operations and callbacks must run on the event-loop thread. A successful
// accept transfers ownership of the socket to the callback.
class ForwardListeners {
public:
    using AcceptCallback = std::function<void(size_t, evutil_socket_t)>;
    using ErrorCallback = std::function<void(const std::string&)>;

    explicit ForwardListeners(event_base* base);
    ~ForwardListeners();
    ForwardListeners(const ForwardListeners&) = delete;
    ForwardListeners& operator=(const ForwardListeners&) = delete;

    [[nodiscard]] bool start(const std::vector<ForwardSpec>& specs, AcceptCallback accept,
                             ErrorCallback onError, std::string& error);
    void stop() noexcept;

private:
    struct Entry;
    static void OnAccept(evconnlistener*, evutil_socket_t, sockaddr*, int, void*);
    static void OnError(evconnlistener*, void*);
    event_base* m_base;
    AcceptCallback m_accept;
    ErrorCallback m_error;
    std::vector<std::unique_ptr<Entry>> m_entries;
};

}  // namespace molessh
