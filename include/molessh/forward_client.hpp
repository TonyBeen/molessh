#pragma once

#include <functional>
#include <memory>
#include <unordered_map>
#include <vector>

#include "molessh/forward_listeners.hpp"
#include "molessh/forward_socket.hpp"
#include "molessh/stream.hpp"

struct event;
struct event_base;

namespace molessh {

class ForwardClient : public std::enable_shared_from_this<ForwardClient> {
public:
    using Done = std::function<void(const std::string&)>;
    using Ready = std::function<void()>;
    ForwardClient(event_base* base, std::shared_ptr<IMoleStream> stream, std::vector<ForwardSpec> specs,
                  Ready ready, Done done);
    ~ForwardClient();
    [[nodiscard]] bool start(const std::vector<uint8_t>& prefetched);
    void stop();
private:
    struct Pending {
        Pending(ForwardClient* client, uint32_t channelId, evutil_socket_t socket)
            : owner(client), id(channelId), fd(socket), timer(nullptr) {}
        Pending(const Pending&) = delete;
        Pending& operator=(const Pending&) = delete;
        ForwardClient* owner;
        uint32_t id;
        evutil_socket_t fd;
        event* timer;
        ~Pending();
    };
    bool onFrame(const MuxFrame& frame);
    void onAccept(size_t index, evutil_socket_t fd);
    void onReadable();
    void schedulePump();
    void pump();
    void fail(const std::string& why);
    static void OnPump(evutil_socket_t, short, void*);
    static void OnTimeout(evutil_socket_t, short, void*);
    static void OnPendingTimeout(evutil_socket_t, short, void*);
    event_base* m_base;
    std::shared_ptr<IMoleStream> m_stream;
    std::vector<ForwardSpec> m_specs;
    Ready m_readyCallback;
    Done m_done;
    MuxSession m_mux;
    ForwardListeners m_listeners;
    std::unordered_map<uint32_t, std::unique_ptr<Pending>> m_pending;
    std::unordered_map<uint32_t, std::shared_ptr<ForwardSocket>> m_sockets;
    event* m_pumpEvent{nullptr};
    event* m_timer{nullptr};
    uint32_t m_nextId{1};
    bool m_alive{false};
    bool m_ready{false};
};

}  // namespace molessh
