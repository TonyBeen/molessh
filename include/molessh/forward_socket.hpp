#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>

#include "molessh/mux_session.hpp"

struct bufferevent;

namespace molessh {

// Bridges an established Mux channel to an already connected socket. All
// methods and callbacks run on the reactor thread. The MuxSession must outlive
// this object. notifyOutput schedules the owner's encrypted-stream pump.
class ForwardSocket : public std::enable_shared_from_this<ForwardSocket> {
public:
    using Callback = std::function<void()>;
    static std::shared_ptr<ForwardSocket> Create(bufferevent* socket, MuxSession& mux, uint32_t id,
                                                  Callback notifyOutput, Callback onClosed);
    ~ForwardSocket();
    ForwardSocket(const ForwardSocket&) = delete;
    ForwardSocket& operator=(const ForwardSocket&) = delete;

    [[nodiscard]] bool onFrame(const MuxFrame& frame);
    void resume();
    void stop() noexcept;

private:
    ForwardSocket(bufferevent* socket, MuxSession& mux, uint32_t id, Callback notifyOutput, Callback onClosed);
    static void OnRead(bufferevent*, void*);
    static void OnWrite(bufferevent*, void*);
    static void OnEvent(bufferevent*, short, void*);
    bool accountDrain();
    void pumpInput();
    void finishWrite();
    void closeChannel(uint8_t reason);

    bufferevent* m_socket;
    MuxSession& m_mux;
    uint32_t m_id;
    Callback m_notifyOutput;
    Callback m_onClosed;
    size_t m_queuedOutput{0};
    bool m_readEof{false};
    bool m_sentEof{false};
    bool m_remoteEof{false};
    bool m_writeShutdown{false};
    bool m_peerClosePending{false};
    bool m_stopped{false};
};

}  // namespace molessh
