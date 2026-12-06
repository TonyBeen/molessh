#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "molessh/mux_channel.hpp"
#include "molessh/mux_frame.hpp"
#include "molessh/mux_receive_window.hpp"

namespace molessh {

// Protocol state is confined to the transport reactor. The caller owns sockets
// and must only return receive credit after the destination has drained bytes.
class MuxSession {
public:
    enum class Role { kClient, kServer };
    using Handler = std::function<bool(const MuxFrame&)>;

    explicit MuxSession(Role role, Handler handler);
    [[nodiscard]] bool start();
    [[nodiscard]] bool receive(const uint8_t* bytes, size_t length);
    [[nodiscard]] bool open(uint32_t id, const std::vector<uint8_t>& payload);
    [[nodiscard]] bool accept(uint32_t id);
    [[nodiscard]] bool reject(uint32_t id, uint8_t status, const std::string& message);
    [[nodiscard]] bool sendData(uint32_t id, const uint8_t* bytes, size_t length);
    [[nodiscard]] bool drain(uint32_t id, uint32_t size, bool flush);
    [[nodiscard]] bool eof(uint32_t id);
    [[nodiscard]] bool close(uint32_t id, uint8_t reason);
    [[nodiscard]] bool nextOutput(std::vector<uint8_t>& bytes);
    void outputSent();
    [[nodiscard]] bool ready() const noexcept { return m_ready && !m_failed; }
    [[nodiscard]] bool failed() const noexcept { return m_failed; }
    [[nodiscard]] bool readAllowed() const noexcept {
        return m_controlBytes < 64 * 1024 && m_control.size() < 128 && m_pendingWindowOrder.empty();
    }
    [[nodiscard]] size_t sendCapacity(uint32_t id) const noexcept;

private:
    struct Channel { MuxChannel state; bool established{false}; bool localClose{false}; bool peerClose{false}; };
    bool process(const MuxFrame& frame);
    bool enqueue(MuxFrame frame, bool control);
    bool fail() noexcept { m_failed = true; return false; }
    bool notify(const MuxFrame& frame);
    bool releaseIfClosed(uint32_t id);
    void rememberClosed(uint32_t id);
    void queuePendingWindowUpdate(uint32_t id);
    void flushPendingWindowUpdates();

    Role m_role;
    Handler m_handler;
    MuxReceiveWindow m_receive;
    std::unordered_map<uint32_t, Channel> m_channels;
    std::unordered_map<uint32_t, size_t> m_pendingDataByChannel;
    std::deque<uint32_t> m_closedOrder;
    std::unordered_set<uint32_t> m_closedIds;
    std::deque<uint32_t> m_pendingWindowOrder;
    std::unordered_set<uint32_t> m_pendingWindowIds;
    std::vector<uint8_t> m_input;
    std::deque<std::vector<uint8_t>> m_control;
    std::deque<std::vector<uint8_t>> m_data;
    size_t m_controlBytes{0};
    size_t m_dataBytes{0};
    size_t m_queuedEnds{0};
    uint32_t m_lastId{0};
    bool m_started{false};
    bool m_ready{false};
    bool m_failed{false};
    bool m_outputSelected{false};
    bool m_outputControl{false};
};

}  // namespace molessh
