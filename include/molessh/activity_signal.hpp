#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>

namespace molessh {

class ActivitySignal {
public:
    uint64_t generation() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_generation;
    }

    void notify() {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            ++m_generation;
        }
        m_condition.notify_all();
    }

    void wait(uint64_t previous, std::chrono::milliseconds timeout = std::chrono::milliseconds(100)) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_condition.wait_for(lock, timeout, [&] { return m_generation != previous; });
    }

private:
    std::mutex m_mutex;
    std::condition_variable m_condition;
    uint64_t m_generation{0};
};

}  // namespace molessh
