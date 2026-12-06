#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>

#include "molessh/common.hpp"

struct utp_stream;

namespace molessh {

class Session {
public:
    using CloseCallback = std::function<void(Session*)>;

    virtual ~Session() = default;

    virtual bool start() = 0;
    virtual void stop() = 0;
    virtual void handleUtpData(const uint8_t* data, size_t length) = 0;
    virtual void handleInputEof() { stop(); }
    [[nodiscard]] virtual bool canReadInput() const noexcept { return true; }
    [[nodiscard]] virtual bool isAlive() const noexcept = 0;
    virtual void setCloseCallback(CloseCallback cb) { (void)cb; }
};

}  // namespace molessh
