#include "molessh/protocol.hpp"
#include "molessh/mux_frame.hpp"
#include "molessh/forward_spec.hpp"
#include "molessh/mux_receive_window.hpp"
#include "molessh/mux_channel.hpp"
#include "molessh/mux_session.hpp"
#include "molessh/forward_listeners.hpp"
#include "molessh/forward_target.hpp"
#include "molessh/forward_socket.hpp"
#include "molessh/forward_acl.hpp"
#include "molessh/forward_server.hpp"
#include <event2/event.h>
#include <event2/bufferevent.h>
#include <catch2/catch.hpp>

#include <cstdint>
#include <vector>

TEST_CASE("Forward server resumes input after the control queue is blocked", "[forward]") {
    using namespace molessh;
    class BlockedStream final : public IMoleStream {
    public:
        bool blocked = true;
        std::function<void()> writable;
        std::vector<uint8_t> output;
        StreamTransportType transportType() const noexcept override { return StreamTransportType::kTcp; }
        uint32_t streamId() const noexcept override { return 1; }
        utp_status_t read(void*, size_t, size_t* n) override { *n = 0; return UTP_STATUS_WOULD_BLOCK; }
        utp_status_t write(const void* data, size_t n) override {
            if (blocked) return UTP_STATUS_WOULD_BLOCK;
            auto* bytes = static_cast<const uint8_t*>(data);
            output.insert(output.end(), bytes, bytes + n);
            return UTP_STATUS_OK;
        }
        void setOnReadable(std::function<void()>) override {}
        void setOnWritable(std::function<void()> cb) override { writable = std::move(cb); }
        void setOnClosed(std::function<void()>) override {}
        void shutdown(bool) override {}
        void close() override {}
        bool isClosed() const noexcept override { return false; }
    };
    auto* base = event_base_new(); REQUIRE(base != nullptr);
    auto stream = std::make_shared<BlockedStream>();
    ForwardAcl acl; std::string error;
    REQUIRE(acl.configure({}, {}, error));
    bool resumed = false;
    auto server = std::make_shared<ForwardServer>(base, stream, [](Session*) {}, [](const std::string&) {},
                                                   std::move(acl), [&] { resumed = true; });
    REQUIRE(server->start());
    MuxFrame hello{MuxFrameType::kHello, 0, {0, 1, 0, 0, 0, 0, 0, 64, 0, 32, 0, 0}};
    auto bytes = hello.serialize(); server->handleUtpData(bytes.data(), bytes.size());
    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
    for (uint32_t id = 1; server->canReadInput() && id < 1000; id += 2) {
        bytes = MuxFrame{MuxFrameType::kOpenForward, id, open}.serialize();
        server->handleUtpData(bytes.data(), bytes.size());
        REQUIRE(server->isAlive());
    }
    REQUIRE_FALSE(server->canReadInput());
    event_base_loop(base, EVLOOP_NONBLOCK);
    REQUIRE_FALSE(resumed);
    stream->blocked = false;
    REQUIRE(static_cast<bool>(stream->writable));
    stream->writable();
    event_base_loop(base, EVLOOP_NONBLOCK);
    REQUIRE(resumed);
    REQUIRE(server->canReadInput());
    REQUIRE(server->isAlive());
    server->stop(); server.reset(); event_base_free(base);
}

TEST_CASE("Forward ACL requires an allowed address and port", "[forward]") {
    molessh::ForwardAcl acl;
    std::string error;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    REQUIRE(evutil_inet_pton(AF_INET, "192.168.3.42", &address.sin_addr) == 1);
    REQUIRE_FALSE(acl.permits(reinterpret_cast<sockaddr*>(&address), 8080));
    REQUIRE(acl.configure({"127.0.0.1", "192.168.3.0/24", "::1/128"}, {"22", "8000-9000"}, error));
    REQUIRE(acl.permits(reinterpret_cast<sockaddr*>(&address), 8080));
    REQUIRE_FALSE(acl.permits(reinterpret_cast<sockaddr*>(&address), 3306));
    REQUIRE(evutil_inet_pton(AF_INET, "192.168.4.42", &address.sin_addr) == 1);
    REQUIRE_FALSE(acl.permits(reinterpret_cast<sockaddr*>(&address), 8080));
    sockaddr_in6 mapped{};
    mapped.sin6_family = AF_INET6;
    REQUIRE(evutil_inet_pton(AF_INET6, "::ffff:192.168.3.42", &mapped.sin6_addr) == 1);
    REQUIRE(acl.permits(reinterpret_cast<sockaddr*>(&mapped), 8080));
    REQUIRE_FALSE(acl.configure({"192.168.3.0/33"}, {"22"}, error));
    REQUIRE_FALSE(acl.permits(reinterpret_cast<sockaddr*>(&mapped), 22));
    REQUIRE_FALSE(acl.configure({"*"}, {"0-65535"}, error));
}

TEST_CASE("Forward socket bridges mux traffic and delays EOF until data drains", "[forward]") {
    using namespace molessh;
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    evutil_socket_t a[2], b[2];
    REQUIRE(evutil_socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0);
    REQUIRE(evutil_socketpair(AF_UNIX, SOCK_STREAM, 0, b) == 0);
    REQUIRE(evutil_make_socket_nonblocking(a[0]) == 0);
    REQUIRE(evutil_make_socket_nonblocking(b[0]) == 0);
    std::shared_ptr<ForwardSocket> clientSocket, serverSocket;
    MuxSession client(MuxSession::Role::kClient, [&](const MuxFrame& f) {
        return !clientSocket || (f.type == MuxFrameType::kData || f.type == MuxFrameType::kEof ||
                                 f.type == MuxFrameType::kClose || f.type == MuxFrameType::kWindowUpdate
                                     ? clientSocket->onFrame(f) : true);
    });
    MuxSession server(MuxSession::Role::kServer, [&](const MuxFrame& f) {
        return !serverSocket || (f.type == MuxFrameType::kData || f.type == MuxFrameType::kEof ||
                                 f.type == MuxFrameType::kClose || f.type == MuxFrameType::kWindowUpdate
                                     ? serverSocket->onFrame(f) : true);
    });
    auto transfer = [](MuxSession& from, MuxSession& to) {
        std::vector<uint8_t> data;
        while (from.nextOutput(data)) {
            REQUIRE(to.receive(data.data(), data.size()));
            from.outputSent();
        }
    };
    REQUIRE(client.start()); REQUIRE(server.start());
    transfer(client, server); transfer(server, client);
    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
    REQUIRE(client.open(1, open)); transfer(client, server);
    REQUIRE(server.accept(1)); transfer(server, client);
    auto* bevA = bufferevent_socket_new(base, a[1], BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    auto* bevB = bufferevent_socket_new(base, b[1], BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    REQUIRE(bevA != nullptr); REQUIRE(bevB != nullptr);
    clientSocket = ForwardSocket::Create(bevA, client, 1, [] {}, [] {});
    serverSocket = ForwardSocket::Create(bevB, server, 1, [] {}, [] {});
    REQUIRE(clientSocket != nullptr); REQUIRE(serverSocket != nullptr);
    const std::string payload = "forward bridge payload";
    const std::string reply = "reverse direction";
    REQUIRE(send(a[0], payload.data(), static_cast<int>(payload.size()), 0) == static_cast<int>(payload.size()));
    REQUIRE(send(b[0], reply.data(), static_cast<int>(reply.size()), 0) == static_cast<int>(reply.size()));
#if defined(MOLESSH_OS_WINDOWS)
    REQUIRE(shutdown(a[0], SD_SEND) == 0);
#else
    REQUIRE(shutdown(a[0], SHUT_WR) == 0);
#endif
    std::string received;
    std::string reverseReceived;
    bool eof = false;
    for (int i = 0; i < 100 && (!eof || reverseReceived.size() < reply.size()); ++i) {
        event_base_loop(base, EVLOOP_NONBLOCK);
        transfer(client, server);
        transfer(server, client);
        char buffer[128];
        const int n = static_cast<int>(recv(b[0], buffer, sizeof(buffer), 0));
        if (n > 0) received.append(buffer, n);
        else if (n == 0) eof = true;
        const int reverse = static_cast<int>(recv(a[0], buffer, sizeof(buffer), 0));
        if (reverse > 0) reverseReceived.append(buffer, reverse);
    }
    REQUIRE(received == payload);
    REQUIRE(reverseReceived == reply);
    REQUIRE(eof);
    clientSocket->stop(); serverSocket->stop();
    clientSocket.reset(); serverSocket.reset();
    evutil_closesocket(a[0]); evutil_closesocket(b[0]);
    event_base_free(base);
}

TEST_CASE("Forward target connects asynchronously and transfers socket ownership", "[forward]") {
    using namespace molessh;
    auto listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(listener != EVUTIL_INVALID_SOCKET);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    REQUIRE(listen(listener, 8) == 0);
    socklen_t addrSize = sizeof(addr);
    REQUIRE(getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &addrSize) == 0);
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    {
        ForwardTarget target(base);
        bufferevent* connected = nullptr;
        bool called = false;
        std::string error;
        REQUIRE(target.start("127.0.0.1", ntohs(addr.sin_port), [&](bool ok, const std::string&) {
            called = true;
            if (ok) connected = target.release();
            event_base_loopbreak(base);
        }, error));
        timeval limit{2, 0};
        REQUIRE(event_base_loopexit(base, &limit) == 0);
        event_base_dispatch(base);
        REQUIRE(called);
        REQUIRE(connected != nullptr);
        bufferevent_free(connected);
    }
    event_base_free(base);
    evutil_closesocket(listener);
}

TEST_CASE("Forward target retries an allowed IPv4 address after IPv6 refusal", "[forward]") {
    using namespace molessh;
    auto listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(listener != EVUTIL_INVALID_SOCKET);
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    REQUIRE(listen(listener, 8) == 0);
    socklen_t size = sizeof(addr);
    REQUIRE(getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &size) == 0);
    ForwardAcl acl; std::string error;
    REQUIRE(acl.configure({"::1", "127.0.0.1"}, {std::to_string(ntohs(addr.sin_port))}, error));
    auto* base = event_base_new(); REQUIRE(base != nullptr);
    {
        ForwardTarget target(base); bool success = false; bufferevent* connected = nullptr;
        REQUIRE(target.start("localhost", ntohs(addr.sin_port), [&](bool ok, const std::string&) {
            success = ok;
            if (ok) connected = target.release();
            event_base_loopbreak(base);
        }, error, 3000, &acl));
        timeval limit{4, 0}; REQUIRE(event_base_loopexit(base, &limit) == 0);
        event_base_dispatch(base);
        REQUIRE(success); REQUIRE(connected != nullptr);
        sockaddr_storage peer{}; socklen_t peerLen = sizeof(peer);
        REQUIRE(getpeername(bufferevent_getfd(connected), reinterpret_cast<sockaddr*>(&peer), &peerLen) == 0);
        REQUIRE(peer.ss_family == AF_INET);
        bufferevent_free(connected);
    }
    event_base_free(base); evutil_closesocket(listener);
}

TEST_CASE("Forward target cancellation suppresses callbacks", "[forward]") {
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    {
        molessh::ForwardTarget target(base);
        bool called = false;
        std::string error;
        REQUIRE(target.start("127.0.0.1", 9, [&](bool, const std::string&) { called = true; }, error));
        target.cancel();
        event_base_loop(base, EVLOOP_NONBLOCK);
        REQUIRE_FALSE(called);
    }
    event_base_free(base);
}

TEST_CASE("Forward target filters resolved DNS addresses before connecting", "[forward]") {
    molessh::ForwardAcl acl;
    std::string error;
    REQUIRE(acl.configure({"192.0.2.0/24"}, {"1-65535"}, error));
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    {
        molessh::ForwardTarget target(base);
        bool called = false;
        bool connected = true;
        std::string reason;
        REQUIRE(target.start("localhost", 22, [&](bool ok, const std::string& why) {
            called = true;
            connected = ok;
            reason = why;
            event_base_loopbreak(base);
        }, error, 2000, &acl));
        timeval limit{3, 0};
        REQUIRE(event_base_loopexit(base, &limit) == 0);
        event_base_dispatch(base);
        REQUIRE(called);
        REQUIRE_FALSE(connected);
        REQUIRE(reason == "target denied by forwarding policy");
    }
    event_base_free(base);
}

TEST_CASE("Forward target cancels pending DNS without calling the owner", "[forward]") {
    molessh::ForwardAcl acl;
    std::string error;
    REQUIRE(acl.configure({"127.0.0.0/8"}, {"22"}, error));
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    bool called = false;
    {
        molessh::ForwardTarget target(base);
        REQUIRE(target.start("forward-cancel.invalid", 22,
            [&](bool, const std::string&) { called = true; }, error, 2000, &acl));
        target.cancel();
    }
    event_base_loop(base, EVLOOP_NONBLOCK);
    REQUIRE_FALSE(called);
    event_base_free(base);
}

TEST_CASE("Forward target reports connection failure once", "[forward]") {
    auto probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(probe != EVUTIL_INVALID_SOCKET);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(bind(probe, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t size = sizeof(addr);
    REQUIRE(getsockname(probe, reinterpret_cast<sockaddr*>(&addr), &size) == 0);
    evutil_closesocket(probe);
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    {
        molessh::ForwardTarget target(base);
        int calls = 0;
        bool connected = true;
        std::string reason;
        std::string error;
        REQUIRE(target.start("127.0.0.1", ntohs(addr.sin_port), [&](bool ok, const std::string& why) {
            ++calls;
            connected = ok;
            reason = why;
            event_base_loopbreak(base);
        }, error));
        // Windows 上本地连接拒绝可能恰好需要约 2 秒，预留事件调度余量。
        timeval limit{5, 0};
        REQUIRE(event_base_loopexit(base, &limit) == 0);
        event_base_dispatch(base);
        REQUIRE(calls == 1);
        REQUIRE_FALSE(connected);
        REQUIRE_FALSE(reason.empty());
        REQUIRE(target.release() == nullptr);
        event_base_loop(base, EVLOOP_NONBLOCK);
        REQUIRE(calls == 1);
    }
    event_base_free(base);
}

TEST_CASE("Forward listener failure rolls back earlier bindings", "[forward]") {
    using namespace molessh;
    auto reserve = []() {
        auto fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        REQUIRE(fd != EVUTIL_INVALID_SOCKET);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        socklen_t size = sizeof(addr);
        REQUIRE(getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &size) == 0);
        return std::make_pair(fd, ntohs(addr.sin_port));
    };
    auto first = reserve();
    auto blocked = reserve();
    evutil_closesocket(first.first);
    event_base* base = event_base_new();
    REQUIRE(base != nullptr);
    {
        ForwardListeners listeners(base);
        const std::vector<ForwardSpec> specs{{"127.0.0.1", first.second, "localhost", 22},
                                             {"127.0.0.1", blocked.second, "localhost", 22}};
        std::string error;
        auto accept = [](size_t, evutil_socket_t fd) { evutil_closesocket(fd); };
        REQUIRE_FALSE(listeners.start(specs, accept, {}, error));
        REQUIRE_FALSE(error.empty());
        REQUIRE(listeners.start({specs[0]}, accept, {}, error));
        listeners.stop();
    }
    event_base_free(base);
    evutil_closesocket(blocked.first);
}

TEST_CASE("Forward listener accepts a local connection", "[forward]") {
    using namespace molessh;
    auto probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(probe != EVUTIL_INVALID_SOCKET);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(bind(probe, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    socklen_t size = sizeof(address);
    REQUIRE(getsockname(probe, reinterpret_cast<sockaddr*>(&address), &size) == 0);
    const auto port = ntohs(address.sin_port);
    evutil_closesocket(probe);
    event_base* base = event_base_new();
    REQUIRE(base != nullptr);
    {
        ForwardListeners listeners(base);
        bool accepted = false;
        std::string error;
        REQUIRE(listeners.start({{"127.0.0.1", port, "localhost", 22}},
            [&](size_t index, evutil_socket_t fd) {
                accepted = index == 0;
                evutil_closesocket(fd);
            }, {}, error));
        auto client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        REQUIRE(client != EVUTIL_INVALID_SOCKET);
        REQUIRE(connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
        REQUIRE(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) >= 0);
        REQUIRE(accepted);
        evutil_closesocket(client);
    }
    event_base_free(base);
}

TEST_CASE("Mux sessions negotiate and transfer independently flow controlled data", "[mux]") {
    using namespace molessh;
    std::vector<MuxFrame> clientEvents;
    std::vector<MuxFrame> serverEvents;
    MuxSession client(MuxSession::Role::kClient, [&](const MuxFrame& f) { clientEvents.push_back(f); return true; });
    MuxSession server(MuxSession::Role::kServer, [&](const MuxFrame& f) { serverEvents.push_back(f); return true; });
    auto transfer = [](MuxSession& a, MuxSession& b) {
        std::vector<uint8_t> bytes;
        while (a.nextOutput(bytes)) {
            const size_t half = bytes.size() / 2;
            REQUIRE(b.receive(bytes.data(), half));
            REQUIRE(b.receive(bytes.data() + half, bytes.size() - half));
            a.outputSent();
        }
    };
    REQUIRE(server.start());
    REQUIRE(client.start());
    transfer(client, server);
    transfer(server, client);
    REQUIRE(client.ready());
    REQUIRE(server.ready());
    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 4, 't', 'e', 's', 't'};
    REQUIRE(client.open(1, open));
    transfer(client, server);
    REQUIRE(server.accept(1));
    transfer(server, client);
    const uint8_t payload[] = {'a', 'b', 'c'};
    REQUIRE(client.sendData(1, payload, sizeof(payload)));
    REQUIRE(client.eof(1));
    transfer(client, server);
    REQUIRE(serverEvents[serverEvents.size() - 2].type == MuxFrameType::kData);
    REQUIRE(serverEvents.back().type == MuxFrameType::kEof);
    REQUIRE(server.drain(1, sizeof(payload), true));
    transfer(server, client);
    REQUIRE(client.close(1, 0));
    transfer(client, server);
    transfer(server, client);
    REQUIRE_FALSE(client.open(1, open));
    REQUIRE(client.open(3, open));
}

TEST_CASE("Mux selected output survives later control messages", "[mux]") {
    using namespace molessh;
    MuxSession client(MuxSession::Role::kClient, {});
    MuxSession server(MuxSession::Role::kServer, {});
    auto moveOne = [](MuxSession& a, MuxSession& b) {
        std::vector<uint8_t> bytes;
        REQUIRE(a.nextOutput(bytes));
        REQUIRE(b.receive(bytes.data(), bytes.size()));
        a.outputSent();
    };
    REQUIRE(client.start());
    REQUIRE(server.start());
    moveOne(client, server);
    moveOne(server, client);
    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
    REQUIRE(client.open(1, open));
    moveOne(client, server);
    REQUIRE(server.accept(1));
    moveOne(server, client);
    const uint8_t data[] = {42};
    REQUIRE(client.sendData(1, data, sizeof(data)));
    std::vector<uint8_t> selected;
    REQUIRE(client.nextOutput(selected));
    REQUIRE(client.open(3, open));
    std::vector<uint8_t> repeated;
    REQUIRE(client.nextOutput(repeated));
    REQUIRE(repeated == selected);
    REQUIRE(server.receive(selected.data(), selected.size()));
    client.outputSent();
    REQUIRE(client.nextOutput(repeated));
    REQUIRE(repeated[0] == static_cast<uint8_t>(MuxFrameType::kOpenForward));
}

TEST_CASE("Mux reserves ordered space for EOF and CLOSE under data congestion", "[mux]") {
    using namespace molessh;
    MuxSession client(MuxSession::Role::kClient, {}), server(MuxSession::Role::kServer, {});
    auto transfer = [](MuxSession& from, MuxSession& to) {
        std::vector<uint8_t> bytes;
        while (from.nextOutput(bytes)) { REQUIRE(to.receive(bytes.data(), bytes.size())); from.outputSent(); }
    };
    REQUIRE(client.start()); REQUIRE(server.start()); transfer(client, server); transfer(server, client);
    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
    std::vector<uint8_t> payload(16384, 'd');
    for (uint32_t id = 1; id <= 63; id += 2) {
        REQUIRE(client.open(id, open)); transfer(client, server);
        REQUIRE(server.accept(id)); transfer(server, client);
    }
    for (uint32_t id = 1; id <= 63; id += 2) {
        const auto count = (std::min)(payload.size(), client.sendCapacity(id));
        if (count) REQUIRE(client.sendData(id, payload.data(), count));
    }
    REQUIRE(client.sendCapacity(1) == 0);
    REQUIRE(client.eof(1));
    REQUIRE(client.close(1, 0));
    std::vector<uint8_t> wire;
    bool seenData = false, seenEof = false, seenClose = false;
    while (client.nextOutput(wire)) {
        MuxFrame frame; size_t consumed = 0;
        REQUIRE(MuxFrame::Parse(wire.data(), wire.size(), frame, consumed) == ProtocolParseStatus::kOk);
        if (frame.channelId == 1) {
            if (frame.type == MuxFrameType::kData) { REQUIRE_FALSE(seenEof); seenData = true; }
            if (frame.type == MuxFrameType::kEof) { REQUIRE(seenData); seenEof = true; }
            if (frame.type == MuxFrameType::kClose) { REQUIRE(seenEof); seenClose = true; }
        }
        client.outputSent();
    }
    REQUIRE(seenClose);
}

TEST_CASE("Mux close acknowledgements do not dispatch to an already removed local socket", "[mux]") {
    using namespace molessh;
    bool clientCloseDelivered = false;
    MuxSession client(MuxSession::Role::kClient, [&](const MuxFrame& f) {
        if (f.type == MuxFrameType::kClose) { clientCloseDelivered = true; return false; }
        return true;
    });
    MuxSession server(MuxSession::Role::kServer, {});
    auto transfer = [](MuxSession& from, MuxSession& to) {
        std::vector<uint8_t> bytes;
        while (from.nextOutput(bytes)) {
            REQUIRE(to.receive(bytes.data(), bytes.size()));
            from.outputSent();
        }
    };
    REQUIRE(client.start()); REQUIRE(server.start());
    transfer(client, server); transfer(server, client);
    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
    REQUIRE(client.open(1, open)); transfer(client, server);
    REQUIRE(server.accept(1)); transfer(server, client);
    REQUIRE(client.close(1, 0));
    transfer(client, server); transfer(server, client);
    REQUIRE_FALSE(clientCloseDelivered);
    REQUIRE(client.ready());
    REQUIRE(client.open(3, open));
}

TEST_CASE("Forward socket drains queued data before a normal peer close", "[forward]") {
    using namespace molessh;
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    evutil_socket_t pair[2];
    REQUIRE(evutil_socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    REQUIRE(evutil_make_socket_nonblocking(pair[0]) == 0);
    std::shared_ptr<ForwardSocket> socket;
    MuxSession client(MuxSession::Role::kClient, [&](const MuxFrame& frame) {
        if (socket && (frame.type == MuxFrameType::kData || frame.type == MuxFrameType::kEof ||
                       frame.type == MuxFrameType::kClose || frame.type == MuxFrameType::kWindowUpdate))
            return socket->onFrame(frame);
        return true;
    });
    MuxSession server(MuxSession::Role::kServer, {});
    auto transfer = [](MuxSession& from, MuxSession& to) {
        std::vector<uint8_t> bytes;
        while (from.nextOutput(bytes)) {
            REQUIRE(to.receive(bytes.data(), bytes.size()));
            from.outputSent();
        }
    };
    REQUIRE(client.start()); REQUIRE(server.start());
    transfer(client, server); transfer(server, client);
    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
    REQUIRE(client.open(1, open)); transfer(client, server);
    REQUIRE(server.accept(1)); transfer(server, client);
    auto* bev = bufferevent_socket_new(base, pair[1], BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    REQUIRE(bev != nullptr);
    socket = ForwardSocket::Create(bev, client, 1, [] {}, [] {});
    REQUIRE(socket != nullptr);
    const std::string payload(4096, 'x');
    REQUIRE(server.sendData(1, reinterpret_cast<const uint8_t*>(payload.data()), payload.size()));
    REQUIRE(server.eof(1));
    REQUIRE(server.close(1, 0));
    transfer(server, client);
    std::string received;
    bool eof = false;
    for (int i = 0; i < 100 && !eof; ++i) {
        event_base_loop(base, EVLOOP_NONBLOCK);
        char bytes[8192];
        const int n = static_cast<int>(recv(pair[0], bytes, sizeof(bytes), 0));
        if (n > 0) received.append(bytes, n);
        else if (n == 0) eof = true;
    }
    REQUIRE(received == payload);
    REQUIRE(eof);
    REQUIRE(client.ready());
    socket.reset();
    evutil_closesocket(pair[0]);
    event_base_free(base);
}

TEST_CASE("Mux tolerates local cancellation while an open response is in flight", "[mux]") {
    using namespace molessh;
    for (bool accept : {false, true}) {
        MuxSession client(MuxSession::Role::kClient, {});
        MuxSession server(MuxSession::Role::kServer, {});
        auto moveOne = [](MuxSession& from, MuxSession& to) {
            std::vector<uint8_t> bytes;
            REQUIRE(from.nextOutput(bytes));
            REQUIRE(to.receive(bytes.data(), bytes.size()));
            from.outputSent();
        };
        REQUIRE(client.start());
        REQUIRE(server.start());
        moveOne(client, server);
        moveOne(server, client);
        const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
        REQUIRE(client.open(1, open));
        moveOne(client, server);
        if (accept) REQUIRE(server.accept(1));
        else REQUIRE(server.reject(1, 1, "unreachable"));
        REQUIRE(client.close(1, 1));
        moveOne(server, client);
        moveOne(client, server);
        if (accept) moveOne(server, client);
        REQUIRE(client.ready());
        REQUIRE(server.ready());
        REQUIRE(client.open(3, open));
    }
}

TEST_CASE("Mux channel respects credit and half-close boundaries", "[mux]") {
    molessh::MuxChannel channel;
    REQUIRE_FALSE(channel.sent(1));
    REQUIRE(channel.opened(16384, 16384));
    REQUIRE_FALSE(channel.opened(16384));
    REQUIRE(channel.sent(12000));
    REQUIRE_FALSE(channel.sent(4385));
    REQUIRE_FALSE(channel.addCredit(12001));
    REQUIRE(channel.addCredit(12000));
    REQUIRE(channel.sendCredit() == 16384);
    REQUIRE(channel.receivedEof());
    REQUIRE_FALSE(channel.receivedEof());
    REQUIRE(channel.sent(1));
    REQUIRE(channel.sentEof());
    REQUIRE_FALSE(channel.sent(1));
    channel.close();
    REQUIRE_FALSE(channel.addCredit(1));
    channel.closed();
    REQUIRE(channel.state() == molessh::MuxChannel::State::kClosed);
}

TEST_CASE("Mux receive reservations survive close until the peer is finished", "[mux]") {
    molessh::MuxReceiveWindow window(32768);
    REQUIRE(window.open(1, 16384));
    REQUIRE(window.open(3, 16384));
    REQUIRE_FALSE(window.open(5, 1));
    REQUIRE(window.threshold(1) == 8192);
    REQUIRE(window.received(1, 10000));
    REQUIRE_FALSE(window.received(1, 6385));
    REQUIRE(window.drained(1, 9000));
    REQUIRE(window.pending(1) == 9000);
    REQUIRE_FALSE(window.returned(1, 9001));
    REQUIRE(window.returned(1, 9000));
    REQUIRE(window.received(1, 15384));
    REQUIRE(window.closeLocally(1));
    REQUIRE_FALSE(window.returned(1, 1));
    REQUIRE(window.reserved() == 32768);
    REQUIRE_FALSE(window.open(5, 1));
    REQUIRE_FALSE(window.peerClosed(1));
    REQUIRE(window.drained(1, 16384));
    REQUIRE(window.peerClosed(1));
    REQUIRE(window.open(5, 16384));
    REQUIRE(window.reserved() == 32768);
}

TEST_CASE("Forward specifications validate addresses and ports", "[forward]") {
    molessh::ForwardSpec spec;
    std::string error;
    REQUIRE(molessh::ParseForwardSpec("18080:example.com:443", spec, error));
    REQUIRE(spec.bindAddress == "127.0.0.1");
    REQUIRE(spec.localPort == 18080);
    REQUIRE(spec.targetHost == "example.com");
    REQUIRE(spec.targetPort == 443);
    REQUIRE(molessh::ParseForwardSpec("[::1]:1234:[2001:db8::1]:80", spec, error));
    REQUIRE(spec.bindAddress == "::1");
    REQUIRE(spec.targetHost == "2001:db8::1");
    for (const std::string bad : {"", "0:host:80", "65536:host:80", "42:host:0", "42::80",
                                   "[bad]:22:host:80", "[::1:22:host:80", "42:host:80:",
                                   "42:bad host:80", "42:host:-1"}) {
        INFO(bad);
        REQUIRE_FALSE(molessh::ParseForwardSpec(bad, spec, error));
        REQUIRE_FALSE(error.empty());
    }
}

TEST_CASE("Mux frame parsing rejects malformed headers and handles fragmentation", "[mux]") {
    using namespace molessh;
    MuxFrame original{MuxFrameType::kData, 3, {0, 1, 2, 255}};
    const auto bytes = original.serialize();
    REQUIRE((bytes == std::vector<uint8_t>{6, 0, 0, 0, 0, 3, 0, 0, 0, 4, 0, 1, 2, 255}));
    MuxFrame parsed{};
    size_t consumed = 0;
    for (size_t i = 0; i < bytes.size(); ++i) {
        REQUIRE(MuxFrame::Parse(bytes.data(), i, parsed, consumed) == ProtocolParseStatus::kNeedMoreData);
        REQUIRE(consumed == 0);
    }
    auto combined = bytes;
    combined.insert(combined.end(), bytes.begin(), bytes.end());
    REQUIRE(MuxFrame::Parse(combined.data(), combined.size(), parsed, consumed) == ProtocolParseStatus::kOk);
    REQUIRE(consumed == bytes.size());
    REQUIRE(parsed.type == original.type);
    REQUIRE(parsed.channelId == original.channelId);
    REQUIRE(parsed.payload == original.payload);

    auto invalid = bytes;
    invalid[0] = 42;
    REQUIRE(MuxFrame::Parse(invalid.data(), invalid.size(), parsed, consumed) == ProtocolParseStatus::kInvalid);
    invalid = bytes;
    invalid[1] = 1;
    REQUIRE(MuxFrame::Parse(invalid.data(), invalid.size(), parsed, consumed) == ProtocolParseStatus::kInvalid);
    invalid = bytes;
    invalid[5] = 2;
    REQUIRE(MuxFrame::Parse(invalid.data(), invalid.size(), parsed, consumed) == ProtocolParseStatus::kInvalid);
    invalid = bytes;
    invalid[6] = 0xff;
    REQUIRE(MuxFrame::Parse(invalid.data(), kMuxHeaderSize, parsed, consumed) == ProtocolParseStatus::kInvalid);
    REQUIRE_FALSE((MuxFrame{MuxFrameType::kEof, 1, {1}}.serialize().size()));
    REQUIRE_FALSE((MuxFrame{MuxFrameType::kData, 0, {1}}.serialize().size()));
    REQUIRE_FALSE((MuxFrame{MuxFrameType::kHello, 1, std::vector<uint8_t>(12)}.serialize().size()));
    REQUIRE_FALSE((MuxFrame{MuxFrameType::kOpenForward, 1, std::vector<uint8_t>(8)}.serialize().size()));
    REQUIRE_FALSE((MuxFrame{MuxFrameType::kData, 1, std::vector<uint8_t>(kMuxMaxPayloadSize + 1)}.serialize().size()));
    const auto largest = MuxFrame{MuxFrameType::kData, 1, std::vector<uint8_t>(kMuxMaxPayloadSize, 42)}.serialize();
    REQUIRE(MuxFrame::Parse(largest.data(), largest.size(), parsed, consumed) == ProtocolParseStatus::kOk);
    REQUIRE(parsed.payload.size() == kMuxMaxPayloadSize);
    MuxFrame open{MuxFrameType::kOpenForward, 1, {0, 80, 0, 0, 64, 0, 0, 4, 't', 'e', 's', 't'}};
    REQUIRE(open.validPayload());
    auto openBytes = open.serialize();
    REQUIRE(MuxFrame::Parse(openBytes.data(), openBytes.size(), parsed, consumed) == ProtocolParseStatus::kOk);
    openBytes[kMuxHeaderSize + 7] = 5;
    REQUIRE(MuxFrame::Parse(openBytes.data(), openBytes.size(), parsed, consumed) == ProtocolParseStatus::kInvalid);
    REQUIRE_FALSE((MuxFrame{MuxFrameType::kWindowUpdate, 1, {0, 0, 0, 0}}.validPayload()));
}

TEST_CASE("handshake_response_test", "[regression]") {
    const molessh::HandshakeResponse expected{molessh::HandshakeStatus::kSuccess, molessh::ChannelMode::kPty, "ok"};
    const auto frame = expected.serialize();
    const std::vector<uint8_t> trailing{0, 10, 13, 26, 255};
    auto input = frame;
    input.insert(input.end(), trailing.begin(), trailing.end());

    molessh::HandshakeResponse parsed{};
    std::vector<uint8_t> remaining;
    REQUIRE(molessh::HandshakeResponse::DeserializeWithTrailing(input, parsed, remaining));
    REQUIRE(parsed.status == expected.status);
    REQUIRE(parsed.negotiatedMode == expected.negotiatedMode);
    REQUIRE(parsed.message == expected.message);
    REQUIRE(remaining == trailing);

    input.assign(frame.begin(), frame.end() - 1);
    REQUIRE_FALSE(molessh::HandshakeResponse::DeserializeWithTrailing(input, parsed, remaining));
    input = frame;
    REQUIRE(molessh::HandshakeResponse::DeserializeWithTrailing(input, parsed, remaining));
    REQUIRE(remaining.empty());

    // Test HandshakeRequest v2 with token
    molessh::HandshakeRequest reqExpected{};
    reqExpected.mode = molessh::ChannelMode::kPty;
    reqExpected.rows = 40;
    reqExpected.cols = 120;
    reqExpected.targetHost = "127.0.0.1";
    reqExpected.targetPort = 22;
    reqExpected.authToken = "secret_token_abc123";

    const auto reqFrame = reqExpected.serialize();
    REQUIRE(reqFrame[2] == molessh::kProtocolVersion);

    molessh::HandshakeRequest reqParsed{};
    size_t consumed = 0;
    REQUIRE(molessh::HandshakeRequest::Deserialize(reqFrame.data(), reqFrame.size(), reqParsed, consumed));
    REQUIRE(consumed == reqFrame.size());
    REQUIRE(reqParsed.mode == reqExpected.mode);
    REQUIRE(reqParsed.rows == reqExpected.rows);
    REQUIRE(reqParsed.cols == reqExpected.cols);
    REQUIRE(reqParsed.targetHost == reqExpected.targetHost);
    REQUIRE(reqParsed.authToken == reqExpected.authToken);

    // Fragmentation safety: every truncated prefix (including right after hostLen or partial tokenLen) must NOT parse!
    for (size_t prefixLen = 0; prefixLen < reqFrame.size(); ++prefixLen) {
        molessh::HandshakeRequest partial{};
        size_t partialConsumed = 999;
        REQUIRE(molessh::HandshakeRequest::Parse(reqFrame.data(), prefixLen, partial, partialConsumed) ==
                molessh::ProtocolParseStatus::kNeedMoreData);
        REQUIRE(partialConsumed == 0);
    }

    // Both supported versions contain the token length field.
    std::vector<uint8_t> legacyFrame = reqFrame;
    legacyFrame[2] = molessh::kProtocolVersionDraft;
    molessh::HandshakeRequest legacyParsed{};
    consumed = 0;
    REQUIRE(molessh::HandshakeRequest::Parse(legacyFrame.data(), legacyFrame.size(), legacyParsed, consumed) ==
            molessh::ProtocolParseStatus::kOk);
    REQUIRE(consumed == legacyFrame.size());
    REQUIRE(legacyParsed.authToken == reqExpected.authToken);
    REQUIRE(legacyParsed.targetHost == reqExpected.targetHost);

    // Invalid frames must return kInvalid immediately
    {
        auto badMagic = reqFrame;
        badMagic[0] = 0x00;
        REQUIRE(molessh::HandshakeRequest::Parse(badMagic.data(), badMagic.size(), reqParsed, consumed) ==
                molessh::ProtocolParseStatus::kInvalid);

        auto badVer = reqFrame;
        badVer[2] = 0x7F;
        REQUIRE(molessh::HandshakeRequest::Parse(badVer.data(), badVer.size(), reqParsed, consumed) ==
                molessh::ProtocolParseStatus::kInvalid);

        auto hugeHost = reqFrame;
        hugeHost[10] = 0x01;
        hugeHost[11] = 0x00;  // 256 > kMaxHandshakeHostLen (255)
        REQUIRE(molessh::HandshakeRequest::Parse(hugeHost.data(), hugeHost.size(), reqParsed, consumed) ==
                molessh::ProtocolParseStatus::kInvalid);
    }
}

TEST_CASE("SSH response reports the actual target port", "[protocol]") {
    molessh::HandshakeResponse response{molessh::HandshakeStatus::kSuccess, molessh::ChannelMode::kSsh,
                                         molessh::HandshakeResponse::SshPortMessage(2222)};
    uint16_t port = 0;
    REQUIRE(response.sshPort(port));
    REQUIRE(port == 2222);
    for (const std::string& message : {"Connected to SSH target", "Connected to SSH target; port=0",
                                       "Connected to SSH target; port=65536", "Connected to SSH target; port=22x"}) {
        response.message = message;
        REQUIRE_FALSE(response.sshPort(port));
    }
}

TEST_CASE("Forward target DNS cancellation is safe across ACL, non-ACL, and shared resolver", "[forward]") {
    using namespace molessh;
    auto* base = event_base_new();
    REQUIRE(base != nullptr);

    ForwardAcl acl;
    std::string error;
    REQUIRE(acl.configure({"127.0.0.0/8"}, {"80"}, error));

    bool called = false;
    std::weak_ptr<ForwardDnsResolver> retired;
    {
        // Non-ACL hostname path: cancelling immediately must not leak or UAF evdns_base.
        ForwardTarget target(base);
        REQUIRE(target.start("forward-nonacl-cancel.invalid", 80,
                             [&](bool, const std::string&) { called = true; }, error, 2000, nullptr));
        target.cancel();
    }
    {
        // Shared resolver with multiple concurrent pending lookups cancelled and retired.
        auto resolver = ForwardDnsResolver::Create(base);
        REQUIRE(resolver != nullptr);
        retired = resolver;
        ForwardTarget t1(base, resolver);
        ForwardTarget t2(base, resolver);
        REQUIRE(t1.start("forward-shared-1.invalid", 80,
                         [&](bool, const std::string&) { called = true; }, error, 2000, &acl));
        REQUIRE(t2.start("forward-shared-2.invalid", 80,
                         [&](bool, const std::string&) { called = true; }, error, 2000, nullptr));
        t1.cancel();
        t2.cancel();
        resolver->retire();
    }

    timeval tv{0, 50000};
    REQUIRE(event_base_loopexit(base, &tv) == 0);
    event_base_dispatch(base);
    REQUIRE_FALSE(called);
    REQUIRE(retired.expired());
    event_base_free(base);
}

TEST_CASE("Forward socket suppresses per-packet window updates below threshold", "[forward][mux]") {
    using namespace molessh;
    auto* base = event_base_new();
    REQUIRE(base != nullptr);
    evutil_socket_t pair[2];
    REQUIRE(evutil_socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    REQUIRE(evutil_make_socket_nonblocking(pair[0]) == 0);

    std::shared_ptr<ForwardSocket> socket;
    MuxSession client(MuxSession::Role::kClient, [&](const MuxFrame& frame) {
        if (socket && (frame.type == MuxFrameType::kData || frame.type == MuxFrameType::kEof ||
                       frame.type == MuxFrameType::kClose || frame.type == MuxFrameType::kWindowUpdate)) {
            return socket->onFrame(frame);
        }
        return true;
    });
    size_t clientWindowUpdates = 0;
    MuxSession server(MuxSession::Role::kServer, [&](const MuxFrame& frame) {
        if (frame.type == MuxFrameType::kWindowUpdate) ++clientWindowUpdates;
        return true;
    });
    auto transfer = [](MuxSession& from, MuxSession& to) {
        std::vector<uint8_t> bytes;
        while (from.nextOutput(bytes)) {
            REQUIRE(to.receive(bytes.data(), bytes.size()));
            from.outputSent();
        }
    };
    REQUIRE(client.start());
    REQUIRE(server.start());
    transfer(client, server);
    transfer(server, client);

    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
    REQUIRE(client.open(1, open));
    transfer(client, server);
    REQUIRE(server.accept(1));
    transfer(server, client);

    auto* bev = bufferevent_socket_new(base, pair[1], BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    REQUIRE(bev != nullptr);
    socket = ForwardSocket::Create(bev, client, 1, [] {}, [] {});
    REQUIRE(socket != nullptr);

    // Send 100 x 16-byte packets (1600 B < 8192 B threshold): must NOT emit WindowUpdate yet.
    const std::vector<uint8_t> small(16, 's');
    size_t receivedBytes = 0;
    for (int i = 0; i < 100; ++i) {
        REQUIRE(server.sendData(1, small.data(), small.size()));
        transfer(server, client);
        event_base_loop(base, EVLOOP_NONBLOCK);
        char buf[256];
        const int n = static_cast<int>(recv(pair[0], buf, sizeof(buf), 0));
        if (n > 0) receivedBytes += static_cast<size_t>(n);
    }
    for (int i = 0; i < 20 && receivedBytes < 1600; ++i) {
        event_base_loop(base, EVLOOP_NONBLOCK);
        char buf[1024];
        const int n = static_cast<int>(recv(pair[0], buf, sizeof(buf), 0));
        if (n > 0) receivedBytes += static_cast<size_t>(n);
    }
    REQUIRE(receivedBytes == 1600);
    transfer(client, server);
    REQUIRE(clientWindowUpdates == 0);

    // Send another 7000 bytes (total 8600 B >= 8192 B): must emit exactly 1 coalesced WindowUpdate.
    const std::vector<uint8_t> chunk(7000, 't');
    REQUIRE(server.sendData(1, chunk.data(), chunk.size()));
    transfer(server, client);
    for (int i = 0; i < 50 && receivedBytes < 8600; ++i) {
        event_base_loop(base, EVLOOP_NONBLOCK);
        char buf[8192];
        const int n = static_cast<int>(recv(pair[0], buf, sizeof(buf), 0));
        if (n > 0) receivedBytes += static_cast<size_t>(n);
    }
    REQUIRE(receivedBytes == 8600);
    transfer(client, server);
    REQUIRE(clientWindowUpdates == 1);

    socket->stop();
    socket.reset();
    evutil_closesocket(pair[0]);
    event_base_free(base);
}

TEST_CASE("Mux defers and coalesces window updates when control queue is full", "[mux]") {
    using namespace molessh;
    uint32_t totalWindowReturned = 0;
    size_t windowUpdateFrames = 0;
    MuxSession client(MuxSession::Role::kClient, [&](const MuxFrame& f) {
        if (f.type == MuxFrameType::kWindowUpdate) {
            ++windowUpdateFrames;
            const uint32_t credit = (uint32_t{f.payload[0]} << 24) | (uint32_t{f.payload[1]} << 16) |
                                    (uint32_t{f.payload[2]} << 8) | f.payload[3];
            totalWindowReturned += credit;
        }
        return true;
    });
    MuxSession server(MuxSession::Role::kServer, [](const MuxFrame&) { return true; });
    auto transfer = [](MuxSession& from, MuxSession& to) {
        std::vector<uint8_t> bytes;
        while (from.nextOutput(bytes)) {
            REQUIRE(to.receive(bytes.data(), bytes.size()));
            from.outputSent();
        }
    };
    REQUIRE(client.start());
    REQUIRE(server.start());
    transfer(client, server);
    transfer(server, client);

    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};
    for (uint32_t i = 0; i < 2; ++i) REQUIRE(client.open(2 * i + 1, open));
    transfer(client, server);
    for (uint32_t i = 0; i < 2; ++i) REQUIRE(server.accept(2 * i + 1));
    transfer(server, client);

    // Send 12000 bytes on channel 3 and 256 x 1-byte packets on channel 1 while readAllowed() is true.
    const std::vector<uint8_t> bulk(12000, 'b');
    REQUIRE(client.sendData(3, bulk.data(), bulk.size()));
    transfer(client, server);

    const uint8_t one = 'a';
    for (int i = 0; i < 256; ++i) {
        REQUIRE(client.sendData(1, &one, 1));
    }
    transfer(client, server);

    // Drain channel 1 one byte at a time with flush=true to fill m_control to its 256-frame capacity.
    for (int i = 0; i < 256; ++i) {
        REQUIRE(server.drain(1, 1, true));
    }
    REQUIRE_FALSE(server.readAllowed());

    // Now m_control is at 256! Draining channel 3 in two steps must succeed non-fatally
    // and coalesce 9000 + 3000 = 12000 into a single deferred WindowUpdate.
    totalWindowReturned = 0;
    windowUpdateFrames = 0;
    REQUIRE(server.drain(3, 9000, false));
    REQUIRE(server.drain(3, 3000, true));
    REQUIRE_FALSE(server.failed());
    REQUIRE_FALSE(server.readAllowed());

    // Drain all queued output from server to client; the deferred WindowUpdate for ch 3
    // must flush automatically with exact credit 12000 (no double-return).
    transfer(server, client);
    REQUIRE(server.readAllowed());
    REQUIRE_FALSE(server.failed());
    REQUIRE(totalWindowReturned == 256 + 12000);
    REQUIRE(windowUpdateFrames == 257);
}

TEST_CASE("Mux reserves end-frame space across 64 channels and churn", "[mux]") {
    using namespace molessh;
    auto makePair = [](MuxSession& client, MuxSession& server) {
        auto transfer = [](MuxSession& from, MuxSession& to) {
            std::vector<uint8_t> bytes;
            while (from.nextOutput(bytes)) {
                REQUIRE(to.receive(bytes.data(), bytes.size()));
                from.outputSent();
            }
        };
        REQUIRE(client.start());
        REQUIRE(server.start());
        transfer(client, server);
        transfer(server, client);
    };
    auto transfer = [](MuxSession& from, MuxSession& to) {
        std::vector<uint8_t> bytes;
        while (from.nextOutput(bytes)) {
            REQUIRE(to.receive(bytes.data(), bytes.size()));
            from.outputSent();
        }
    };
    const std::vector<uint8_t> open{0, 80, 0, 0, 64, 0, 0, 1, 'x'};

    // Case 1: 64 channels fill m_data to 512 KiB, then all 64 send both kEof and kClose.
    {
        MuxSession client(MuxSession::Role::kClient, [](const MuxFrame&) { return true; });
        MuxSession server(MuxSession::Role::kServer, [](const MuxFrame&) { return true; });
        makePair(client, server);
        for (int b = 0; b < 4; ++b) {
            for (int i = 0; i < 16; ++i) REQUIRE(client.open(2 * (b * 16 + i) + 1, open));
            transfer(client, server);
            for (int i = 0; i < 16; ++i) REQUIRE(server.accept(2 * (b * 16 + i) + 1));
            transfer(server, client);
        }
        const std::vector<uint8_t> payload(16 * 1024, 'D');
        for (int idx = 0; idx < 64; ++idx) {
            const uint32_t id = static_cast<uint32_t>(2 * idx + 1);
            const size_t cap = client.sendCapacity(id);
            if (cap > 0) REQUIRE(client.sendData(id, payload.data(), (std::min)(cap, payload.size())));
        }
        REQUIRE(client.sendCapacity(127) == 0);
        for (int idx = 0; idx < 64; ++idx) {
            const uint32_t id = static_cast<uint32_t>(2 * idx + 1);
            REQUIRE(client.eof(id));
            REQUIRE(client.close(id, 0));
        }
        transfer(client, server);
        transfer(server, client);
        REQUIRE_FALSE(client.failed());
        REQUIRE_FALSE(server.failed());
    }

    // Case 2: 32 old channels closed with kEof+kClose queued behind 512 KiB kData (m_queuedEnds=64)
    // must block new opens until drained, then reopen cleanly.
    {
        MuxSession client(MuxSession::Role::kClient, [](const MuxFrame&) { return true; });
        MuxSession server(MuxSession::Role::kServer, [](const MuxFrame&) { return true; });
        makePair(client, server);
        for (int b = 0; b < 2; ++b) {
            for (int i = 0; i < 16; ++i) REQUIRE(client.open(2 * (b * 16 + i) + 1, open));
            transfer(client, server);
            for (int i = 0; i < 16; ++i) REQUIRE(server.accept(2 * (b * 16 + i) + 1));
            transfer(server, client);
        }
        const std::vector<uint8_t> payload(16 * 1024, 'F');
        for (int idx = 0; idx < 32; ++idx) {
            const uint32_t id = static_cast<uint32_t>(2 * idx + 1);
            const size_t cap = client.sendCapacity(id);
            if (cap > 0) REQUIRE(client.sendData(id, payload.data(), cap));
            REQUIRE(client.eof(id));
            REQUIRE(client.close(id, 0));
            REQUIRE(server.close(id, 0));
        }
        transfer(server, client);
        REQUIRE_FALSE(client.open(65, open));
        transfer(client, server);
        transfer(server, client);
        REQUIRE(client.open(65, open));
        REQUIRE_FALSE(client.failed());
        REQUIRE_FALSE(server.failed());
    }
}
