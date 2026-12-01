#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int run_case(int disable_reset, int blocking)
{
    SOCKET client = INVALID_SOCKET, target = INVALID_SOCKET, sender = INVALID_SOCKET;
    struct sockaddr_in client_addr = {0}, target_addr = {0}, sender_addr = {0}, source = {0};
    int addr_len, rc, error, type, type_len;
    DWORD count = 0, bytes = 0;
    GUID guid = WSAID_WSARECVMSG;
    LPFN_WSARECVMSG recv_msg = NULL;
    WSABUF buffer;
    WSAMSG message;
    char data[128];
    u_long nonblocking = blocking ? 0u : 1u;
    DWORD timeout = 2000;
    int ok = 0;

    client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    target = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (client == INVALID_SOCKET || target == INVALID_SOCKET || sender == INVALID_SOCKET) goto done;
    client_addr.sin_family = AF_INET;
    client_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    target_addr = client_addr;
    sender_addr = client_addr;
    if (bind(client, (struct sockaddr*)&client_addr, sizeof(client_addr)) != 0 ||
        bind(target, (struct sockaddr*)&target_addr, sizeof(target_addr)) != 0 ||
        bind(sender, (struct sockaddr*)&sender_addr, sizeof(sender_addr)) != 0) goto done;
    addr_len = sizeof(client_addr);
    if (getsockname(client, (struct sockaddr*)&client_addr, &addr_len) != 0) goto done;
    addr_len = sizeof(target_addr);
    if (getsockname(target, (struct sockaddr*)&target_addr, &addr_len) != 0) goto done;
    if (closesocket(target) != 0) goto done;
    target = INVALID_SOCKET;
    if (ioctlsocket(client, FIONBIO, &nonblocking) != 0) goto done;
    if (blocking && setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout)) != 0) goto done;
    if (disable_reset) {
        BOOL enabled = FALSE;
        if (WSAIoctl(client, SIO_UDP_CONNRESET, &enabled, sizeof(enabled), NULL, 0, &count, NULL, NULL) != 0) goto done;
    }
    if (WSAIoctl(client, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid), &recv_msg, sizeof(recv_msg),
                 &count, NULL, NULL) != 0 || recv_msg == NULL) goto done;
    if (sendto(client, "probe", 5, 0, (struct sockaddr*)&target_addr, sizeof(target_addr)) != 5) goto done;

    if (!blocking) {
        fd_set read_set;
        struct timeval wait = {2, 0};
        FD_ZERO(&read_set);
        FD_SET(client, &read_set);
        rc = select(0, &read_set, NULL, NULL, &wait);
        if (rc == SOCKET_ERROR) goto done;
        if (rc == 0) {
            printf("case=%s nonblocking select=timeout\n", disable_reset ? "reset_disabled" : "default");
            if (!disable_reset) goto done;
            goto verify_socket;
        }
    }
    memset(&message, 0, sizeof(message));
    buffer.buf = data;
    buffer.len = sizeof(data);
    message.name = (struct sockaddr*)&source;
    message.namelen = sizeof(source);
    message.lpBuffers = &buffer;
    message.dwBufferCount = 1;
    rc = recv_msg(client, &message, &bytes, NULL, NULL);
    error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    printf("case=%s mode=%s WSARecvMsg_result=%d wsa_error=%d bytes=%lu\n",
           disable_reset ? "reset_disabled" : "default", blocking ? "blocking" : "nonblocking", rc, error, bytes);
    if (!disable_reset && (rc != SOCKET_ERROR || error != WSAECONNRESET)) goto done;
    if (disable_reset && (rc != SOCKET_ERROR || error != WSAETIMEDOUT)) goto done;

verify_socket:
    type = 0;
    type_len = sizeof(type);
    rc = getsockopt(client, SOL_SOCKET, SO_TYPE, (char*)&type, &type_len);
    printf("case=%s socket_check=%d so_type=%d\n", disable_reset ? "reset_disabled" : "default", rc, type);
    if (rc != 0 || type != SOCK_DGRAM) goto done;
    if (sendto(sender, "healthy", 7, 0, (struct sockaddr*)&client_addr, sizeof(client_addr)) != 7) goto done;
    {
        fd_set read_set;
        struct timeval wait = {2, 0};
        FD_ZERO(&read_set);
        FD_SET(client, &read_set);
        if (select(0, &read_set, NULL, NULL, &wait) != 1) goto done;
    }
    memset(&message, 0, sizeof(message));
    buffer.buf = data;
    buffer.len = sizeof(data);
    message.name = (struct sockaddr*)&source;
    message.namelen = sizeof(source);
    message.lpBuffers = &buffer;
    message.dwBufferCount = 1;
    bytes = 0;
    rc = recv_msg(client, &message, &bytes, NULL, NULL);
    printf("case=%s healthy_recv_result=%d bytes=%lu payload=%.*s\n",
           disable_reset ? "reset_disabled" : "default", rc, bytes, (int)bytes, data);
    if (rc != 0 || bytes != 7 || memcmp(data, "healthy", 7) != 0) goto done;
    ok = 1;

done:
    if (!ok) printf("case=%s failed wsa_error=%d\n", disable_reset ? "reset_disabled" : "default", WSAGetLastError());
    if (target != INVALID_SOCKET) closesocket(target);
    if (sender != INVALID_SOCKET) closesocket(sender);
    if (client != INVALID_SOCKET) closesocket(client);
    return ok;
}

static int test_datagram_errors(void)
{
    SOCKET receiver = INVALID_SOCKET, sender = INVALID_SOCKET;
    struct sockaddr_in addr = {0}, source = {0};
    int addr_len = sizeof(addr), source_len = sizeof(source), rc, error;
    u_long nonblocking = 1;
    char small[4], large[64] = {0};
    char* oversized = NULL;
    int ok = 0;
    receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (receiver == INVALID_SOCKET || sender == INVALID_SOCKET) goto done;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(receiver, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
        getsockname(receiver, (struct sockaddr*)&addr, &addr_len) != 0 ||
        ioctlsocket(receiver, FIONBIO, &nonblocking) != 0) goto done;
    rc = recvfrom(receiver, small, sizeof(small), 0, (struct sockaddr*)&source, &source_len);
    error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    printf("empty_receive result=%d error=%d\n", rc, error);
    if (rc != SOCKET_ERROR || error != WSAEWOULDBLOCK) goto done;
    if (sendto(sender, large, sizeof(large), 0, (struct sockaddr*)&addr, sizeof(addr)) != sizeof(large)) goto done;
    {
        fd_set read_set;
        struct timeval wait = {2, 0};
        FD_ZERO(&read_set);
        FD_SET(receiver, &read_set);
        if (select(0, &read_set, NULL, NULL, &wait) != 1) goto done;
    }
    source_len = sizeof(source);
    rc = recvfrom(receiver, small, sizeof(small), 0, (struct sockaddr*)&source, &source_len);
    error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    printf("truncated_receive result=%d error=%d\n", rc, error);
    if (rc != SOCKET_ERROR || error != WSAEMSGSIZE) goto done;
    if (sendto(sender, "ok", 2, 0, (struct sockaddr*)&addr, sizeof(addr)) != 2) goto done;
    {
        fd_set read_set;
        struct timeval wait = {2, 0};
        FD_ZERO(&read_set);
        FD_SET(receiver, &read_set);
        if (select(0, &read_set, NULL, NULL, &wait) != 1) goto done;
    }
    source_len = sizeof(source);
    rc = recvfrom(receiver, small, sizeof(small), 0, (struct sockaddr*)&source, &source_len);
    if (rc != 2 || memcmp(small, "ok", 2) != 0) goto done;
    oversized = (char*)calloc(65536, 1);
    if (oversized == NULL) goto done;
    rc = sendto(sender, oversized, 65536, 0, (struct sockaddr*)&addr, sizeof(addr));
    error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    printf("oversized_send result=%d error=%d\n", rc, error);
    if (rc != SOCKET_ERROR || error != WSAEMSGSIZE) goto done;
    if (closesocket(receiver) != 0) goto done;
    rc = recvfrom(receiver, small, sizeof(small), 0, NULL, NULL);
    error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    receiver = INVALID_SOCKET;
    printf("closed_socket_receive result=%d error=%d\n", rc, error);
    if (rc != SOCKET_ERROR || error != WSAENOTSOCK) goto done;
    ok = 1;
done:
    if (!ok) printf("datagram_errors failed wsa_error=%d\n", WSAGetLastError());
    free(oversized);
    if (receiver != INVALID_SOCKET) closesocket(receiver);
    if (sender != INVALID_SOCKET) closesocket(sender);
    return ok;
}

static int test_route_and_permission_errors(void)
{
    SOCKET ipv4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET ipv6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in broadcast = {0};
    struct sockaddr_in6 unreachable = {0};
    int rc, error, ok = 1;
    if (ipv4 == INVALID_SOCKET || ipv6 == INVALID_SOCKET) return 0;
    broadcast.sin_family = AF_INET;
    broadcast.sin_addr.s_addr = INADDR_BROADCAST;
    broadcast.sin_port = htons(9);
    rc = sendto(ipv4, "x", 1, 0, (struct sockaddr*)&broadcast, sizeof(broadcast));
    error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    printf("broadcast_without_permission result=%d error=%d\n", rc, error);
    if (rc != SOCKET_ERROR || error != WSAEACCES) ok = 0;
    unreachable.sin6_family = AF_INET6;
    unreachable.sin6_port = htons(9);
    if (InetPtonA(AF_INET6, "2001:db8::1", &unreachable.sin6_addr) != 1) ok = 0;
    rc = sendto(ipv6, "x", 1, 0, (struct sockaddr*)&unreachable, sizeof(unreachable));
    error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    printf("ipv6_unroutable_send result=%d error=%d (environment dependent)\n", rc, error);
    closesocket(ipv4);
    closesocket(ipv6);
    return ok;
}

static int test_open_silent_peer(void)
{
    SOCKET client = INVALID_SOCKET, peer = INVALID_SOCKET;
    struct sockaddr_in peer_addr = {0}, source = {0};
    int addr_len = sizeof(peer_addr), source_len = sizeof(source), rc, error, ok = 0;
    u_long nonblocking = 1;
    char buffer[32];
    fd_set ready;
    struct timeval timeout = {2, 0};

    client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (client == INVALID_SOCKET || peer == INVALID_SOCKET) goto done;
    peer_addr.sin_family = AF_INET;
    peer_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(peer, (struct sockaddr*)&peer_addr, sizeof(peer_addr)) != 0 ||
        getsockname(peer, (struct sockaddr*)&peer_addr, &addr_len) != 0 ||
        ioctlsocket(client, FIONBIO, &nonblocking) != 0) goto done;
    if (sendto(client, "probe", 5, 0, (struct sockaddr*)&peer_addr, sizeof(peer_addr)) != 5) goto done;
    FD_ZERO(&ready);
    FD_SET(peer, &ready);
    if (select(0, &ready, NULL, NULL, &timeout) != 1) goto done;
    rc = recvfrom(peer, buffer, sizeof(buffer), 0, (struct sockaddr*)&source, &source_len);
    if (rc != 5 || memcmp(buffer, "probe", 5) != 0) goto done;
    FD_ZERO(&ready);
    FD_SET(client, &ready);
    timeout.tv_sec = 2;
    timeout.tv_usec = 0;
    rc = select(0, &ready, NULL, NULL, &timeout);
    printf("open_silent_peer select_result=%d\n", rc);
    if (rc != 0) goto done;
    rc = recvfrom(client, buffer, sizeof(buffer), 0, NULL, NULL);
    error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    printf("open_silent_peer recv_result=%d error=%d\n", rc, error);
    if (rc != SOCKET_ERROR || error != WSAEWOULDBLOCK) goto done;
    ok = 1;
done:
    if (client != INVALID_SOCKET) closesocket(client);
    if (peer != INVALID_SOCKET) closesocket(peer);
    return ok;
}

int main(void)
{
    WSADATA winsock;
    int ok;
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return 1;
    ok = run_case(0, 0);
    ok = run_case(0, 1) && ok;
    ok = run_case(1, 0) && ok;
    ok = test_datagram_errors() && ok;
    ok = test_route_and_permission_errors() && ok;
    ok = test_open_silent_peer() && ok;
    WSACleanup();
    return ok ? 0 : 1;
}
