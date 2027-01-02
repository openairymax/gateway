// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file test_http_sse_pool.c
 * @brief 8 路并发长时 SSE 下 /health 探针时延回归（B8-05）。
 *
 * 网关线程池显式压到 4 线程，伪造 agent.sock 对每条流只发一个初始事件后
 * 保持静默；旧实现内容回调阻塞在 poll，4 条流即占满线程池导致后续 SSE
 * 无响应且 /health 饥饿。事件泵挂起长连接后，8 条流可全部建立，且连续
 * 5 次 /health 均须 <200ms。
 */

#include "gateway.h"
#include "http_gateway.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SSE_CLIENTS 8
#define FILLER_MAX 16

typedef struct {
    char path[108];
    int lfd;
    int conns[FILLER_MAX];
    int nconns;
    atomic_int stop;
    pthread_t tid;
} fake_srv_t;

static unsigned short free_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 0;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return 0;
    }
    unsigned short port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

static int connect_port(unsigned short port)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    for (int attempt = 0; attempt < 50; attempt++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0)
            return -1;
        struct timeval tv = {10, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0)
            return fd;
        close(fd);
        usleep(20000);
    }
    return -1;
}

static int send_all(int fd, const char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n <= 0)
            return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int read_all(int fd, char *buf, size_t cap)
{
    size_t used = 0;
    while (used + 1 < cap) {
        ssize_t n = recv(fd, buf + used, cap - 1 - used, 0);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    buf[used] = '\0';
    return (int)used;
}

static void *fake_main(void *arg)
{
    fake_srv_t *s = (fake_srv_t *)arg;
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd;
        pfd.fd = s->lfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0 || !(pfd.revents & POLLIN))
            continue;
        int c = accept(s->lfd, NULL, NULL);
        if (c < 0)
            continue;
        if (s->nconns >= FILLER_MAX) {
            close(c);
            continue;
        }
        char req[1024];
        (void)recv(c, req, sizeof(req), 0);
        static const char evt[] = "{\"event\":\"started\"}\n";
        if (send(c, evt, sizeof(evt) - 1, 0) < 0) {
            close(c);
            continue;
        }
        s->conns[s->nconns++] = c;
    }
    for (int i = 0; i < s->nconns; i++)
        close(s->conns[i]);
    return NULL;
}

static int fake_start(fake_srv_t *s)
{
    memset(s, 0, sizeof(*s));
    snprintf(s->path, sizeof(s->path), "/tmp/airy_sse_pool_%d.sock", (int)getpid());
    unlink(s->path);
    s->lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s->lfd < 0)
        return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, s->path, sizeof(addr.sun_path) - 1);
    if (bind(s->lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(s->lfd, 16) != 0) {
        close(s->lfd);
        unlink(s->path);
        return -1;
    }
    atomic_init(&s->stop, 0);
    if (pthread_create(&s->tid, NULL, fake_main, s) != 0) {
        close(s->lfd);
        unlink(s->path);
        return -1;
    }
    return 0;
}

static void fake_stop(fake_srv_t *s)
{
    atomic_store(&s->stop, 1);
    pthread_join(s->tid, NULL);
    close(s->lfd);
    unlink(s->path);
}

static int sse_open(unsigned short port)
{
    static const char body[] =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"agent.run_stream\",\"params\":{}}";
    int fd = connect_port(port);
    if (fd < 0)
        return -1;
    char head[256];
    int hl = snprintf(head, sizeof(head),
                      "POST /api/v1/agent/run/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n",
                      strlen(body));
    if (send_all(fd, head, (size_t)hl) != 0 || send_all(fd, body, strlen(body)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int sse_wait(int fd)
{
    char buf[4096];
    size_t used = 0;
    for (int i = 0; i < 100; i++) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 20);
        if (pr <= 0)
            continue;
        ssize_t n = recv(fd, buf + used, sizeof(buf) - 1 - used, 0);
        if (n <= 0)
            return -1;
        used += (size_t)n;
        buf[used] = '\0';
        if (strstr(buf, "HTTP/1.1 200") && strstr(buf, "text/event-stream") &&
            strstr(buf, "data: ") && strstr(buf, "started"))
            return 0;
        if (used + 64 >= sizeof(buf))
            return -1;
    }
    return -1;
}

static long health_ms(unsigned short port)
{
    static const char req[] =
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    int fd = connect_port(port);
    if (fd < 0)
        return -1;
    char buf[2048];
    int rc = send_all(fd, req, strlen(req));
    int used = rc == 0 ? read_all(fd, buf, sizeof(buf)) : -1;
    close(fd);
    clock_gettime(CLOCK_MONOTONIC, &b);
    if (used <= 0 || strstr(buf, "HTTP/1.1 200") == NULL)
        return -1;
    return (b.tv_sec - a.tv_sec) * 1000L + (b.tv_nsec - a.tv_nsec) / 1000000L;
}

static gateway_t *start_gw(unsigned short *port_out)
{
    for (int attempt = 0; attempt < 5; attempt++) {
        unsigned short port = free_port();
        if (!port)
            continue;
        gateway_t *gw = http_gateway_create("127.0.0.1", port);
        if (gw && gateway_start(gw) == 0) {
            *port_out = port;
            return gw;
        }
        if (gw)
            gateway_destroy(gw);
    }
    return NULL;
}

static int open_streams(unsigned short port, int *clients)
{
    for (int i = 0; i < SSE_CLIENTS; i++) {
        clients[i] = sse_open(port);
        if (clients[i] < 0 || sse_wait(clients[i]) != 0) {
            for (int j = 0; j < i; j++)
                close(clients[j]);
            return -1;
        }
    }
    return 0;
}

static long probe_health(unsigned short port)
{
    long max_ms = 0;
    usleep(100000);
    for (int i = 0; i < 5; i++) {
        long ms = health_ms(port);
        if (ms < 0 || ms >= 200) {
            fprintf(stderr, "health latency violation: %ld ms\n", ms);
            return -1;
        }
        if (ms > max_ms)
            max_ms = ms;
    }
    return max_ms;
}

int main(void)
{
    setenv("GATEWAY_HTTP_THREADS", "4", 1);
    setenv("GATEWAY_SSE_MAX", "32", 1);
    unsetenv("GATEWAY_API_KEY");

    fake_srv_t srv;
    if (fake_start(&srv) != 0) {
        fprintf(stderr, "cannot start fake agent socket\n");
        return 1;
    }
    setenv("AIRY_AGENT_SOCK", srv.path, 1);

    unsigned short port = 0;
    gateway_t *gw = start_gw(&port);
    if (!gw) {
        fprintf(stderr, "cannot start HTTP gateway\n");
        fake_stop(&srv);
        return 1;
    }

    int clients[SSE_CLIENTS];
    int opened = 0;
    long max_ms = -1;
    if (open_streams(port, clients) == 0) {
        opened = SSE_CLIENTS;
        max_ms = probe_health(port);
        for (int i = 0; i < opened; i++)
            close(clients[i]);
    }
    gateway_destroy(gw);
    fake_stop(&srv);
    if (max_ms < 0) {
        fprintf(stderr, "http sse pool test FAILED\n");
        return 1;
    }
    printf("http sse pool test PASS (max health %ld ms)\n", max_ms);
    return 0;
}
