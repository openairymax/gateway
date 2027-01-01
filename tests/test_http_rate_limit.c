// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file test_http_rate_limit.c
 * @brief 限流按请求计数并返回 -32000 与限流响应头。
 */
#include "gateway.h"
#include "http_gateway.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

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

static int send_request(unsigned short port, const char *head, const char *body, size_t body_len,
                        char *response, size_t cap)
{
    int fd = connect_port(port);
    if (fd < 0)
        return -1;
    int rc = send_all(fd, head, strlen(head));
    if (rc == 0 && body_len > 0)
        rc = send_all(fd, body, body_len);
    int used = rc == 0 ? read_all(fd, response, cap) : -1;
    close(fd);
    return used;
}

static int check_limited(const char *r)
{
    static const char *const want[] = {
        "HTTP/1.1 429",
        "X-RateLimit-Limit: 2\r\n",
        "X-RateLimit-Remaining: 0\r\n",
        "X-RateLimit-Reset: ",
        "Retry-After: ",
        "\"code\":-32000",
        "Rate limit exceeded",
    };

    for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        if (strstr(r, want[i]) == NULL)
            return -1;
    }
    return 0;
}

static int health_req(unsigned short port, char *response)
{
    static const char req[] =
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    return send_request(port, req, NULL, 0, response, 8192);
}

static int run_sequence(unsigned short port)
{
    char *response = malloc(8192);
    char *body = malloc(1048576);
    if (!response || !body) {
        free(response);
        free(body);
        return -1;
    }
    memset(body, 'x', 1048576);

    static const char head[] =
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Content-Type: application/json\r\nContent-Length: 1048576\r\n"
        "Connection: close\r\n\r\n";
    int used = send_request(port, head, body, 1048576, response, 8192);
    int rc = (used > 0 && strstr(response, "HTTP/1.1 ") &&
              !strstr(response, "HTTP/1.1 429")) ? 0 : -1;
    if (rc == 0) {
        used = health_req(port, response);
        rc = (used > 0 && strstr(response, "HTTP/1.1 200")) ? 0 : -1;
    }
    if (rc == 0) {
        used = health_req(port, response);
        rc = (used > 0 && check_limited(response) == 0) ? 0 : -1;
    }
    if (rc != 0)
        fprintf(stderr, "unexpected response: %.*s\n", used > 600 ? 600 : used, response);
    free(body);
    free(response);
    return rc;
}

int main(void)
{
    setenv("GATEWAY_RATE_LIMIT_ENABLED", "true", 1);
    setenv("GATEWAY_RATE_LIMIT_RPS", "1", 1);
    setenv("GATEWAY_RATE_LIMIT_RPM", "2", 1);
    setenv("GATEWAY_MAX_REQUEST_SIZE", "1048576", 1);

    unsigned short port = 0;
    gateway_t *gw = NULL;
    for (int attempt = 0; attempt < 5 && !gw; attempt++) {
        port = free_port();
        if (!port)
            continue;
        gw = http_gateway_create("127.0.0.1", port);
        if (gw && gateway_start(gw) != 0) {
            gateway_destroy(gw);
            gw = NULL;
        }
    }
    if (!gw) {
        fprintf(stderr, "cannot start HTTP gateway\n");
        return 1;
    }
    int result = run_sequence(port);
    gateway_destroy(gw);
    if (result != 0) {
        fprintf(stderr, "rate limit request accounting or headers failed\n");
        return 1;
    }
    printf("http rate limit test PASS\n");
    return 0;
}
