// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file test_http_upload_limit.c
 * @brief 超限上传体只产生一次 413 响应。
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
        struct timeval tv = {5, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0)
            return fd;
        close(fd);
        usleep(20000);
    }
    return -1;
}

static int count_substr(const char *buf, const char *needle)
{
    int count = 0;
    const char *p = buf;
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += strlen(needle);
    }
    return count;
}

static int send_upload(int fd)
{
    const size_t body_len = 256;
    char body[256];
    memset(body, 'x', sizeof(body));
    char head[256];
    int hlen = snprintf(head, sizeof(head),
                        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        "Content-Type: application/json\r\nContent-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        body_len);
    char req[512];
    memcpy(req, head, (size_t)hlen);
    memcpy(req + hlen, body, body_len);
    size_t total = (size_t)hlen + body_len;
    size_t sent = 0;
    while (sent < total) {
        ssize_t n = send(fd, req + sent, total - sent, 0);
        if (n <= 0)
            return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int run_once(unsigned short port)
{
    int fd = connect_port(port);
    if (fd < 0)
        return -1;
    char response[4096];
    size_t used = 0;
    if (send_upload(fd) != 0) {
        close(fd);
        return -1;
    }
    for (;;) {
        if (used + 1 >= sizeof(response))
            break;
        ssize_t n = recv(fd, response + used, sizeof(response) - 1 - used, 0);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    response[used] = '\0';
    close(fd);
    int ok = strstr(response, "HTTP/1.1 413") != NULL &&
             count_substr(response, "HTTP/1.") == 1 &&
             count_substr(response, "Request too large") == 1;
    if (!ok)
        fprintf(stderr, "response(%zu): %.*s\n", used, (int)(used > 600 ? 600 : used), response);
    return ok ? 0 : -1;
}

int main(void)
{
    setenv("GATEWAY_MAX_REQUEST_SIZE", "128", 1);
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
    int result = run_once(port);
    gateway_destroy(gw);
    if (result != 0) {
        fprintf(stderr, "expected exactly one 413 for oversized upload\n");
        return 1;
    }
    printf("http upload limit test PASS\n");
    return 0;
}
