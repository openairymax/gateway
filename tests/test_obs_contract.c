// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file test_obs_contract.c
 * @brief 网关 /health 与 /metrics 响应字段契约回归测试。
 *
 * 四个语言 SDK 共用字段表；本测试锁住网关真实输出，避免服务端与 SDK
 * 契约漂移。缺任一必填字段或类型不符即失败。
 */

#include "gateway.h"
#include "http_gateway.h"

#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static unsigned short pick_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 0;
    }
    socklen_t len = sizeof(addr);
    unsigned short port = 0;
    if (getsockname(fd, (struct sockaddr *)&addr, &len) == 0)
        port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

static int open_peer(unsigned short port)
{
    for (int i = 0; i < 60; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0)
            return -1;
        struct timeval tv = {5, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0)
            return fd;
        close(fd);
        usleep(20000);
    }
    return -1;
}

static char *fetch_path(unsigned short port, const char *path)
{
    int fd = open_peer(port);
    if (fd < 0)
        return NULL;
    char req[256];
    snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
             path);
    size_t req_len = strlen(req);
    if (send(fd, req, req_len, 0) != (ssize_t)req_len) {
        close(fd);
        return NULL;
    }
    size_t cap = 65536, used = 0;
    char *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return NULL;
    }
    for (;;) {
        if (used + 1 >= cap) {
            cap *= 2;
            char *grown = realloc(buf, cap);
            if (!grown)
                break;
            buf = grown;
        }
        ssize_t n = recv(fd, buf + used, cap - 1 - used, 0);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    close(fd);
    buf[used] = '\0';
    char *body = strstr(buf, "\r\n\r\n");
    if (!body || strstr(buf, "HTTP/1.1 200") == NULL) {
        free(buf);
        return NULL;
    }
    char *out = strdup(body + 4);
    free(buf);
    return out;
}

static int has_str(cJSON *obj, const char *key)
{
    return cJSON_IsString(cJSON_GetObjectItemCaseSensitive(obj, key));
}

static int has_num(cJSON *obj, const char *key)
{
    return cJSON_IsNumber(cJSON_GetObjectItemCaseSensitive(obj, key));
}

static int has_bool(cJSON *obj, const char *key)
{
    cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsBool(item);
}

static int check_health(cJSON *root)
{
    return has_str(root, "status") && has_bool(root, "healthy") && has_str(root, "service") &&
           has_str(root, "version") && has_str(root, "build") && has_num(root, "epoch") &&
           has_str(root, "detail");
}

static int check_runtime(cJSON *root)
{
    cJSON *rt = cJSON_GetObjectItemCaseSensitive(root, "runtime");
    if (!cJSON_IsObject(rt))
        return 0;
    return has_num(rt, "total_tasks") && has_num(rt, "active_tasks") &&
           has_num(rt, "queued_tasks") && has_num(rt, "active_sessions") &&
           has_num(rt, "registered_agents") && has_num(rt, "memory_records") &&
           has_bool(rt, "sched_available") && has_bool(rt, "mem_available");
}

static int check_evo(cJSON *root)
{
    cJSON *evo = cJSON_GetObjectItemCaseSensitive(root, "evolution");
    if (!cJSON_IsObject(evo) || !has_bool(evo, "available"))
        return 0;
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(evo, "available")))
        return has_str(evo, "source") && cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(evo, "metrics"));
    return has_str(evo, "reason");
}

static int check_gateway(cJSON *root)
{
    cJSON *gw = cJSON_GetObjectItemCaseSensitive(root, "gateway");
    if (!cJSON_IsObject(gw))
        return 0;
    return has_num(gw, "requests_total") && has_num(gw, "requests_failed") &&
           has_num(gw, "bytes_received") && has_num(gw, "bytes_sent");
}

static int check_metrics(cJSON *root)
{
    return has_str(root, "status") && has_num(root, "uptime_seconds") &&
           check_runtime(root) && check_evo(root) && check_gateway(root);
}

int main(void)
{
    unsigned short port = 0;
    gateway_t *gw = NULL;
    for (int i = 0; i < 5 && !gw; i++) {
        port = pick_port();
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

    char *health_body = fetch_path(port, "/health");
    cJSON *health = health_body ? cJSON_Parse(health_body) : NULL;
    if (!health || !check_health(health)) {
        fprintf(stderr, "health contract mismatch: %s\n", health_body ? health_body : "(null)");
        cJSON_Delete(health);
        free(health_body);
        gateway_destroy(gw);
        return 1;
    }

    char *metrics_body = fetch_path(port, "/metrics");
    cJSON *metrics = metrics_body ? cJSON_Parse(metrics_body) : NULL;
    if (!metrics || !check_metrics(metrics)) {
        fprintf(stderr, "metrics contract mismatch: %s\n", metrics_body ? metrics_body : "(null)");
        cJSON_Delete(metrics);
        free(metrics_body);
        cJSON_Delete(health);
        free(health_body);
        gateway_destroy(gw);
        return 1;
    }

    cJSON_Delete(metrics);
    free(metrics_body);
    cJSON_Delete(health);
    free(health_body);
    gateway_destroy(gw);
    printf("observability contract test PASS\n");
    return 0;
}
