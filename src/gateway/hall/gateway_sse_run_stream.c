// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file gateway_sse_run_stream.c
 * @brief agent.run_stream SSE 纯翻译端点（协议先行）。
 *
 * agent_d 引擎以流式事件帧（单行 JSON，\n 收尾）向 gateway 推送，gateway
 * 仅做帧封装翻译为 SSE data: 帧，零业务逻辑（K-1 纯翻译）。
 *
 * 端点：POST /api/v1/agent/run/stream
 *   - 请求体：JSON-RPC 2.0（method 白名单见 rs_daemon_method，params 透传）
 *   - 响应：200 + text/event-stream；每事件一个 "data: <json>\n\n" 帧
 *   - 中断：客户端断开后由 MHD 销毁响应并关闭到 agent_d 的连接
 *
 * C-15 起 CLI/TUI/SDK 共用 task.submit_stream：daemon 分派按首个 '.' 截断，
 * 故公开方法名在此映射为无点的 daemon 方法名，未知方法直接 400。
 * B8-05 起上游读取转为独立 SSE 事件泵驱动的非阻塞 fill，内容回调只从
 * 会话队列出队，队列空即挂起连接，不再占用 MHD 线程池线程。
 */

#include "http_gateway_sse_internal.h"

#include "gateway_aipc_client.h"
#include "gateway_sse_pump.h"

#include "airy_defaults.h"
#include "airy_memory.h"
#include "airy_run_stream.h"
#include "daemon_platform_ext.h"
#include "logging.h"
#include "platform.h"

#include <cjson/cJSON.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <poll.h>
#endif

#define RS_SSE_BUF_CAP (64 * 1024)

/* Supervisor restarts agent_d in well under a second; 800ms is the hint
 * the client waits before re-attempting a paused turn. */
#define GW_SSE_RETRY_MS 800

/* run_stream SSE 翻译上下文（仅帧缓冲与 agent_d socket，无业务状态） */
typedef struct {
    airy_sock_t fd;
    char *buf;
    size_t len;
    size_t cap;
    int eof;
} rs_sse_ctx_t;

/* 解析 agent.sock 路径（env 覆盖 -> $AIRY_RUNTIME_DIR/agent.sock） */
static void rs_resolve_agent_sock(char *out, size_t out_size)
{
    const char *env = getenv("AIRY_AGENT_SOCK");
    if (env && *env) {
        AIRY_STRNCPY_TERM(out, env, out_size);
        return;
    }
#ifdef _WIN32
    snprintf(out, out_size, "127.0.0.1:%u", (unsigned)AIRY_PORT_AGENT_D);
#else
    const char *run_dir = airy_runtime_dir();
    if (run_dir && *run_dir) {
        snprintf(out, out_size, "%s/agent.sock", run_dir);
    } else {
        AIRY_STRNCPY_TERM(out, "agent.sock", out_size);
    }
#endif
}

/* 公开流式方法 -> daemon 方法名；缺省（旧客户端不带 method）沿用
 * agent.run_stream。未知方法返回 NULL，由调用方回 400。 */
static const char *rs_daemon_method(const char *public_method)
{
    if (!public_method || !public_method[0] || strcmp(public_method, "agent.run_stream") == 0)
        return "agent.run_stream";
    if (strcmp(public_method, "task.submit_stream") == 0)
        return "task_submit_stream";
    return NULL;
}

/* 构造流式 JSON-RPC 请求（params 原样透传） */
static char *rs_build_request(const cJSON *params, const char *daemon_method)
{
    cJSON *req = cJSON_CreateObject();
    if (!req)
        return NULL;
    cJSON_AddStringToObject(req, "jsonrpc", "2.0");
    cJSON_AddNumberToObject(req, "id", 1);
    cJSON_AddStringToObject(req, "method", daemon_method);
    if (cJSON_IsObject(params)) {
        cJSON_AddItemToObject(req, "params", cJSON_Duplicate(params, 1));
    } else {
        cJSON_AddItemToObject(req, "params", cJSON_CreateObject());
    }
    char *req_str = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    return req_str;
}

/* 连接 agent.sock 并发送 run_stream 请求；返回 fd（AIRY_INVALID_SOCKET 失败）。
 * 连接 + 请求下发收口到统一 A-IPC 客户端面（gw_aipc_stream 过渡态）。 */
static airy_sock_t rs_connect(const char *sock_path, const char *req_json)
{
    return gw_aipc_stream(sock_path, req_json, 0);
}

/* 追加一块数据到行缓冲（超出上限截断丢弃，防无限膨胀） */
static int rs_append(rs_sse_ctx_t *rs, const char *data, size_t n)
{
    if (n == 0)
        return 0;
    if (rs->len + n + 1 > rs->cap) {
        size_t new_cap = rs->cap ? rs->cap : 8192;
        while (new_cap < rs->len + n + 1)
            new_cap *= 2;
        if (new_cap > RS_SSE_BUF_CAP)
            return 0;
        char *np = (char *)AIRY_REALLOC(rs->buf, new_cap);
        if (!np)
            return 0;
        rs->buf = np;
        rs->cap = new_cap;
    }
    AIRY_MEMCPY(rs->buf + rs->len, data, n);
    rs->len += n;
    rs->buf[rs->len] = '\0';
    return 1;
}

/* 从缓冲中取出完整一行（\n 收尾），翻译为 SSE data: 帧；无完整行返回 NULL */
static char *rs_take_line(rs_sse_ctx_t *rs)
{
    while (rs->buf && rs->len > 0) {
        char *nl = (char *)memchr(rs->buf, '\n', rs->len);
        if (!nl)
            return NULL;
        size_t line_len = (size_t)(nl - rs->buf);
        if (line_len == 0) {
            rs->len -= 1;
            AIRY_MEMMOVE(rs->buf, nl + 1, rs->len);
            rs->buf[rs->len] = '\0';
            continue;
        }
        char *frame = (char *)AIRY_MALLOC(line_len + 9);
        if (!frame)
            return NULL;
        AIRY_MEMCPY(frame, "data: ", 6);
        AIRY_MEMCPY(frame + 6, rs->buf, line_len);
        frame[6 + line_len] = '\n';
        frame[6 + line_len + 1] = '\n';
        frame[6 + line_len + 2] = '\0';
        rs->len -= line_len + 1;
        AIRY_MEMMOVE(rs->buf, nl + 1, rs->len);
        rs->buf[rs->len] = '\0';
        return frame;
    }
    return NULL;
}

/* 上游收尾时把无换行尾巴翻译为一帧并入队（0 成功，-1 失败） */
static int rs_emit_tail(rs_sse_ctx_t *rs, gw_sse_sess_t *sess)
{
    size_t n = rs->len;
    if (n > 0 && rs->buf[n - 1] == '\r')
        n--;
    if (n == 0) {
        rs->len = 0;
        if (rs->buf)
            rs->buf[0] = '\0';
        return 0;
    }
    char *frame = (char *)AIRY_MALLOC(n + 9);
    if (!frame)
        return -1;
    AIRY_MEMCPY(frame, "data: ", 6);
    AIRY_MEMCPY(frame + 6, rs->buf, n);
    frame[6 + n] = '\n';
    frame[6 + n + 1] = '\n';
    frame[6 + n + 2] = '\0';
    int rc = gw_sse_push(sess, frame, 6 + n + 2);
    AIRY_FREE(frame);
    rs->len = 0;
    rs->buf[0] = '\0';
    return rc;
}

/* 非阻塞探活上游 fd：1 可读/HUP，0 暂无数据，-1 错误 */
static int rs_poll_ready(airy_sock_t fd)
{
#ifdef _WIN32
    WSAPOLLFD pfd;
    pfd.fd = fd;
    pfd.events = POLLRDNORM;
    pfd.revents = 0;
    for (;;) {
        int pr = WSAPoll(&pfd, 1, 0);
        if (pr >= 0)
            return pr > 0 ? 1 : 0;
        if (WSAGetLastError() != WSAEINTR)
            return -1;
    }
#else
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int pr = poll(&pfd, 1, 0);
        if (pr >= 0)
            return pr > 0 ? 1 : 0;
        if (errno != EINTR)
            return -1;
    }
#endif
}

/* 非阻塞读取一块上游数据：1 有进展，0 EOF，-1 致命错误 */
static int rs_recv_step(rs_sse_ctx_t *rs)
{
    char tmp[4096];
    ssize_t n = airy_sock_recv(rs->fd, tmp, sizeof(tmp));
    if (n > 0)
        return rs_append(rs, tmp, (size_t)n) ? 1 : -1;
    if (n == 0)
        return 0;
    return -1;
}

/* SSE 事件泵 fill 回调：消费行缓冲并转帧入队，上游读完返回 -1 标记结束。
 * 仅做非阻塞 poll(0)/recv，不等待，单个慢客户端不会拖住其它会话。 */
static int rs_fill_cb(void *ctx, gw_sse_sess_t *sess)
{
    rs_sse_ctx_t *rs = (rs_sse_ctx_t *)ctx;
    int progress = 0;
    for (;;) {
        char *frame = rs_take_line(rs);
        if (frame) {
            int rc = gw_sse_push(sess, frame, strlen(frame));
            AIRY_FREE(frame);
            if (rc != 0)
                return -1;
            progress = 1;
            continue;
        }
        if (rs->eof) {
            if (rs->len > 0) {
                if (rs_emit_tail(rs, sess) != 0)
                    return -1;
            }
            return -1;
        }
        int ready = rs_poll_ready(rs->fd);
        if (ready < 0) {
            rs->eof = 1;
            return -1;
        }
        if (ready == 0)
            return progress ? 1 : 0;
        int step = rs_recv_step(rs);
        if (step == 0) {
            rs->eof = 1;
            if (rs->fd != AIRY_INVALID_SOCKET) {
                airy_sock_close(rs->fd);
                rs->fd = AIRY_INVALID_SOCKET;
            }
            continue;
        }
        if (step < 0) {
            rs->eof = 1;
            return -1;
        }
        progress = 1;
    }
}

static void rs_free_cb(void *ctx)
{
    rs_sse_ctx_t *rs = (rs_sse_ctx_t *)ctx;
    if (!rs)
        return;
    if (rs->fd != AIRY_INVALID_SOCKET)
        airy_sock_close(rs->fd);
    AIRY_FREE(rs->buf);
    AIRY_FREE(rs);
}

/* POST /api/v1/agent/run/stream */
int handle_run_stream_sse(http_gateway_t *gateway, struct MHD_Connection *connection,
                          http_request_context_t *context)
{
    const char *body = context->body_buf;
    size_t body_len = context->body_len;
    if (!body || body_len == 0) {
        return gw_sse_send_json_error(gateway, connection, 400,
                                      "Request body required (JSON-RPC agent.run_stream)");
    }

    char *body_copy = (char *)AIRY_MALLOC(body_len + 1);
    if (!body_copy) {
        return gw_sse_send_json_error(gateway, connection, 500, "Out of memory");
    }
    AIRY_MEMCPY(body_copy, body, body_len);
    body_copy[body_len] = '\0';

    cJSON *root = cJSON_Parse(body_copy);
    AIRY_FREE(body_copy);
    if (!root) {
        return gw_sse_send_json_error(gateway, connection, 400, "Invalid JSON body");
    }

    cJSON *params = cJSON_GetObjectItem(root, "params");
    cJSON *m = cJSON_GetObjectItem(root, "method");
    const char *daemon_method =
        rs_daemon_method(cJSON_IsString(m) ? m->valuestring : NULL);
    if (!daemon_method) {
        cJSON_Delete(root);
        return gw_sse_send_json_error(gateway, connection, 400,
                                      "Unsupported streaming method (expected "
                                      "agent.run_stream or task.submit_stream)");
    }
    char *req_json = rs_build_request(cJSON_IsObject(params) ? params : NULL, daemon_method);
    cJSON_Delete(root);
    if (!req_json) {
        return gw_sse_send_json_error(gateway, connection, 500, "Out of memory");
    }

    char agent_sock[256];
    rs_resolve_agent_sock(agent_sock, sizeof(agent_sock));
    airy_sock_t fd = rs_connect(agent_sock, req_json);
    AIRY_FREE(req_json);
    if (fd == AIRY_INVALID_SOCKET) {
        AIRY_LOG_WARN("run_stream: agent endpoint connect failed (%s)", agent_sock);
        return gw_sse_send_unavail(gateway, connection, GW_SSE_RETRY_MS);
    }

    rs_sse_ctx_t *rs = (rs_sse_ctx_t *)AIRY_CALLOC(1, sizeof(rs_sse_ctx_t));
    if (!rs) {
        airy_sock_close(fd);
        return gw_sse_send_json_error(gateway, connection, 500, "Out of memory");
    }
    rs->fd = fd;

    gw_sse_sess_t *sess = NULL;
    if (!gateway->sse_pump ||
        gw_sse_add(gateway->sse_pump, connection, fd, 0, rs_fill_cb, rs_free_cb, rs,
                   &sess) != 0) {
        rs_free_cb(rs);
        return gw_sse_send_unavail(gateway, connection, GW_SSE_RETRY_MS);
    }
    struct MHD_Response *response =
        MHD_create_response_from_callback(MHD_SIZE_UNKNOWN, 4096, gw_sse_read, sess,
                                          gw_sse_drop);
    if (!response) {
        gw_sse_drop(sess);
        return gw_sse_send_json_error(gateway, connection, 500, "Failed to create stream response");
    }
    MHD_add_response_header(response, "Content-Type", "text/event-stream");
    MHD_add_response_header(response, "Cache-Control", "no-cache");
    MHD_add_response_header(response, "Connection", "keep-alive");
    MHD_add_response_header(response, "X-Content-Type-Options", "nosniff");
    gateway_apply_cors_headers(gateway, connection, response);

    int ret = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return ret;
}
