// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file gateway_sse_run_stream.c
 * @brief agent.run_stream SSE 纯翻译端点（协议先行）。
 *
 * agent_d 引擎以流式事件帧（单行 JSON，
 * \n 收尾）向 gateway 推送，gateway 仅做帧封装翻译为 SSE data: 帧，
 * 零业务逻辑（K-1 纯翻译）。
 *
 * 端点：POST /api/v1/agent/run/stream
 *   - 请求体：JSON-RPC 2.0（method 白名单见 rs_daemon_method，params 透传）
 *   - 响应：200 + text/event-stream；每事件一个 "data: <json>\n\n" 帧
 *   - 中断：客户端断开后关闭到 agent_d 的连接，流结束
 *
 * C-15 起 CLI/TUI/SDK 共用 task.submit_stream：daemon 分派按首个 '.' 截断，
 * 故公开方法名在此映射为无点的 daemon 方法名，未知方法直接 400。
 */

#include "http_gateway_sse_internal.h"

/* southbound A-IPC unified client face */
#include "gateway_aipc_client.h"

#include "airy_memory.h"
#include "airy_run_stream.h"
#include "logging.h"
#include "platform.h"

#include <cjson/cJSON.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32

#include <poll.h>

#define RS_SSE_BUF_CAP (64 * 1024)

/* Supervisor restarts agent_d in well under a second; 800ms is the hint
 * the client waits before re-attempting a paused turn. */
#define GW_SSE_RETRY_MS 800

/* SSE 心跳间隔：必须小于 MHD 连接空闲超时（gateway_d 默认 30s），
 * 否则 LLM 冷加载/长思考期间无字节上行会被判空闲断链。 */
#define RS_SSE_KEEPALIVE_MS 10000
static const char rs_sse_keepalive[] = ": keepalive\n\n";

/* run_stream SSE 翻译上下文（仅帧缓冲与 agent_d socket，无业务状态） */
typedef struct {
    int fd;
    int done;
    char *buf;
    size_t len;
    size_t cap;
    int eof;
    uint64_t last_tx_ms;
    /* 单帧超过 MHD 读缓冲时暂存于此，分多次交付（SSE 是字节流，
     * 跨 reader 调用切分合法），避免直接截断连接。 */
    char *pend;
    size_t pend_len;
    size_t pend_off;
} rs_sse_ctx_t;

/* 解析 agent.sock 路径（env 覆盖 -> $AIRY_RUNTIME_DIR/agent.sock） */
static void rs_resolve_agent_sock(char *out, size_t out_size)
{
    const char *env = getenv("AIRY_AGENT_SOCK");
    if (env && *env) {
        AIRY_STRNCPY_TERM(out, env, out_size);
        return;
    }
    const char *run_dir = airy_runtime_dir();
    if (run_dir && *run_dir) {
        snprintf(out, out_size, "%s/agent.sock", run_dir);
    } else {
        AIRY_STRNCPY_TERM(out, "agent.sock", out_size);
    }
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

/* 连接 agent.sock 并发送 run_stream 请求；返回 fd（-1 失败）。
 * 连接 + 请求下发收口到统一 A-IPC 客户端面
 * （gw_aipc_stream 过渡态，poll_timeout 0 = 保持阻塞 recv 语义）。 */
static int rs_connect(const char *sock_path, const char *req_json)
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
    char *nl = rs->buf ? (char *)memchr(rs->buf, '\n', rs->len) : NULL;
    if (!nl)
        return NULL;
    size_t line_len = (size_t)(nl - rs->buf);
    /* 跳过空行 */
    if (line_len == 0) {
        rs->len -= 1;
        AIRY_MEMMOVE(rs->buf, nl + 1, rs->len);
        rs->buf[rs->len] = '\0';
        return rs_take_line(rs);
    }
    size_t frame_len = line_len + 8; /* "data: " + line + "\n\n" */
    char *frame = (char *)AIRY_MALLOC(frame_len + 1);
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

/* 从暂存帧中交付不超过 max 的字节；交付完即释放。 */
static ssize_t rs_serve_pend(rs_sse_ctx_t *rs, char *buf, size_t max)
{
    size_t left = rs->pend_len - rs->pend_off;
    size_t take = left < max ? left : max;
    AIRY_MEMCPY(buf, rs->pend + rs->pend_off, take);
    rs->pend_off += take;
    if (rs->pend_off >= rs->pend_len) {
        AIRY_FREE(rs->pend);
        rs->pend = NULL;
        rs->pend_len = 0;
        rs->pend_off = 0;
    }
    return (ssize_t)take;
}

/* 交付一段文本：能放进 max 就直拷，否则转入暂存分片交付。
 * owned 非空表示调用方已分配/移交所有权，lit 仅在 owned 为空时使用。 */
static ssize_t rs_stage(rs_sse_ctx_t *rs, const char *lit, char *owned,
                        size_t len, char *buf, size_t max)
{
    if (len <= max) {
        AIRY_MEMCPY(buf, owned ? owned : lit, len);
        AIRY_FREE(owned);
        return (ssize_t)len;
    }
    if (!owned) {
        owned = (char *)AIRY_MALLOC(len);
        if (!owned)
            return MHD_CONTENT_READER_END_OF_STREAM;
        AIRY_MEMCPY(owned, lit, len);
    }
    rs->pend = owned;
    rs->pend_len = len;
    rs->pend_off = 0;
    return rs_serve_pend(rs, buf, max);
}

/* 交付一帧：整帧放得进 max 就直拷，否则转入暂存分片交付。 */
static ssize_t rs_emit(rs_sse_ctx_t *rs, char *frame, char *buf, size_t max)
{
    return rs_stage(rs, NULL, frame, strlen(frame), buf, max);
}

/* 交付一帧 SSE 心跳注释；客户端按规范忽略 ':' 行，MHD 视作连接活动 */
static ssize_t rs_keepalive(rs_sse_ctx_t *rs, char *buf, size_t max)
{
    rs->last_tx_ms = airy_time_ms();
    return rs_stage(rs, rs_sse_keepalive, NULL,
                    sizeof(rs_sse_keepalive) - 1, buf, max);
}

/* 等到 agent_d 可读或心跳截止；0 表示心跳到期，需立即上行保活帧 */
static int rs_poll_input(rs_sse_ctx_t *rs)
{
    if (!rs->last_tx_ms)
        rs->last_tx_ms = airy_time_ms();
    uint64_t deadline = rs->last_tx_ms + RS_SSE_KEEPALIVE_MS;
    struct pollfd pfd;
    pfd.fd = rs->fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        uint64_t now = airy_time_ms();
        int wait_ms = now >= deadline ? 0 : (int)(deadline - now);
        int pr = poll(&pfd, 1, wait_ms);
        if (pr >= 0 || errno != EINTR)
            return pr;
    }
}

/* 从 agent_d 读取一块数据并追加到行缓冲：1 有进展，0 EOF，-1 致命错误。 */
static int rs_recv_step(rs_sse_ctx_t *rs)
{
    char tmp[4096];
    ssize_t n = recv(rs->fd, tmp, sizeof(tmp), 0);
    if (n > 0)
        return rs_append(rs, tmp, (size_t)n) ? 1 : -1;
    if (n == 0)
        return 0;
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
        return 1;
    return -1;
}

/* 上游 EOF：关闭 fd，排空缓冲中无换行收尾的最后一行，无尾巴则结束流。 */
static ssize_t rs_finish_eof(rs_sse_ctx_t *rs, char *buf, size_t max)
{
    rs->eof = 1;
    if (rs->fd >= 0)
        close(rs->fd);
    rs->fd = -1;
    char *tail = rs_take_line(rs);
    if (tail) {
        rs->last_tx_ms = airy_time_ms();
        return rs_emit(rs, tail, buf, max);
    }
    rs->done = 1;
    return MHD_CONTENT_READER_END_OF_STREAM;
}

/* MHD content reader：从 agent_d socket 拉事件帧并翻译为 SSE data: 帧。
 * 空闲等待经 poll 有界化：到心跳点主动交付注释帧，避免 MHD/代理按
 * 连接空闲超时切断仍在思考的执行流。 */
static ssize_t rs_content_reader(void *cls, uint64_t pos, char *buf, size_t max)
{
    (void)pos;
    rs_sse_ctx_t *rs = (rs_sse_ctx_t *)cls;
    if (!rs || rs->done)
        return MHD_CONTENT_READER_END_OF_STREAM;
    if (max < 8)
        return MHD_CONTENT_READER_END_OF_STREAM;
    if (rs->pend) {
        rs->last_tx_ms = airy_time_ms();
        return rs_serve_pend(rs, buf, max);
    }

    for (;;) {
        char *frame = rs_take_line(rs);
        if (frame) {
            rs->last_tx_ms = airy_time_ms();
            return rs_emit(rs, frame, buf, max);
        }
        if (rs->eof) {
            rs->done = 1;
            return MHD_CONTENT_READER_END_OF_STREAM;
        }
        int pr = rs_poll_input(rs);
        if (pr < 0) {
            rs->done = 1;
            return MHD_CONTENT_READER_END_OF_STREAM;
        }
        if (pr == 0)
            return rs_keepalive(rs, buf, max);
        int step = rs_recv_step(rs);
        if (step == 0)
            return rs_finish_eof(rs, buf, max);
        if (step < 0) {
            rs->done = 1;
            return MHD_CONTENT_READER_END_OF_STREAM;
        }
    }
}

static void rs_content_free(void *cls)
{
    rs_sse_ctx_t *rs = (rs_sse_ctx_t *)cls;
    if (!rs)
        return;
    if (rs->fd >= 0)
        close(rs->fd);
    AIRY_FREE(rs->pend);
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
    int fd = rs_connect(agent_sock, req_json);
    AIRY_FREE(req_json);
    if (fd < 0) {
        AIRY_LOG_WARN("run_stream: agent.sock connect failed (%s)", agent_sock);
        return gw_sse_send_unavail(gateway, connection, GW_SSE_RETRY_MS);
    }

    rs_sse_ctx_t *rs = (rs_sse_ctx_t *)AIRY_CALLOC(1, sizeof(rs_sse_ctx_t));
    if (!rs) {
        close(fd);
        return gw_sse_send_json_error(gateway, connection, 500, "Out of memory");
    }
    rs->fd = fd;
    rs->last_tx_ms = airy_time_ms();

    struct MHD_Response *response =
        MHD_create_response_from_callback(MHD_SIZE_UNKNOWN, 4096, rs_content_reader, rs,
                                          rs_content_free);
    if (!response) {
        rs_content_free(rs);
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

#else /* _WIN32 */

/*
 * Windows stub for POST /api/v1/agent/run/stream.
 *
 * The full streaming endpoint relays agent_d stream frames over a POSIX
 * Unix-domain socket; Windows has no equivalent UDS transport yet, so the
 * route stays registered (route table remains the SSoT for both platforms)
 * but answers 501 Not Implemented explicitly instead of silently falling
 * through to a generic 404. Keeps the HTTP API surface identical across
 * platforms until a named-pipe transport lands (#128 Windows milestone).
 */
int handle_run_stream_sse(http_gateway_t *gateway, struct MHD_Connection *connection,
                          http_request_context_t *context)
{
    (void)context;
    return gw_sse_send_json_error(gateway, connection, 501,
                                  "agent.run_stream not implemented on Windows");
}

#endif /* _WIN32 */
