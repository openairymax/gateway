/* SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd. */
/* SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0 */

/*
 * @file http_gateway.h
 * @brief HTTP gateway interface.
 */

/* @owner: team-B */
#ifndef AIRY_RT_GATEWAY_HTTP_H
#define AIRY_RT_GATEWAY_HTTP_H

#include "gateway_internal.h"

#include <stdint.h>
/* sockaddr_storage（bind_addr 字段）：Windows 用 winsock2，POSIX 用
 * sys/socket（netinet/in 保证 in_addr/in6_addr 完整类型）。 */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#ifdef AIRY_HAS_CJSON
#include <cjson/cJSON.h>
#else
struct cJSON;
typedef struct cJSON cJSON;
#endif


#include "atomic_compat.h"


struct gateway_rate_limiter;
typedef struct gateway_rate_limiter gateway_rate_limiter_t;
struct gateway_protocol_handler_s;
typedef struct gateway_protocol_handler_s *gateway_protocol_handler_t;

#ifdef __cplusplus
extern "C" {
#endif

struct MHD_Connection;
struct MHD_Response;
struct gw_sse_pump;

/**
  * @brief CORS configuration structure
 *
  * Security settings for Cross-Origin Resource Sharing (CORS)。
  * Configure a whitelist in production; allow all origins in development。
 */
typedef struct {
    bool allow_all_origins;
    char **allowed_origins;
    size_t allowed_origins_count;
    char *allowed_methods;
    char *allowed_headers;
    int max_age;
} cors_config_t;

typedef struct http_request_context {
    const char *method;
    const char *url;
    const char *upload_data;
    size_t upload_data_size;

    /* Accumulated POST body (P1 fix): MHD delivers uploads larger than its
     * internal buffer in multiple chunks, reusing the same upload_data buffer
     * for each chunk. Storing the pointer of the last chunk only would truncate
     * the body. Owned by this context, freed in the completed callback. */
    char *body_buf;
    size_t body_len;
    size_t body_cap;

    cJSON *json_request;
    uint64_t start_time_ns;
    bool rejected;
} http_request_context_t;

/**
 * @brief Raw HTTP request context passed to the internal handler for
 *        non-JSON-RPC bodies (OpenAI/MCP/A2A detection needs the path).
 *
 * The HTTP transport must preserve the HTTP method/path; protocol detection
 * in gateway_d (gw_proto_detect) then routes /v1 endpoints and /openai
 * endpoints correctly.
 * Without it, an embeddings body {"input":[...],"model":...} (no "messages")
 * could not be classified as OpenAI and fell through to JSON-RPC -32600.
 *
 * @note body is a NUL-terminated copy of the MHD upload buffer (MHD does not
 *       guarantee NUL termination), owned by the transport; the handler must
 *       not retain the pointer after returning.
 */
#define GATEWAY_HTTP_REQUEST_MAGIC 0x48545431 /* "HTT1" */

typedef struct {
    uint32_t magic;
    const char *method;
    const char *path;
    const char *body;
    size_t body_len;
} gateway_http_request_t;

typedef struct http_gateway {
    struct MHD_Daemon *daemon;
    uint16_t port;
    char *host;
    /* WS-2 T-11c：显式 bind 地址。MHD_OPTION_SOCK_ADDR 保存调用者
     * 指针不复制（daemon->listen_addr = va_arg），sockaddr 必须活过
     * MHD_stop_daemon——故嵌入本结构而非栈变量。host 为空/"0.0.0.0"/
     * "::" 时不启用（绑全部接口）。 */
    struct sockaddr_storage bind_addr;

    /* 回指外层句柄：请求回调槽唯一存放于 struct gateway.handler_slot，
     * 宿主经 gw_handler_bind() 注入，传输实现只经此指针消费。 */
    gateway_t *owner;

    atomic_bool running;
    /* 传输代次：进程内唯一、随网关创建时刻取值，经 /health 发布。
     * 客户端据此判定对端是否重启（epoch 变化即代次失效）。 */
    uint64_t epoch_s;
    atomic_uint_fast64_t requests_total;
    atomic_uint_fast64_t requests_failed;
    atomic_uint_fast64_t bytes_received;
    atomic_uint_fast64_t bytes_sent;
    size_t max_request_size;
    unsigned int connection_limit;
    unsigned int connection_timeout;
    cors_config_t cors;
    gateway_rate_limiter_t *rate_limiter;
    gateway_protocol_handler_t protocol_handler;
    /* 独立 SSE 事件泵：长连接挂起释放 MHD 工作线程，不占用请求线程池。 */
    struct gw_sse_pump *sse_pump;
    /* 宿主探针：/health 取真实健康判据，/metrics 取时延与并发快照。 */
    int (*health_probe)(void *data, char *detail, size_t cap);
    int (*stats_probe)(void *data, gateway_stats_snapshot_t *out);
    void *probe_data;
} http_gateway_t;

/**
  * @brief Create an HTTP gateway
 *
 * @param host Listen address
 * @param port Listen port
 * @return Gateway instance, or NULL on failure
 *
 * @ownership Caller must release via gateway_destroy()
 */
gateway_t *http_gateway_create(const char *host, uint16_t port);

/**
  * @brief Initialize the transport-neutral fields of an HTTP family base
 *
 * Shared by the HTTP/1.1 and HTTP/2 transports (http2_gateway_t.base is the
 * leading member). Assembles the host copy, atomic counters, max_request_size
 * and the CORS / rate-limiter configuration. The protocol_handler is left to
 * the caller because the two transports assemble it with different policies.
 *
 * @param base Base instance, zero-initialized by the caller
 * @param host Listen address (non-NULL)
 * @param port Listen port
 * @return true on success, false on allocation failure
  */
bool http_base_init(http_gateway_t *base, const char *host, uint16_t port);

/**
  * @brief Release the fields initialized by http_base_init()
 *
 * Does not free @p base itself; the caller owns the enclosing allocation.
 *
  * @param base Base instance, or NULL
  */
void http_base_destroy(http_gateway_t *base);

/**
  * @brief Handle a JSON-RPC request
 */
char *handle_jsonrpc_request(http_gateway_t *gateway, http_request_context_t *context);

/**
  * @brief Create an HTTP response (CORS-safe variant)
 *
 * Automatically set CORS headers per gateway config; prefer this in all route handlers.
 *
 * @param gateway HTTP gateway instance (for CORS config)
 * @param connection MHD connection object (for the Origin header)
 * @param status_code HTTP status code (currently unused; kept for future extension)
  * @param content Response content
  * @param content_len Content length
  * @return MHD response object
 */
struct MHD_Response *create_http_response_ex(http_gateway_t *gateway,
                                             struct MHD_Connection *connection, int status_code,
                                             const char *content, size_t content_len);

/**
  * @brief HTTP request handler callback type
 */
typedef int (*http_request_handler_t)(void *cls, struct MHD_Connection *connection, const char *url,
                                      const char *method, const char *version,
                                      const char *upload_data, size_t *upload_data_size,
                                      void **con_cls);

/**
  * @brief HTTP request handler function
 */
int handle_http_request(void *cls, struct MHD_Connection *connection, const char *url,
                        const char *method, const char *version, const char *upload_data,
                        size_t *upload_data_size, void **con_cls);

/**
  * @brief Apply secure HTTP response headers
 *
 * Adds security-related HTTP headers such as X-Content-Type-Options,
 * X-Frame-Options, etc.
 *
  * @param response MHD response object
 */
void gateway_apply_security_headers(struct MHD_Response *response);

/**
  * @brief Apply CORS response headers
 *
 * Sets CORS response headers automatically based on the gateway CORS config
 * and the request Origin header. Call it everywhere MHD_Response objects are
 * created directly (alongside gateway_apply_security_headers).
 *
  * @param gateway HTTP gateway instance
  * @param connection MHD connection object
  * @param response MHD response object
 */
void gateway_apply_cors_headers(http_gateway_t *gateway, struct MHD_Connection *connection,
                                struct MHD_Response *response);

/**
  * @brief Parse a JSON request body
 *
  * @param gateway HTTP gateway instance
  * @param context Request context
  * @param data Request body data
  * @param size Data size
 * @return 0 on success, non-zero on failure
 */
int parse_json_request(http_gateway_t *gateway, http_request_context_t *context, const char *data,
                       size_t size);

#ifdef __cplusplus
}
#endif

#endif /* AIRY_RT_GATEWAY_HTTP_H */
