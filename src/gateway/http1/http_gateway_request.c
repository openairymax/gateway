// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file http_gateway_request.c
 * @brief HTTP 网关请求处理域：安全/CORS 响应头、响应构造、JSON 解析与
 *        JSON-RPC 分派。
 *
 * 从 http_gateway.c 拆出的请求侧实现；MHD 守护进程生命周期（绑定地址、
 * 启动自证、停止/销毁与创建）保留在主文件。公开接口声明仍在
 * http_gateway.h，ABI 不变。
 */

// @owner: team-B
#include "http_gateway.h"

#include "../../../commons/utils/error/error.h"
#include "../utils/gateway_protocol_handler.h"
#include "../utils/gateway_rate_limiter.h"
#include "../utils/gateway_rpc_handler.h"
#include "../utils/gateway_utils.h"
#include "jsonrpc_helpers.h"
#include "syscall_router.h"
#include "error.h"
#include "airy_memory.h"
#include "logging.h"
#include "platform.h"

#ifdef GATEWAY_HAS_HTTP

#include <microhttpd.h>
#ifdef AIRY_HAS_CJSON
#include <cjson/cJSON.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "atomic_compat.h"

void gateway_apply_security_headers(struct MHD_Response *response)
{
    if (!response)
        return;

    MHD_add_response_header(response, "X-Content-Type-Options", "nosniff");
    MHD_add_response_header(response, "X-Frame-Options", "DENY");
    MHD_add_response_header(response, "X-XSS-Protection", "1; mode=block");
    MHD_add_response_header(response, "Strict-Transport-Security",
                            "max-age=31536000; includeSubDomains");
    MHD_add_response_header(response, "Cache-Control", "no-store, no-cache, must-revalidate");
    MHD_add_response_header(response, "Pragma", "no-cache");
}

/**
  * @brief Check whether Origin is in the CORS whitelist
  * @param gateway HTTP gateway instance
  * @param origin Origin header value
  * @return true if allowed, false if rejected
 */
static bool is_cors_origin_allowed(const http_gateway_t *gateway, const char *origin)
{
    if (!origin || !gateway)
        return false;

    if (gateway->cors.allow_all_origins) {
        return true;
    }

    for (size_t i = 0; i < gateway->cors.allowed_origins_count; i++) {
        if (gateway->cors.allowed_origins[i] &&
            strcmp(origin, gateway->cors.allowed_origins[i]) == 0) {
            return true;
        }
    }

    return false;
}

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
                                struct MHD_Response *response)
{
    if (!gateway || !connection || !response)
        return;

    const char *origin = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Origin");
    if (is_cors_origin_allowed(gateway, origin)) {
        MHD_add_response_header(response, "Access-Control-Allow-Origin", origin);

        if (gateway->cors.allowed_methods) {
            MHD_add_response_header(response, "Access-Control-Allow-Methods",
                                    gateway->cors.allowed_methods);
        }

        if (gateway->cors.allowed_headers) {
            MHD_add_response_header(response, "Access-Control-Allow-Headers",
                                    gateway->cors.allowed_headers);
        }

        if (gateway->cors.max_age > 0) {
            char max_age_str[16];
            snprintf(max_age_str, sizeof(max_age_str), "%d", gateway->cors.max_age);
            MHD_add_response_header(response, "Access-Control-Max-Age", max_age_str);
        }
    }
}

/**
  * @brief Build an HTTP response (CORS-safe variant)
  * @param gateway HTTP gateway instance
  * @param connection MHD connection object
  * @param status_code HTTP status code
  * @param content Response content
  * @param content_len Content length
  * @return MHD response object
 */
struct MHD_Response *create_http_response_ex(http_gateway_t *gateway,
                                             struct MHD_Connection *connection,
                                             int status_code,
                                             const char *content, size_t content_len)
{

    struct MHD_Response *response =
        MHD_create_response_from_buffer(content_len, (void *)content, MHD_RESPMEM_MUST_COPY);

    if (!response) {
        return NULL;
    }

    MHD_add_response_header(response, "Content-Type", "application/json");
    MHD_add_response_header(response, "Server", "AgentRT-gateway/1.0");

    gateway_apply_security_headers(response);
    gateway_apply_cors_headers(gateway, connection, response);

    return response;
}

/**
  * @brief Parse a JSON request body
  * @param gateway Gateway instance
  * @param context Request context
  * @param data Request body data
  * @param size Data size
  * @return 0 on success, non-zero on failure
 */
int parse_json_request(http_gateway_t *gateway, http_request_context_t *context, const char *data,
                       size_t size)
{
    if (!data || size == 0) {
        airy_err_push_ex(AIRY_ERR_UNKNOWN, __FILE__, __LINE__, __func__,
                         "parse_json_request: parse error");
        return AIRY_ERR_UNKNOWN;
    }

    if (size > gateway->max_request_size) {

        atomic_fetch_add(&gateway->requests_failed, 1);
        airy_err_push_ex(AIRY_ERR_UNKNOWN, __FILE__, __LINE__, __func__, "if: failed");
        return AIRY_ERR_UNKNOWN;
    }

    /* P0: MHD upload_data is not '\0'-terminated; cJSON_Parse would overrun;
      * parse by size with cJSON_ParseWithLength instead */
    context->json_request = cJSON_ParseWithLength(data, size);
    if (!context->json_request) {
        /* Non-JSON body: not a parse error; keep upload_data for the handler fallback
          * (external protocols such as OpenAI/MCP/A2A are detected by gateway_d's entry) */
        return 0;
    }

    if (jsonrpc_check_strict(context->json_request) != 0) {
        /* Valid JSON but not JSON-RPC (e.g. OpenAI chat/completions):
          * keep upload_data for the protocol entry handler to route */
        cJSON_Delete(context->json_request);
        context->json_request = NULL;
        return 0;
    }

    return 0;
}
/**
  * @brief Request handler adapter - converts the public callback signature to the internal one
  *
  * Public signature: (const char* request_json, char** response_json, void* user_data) -> int
  * Internal signature: (void* request, void* user_data) -> char*
  *
  * Stores the public-style callback internally and adapts it on invocation。
 */
typedef struct {
    int (*public_handler)(const char *, char **, void *);
    void *user_data;
} http_handler_adapter_t;

/**
  * @brief Internal callback wrapper (internal transport handler signature)
  * @param request cJSON request object
  * @param user_data Pointer to http_handler_adapter_t
  * @return JSON response string (caller frees), or NULL
 */
static char *__attribute__((used)) http_handler_adapter(void *request, void *user_data)
{
    http_handler_adapter_t *adapter = (http_handler_adapter_t *)user_data;
    if (!adapter || !adapter->public_handler)
        return NULL;

    char *request_json = cJSON_Print((cJSON *)request);
    if (!request_json)
        return NULL;

    char *response_json = NULL;
    int ret = adapter->public_handler(request_json, &response_json, adapter->user_data);
    AIRY_FREE(request_json);

    if (ret != 0 || !response_json) {
        return NULL;
    }

    return response_json;
}

/**
  * @brief Handle a JSON-RPC request (via the unified RPC handler)
  * @param gateway Gateway instance
  * @param context Request context
  * @return JSONResponse string
 */
char *handle_jsonrpc_request(http_gateway_t *gateway, http_request_context_t *context)
{
    rpc_result_t result;
    AIRY_MEMSET(&result, 0, sizeof(result)); /* 防止 OOM 分支读取未初始化 response_json */

    if (gateway->protocol_handler && context->body_buf && context->body_len > 0) {
        gateway_handler_adapter_t adapter = {
            .internal_handler = gateway->owner->handler_slot.handler,
            .internal_data = gateway->owner->handler_slot.data};
        result = gateway_protocol_handle_request(gateway->protocol_handler, context->body_buf,
                                                 context->body_len, AIRY_PROTOCOL_COUNT,
                                                 gw_handler_adapt, &adapter);
    } else if (context->json_request) {
        gateway_handler_adapter_t adapter = {
            .internal_handler = gateway->owner->handler_slot.handler,
            .internal_data = gateway->owner->handler_slot.data};
        result = gateway_rpc_handle_request(context->json_request, gw_handler_adapt, &adapter);
    } else if (context->body_buf && context->body_len > 0 &&
               gateway->owner->handler_slot.handler) {
        /* Raw non-JSON-RPC body (OpenAI/MCP/A2A): pass the HTTP context
         * (method/path + NUL-terminated body copy) to the protocol entry
         * handler for detection and routing (translated uniformly by
         * gateway_d, D2). MHD body chunks are not NUL-terminated, so a
         * terminated copy is required before any strstr/cJSON parsing. */
        char *body_copy = (char *)AIRY_MALLOC(context->body_len + 1);
        if (!body_copy) {
            result.error_code = -32603;
            result.error_message = "Out of memory";
        } else {
            AIRY_MEMCPY(body_copy, context->body_buf, context->body_len);
            body_copy[context->body_len] = '\0';

            gateway_http_request_t http_req = {0};
            http_req.magic = GATEWAY_HTTP_REQUEST_MAGIC;
            http_req.method = context->method ? context->method : "POST";
            http_req.path = context->url;
            http_req.body = body_copy;
            http_req.body_len = context->body_len;

            char *resp = gateway->owner->handler_slot.handler(&http_req,
                                                              gateway->owner->handler_slot.data);
            AIRY_MEMSET(&result, 0, sizeof(result));
            if (resp) {
                result.response_json = resp;
            } else {
                result.error_code = -32603;
                result.error_message = "Protocol handler failed";
            }
            AIRY_FREE(body_copy);
        }
    } else {

        return jsonrpc_create_error_response(NULL, -32600, "Invalid request", NULL);
    }

    if (result.error_code != 0 || !result.response_json) {

        char *error_resp = result.response_json ?
                               result.response_json :
                               jsonrpc_create_error_response(NULL, -32603, "Internal error", NULL);
        if (result.response_json) {
            result.response_json = NULL;
        }
        gateway_rpc_free(&result);
        return error_resp;
    }

    char *success_resp = result.response_json;
    result.response_json = NULL;
    gateway_rpc_free(&result);

    return success_resp;
}

#endif /* GATEWAY_HAS_HTTP */
