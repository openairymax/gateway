// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/*
 * @file http_gateway_handlers.c
 * @brief HTTP gateway route handler implementations.
 *
 * Route handlers own the per-endpoint response shaping; the route table and
 * request pipeline live in http_gateway_routes.c and call into these handlers
 * through the public declarations in http_gateway_routes.h.
 */

// @owner: team-B
#include "http_gateway_routes.h"
#include "http_gateway_deps.h"
#include "compat.h"

/* 统一 JSON 响应交付：创建响应、释放正文、按状态记计数并入队。
 * body 所有权转入本函数，调用方无需再释放。 */
static int gw_reply_json(http_gateway_t *gateway,
                         struct MHD_Connection *connection,
                         int status, char *body)
{
    struct MHD_Response *response =
        create_http_response_ex(gateway, connection, status, body, strlen(body));
    AIRY_FREE(body);
    atomic_fetch_add(status == 200 ? &gateway->requests_total : &gateway->requests_failed, 1);
    int ret = MHD_queue_response(connection, status, response);
    MHD_destroy_response(response);
    return ret;
}

/** OpenAI 风格错误信封携带正 HTTP 状态码；JSON-RPC 负码仍按 200 返回。 */
static int http_status(const char *body)
{
    cJSON *root = cJSON_Parse(body);
    cJSON *err = root ? cJSON_GetObjectItemCaseSensitive(root, "error") : NULL;
    cJSON *code = err ? cJSON_GetObjectItemCaseSensitive(err, "code") : NULL;
    int status = (cJSON_IsNumber(code) && code->valuedouble >= 400.0 &&
                  code->valuedouble <= 599.0) ? (int)code->valuedouble : 200;
    cJSON_Delete(root);
    return status;
}

/**
  * @brief Handle JSON-RPC POST requests (CC=3)
 */
int handle_post_jsonrpc(http_gateway_t *gateway, struct MHD_Connection *connection,
                        http_request_context_t *context)
{

    char *json_response = handle_jsonrpc_request(gateway, context);
    if (!json_response) {
        const char *err_msg = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":"
                              "\"Internal error\"},\"id\":null}";
        struct MHD_Response *response =
            create_http_response_ex(gateway, connection, 500, err_msg, strlen(err_msg));
        int ret = MHD_queue_response(connection, 500, response);
        MHD_destroy_response(response);
        return ret;
    }
    int status = http_status(json_response);
    struct MHD_Response *response =
        create_http_response_ex(gateway, connection, status, json_response, strlen(json_response));

    atomic_fetch_add(status < 400 ? &gateway->requests_total : &gateway->requests_failed, 1);
    atomic_fetch_add(&gateway->bytes_received, context->body_len);
    atomic_fetch_add(&gateway->bytes_sent, strlen(json_response));

    int ret = MHD_queue_response(connection, status, response);
    MHD_destroy_response(response);
    AIRY_FREE(json_response);
    return ret;
}

/**
  * @brief Handle OPTIONS requests (CORS preflight) (CC=2)
 */
int handle_options_preflight(http_gateway_t *gateway, struct MHD_Connection *connection,
                             http_request_context_t *context)
{

    struct MHD_Response *response =
        MHD_create_response_from_buffer(0, NULL, MHD_RESPMEM_PERSISTENT);

    gateway_apply_security_headers(response);
    gateway_apply_cors_headers(gateway, connection, response);

    int ret = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);

    return ret;
}

/**
  * @brief Handle GET /health (CC=2)
 */
int handle_health_check(http_gateway_t *gateway, struct MHD_Connection *connection,
                        http_request_context_t *context)
{

    char detail[64] = "ok";
    int healthy = 1;
    if (gateway && gateway->health_probe) {
        detail[0] = '\0';
        healthy = gateway->health_probe(gateway->probe_data, detail, sizeof(detail)) ? 1 : 0;
    }
    char health_json[384];
    int n = snprintf(health_json, sizeof(health_json),
                     "{\"status\":\"%s\",\"healthy\":%s,\"service\":\"gateway\","
                     "\"version\":\"" GATEWAY_VERSION "\",\"build\":\"%s\",\"epoch\":%llu,"
                     "\"detail\":\"%s\"}",
                     healthy ? "healthy" : "degraded", healthy ? "true" : "false",
                     airy_build_id(), (unsigned long long)gateway->epoch_s, detail);
    if (n <= 0 || (size_t)n >= sizeof(health_json)) {
        return MHD_NO;
    }

    struct MHD_Response *response =
        create_http_response_ex(gateway, connection, 200, health_json, (size_t)n);

    atomic_fetch_add(&gateway->requests_total, 1);

    int ret = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);

    return ret;
}

/**
  * @brief Handle GET /health/ready (CC=3)
  *
  * Kubernetes readinessProbe 语义：仅当协议入口装配完成且 sched/mem/monit
  * 三个运行时依赖真实可达时返回 200，其余返回 503。与 /health（liveness，
  * 恒 200）区分，避免编排器把依赖缺失的实例纳入负载均衡。
  */
int handle_ready(http_gateway_t *gateway, struct MHD_Connection *connection,
                 http_request_context_t *context)
{
    int assembled = gateway && gateway->owner && gateway->owner->handler_slot.handler;
    int status = 503;
    char *body = assembled ? gw_ready_json(&status) : NULL;

    if (!body) {
        status = 503;
        body = AIRY_STRDUP("{\"status\":\"not_ready\",\"service\":\"gateway\"}");
        if (!body)
            return MHD_NO;
    }

    return gw_reply_json(gateway, connection, status, body);
}

/**
  * @brief Handle GET /metrics (CC=2)
  *
  * T-11a 后鉴权由入口门禁统一强制（路由表 auth_required=1），本处理器
  * 不再自校验（删除旧 strcmp 版 gateway_verify_api_key，T-17 恒定时间
  * 比较由 gw_auth_key_matches 兼收）。
 */
int handle_metrics_export(http_gateway_t *gateway, struct MHD_Connection *connection,
                          http_request_context_t *context)
{
    char *metrics_json = NULL;
    airy_err_t err = airy_sys_telemetry_metrics(&metrics_json);
    cJSON *payload = (err == AIRY_SUCCESS && metrics_json) ? cJSON_Parse(metrics_json) : NULL;
    AIRY_FREE(metrics_json);

    int status = 200;
    char *body = NULL;
    if (payload) {
        /* gateway 进程自身的计数器此前只写不读，运维侧只能看到 daemon
         * 指标而看不到入口流量。作为 payload 的 gateway 子对象输出，
         * 不改动 telemetry 的顶层结构。 */
        cJSON *gw = cJSON_CreateObject();
        if (gw) {
            cJSON_AddNumberToObject(gw, "requests_total",
                                    (double)atomic_load(&gateway->requests_total));
            cJSON_AddNumberToObject(gw, "requests_failed",
                                    (double)atomic_load(&gateway->requests_failed));
            cJSON_AddNumberToObject(gw, "bytes_received",
                                    (double)atomic_load(&gateway->bytes_received));
            cJSON_AddNumberToObject(gw, "bytes_sent",
                                    (double)atomic_load(&gateway->bytes_sent));
            gateway_stats_snapshot_t st;
            if (gateway->stats_probe &&
                gateway->stats_probe(gateway->probe_data, &st) == 0) {
                cJSON_AddNumberToObject(gw, "avg_time_ms", st.avg_time_ms);
                cJSON_AddNumberToObject(gw, "min_time_ms", (double)st.min_time_ms);
                cJSON_AddNumberToObject(gw, "max_time_ms", (double)st.max_time_ms);
                cJSON_AddNumberToObject(gw, "current_concurrent", (double)st.current_concurrent);
                cJSON_AddNumberToObject(gw, "peak_concurrent", (double)st.peak_concurrent);
            }
            cJSON_AddItemToObject(payload, "gateway", gw);
        }
        body = cJSON_PrintUnformatted(payload);
        cJSON_Delete(payload);
    }

    if (!body) {
        status = 503;
        body = AIRY_STRDUP("{\"error\":\"failed to get metrics\"}");
        if (!body)
            return MHD_NO;
    }

    return gw_reply_json(gateway, connection, status, body);
}

/**
  * @brief Handle 404 Not Found (CC=2)
 */
int handle_not_found(http_gateway_t *gateway, struct MHD_Connection *connection,
                     http_request_context_t *context)
{

    char *error_response = jsonrpc_create_error_response(NULL, -32601, "Not Found", NULL);
    struct MHD_Response *response =
        create_http_response_ex(gateway, connection, 404, error_response, strlen(error_response));
    AIRY_FREE(error_response);

    atomic_fetch_add(&gateway->requests_failed, 1);

    int ret = MHD_queue_response(connection, 404, response);
    MHD_destroy_response(response);

    return ret;
}

/**
  * @brief Handle request-size-limit errors (CC=2)
 */
int handle_request_too_large(http_gateway_t *gateway, struct MHD_Connection *connection,
                             http_request_context_t *context,
                             size_t data_size)
{

    char *error_response = jsonrpc_create_error_response(NULL, -413, "Request too large", NULL);
    struct MHD_Response *response =
        create_http_response_ex(gateway, connection, 413, error_response, strlen(error_response));
    AIRY_FREE(error_response);

    atomic_fetch_add(&gateway->requests_failed, 1);
    atomic_fetch_add(&gateway->bytes_received, data_size);

    int ret = MHD_queue_response(connection, 413, response);
    MHD_destroy_response(response);

    return ret;
}

/**
  * @brief Handle JSON parse errors (CC=2)
 */
int handle_parse_error(http_gateway_t *gateway, struct MHD_Connection *connection,
                       http_request_context_t *context, size_t data_size)
{

    char *error_response = jsonrpc_create_error_response(NULL, -32700, "Parse error", NULL);
    struct MHD_Response *response =
        create_http_response_ex(gateway, connection, 400, error_response, strlen(error_response));
    AIRY_FREE(error_response);

    atomic_fetch_add(&gateway->requests_failed, 1);
    atomic_fetch_add(&gateway->bytes_received, data_size);

    int ret = MHD_queue_response(connection, 400, response);
    MHD_destroy_response(response);

    return ret;
}

/**
  * @brief Handle GET /v1/models（OpenAI 兼容面，CC=2）
  *
  * OpenAI SDK 以 GET 探测模型清单，而聚合分发只认带体 POST；缺此路由时
  * 客户端拿到 404 并判定端点不可用。此处保留 HTTP 方法/路径交给协议入口，
  * 由 gw_proto_detect 按 /v1/ 归类为 LLM API 并输出 OpenAI 形状
  * （{"object":"list","data":[...]}），模型来源仍是 gateway-dispatch 解析的
  * 默认模型（与 chat/embeddings 同源）。
  */
int handle_get_models(http_gateway_t *gateway, struct MHD_Connection *connection,
                      http_request_context_t *context)
{
    if (!gateway->owner || !gateway->owner->handler_slot.handler) {
        return handle_not_found(gateway, connection, context);
    }

    gateway_http_request_t http_req = {0};
    http_req.magic = GATEWAY_HTTP_REQUEST_MAGIC;
    http_req.method = context->method ? context->method : "GET";
    http_req.path = context->url ? context->url : "/v1/models";
    http_req.body = "";
    http_req.body_len = 0;

    char *json_response = gateway->owner->handler_slot.handler(&http_req,
                                                              gateway->owner->handler_slot.data);
    if (!json_response) {
        const char *err_msg = "{\"error\":{\"message\":\"Protocol handler failed\","
                              "\"type\":\"server_error\"}}";
        struct MHD_Response *response =
            create_http_response_ex(gateway, connection, 500, err_msg, strlen(err_msg));
        int ret = MHD_queue_response(connection, 500, response);
        MHD_destroy_response(response);
        return ret;
    }

    struct MHD_Response *response =
        create_http_response_ex(gateway, connection, 200, json_response, strlen(json_response));

    atomic_fetch_add(&gateway->requests_total, 1);
    atomic_fetch_add(&gateway->bytes_sent, strlen(json_response));

    int ret = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    AIRY_FREE(json_response);
    return ret;
}
