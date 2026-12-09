// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

// @owner: team-B
/**
 * @file gateway_protocol_convert.c
 * @brief Multi-protocol gateway request handler - protocol conversion domain.
 *
 * Implements protocol-to-JSON-RPC extraction (MCP/A2A/LLM
 * chat-completions), JSON-RPC round-trip conversion and the
 * backward-compatible JSON-RPC entry point, single responsibility. Split
 * out of gateway_protocol_handler.c.
 */

#include "gateway_protocol_handler.h"

#include "gateway_protocol_handler_internal.h"

#include "jsonrpc_helpers.h"

#include <stdio.h>
#include <string.h>

rpc_result_t create_error_result(int code, const char *message, const char *id_str)
{
    rpc_result_t result;
    AIRY_MEMSET(&result, 0, sizeof(result));
    result.error_code = code;
    /* error_message 只作诊断，不持有所有权（gateway_rpc_free 仅置 NULL），
     * 避免 strdup 泄漏且与 gateway_rpc_create_error 的字面量语义统一。 */
    result.error_message = message ? message : "Unknown error";

    /* 响应文本统一走 jsonrpc 权威单点构造；id_str 为受控 JSON 字面量，
     * 解析失败时由权威单点兜底为 id: null。 */
    cJSON *id = id_str ? cJSON_Parse(id_str) : NULL;
    result.response_json = jsonrpc_create_error_response(id, code, result.error_message, NULL);
    cJSON_Delete(id);

    return result;
}

/* 由请求 URL 判定 LLM 方法名；无 url 时回落 llm.unknown。 */
static char *gw_llm_method_of(const char *url_path)
{
    if (!url_path)
        return AIRY_STRDUP("llm.unknown");
    if (strstr(url_path, "/chat/completions"))
        return AIRY_STRDUP("llm.chat.completions");
    if (strstr(url_path, "/completions"))
        return AIRY_STRDUP("llm.completions");
    if (strstr(url_path, "/embeddings"))
        return AIRY_STRDUP("llm.embeddings");
    return AIRY_STRDUP(url_path);
}

/* 由请求 id 生成 RPC 请求号：字符串原样、数字转十进制、缺省 null。 */
static char *gw_llm_id_of(cJSON *root)
{
    cJSON *id_item = cJSON_GetObjectItem(root, "id");
    if (cJSON_IsString(id_item))
        return AIRY_STRDUP(id_item->valuestring);
    if (cJSON_IsNumber(id_item)) {
        char buf[32];
        snprintf(buf, sizeof(buf), "%d", id_item->valueint);
        return AIRY_STRDUP(buf);
    }
    return AIRY_STRDUP("null");
}

cJSON *gw_llm_to_rpc(const char *request_data, size_t request_size,
                     char **out_method, char **out_id)
{
    cJSON *root = cJSON_ParseWithLength(request_data, request_size);
    if (!root)
        return NULL;

    cJSON *url_item = cJSON_GetObjectItem(root, "url");
    const char *url_path = url_item ? url_item->valuestring : NULL;

    /* P0: url_path is NULL when the request has no "url" field (or a non-string),
     * and strstr(NULL, ...) would crash; the helper checks NULL first. */
    if (out_method)
        *out_method = gw_llm_method_of(url_path);

    if (out_id)
        *out_id = gw_llm_id_of(root);

    cJSON *params = cJSON_CreateObject();

    cJSON *model = cJSON_GetObjectItem(root, "model");
    if (model)
        cJSON_AddItemToObject(params, "model", CJSON_DEEP_COPY(model));

    cJSON *messages = cJSON_GetObjectItem(root, "messages");
    if (messages)
        cJSON_AddItemToObject(params, "messages", CJSON_DEEP_COPY(messages));

    cJSON *prompt = cJSON_GetObjectItem(root, "prompt");
    if (prompt)
        cJSON_AddItemToObject(params, "prompt", CJSON_DEEP_COPY(prompt));

    cJSON *temperature = cJSON_GetObjectItem(root, "temperature");
    if (temperature)
        cJSON_AddItemToObject(params, "temperature", CJSON_DEEP_COPY(temperature));

    cJSON *max_tokens = cJSON_GetObjectItem(root, "max_tokens");
    if (max_tokens)
        cJSON_AddItemToObject(params, "max_tokens", CJSON_DEEP_COPY(max_tokens));

    cJSON_Delete(root);
    return params;
}

cJSON *gw_mcp_to_rpc(const char *request_data, size_t request_size,
                     char **out_method, char **out_id)
{
    cJSON *root = cJSON_ParseWithLength(request_data, request_size);
    if (!root)
        return NULL;

    const char *method = cJSON_GetObjectItem(root, "method") ?
                             cJSON_GetObjectItem(root, "method")->valuestring :
                             NULL;

    if (out_method) {
        char mcp_method[256];
        snprintf(mcp_method, sizeof(mcp_method), "mcp.%s", method ? method : "unknown");
        *out_method = AIRY_STRDUP(mcp_method);
    }

    if (out_id) {
        cJSON *id_item = cJSON_GetObjectItem(root, "id");
        if (cJSON_IsNumber(id_item)) {
            char buf[32];
            snprintf(buf, sizeof(buf), "%lld", (long long)cJSON_GetNumberValue(id_item));
            *out_id = AIRY_STRDUP(buf);
        } else if (cJSON_IsString(id_item)) {
            *out_id = AIRY_STRDUP(id_item->valuestring);
        } else {
            *out_id = AIRY_STRDUP("null");
        }
    }

    cJSON *params = cJSON_GetObjectItem(root, "params");
    cJSON *result = params ? CJSON_DEEP_COPY(params) : cJSON_CreateObject();
    cJSON_Delete(root);
    return result;
}

cJSON *gw_a2a_to_rpc(const char *request_data, size_t request_size,
                     char **out_method, char **out_id)
{
    cJSON *root = cJSON_ParseWithLength(request_data, request_size);
    if (!root)
        return NULL;

    if (out_method) {
        const char *action = cJSON_GetObjectItem(root, "action") ?
                                 cJSON_GetObjectItem(root, "action")->valuestring :
                                 "send";
        char a2a_method[256];
        snprintf(a2a_method, sizeof(a2a_method), "a2a.%s", action);
        *out_method = AIRY_STRDUP(a2a_method);
    }

    if (out_id) {
        const char *task_id = cJSON_GetObjectItem(root, "task_id") ?
                                  cJSON_GetObjectItem(root, "task_id")->valuestring :
                                  NULL;
        *out_id = AIRY_STRDUP(task_id ? task_id : "null");
    }

    cJSON *params = cJSON_CreateObject();

    cJSON *agent_id = cJSON_GetObjectItem(root, "agent_id");
    if (agent_id)
        cJSON_AddItemToObject(params, "target_agent", CJSON_DEEP_COPY(agent_id));

    cJSON *message = cJSON_GetObjectItem(root, "message");
    if (message)
        cJSON_AddItemToObject(params, "payload", CJSON_DEEP_COPY(message));

    cJSON_Delete(root);
    return params;
}

static cJSON *gw_llm_wrap(const cJSON *result)
{
    cJSON *resp = cJSON_CreateObject();
    cJSON *choices = cJSON_CreateArray();
    cJSON *choice = cJSON_CreateObject();

    cJSON_AddItemToObject(choice, "message", CJSON_DEEP_COPY(result));
    cJSON_AddItemToArray(choices, choice);
    cJSON_AddItemToObject(resp, "choices", choices);

    cJSON *model = cJSON_GetObjectItem((cJSON *)result, "model");
    if (model)
        cJSON_AddItemToObject(resp, "model", CJSON_DEEP_COPY(model));
    else
        cJSON_AddStringToObject(resp, "model", "default");
    cJSON_AddStringToObject(resp, "object", "chat.completion");
    return resp;
}

static cJSON *gw_mcp_wrap(const cJSON *result)
{
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddItemToObject(resp, "content", CJSON_DEEP_COPY(result));
    cJSON_AddBoolToObject(resp, "isError", 0);
    return resp;
}

static cJSON *gw_a2a_wrap(const cJSON *result)
{
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddItemToObject(resp, "response", CJSON_DEEP_COPY(result));
    cJSON_AddStringToObject(resp, "status", "success");
    return resp;
}

char *gw_proto_resp(airy_protocol_type_t type, const cJSON *result)
{
    if (!result)
        return NULL;

    cJSON *resp = NULL;
    if (proto_is_llm(type))
        resp = gw_llm_wrap(result);
    else if (type == AIRY_PROTOCOL_MCP)
        resp = gw_mcp_wrap(result);
    else if (type == AIRY_PROTOCOL_A2A)
        resp = gw_a2a_wrap(result);
    else
        return NULL;

    char *text = cJSON_PrintUnformatted(resp);
    cJSON_Delete(resp);
    return text;
}

char *gw_req_text(const char *method, const char *id, cJSON *params)
{
    cJSON *req = cJSON_CreateObject();
    if (!req) {
        cJSON_Delete(params);
        return NULL;
    }

    cJSON_AddStringToObject(req, "jsonrpc", "2.0");
    cJSON_AddStringToObject(req, "method", method);
    cJSON_AddItemToObject(req, "params", params);

    cJSON *pid = id ? cJSON_Parse(id) : NULL;
    if (pid)
        cJSON_AddItemToObject(req, "id", pid);
    else
        cJSON_AddNullToObject(req, "id");

    char *text = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    return text;
}

int gateway_protocol_convert_to_jsonrpc(gateway_protocol_handler_t handler,
                                        const char *request_data, size_t request_size,
                                        airy_protocol_type_t protocol_type, char **jsonrpc_out)
{

    AIRY_CHECK(handler != NULL, AIRY_ERR_NULL_POINTER, "handler is NULL");
    AIRY_CHECK(request_data != NULL, AIRY_ERR_NULL_POINTER, "request_data is NULL");
    AIRY_CHECK(jsonrpc_out != NULL, AIRY_ERR_NULL_POINTER, "jsonrpc_out is NULL");

    char *method = NULL;
    char *id_str = NULL;
    cJSON *params = NULL;

    if (protocol_type == AIRY_PROTOCOL_JSON_RPC) {
        *jsonrpc_out = AIRY_STRNDUP(request_data, request_size);
        AIRY_FREE(method);
        AIRY_FREE(id_str);
        return *jsonrpc_out ? 0 : -2;
    } else if (protocol_type == AIRY_PROTOCOL_MCP) {
        params = gw_mcp_to_rpc(request_data, request_size, &method, &id_str);
    } else if (protocol_type == AIRY_PROTOCOL_A2A) {
        params = gw_a2a_to_rpc(request_data, request_size, &method, &id_str);
    } else if (proto_is_llm(protocol_type)) {
        params = gw_llm_to_rpc(request_data, request_size, &method, &id_str);
    } else {
        airy_err_push_ex(AIRY_ERR_NULL_POINTER, __FILE__, __LINE__, __func__,
                         "gateway_protocol_handler: null pointer");
        return AIRY_ERR_NULL_POINTER;
    }

    if (!params) {
        AIRY_FREE(method);
        AIRY_FREE(id_str);
        airy_err_push_ex(AIRY_ERR_OUT_OF_MEMORY, __FILE__, __LINE__, __func__,
                         "gateway_protocol_handler: out of memory");
        return AIRY_ERR_OUT_OF_MEMORY;
    }

    *jsonrpc_out = gw_req_text(method ? method : "converted", id_str, params);
    AIRY_FREE(method);
    AIRY_FREE(id_str);

    return *jsonrpc_out ? 0 : -5;
}

int gateway_protocol_convert_from_jsonrpc(gateway_protocol_handler_t handler,
                                          const char *jsonrpc_response,
                                          airy_protocol_type_t target_protocol,
                                          char **target_response)
{

    AIRY_CHECK(handler != NULL, AIRY_ERR_NULL_POINTER, "handler is NULL");
    AIRY_CHECK(jsonrpc_response != NULL, AIRY_ERR_NULL_POINTER, "jsonrpc_response is NULL");
    AIRY_CHECK(target_response != NULL, AIRY_ERR_NULL_POINTER, "target_response is NULL");

    CJSON_PARSE_GUARD(jsonrpc, jsonrpc_response, {
        airy_err_push_ex(AIRY_ERR_INVALID_PARAM, __FILE__, __LINE__, __func__,
                         "gateway_protocol_handler: invalid parameter");
        return AIRY_ERR_INVALID_PARAM;
    });

    cJSON *result = cJSON_GetObjectItem(jsonrpc, "result");
    if (!result) {

        airy_err_push_ex(AIRY_ERR_NULL_POINTER, __FILE__, __LINE__, __func__,
                         "gateway_protocol_handler: null pointer");
        return AIRY_ERR_NULL_POINTER;
    }

    if (proto_is_llm(target_protocol) || target_protocol == AIRY_PROTOCOL_MCP ||
        target_protocol == AIRY_PROTOCOL_A2A) {
        *target_response = gw_proto_resp(target_protocol, result);
    } else {
        *target_response = AIRY_STRDUP(jsonrpc_response);
    }

    return *target_response ? 0 : -4;
}

rpc_result_t gateway_protocol_handle_jsonrpc(const cJSON *request,
                                             int (*handler)(const char *, char **, void *),
                                             void *handler_data)
{

    if (!request) {
        return create_error_result(-32600, "Invalid request", "null");
    }

    char *request_str = cJSON_PrintUnformatted((cJSON *)request);
    if (!request_str) {
        return create_error_result(-32700, "Failed to serialize request", "null");
    }

    gateway_protocol_config_t config;
    gateway_protocol_handler_get_default_config(&config);
    gateway_protocol_handler_t h = gateway_protocol_handler_create(&config);
    if (!h) {
        AIRY_FREE(request_str);
        return create_error_result(-32608, "Failed to create handler", "null");
    }

    rpc_result_t result =
        gateway_protocol_handle_request(h, request_str, strlen(request_str), AIRY_PROTOCOL_JSON_RPC,
                                        handler, handler_data);

    AIRY_FREE(request_str);
    gateway_protocol_handler_destroy(h);
    return result;
}
