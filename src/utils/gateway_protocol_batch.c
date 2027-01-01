// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file gateway_protocol_batch.c
 * @brief JSON-RPC 2.0 批处理请求派发与响应聚合。
 */

#include "gateway_protocol_handler_internal.h"

#include <string.h>

static bool gw_batch_notify(cJSON *item)
{
    if (!cJSON_IsObject(item))
        return false;
    if (cJSON_GetObjectItem(item, "id"))
        return false;
    cJSON *method = cJSON_GetObjectItem(item, "method");
    return cJSON_IsString(method) && method->valuestring && method->valuestring[0];
}

static bool gw_batch_append(cJSON *responses, const char *json)
{
    cJSON *obj = json ? cJSON_Parse(json) : NULL;
    if (!obj) {
        obj = cJSON_CreateObject();
        if (!obj)
            return false;
        cJSON_AddStringToObject(obj, "jsonrpc", "2.0");
        cJSON_AddNullToObject(obj, "id");
        cJSON *err = cJSON_AddObjectToObject(obj, "error");
        if (err) {
            cJSON_AddNumberToObject(err, "code", -32603);
            cJSON_AddStringToObject(err, "message", "Internal error");
        }
    }
    cJSON_AddItemToArray(responses, obj);
    return true;
}

static rpc_result_t gw_batch_fail(gateway_protocol_handler_t handler, cJSON *root, int code,
                                  const char *msg)
{
    cJSON_Delete(root);
    gw_note_error(handler);
    return create_error_result(code, msg, "null");
}

rpc_result_t gw_rpc_batch(gateway_protocol_handler_t handler, const char *request_data,
                          size_t request_size, uint32_t max_batch_size,
                          int (*custom_handler)(const char *, char **, void *), void *handler_data)
{
    cJSON *root = cJSON_ParseWithLength(request_data, request_size);
    if (!root)
        return gw_batch_fail(handler, NULL, -32700, "Parse error: invalid JSON-RPC");
    if (!cJSON_IsArray(root))
        return gw_batch_fail(handler, root, -32600, "Invalid Request");

    int count = cJSON_GetArraySize(root);
    if (count == 0 || (max_batch_size > 0 && (uint32_t)count > max_batch_size))
        return gw_batch_fail(handler, root, -32600,
                             count == 0 ? "Invalid Request: empty batch"
                                        : "Invalid Request: batch too large");

    cJSON *responses = cJSON_CreateArray();
    if (!responses)
        return gw_batch_fail(handler, root, -32603, "Out of memory");

    cJSON *item = NULL;
    cJSON_ArrayForEach(item, root) {
        char *item_str = cJSON_PrintUnformatted(item);
        if (!item_str) {
            gw_batch_append(responses, NULL);
            continue;
        }
        bool notify = gw_batch_notify(item);
        rpc_result_t one = gw_handle_one(handler, item_str, strlen(item_str),
                                         AIRY_PROTOCOL_JSON_RPC, custom_handler, handler_data);
        AIRY_FREE(item_str);
        if (!notify && !gw_batch_append(responses, one.response_json))
            gw_note_error(handler);
        gateway_rpc_free(&one);
    }
    cJSON_Delete(root);

    if (cJSON_GetArraySize(responses) == 0) {
        cJSON_Delete(responses);
        char *empty = AIRY_STRDUP("");
        if (!empty)
            return gw_batch_fail(handler, NULL, -32603, "Out of memory");
        return (rpc_result_t){empty, 0, NULL};
    }

    char *out = cJSON_PrintUnformatted(responses);
    cJSON_Delete(responses);
    if (!out)
        return gw_batch_fail(handler, NULL, -32603, "Out of memory");
    return (rpc_result_t){out, 0, NULL};
}
