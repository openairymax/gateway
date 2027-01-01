// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file test_gateway_protocol_handler.c
 * @brief JSON-RPC 协议处理：批处理、通知抑制与方法校验。
 */

#include "gateway_protocol_handler.h"

#include <cjson/cJSON.h>

#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail++;
    }
}

static int echo_handler(const char *request, char **response, void *data)
{
    int *calls = data;
    (*calls)++;
    cJSON *req = cJSON_Parse(request);
    if (!req)
        return -1;
    cJSON *out = cJSON_CreateObject();
    cJSON *payload = cJSON_CreateObject();
    if (!out || !payload) {
        cJSON_Delete(req);
        cJSON_Delete(out);
        cJSON_Delete(payload);
        return -1;
    }
    cJSON_AddStringToObject(out, "jsonrpc", "2.0");
    cJSON *id = cJSON_GetObjectItem(req, "id");
    if (id)
        cJSON_AddItemToObject(out, "id", cJSON_Duplicate(id, 1));
    else
        cJSON_AddNullToObject(out, "id");
    cJSON *method = cJSON_GetObjectItem(req, "method");
    cJSON_AddStringToObject(payload, "method",
                            cJSON_IsString(method) ? method->valuestring : "unknown");
    cJSON_AddItemToObject(out, "result", payload);
    cJSON_Delete(req);
    *response = cJSON_PrintUnformatted(out);
    cJSON_Delete(out);
    return *response ? 0 : -1;
}

static cJSON *batch_response(const char *input, uint32_t max_batch, int *calls_out)
{
    gateway_protocol_config_t cfg;
    gateway_protocol_handler_get_default_config(&cfg);
    cfg.max_batch_size = max_batch;
    gateway_protocol_handler_t handler = gateway_protocol_handler_create(&cfg);
    if (!handler)
        return NULL;
    int calls = 0;
    rpc_result_t result = gateway_protocol_handle_request(
        handler, input, strlen(input), AIRY_PROTOCOL_COUNT, echo_handler, &calls);
    cJSON *resp = result.response_json ? cJSON_Parse(result.response_json) : NULL;
    if (calls_out)
        *calls_out = calls;
    gateway_rpc_free(&result);
    gateway_protocol_handler_destroy(handler);
    return resp;
}

static void test_mixed_batch(void)
{
    const char *input =
        "[{\"jsonrpc\":\"2.0\",\"method\":\"tool.execute_tool\",\"id\":1},"
        "{\"jsonrpc\":\"2.0\",\"method\":\"notify.noop\"},"
        "{\"jsonrpc\":\"2.0\",\"id\":2},"
        "{\"jsonrpc\":\"2.0\",\"method\":\"tool.list_tools\",\"id\":\"s3\"}]";
    int calls = 0;
    cJSON *resp = batch_response(input, 8, &calls);
    expect(resp && cJSON_IsArray(resp), "mixed batch returns array");
    expect(calls == 3, "notification invoked handler, invalid item skipped");
    if (resp && cJSON_IsArray(resp)) {
        expect(cJSON_GetArraySize(resp) == 3, "mixed batch response excludes notification");
        cJSON *second = cJSON_GetArrayItem(resp, 1);
        cJSON *error = cJSON_GetObjectItem(second, "error");
        cJSON *code = error ? cJSON_GetObjectItem(error, "code") : NULL;
        expect(cJSON_IsNumber(code) && (int)code->valuedouble == -32600,
               "missing method returns -32600");
        cJSON *third = cJSON_GetArrayItem(resp, 2);
        cJSON *id = cJSON_GetObjectItem(third, "id");
        expect(cJSON_IsString(id) && strcmp(id->valuestring, "s3") == 0,
               "string id preserved in batch response");
    }
    cJSON_Delete(resp);
}

static void test_single_errors(void)
{
    int calls = 0;
    cJSON *missing = batch_response("{\"jsonrpc\":\"2.0\",\"id\":7}", 8, &calls);
    cJSON *err = missing ? cJSON_GetObjectItem(missing, "error") : NULL;
    cJSON *code = err ? cJSON_GetObjectItem(err, "code") : NULL;
    expect(cJSON_IsNumber(code) && (int)code->valuedouble == -32600,
           "single request missing method returns -32600");
    cJSON_Delete(missing);

    cJSON *broken = batch_response("{broken", 8, &calls);
    err = broken ? cJSON_GetObjectItem(broken, "error") : NULL;
    code = err ? cJSON_GetObjectItem(err, "code") : NULL;
    expect(cJSON_IsNumber(code) && (int)code->valuedouble == -32700,
           "malformed JSON returns -32700");
    cJSON_Delete(broken);
}

static void test_batch_limit(void)
{
    const char *input =
        "[{\"jsonrpc\":\"2.0\",\"method\":\"a\",\"id\":1},"
        "{\"jsonrpc\":\"2.0\",\"method\":\"b\",\"id\":2},"
        "{\"jsonrpc\":\"2.0\",\"method\":\"c\",\"id\":3}]";
    cJSON *resp = batch_response(input, 2, NULL);
    cJSON *err = resp ? cJSON_GetObjectItem(resp, "error") : NULL;
    cJSON *code = err ? cJSON_GetObjectItem(err, "code") : NULL;
    expect(cJSON_IsNumber(code) && (int)code->valuedouble == -32600,
           "batch above limit returns -32600");
    cJSON_Delete(resp);
}

int main(void)
{
    test_mixed_batch();
    test_single_errors();
    test_batch_limit();
    printf("gateway protocol handler tests: %s\n", g_fail ? "FAILED" : "PASS");
    return g_fail ? 1 : 0;
}
