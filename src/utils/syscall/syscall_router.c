// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/*
 * @file syscall_router.c
 * @brief Syscall router implementation.
 *
 * Routes JSON-RPC requests to syscalls uniformly.
 */

// @owner: team-B
#include "syscall_router.h"
#include "syscall_router_internal.h"

/**
 * @brief 统一经 syscall 派发（架构约束 2026-08-25 "必须走 syscall"）。
 *
 * 调用 airy_sys_svc_call()（SYS_SVC_CALL=24）并经 gateway 注入的派发钩子
 * 路由到微核心服务 daemon，随后解包 JSON-RPC result 字段：
 *   - daemon_rpc_call（旧实现）返回解包后的 result JSON；
 *   - gateway_dispatch_svc_call（syscall 钩子内部传输）返回完整 JSON-RPC 响应。
 * 本函数保持 daemon_rpc_call 的返回语义（解包 result），使各调用点零改动。
 *
 * @param ns          命名空间（"sched"/"mem"/"agent"）
 * @param method      daemon 方法名
 * @param params_json 参数 JSON（可 NULL）
 * @param timeout_ms  超时毫秒
 * @param out_result  [out] 解包后的 result JSON 字符串（OWNER，AIRY_FREE）
 * @return AIRY_SUCCESS 成功；非 0 失败
 */
int syscall_svc_call_unwrap(const char *ns, const char *method, const char *params_json,
                            int timeout_ms, char **out_result)
{
    if (!ns || !method || !out_result)
        return AIRY_ERR_INVALID_PARAM;
    *out_result = NULL;

    char *resp = NULL;
    airy_err_t rc = airy_sys_svc_call(ns, method, params_json, (uint32_t)timeout_ms, &resp);
    if (rc != AIRY_SUCCESS || !resp) {
        AIRY_FREE(resp);
        return rc != AIRY_SUCCESS ? (int)rc : AIRY_ERR_GENERIC_FAIL;
    }

    cJSON *root = cJSON_Parse(resp);
    AIRY_FREE(resp);
    if (!root)
        return AIRY_ERR_PARSE_ERROR;

    cJSON *err = cJSON_GetObjectItem(root, "error");
    cJSON *result = err ? NULL : cJSON_GetObjectItem(root, "result");
    if (err || !result) {
        cJSON_Delete(root);
        return AIRY_ERR_GENERIC_FAIL;
    }
    char *out = cJSON_PrintUnformatted(result);
    cJSON_Delete(root);
    if (!out)
        return AIRY_ERR_OUT_OF_MEMORY;
    *out_result = out;
    return AIRY_SUCCESS;
}

/**
 * @brief daemon 转发调用尾唯一机制件：承接 params 所有权并派发一次调用。
 *
 * @param ns         命名空间（"sched"/"mem"/"agent"）
 * @param method     daemon 方法名
 * @param params     参数对象（本函数接管所有权，总是释放）
 * @param out_result [out] 原始 result JSON（OWNER，AIRY_FREE）；NULL 表示丢弃
 * @return AIRY_SUCCESS 成功；否则为契约错误码
 */
airy_err_t syscall_raw(const char *ns, const char *method, cJSON *params, char **out_result)
{
    if (out_result)
        *out_result = NULL;

    char *params_str = cJSON_PrintUnformatted(params);
    cJSON_Delete(params);
    if (!params_str)
        return AIRY_ERR_OUT_OF_MEMORY;

    char *result_str = NULL;
    int rc = syscall_svc_call_unwrap(ns, method, params_str, AIRY_DAEMON_RPC_TIMEOUT_MS,
                                     &result_str);
    AIRY_FREE(params_str);
    if (rc != AIRY_SUCCESS) {
        AIRY_FREE(result_str);
        return (airy_err_t)rc;
    }

    if (out_result)
        *out_result = result_str;
    else
        AIRY_FREE(result_str);
    return AIRY_SUCCESS;
}

/**
 * @brief 在 syscall_raw 之上解析 result JSON，供各域提取返回字段。
 *
 * @param out_rc [out] 失败时的契约错误码（成功置 AIRY_SUCCESS）；可为 NULL
 * @return 已解析的 result 对象（OWNER，cJSON_Delete）；失败返回 NULL
 */
cJSON *syscall_fetch(const char *ns, const char *method, cJSON *params, airy_err_t *out_rc)
{
    char *result_str = NULL;
    airy_err_t rc = syscall_raw(ns, method, params, &result_str);
    if (rc != AIRY_SUCCESS) {
        if (out_rc)
            *out_rc = rc;
        return NULL;
    }

    cJSON *result = cJSON_Parse(result_str);
    AIRY_FREE(result_str);
    if (!result) {
        SVC_LOG_ERROR("syscall %s.%s: malformed result JSON", ns, method);
        if (out_rc)
            *out_rc = AIRY_ERR_GENERIC_FAIL;
        return NULL;
    }

    if (out_rc)
        *out_rc = AIRY_SUCCESS;
    return result;
}

/**
 * @brief 就绪探测：以指定超时调用 daemon 方法并返回已解析的 result。
 *
 * 与 syscall_fetch 的区别在超时：就绪探测必须快速失败，不能沿用业务
 * 调用的 30s 超时，否则编排器探针会被一个挂死的 daemon 拖到超时。
 *
 * @return result 对象（OWNER，cJSON_Delete）；不可达或回执畸形返回 NULL
 */
cJSON *syscall_probe(const char *ns, const char *method, int timeout_ms)
{
    char *result = NULL;
    if (syscall_svc_call_unwrap(ns, method, "{}", timeout_ms, &result) != AIRY_SUCCESS) {
        AIRY_FREE(result);
        return NULL;
    }

    cJSON *root = cJSON_Parse(result);
    AIRY_FREE(result);
    return root;
}

/**
 * @brief C-5 收敛：syscall 契约错误统一出口（五域 route 共用，禁止副本漂移）。
 *
 * 契约码先语义化（符号名 + 可读描述）再进入 JSON-RPC error.message，
 * 数字仅作诊断后缀保留；未登记码显式标注 ERR_UNKNOWN，便于第一时间
 * 暴露契约缺口而非静默泄漏裸码。
 */
char *gw_syscall_error_response(cJSON *request_id, airy_err_t err)
{
    char err_msg[192];
    snprintf(err_msg, sizeof(err_msg), "System call failed: %s (%s) [%d]",
             airy_err_code_name(err), airy_err_str(err), (int)err);
    return jsonrpc_create_error_response(request_id, -32000, err_msg, NULL);
}

/**
 * @brief L4 SSoT 收敛：route 尾统一回执（五域共用，禁止复刻样板）。
 *
 * 承接 result 所有权：失败释放并转契约错误响应，成功封装为 success
 * 响应（result 所有权移交序列化层）。
 */
char *gw_route_reply(cJSON *request_id, airy_err_t err, cJSON *result)
{
    if (err != AIRY_SUCCESS) {
        cJSON_Delete(result);
        return gw_syscall_error_response(request_id, err);
    }

    return jsonrpc_create_success_response(request_id, result);
}

/**
  * @brief Route a system call request
  */
char *gateway_syscall_route(const char *method, cJSON *params, cJSON *request_id)
{
    if (!method || strlen(method) == 0) {
        return jsonrpc_create_error_response(request_id, -32600, "Invalid Request", NULL);
    }

    /* Prefix match must use the exact literal length (sizeof-1). A longer
     * count makes strncmp read past the literal's NUL and compare against the
     * method's next char, so every airy_sys_* call fell through to
     * "Method not found" (root cause of syscalls never reaching the domains). */
    if (strncmp(method, "airy_sys_task_", sizeof("airy_sys_task_") - 1) == 0) {
        return route_task_methods(method, params, request_id);
    } else if (strncmp(method, "airy_sys_memory_", sizeof("airy_sys_memory_") - 1) == 0) {
        return route_memory_methods(method, params, request_id);
    } else if (strncmp(method, "airy_sys_session_", sizeof("airy_sys_session_") - 1) == 0) {
        return route_session_methods(method, params, request_id);
    } else if (strncmp(method, "airy_sys_telemetry_", sizeof("airy_sys_telemetry_") - 1) == 0) {
        return route_telemetry_methods(method, params, request_id);
    } else if (strncmp(method, "airy_sys_agent_", sizeof("airy_sys_agent_") - 1) == 0) {
        return route_agent_methods(method, params, request_id);
    }

    return jsonrpc_create_error_response(request_id, -32601, "Method not found", NULL);
}
