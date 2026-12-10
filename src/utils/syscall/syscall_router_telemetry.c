// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file syscall_router_telemetry.c
 * @brief Syscall router observability domain (airy_sys_telemetry_* implementation and routing).
 */

// @owner: team-B
#include "syscall_router.h"
#include "syscall_router_internal.h"

#include <string.h>

/* 演化回路指标前缀：think_d 经 monit observe 表上报的六项指标。 */
#define EVO_METRIC_PREFIX "airy_evolution_"

/**
  * @brief Route observability syscalls
 */
char *route_telemetry_methods(const char *method, cJSON *params, cJSON *request_id)
{
    cJSON *result = NULL;
    airy_err_t err = AIRY_SUCCESS;

    if (strcmp(method, "airy_sys_telemetry_metrics") == 0) {
        char *out_metrics = NULL;
        err = airy_sys_telemetry_metrics(&out_metrics);

        if (err == AIRY_SUCCESS && out_metrics) {
            result = cJSON_Parse(out_metrics);
            AIRY_FREE(out_metrics);
        }
    } else if (strcmp(method, "airy_sys_telemetry_traces") == 0) {
        cJSON *trace_id = cJSON_GetObjectItem(params, "trace_id");
        const char *tid = (trace_id && cJSON_IsString(trace_id)) ? trace_id->valuestring : NULL;
        char *out_traces = NULL;
        err = airy_sys_telemetry_traces(tid, &out_traces);

        if (err == AIRY_SUCCESS && out_traces) {
            result = cJSON_Parse(out_traces);
            AIRY_FREE(out_traces);
        }
    }

    return gw_route_reply(request_id, err, result);
}

/* 演化指标短键：去掉 "airy_evolution_" 前缀；非演化指标返回 NULL。 */
static const char *evo_key(const char *name)
{
    const size_t plen = sizeof(EVO_METRIC_PREFIX) - 1;
    if (!name || strncmp(name, EVO_METRIC_PREFIX, plen) != 0)
        return NULL;
    return name + plen;
}

/* 从 observe 指标数组收集演化项（短键 → 数值），其余指标忽略。 */
static void evo_collect(cJSON *out, const cJSON *arr)
{
    const cJSON *it = NULL;
    cJSON_ArrayForEach(it, arr)
    {
        const cJSON *name = cJSON_GetObjectItem(it, "name");
        const cJSON *value = cJSON_GetObjectItem(it, "value");
        if (!cJSON_IsString(name) || !cJSON_IsNumber(value))
            continue;
        const char *key = evo_key(name->valuestring);
        if (key && *key)
            cJSON_AddNumberToObject(out, key, value->valuedouble);
    }
}

/* 定位指标数组：兼容 observe 的 {count, metrics:[...]} 与裸数组两种回执。 */
static const cJSON *evo_items(const cJSON *root)
{
    const cJSON *arr = cJSON_GetObjectItem(root, "metrics");
    if (cJSON_IsArray(arr))
        return arr;
    return cJSON_IsArray(root) ? root : NULL;
}

/* 演化指标只读快照：经 syscall 取 monit observe 表。
 * monit 不可达时如实给出 available=false 与原因；可达但无演化指标时
 * 返回空 metrics 对象（不伪造 0 值）。 */
static cJSON *evo_metrics(void)
{
    cJSON *root = syscall_fetch("monit", "observe_get_metrics", cJSON_CreateObject(), NULL);
    cJSON *out = cJSON_CreateObject();
    if (!out) {
        cJSON_Delete(root);
        return NULL;
    }
    if (!root) {
        cJSON_AddBoolToObject(out, "available", 0);
        cJSON_AddStringToObject(out, "reason", "monit unreachable");
        return out;
    }
    cJSON *items = cJSON_CreateObject();
    if (!items) {
        cJSON_Delete(root);
        cJSON_Delete(out);
        return NULL;
    }
    const cJSON *arr = evo_items(root);
    if (arr)
        evo_collect(items, arr);
    cJSON_AddBoolToObject(out, "available", 1);
    cJSON_AddStringToObject(out, "source", "monit");
    cJSON_AddItemToObject(out, "metrics", items);
    cJSON_Delete(root);
    return out;
}

/* Telemetry */
airy_err_t airy_sys_telemetry_metrics(char **out_metrics)
{
    if (!out_metrics)
        return AIRY_ERR_INVALID_PARAM;

    cJSON *metrics = cJSON_CreateObject();
    if (!metrics)
        return AIRY_ERR_OUT_OF_MEMORY;

    /* 任务/代理计数由 sched_d 持有；记忆条数由 mem_d 持有。两个 daemon
     * 均按 best-effort 采集：不可达时如实标注 available=false，不以 0 冒充。 */
    uint64_t total_tasks = 0;
    uint64_t agent_count = 0;
    uint64_t active_tasks = 0;
    uint64_t queued_tasks = 0;
    int sched_ok = 0;
    {
        cJSON *root = syscall_fetch("sched", "get_stats", cJSON_CreateObject(), NULL);
        if (root) {
            sched_ok = 1;
            cJSON *tt = cJSON_GetObjectItem(root, "total_tasks");
            cJSON *ac = cJSON_GetObjectItem(root, "agent_count");
            cJSON *rt = cJSON_GetObjectItem(root, "running");
            cJSON *pd = cJSON_GetObjectItem(root, "pending");
            if (cJSON_IsNumber(tt))
                total_tasks = (uint64_t)tt->valuedouble;
            if (cJSON_IsNumber(ac))
                agent_count = (uint64_t)ac->valuedouble;
            if (cJSON_IsNumber(rt))
                active_tasks = (uint64_t)rt->valuedouble;
            if (cJSON_IsNumber(pd))
                queued_tasks = (uint64_t)pd->valuedouble;
            cJSON_Delete(root);
        }
    }

    uint64_t mem_records = 0;
    int mem_ok = 0;
    {
        cJSON *root = syscall_fetch("mem", "get_stats", cJSON_CreateObject(), NULL);
        if (root) {
            mem_ok = 1;
            cJSON *rc = cJSON_GetObjectItem(root, "records");
            if (cJSON_IsNumber(rc))
                mem_records = (uint64_t)rc->valuedouble;
            cJSON_Delete(root);
        }
    }

    cJSON *runtime = cJSON_CreateObject();
    uint64_t sess_count = 0;
    time_t start = time(NULL);
    RUNTIME_LOCK();
    sess_count = g_runtime.session_count;
    start = g_runtime.start_time;
    RUNTIME_UNLOCK();
    cJSON_AddNumberToObject(runtime, "total_tasks", (double)total_tasks);
    cJSON_AddNumberToObject(runtime, "active_tasks", (double)active_tasks);
    cJSON_AddNumberToObject(runtime, "queued_tasks", (double)queued_tasks);
    cJSON_AddNumberToObject(runtime, "active_sessions", (double)sess_count);
    cJSON_AddNumberToObject(runtime, "registered_agents", (double)agent_count);
    cJSON_AddNumberToObject(runtime, "memory_records", (double)mem_records);
    cJSON_AddBoolToObject(runtime, "sched_available", sched_ok);
    cJSON_AddBoolToObject(runtime, "mem_available", mem_ok);
    cJSON_AddItemToObject(metrics, "runtime", runtime);

    cJSON_AddStringToObject(metrics, "status",
                            (sched_ok && mem_ok) ? "operational" : "degraded");
    /* uptime = 当前时间 − 启动时间；修复原先直接返回 epoch 秒的语义错误 */
    cJSON_AddNumberToObject(metrics, "uptime_seconds",
                            (double)(start > 0 ? time(NULL) - start : 0));

    /* 演化回路快照（think_d 上报至 monit observe 表）：不可达/未上报均在
     * payload 内如实标注，不伪造 0 值。 */
    cJSON *evo = evo_metrics();
    if (evo)
        cJSON_AddItemToObject(metrics, "evolution", evo);

    *out_metrics = cJSON_PrintUnformatted(metrics);
    cJSON_Delete(metrics);
    return AIRY_OK;
}

airy_err_t airy_sys_telemetry_traces(const char *trace_id, char **out_traces)
{
    if (!out_traces)
        return AIRY_ERR_INVALID_PARAM;
    *out_traces = NULL;

    /* trace 的存储后端在 monit_d：经 monit.trace_list 取已记录的轨迹，
     * 可选 trace_id 精确过滤。daemon 不可达时返回错误，而不是用空数组
     * 把“观测链路断了”伪装成“没有轨迹”。 */
    cJSON *params = cJSON_CreateObject();
    if (!params)
        return AIRY_ERR_OUT_OF_MEMORY;
    if (trace_id && trace_id[0])
        cJSON_AddStringToObject(params, "trace_id", trace_id);

    airy_err_t rc = AIRY_SUCCESS;
    cJSON *root = syscall_fetch("monit", "trace_list", params, &rc);
    if (!root)
        return rc == AIRY_SUCCESS ? AIRY_ERR_STATE_ERROR : rc;

    cJSON *arr = cJSON_GetObjectItem(root, "traces");
    char *json = cJSON_IsArray(arr) ? cJSON_PrintUnformatted(arr) : cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json)
        return AIRY_ERR_OUT_OF_MEMORY;

    *out_traces = json;
    return AIRY_SUCCESS;
}

/* 单个依赖可达性：短超时探测，回执可解析即视为可达。 */
static int gw_dep_up(const char *ns, const char *method)
{
    cJSON *result = syscall_probe(ns, method, GW_PROBE_TIMEOUT_MS);
    if (!result)
        return 0;
    cJSON_Delete(result);
    return 1;
}

/* 就绪探针：就绪的判据是运行时依赖真实可达，而不是进程内装配完成。
 * sched/mem/monit 任一不可达即 503，编排器据此停止引流。 */
char *gw_ready_json(int *status)
{
    int sched_ok = gw_dep_up("sched", "get_stats");
    int mem_ok = gw_dep_up("mem", "get_stats");
    int monit_ok = gw_dep_up("monit", "health_check");
    int ready = sched_ok && mem_ok && monit_ok;

    if (status)
        *status = ready ? 200 : 503;

    cJSON *body = cJSON_CreateObject();
    if (!body)
        return NULL;
    cJSON_AddStringToObject(body, "status", ready ? "ready" : "not_ready");
    cJSON_AddStringToObject(body, "service", "gateway");

    cJSON *deps = cJSON_CreateObject();
    if (!deps) {
        cJSON_Delete(body);
        return NULL;
    }
    cJSON_AddBoolToObject(deps, "sched", sched_ok);
    cJSON_AddBoolToObject(deps, "mem", mem_ok);
    cJSON_AddBoolToObject(deps, "monit", monit_ok);
    cJSON_AddItemToObject(body, "dependencies", deps);

    char *json = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);
    return json;
}
