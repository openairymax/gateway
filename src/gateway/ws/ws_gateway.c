// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/*
 * @file ws_gateway.c
 * @brief WebSocket gateway - lifecycle, ops and creation.
 *
 * Implements the WebSocket gateway instance lifecycle: context/thread
 * management (start/stop/destroy), the gateway ops table (name/stats/
 * running/handler), creation and the non-WS fallback stub. Message
 * encoding/handling and event callback dispatch live in
 * ws_gateway_message.c / ws_gateway_callback.c.
 *
 * Design principles:
 *   K-1 minimal core: only protocol translation, zero business logic
 *   S-2 layered decomposition: single responsibility per layer
 *   E-8 testability: route handlers independently testable
 */

// @owner: team-B
#include "ws_gateway.h"

#include "ws_gateway_internal.h"

#include "gateway_rate_limiter.h"

#include "airy_memory.h"
#include "error.h"
#include "logging.h"

#ifdef GATEWAY_HAS_WS

#include <cjson/cJSON.h>
#include <libwebsockets.h>

#include <stdlib.h>
#include <string.h>

#include "atomic_compat.h"

#ifndef _WIN32
#include <pthread.h>
#endif

/* 协议表定义在 ws_gateway_callback.c。数组声明要求元素类型完整，故声明
 * 落在本 TU 而非共享契约头（理由见 ws_gateway_internal.h 末尾）。 */
extern const struct lws_protocols ws_protocols[];

#ifndef _WIN32
/**
  * @brief libwebsockets event-loop thread
  *
  * lws_create_context only creates the context; lws_service must be called
  * to drive I/O (IRON-2: a real WebSocket server, not a stub).
  * 50ms timeout lets the thread exit and join promptly after running=false.
 */
static void *ws_gateway_event_loop(void *arg)
{
    ws_gateway_t *gateway = (ws_gateway_t *)arg;
    while (gateway && atomic_load(&gateway->running)) {
        lws_service(gateway->context, 50);
    }
    return NULL;
}
#endif

static airy_err_t ws_gateway_start(void *gateway_impl)
{
    ws_gateway_t *gateway = (ws_gateway_t *)gateway_impl;

    struct lws_context_creation_info info;
    AIRY_MEMSET(&info, 0, sizeof(info));
    info.port = gateway->port;
    info.iface = gateway->host;
    info.protocols = ws_protocols;
    info.user = gateway;
    /* 0.1.6h：WS 长连接开内核 keepalive（lws 4.3 的 CONTEXT 级字段，
     * 对 client/server 全部 socket 生效）。原 context 无任何探活配置：
     * 客户端崩溃/网络闪断形成的半开连接永不回收，connections_active 与
     * fd/per-connection 内存只增不减（"daemon 掉线"期间连接数虚高）。
     * ka_time=30s 空闲后开始探测，ka_interval=10s 重试，ka_probes=3 次
     * 失败判死——死链 fd 由内核即时释放。 */
    info.ka_time = 30;
    info.ka_interval = 10;
    info.ka_probes = 3;
    /* 默认空闲上限 300s：与 HTTP gateway 对齐，超时才强制断开长连接。 */
    info.timeout_secs = 300;

    gateway->context = lws_create_context(&info);
    if (!gateway->context) {
        return AIRY_EBUSY;
    }

    atomic_store(&gateway->running, true);

#ifndef _WIN32

    pthread_t *thread = (pthread_t *)AIRY_MALLOC(sizeof(pthread_t));
    if (!thread) {
        atomic_store(&gateway->running, false);
        lws_context_destroy(gateway->context);
        gateway->context = NULL;
        return AIRY_ERR_OUT_OF_MEMORY;
    }
    if (pthread_create(thread, NULL, ws_gateway_event_loop, gateway) != 0) {
        AIRY_FREE(thread);
        atomic_store(&gateway->running, false);
        lws_context_destroy(gateway->context);
        gateway->context = NULL;
        return AIRY_EBUSY;
    }
    gateway->event_thread = thread;
#else

    gateway->event_thread = NULL;
#endif

    return AIRY_SUCCESS;
}

static void ws_gateway_stop(void *gateway_impl)
{
    ws_gateway_t *gateway = (ws_gateway_t *)gateway_impl;

    atomic_store(&gateway->running, false);

#ifndef _WIN32
    if (gateway->event_thread) {
        /* lws_cancel_service safely wakes the lws_service loop from other threads,
          * so the event thread exits right after running=false. Otherwise the loop
          * waits for the next 50ms poll timeout; under netlink event storms,
          * lws_service may process events for long, blocking join for seconds,
          * and the graceful exit exceeds the external stop threshold, getting KILLed. */
        if (gateway->context) {
            lws_cancel_service(gateway->context);
        }
        pthread_join(*(pthread_t *)gateway->event_thread, NULL);
        AIRY_FREE(gateway->event_thread);
        gateway->event_thread = NULL;
    }
#endif

    if (gateway->context) {
        lws_context_destroy(gateway->context);
        gateway->context = NULL;
    }
}

static void ws_gateway_destroy(void *gateway_impl)
{
    ws_gateway_t *gateway = (ws_gateway_t *)gateway_impl;

    ws_gateway_stop(gateway);

    if (gateway->host) {
        AIRY_FREE(gateway->host);
    }

    if (gateway->rate_limiter) {
        gateway_rate_limiter_destroy(gateway->rate_limiter);
        gateway->rate_limiter = NULL;
    }

    AIRY_FREE(gateway);
}

static const gateway_ops_t ws_gateway_ops = {.start = ws_gateway_start,
                                             .destroy = ws_gateway_destroy};

/**
  * @brief Create a WebSocket gateway instance
  * @param host Listen address (e.g. "127.0.0.1", "0.0.0.0"); must not be NULL
  * @param port Listen port (e.g. 8081)
  * @return Gateway handle, or NULL on failure (OOM or invalid args)
  *
 * @ownership Caller must release via gateway_destroy()
 * @threadsafe yes
 * @since 1.0.0
 */
gateway_t *ws_gateway_create(const char *host, uint16_t port)
{
    if (!host) {
        return NULL;
    }

    ws_gateway_t *gateway = AIRY_CALLOC(1, sizeof(ws_gateway_t));
    if (!gateway) {
        return NULL;
    }

    gateway->port = port;
    gateway->host = AIRY_STRDUP(host);

    /* Rate limiting is opt-in, driven by the shared env vars
     * (GATEWAY_RATE_LIMIT_ENABLED=true [+ GATEWAY_RATE_LIMIT_RPS/RPM]). */
    gateway->rate_limiter = gw_rate_from_env();

    if (!gateway->host) {
        if (gateway->rate_limiter) {
            gateway_rate_limiter_destroy(gateway->rate_limiter);
        }
        AIRY_FREE(gateway);
        return NULL;
    }

    atomic_init(&gateway->running, false);
    atomic_init(&gateway->connections_total, 0);
    atomic_init(&gateway->connections_active, 0);
    atomic_init(&gateway->messages_total, 0);
    atomic_init(&gateway->bytes_sent, 0);
    atomic_init(&gateway->bytes_received, 0);

    gateway->max_request_size = 10 * 1024 * 1024; /* 10MB */
    gateway_t *gw = AIRY_MALLOC(sizeof(gateway_t));
    if (!gw) {
        if (gateway->rate_limiter) {
            gateway_rate_limiter_destroy(gateway->rate_limiter);
        }
        AIRY_FREE(gateway->host);
        AIRY_FREE(gateway);
        return NULL;
    }

    gw->ops = &ws_gateway_ops;
    gw->impl = gateway;
    gw->type = GATEWAY_TYPE_WS;
    gateway->owner = gw;

    return gw;
}

#endif /* GATEWAY_HAS_WS */
#ifndef GATEWAY_HAS_WS

gateway_t *ws_gateway_create(const char *host,
                             uint16_t port)
{
    return NULL;
}

#endif /* !GATEWAY_HAS_WS */
