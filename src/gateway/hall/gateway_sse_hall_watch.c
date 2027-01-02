// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file gateway_sse_hall_watch.c
 * @brief 大厅事件 SSE 推送订阅（GET /api/v1/hall/watch）。
 *
 * 长连接订阅由独立 SSE 事件泵驱动：fill 回调按节拍非阻塞扫描大厅账本
 * 事件流并把新事件入队，MHD 内容回调只从队列出队；无事件时连接挂起，
 * 不占用网关工作线程。
 */

#include "http_gateway_sse_internal.h"
#include "gateway_hall_store.h"
#include "gateway_sse_pump.h"

#define HW_PERIOD_MS 200u

typedef struct {
    gw_hall_watch_t watch;
} gw_hall_watch_ctx_t;

static int hw_push_evt(gw_sse_sess_t *sess, const char *evt)
{
    size_t el = strlen(evt);
    char *frame = (char *)AIRY_MALLOC(el + 9);
    if (!frame)
        return -1;
    AIRY_MEMCPY(frame, "data: ", 6);
    AIRY_MEMCPY(frame + 6, evt, el);
    frame[6 + el] = '\n';
    frame[6 + el + 1] = '\n';
    frame[6 + el + 2] = '\0';
    int rc = gw_sse_push(sess, frame, el + 8);
    AIRY_FREE(frame);
    return rc;
}

static int hw_fill_cb(void *ctx, gw_sse_sess_t *sess)
{
    gw_hall_watch_ctx_t *w = (gw_hall_watch_ctx_t *)ctx;
    char evt[8192];
    int pushed = 0;
    for (int i = 0; i < 16; i++) {
        int r = gw_hall_watch_next(&w->watch, evt, sizeof(evt));
        if (r < 0)
            return -1;
        if (r == 0)
            break;
        if (hw_push_evt(sess, evt) != 0)
            return -1;
        pushed = 1;
    }
    return pushed ? 1 : 0;
}

static void hw_free_cb(void *ctx)
{
    gw_hall_watch_ctx_t *w = (gw_hall_watch_ctx_t *)ctx;
    if (!w)
        return;
    gw_hall_wfree(&w->watch);
    AIRY_FREE(w);
}

int handle_hall_watch_sse(http_gateway_t *gateway, struct MHD_Connection *connection,
                          http_request_context_t *context)
{
    (void)context;
    gw_hall_watch_ctx_t *w = (gw_hall_watch_ctx_t *)AIRY_CALLOC(1, sizeof(*w));
    if (!w)
        return gw_sse_send_json_error(gateway, connection, 500, "Out of memory");
    gw_hall_watch_init(&w->watch);

    gw_sse_sess_t *sess = NULL;
    if (!gateway->sse_pump ||
        gw_sse_add(gateway->sse_pump, connection, AIRY_INVALID_SOCKET, HW_PERIOD_MS,
                   hw_fill_cb, hw_free_cb, w, &sess) != 0) {
        hw_free_cb(w);
        return gw_sse_send_unavail(gateway, connection, 800);
    }
    struct MHD_Response *response =
        MHD_create_response_from_callback(MHD_SIZE_UNKNOWN, GW_SSE_BLOCK_SIZE, gw_sse_read, sess,
                                          gw_sse_drop);
    if (!response) {
        gw_sse_drop(sess);
        return gw_sse_send_json_error(gateway, connection, 500, "Failed to create stream response");
    }
    MHD_add_response_header(response, "Content-Type", "text/event-stream");
    MHD_add_response_header(response, "Cache-Control", "no-cache");
    MHD_add_response_header(response, "Connection", "keep-alive");
    MHD_add_response_header(response, "X-Content-Type-Options", "nosniff");
    gateway_apply_cors_headers(gateway, connection, response);

    atomic_fetch_add(&gateway->requests_total, 1);
    int ret = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return ret;
}
