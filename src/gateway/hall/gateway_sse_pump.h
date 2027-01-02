// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file gateway_sse_pump.h
 * @brief 独立 SSE 事件泵：长连接挂起、非阻塞源读取与输出队列。
 *
 * MHD 线程池线程不再阻塞在 SSE 内容回调里：内容回调只从会话输出队列
 * 取数据，队列为空即调用 MHD_suspend_connection() 归还线程；泵线程在
 * 独立线程里读取上游事件、填充队列并 MHD_resume_connection() 唤醒。
 * 并发 SSE 因此不占用常规请求线程池，/health 探针始终有可用线程。
 */

#ifndef GATEWAY_SSE_PUMP_H
#define GATEWAY_SSE_PUMP_H

#include "http_gateway_sse_internal.h"

#include <stdint.h>

#define GW_SSE_KA_MS 10000u

typedef struct gw_sse_pump gw_sse_pump_t;
typedef struct gw_sse_sess gw_sse_sess_t;
typedef int (*gw_sse_fill_fn)(void *ctx, gw_sse_sess_t *sess);

gw_sse_pump_t *gw_sse_new(unsigned int max_sess, unsigned int ka_ms);
void gw_sse_halt(gw_sse_pump_t *pump);
void gw_sse_free(gw_sse_pump_t *pump);
int gw_sse_add(gw_sse_pump_t *pump, struct MHD_Connection *conn, airy_sock_t fd,
               unsigned int period_ms, gw_sse_fill_fn fill,
               void (*cleanup)(void *), void *ctx, gw_sse_sess_t **out);
int gw_sse_push(gw_sse_sess_t *sess, const char *data, size_t len);
ssize_t gw_sse_read(void *cls, uint64_t pos, char *buf, size_t max);
void gw_sse_drop(void *cls);

#endif /* GATEWAY_SSE_PUMP_H */
