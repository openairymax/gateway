// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file gateway_sse_pump.c
 * @brief 独立 SSE 事件泵实现（长连接挂起、非阻塞源读取、队列出队）。
 *
 * 长连接内容回调不在 MHD 工作线程里等待上游：输出队列为空即挂起连接
 * 并返回 0，把线程归还线程池；本文件的独立线程按节拍驱动各会话的非阻塞
 * fill 回调，追加输出帧后恢复连接。停止网关时先标记全部会话结束并恢复
 * 挂起连接，保证 MHD_stop_daemon 前不存在挂起连接。
 */

#include "gateway_sse_pump.h"

#include "airy_memory.h"
#include "logging.h"
#include "platform.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define SSE_OUT_CAP (1024u * 1024u)
#define SSE_TICK_MS 20u
#define SSE_KA_FRAME ": keepalive\n\n"
#define SSE_KA_LEN (sizeof(SSE_KA_FRAME) - 1)

struct gw_sse_sess {
    struct gw_sse_sess *next;
    gw_sse_pump_t *pump;
    struct MHD_Connection *conn;
    airy_sock_t fd;
    unsigned int period_ms;
    gw_sse_fill_fn fill;
    void (*cleanup)(void *);
    void *ctx;
    char *out;
    size_t off;
    size_t len;
    size_t cap;
    uint64_t last_tx;
    uint64_t due;
    unsigned int refs;
    int suspended;
    int done;
    int released;
};

struct gw_sse_pump {
    airy_mtx_t mu;
    gw_sse_sess_t *head;
    gw_sse_sess_t **snap;
    unsigned int max_sess;
    unsigned int ka_ms;
    airy_thread_t thread;
    atomic_bool running;
    int started;
};

static uint64_t sse_now(void)
{
    return (uint64_t)airy_time_ms();
}

static void sse_call_free(void *ctx, void (*fn)(void *))
{
    if (ctx && fn)
        fn(ctx);
}

static void sse_deref(gw_sse_sess_t *s, void **ctx_out, void (**fn_out)(void *))
{
    *ctx_out = NULL;
    *fn_out = NULL;
    if (--s->refs > 0)
        return;
    *ctx_out = s->ctx;
    *fn_out = s->cleanup;
    AIRY_FREE(s->out);
    AIRY_FREE(s);
}

static void sse_unlink(gw_sse_pump_t *p, gw_sse_sess_t *s)
{
    gw_sse_sess_t **pp = &p->head;
    while (*pp) {
        if (*pp == s) {
            *pp = s->next;
            return;
        }
        pp = &(*pp)->next;
    }
}

static int sse_append(gw_sse_sess_t *s, const char *data, size_t len)
{
    if (len > SSE_OUT_CAP)
        return -1;
    if (s->off) {
        if (s->off == s->len) {
            s->off = 0;
            s->len = 0;
        } else if (s->off > s->cap / 2) {
            AIRY_MEMMOVE(s->out, s->out + s->off, s->len - s->off);
            s->len -= s->off;
            s->off = 0;
        }
    }
    if (s->len > SSE_OUT_CAP - len)
        return -1;
    if (s->len + len > s->cap) {
        size_t ncap = s->cap ? s->cap : 4096u;
        while (ncap < s->len + len)
            ncap *= 2u;
        char *np = (char *)AIRY_REALLOC(s->out, ncap);
        if (!np)
            return -1;
        s->out = np;
        s->cap = ncap;
    }
    AIRY_MEMCPY(s->out + s->len, data, len);
    s->len += len;
    return 0;
}

static void sse_mark_done(gw_sse_pump_t *p, gw_sse_sess_t *s)
{
    struct MHD_Connection *conn = NULL;
    airy_mtx_lock(&p->mu);
    s->done = 1;
    if (s->suspended && s->conn) {
        s->suspended = 0;
        conn = s->conn;
    }
    airy_mtx_unlock(&p->mu);
    if (conn)
        MHD_resume_connection(conn);
}

static void sse_keepalive(gw_sse_pump_t *p, gw_sse_sess_t *s, uint64_t now)
{
    struct MHD_Connection *conn = NULL;
    airy_mtx_lock(&p->mu);
    if (!s->released && !s->done && s->len == s->off &&
        now >= s->last_tx + p->ka_ms) {
        if (sse_append(s, SSE_KA_FRAME, SSE_KA_LEN) == 0) {
            s->last_tx = now;
            if (s->suspended && s->conn) {
                s->suspended = 0;
                conn = s->conn;
            }
        }
    }
    airy_mtx_unlock(&p->mu);
    if (conn)
        MHD_resume_connection(conn);
}

static int sse_fire(gw_sse_pump_t *p, gw_sse_sess_t *s, uint64_t now)
{
    int fire = (s->fd != AIRY_INVALID_SOCKET);
    if (!fire && s->period_ms > 0 && now >= s->due)
        fire = 1;
    if (!fire)
        return 0;
    int r = s->fill ? s->fill(s->ctx, s) : -1;
    if (r < 0)
        sse_mark_done(p, s);
    else if (s->fd == AIRY_INVALID_SOCKET && s->period_ms > 0)
        s->due = now + s->period_ms;
    return 1;
}

static void sse_step(gw_sse_pump_t *p, gw_sse_sess_t *s)
{
    uint64_t now = sse_now();
    sse_fire(p, s, now);
    sse_keepalive(p, s, now);

    void *ctx = NULL;
    void (*fn)(void *) = NULL;
    airy_mtx_lock(&p->mu);
    sse_deref(s, &ctx, &fn);
    airy_mtx_unlock(&p->mu);
    sse_call_free(ctx, fn);
}

static void sse_tick(gw_sse_pump_t *p)
{
    unsigned int n = 0;
    airy_mtx_lock(&p->mu);
    for (gw_sse_sess_t *s = p->head; s && n < p->max_sess; s = s->next) {
        s->refs++;
        p->snap[n++] = s;
    }
    airy_mtx_unlock(&p->mu);

    for (unsigned int i = 0; i < n; i++)
        sse_step(p, p->snap[i]);
}

static void *sse_loop(void *arg)
{
    gw_sse_pump_t *p = (gw_sse_pump_t *)arg;
    airy_thread_set_name("gw_sse_pump");
    while (atomic_load(&p->running)) {
        sse_tick(p);
        airy_sleep_ms(SSE_TICK_MS);
    }
    return NULL;
}

gw_sse_pump_t *gw_sse_new(unsigned int max_sess, unsigned int ka_ms)
{
    gw_sse_pump_t *p = (gw_sse_pump_t *)AIRY_CALLOC(1, sizeof(*p));
    if (!p)
        return NULL;
    if (max_sess == 0)
        max_sess = 128u;
    if (ka_ms == 0)
        ka_ms = GW_SSE_KA_MS;
    p->max_sess = max_sess;
    p->ka_ms = ka_ms;
    p->snap = (gw_sse_sess_t **)AIRY_CALLOC(max_sess, sizeof(*p->snap));
    if (!p->snap || airy_mtx_init(&p->mu) != 0) {
        AIRY_FREE(p->snap);
        AIRY_FREE(p);
        return NULL;
    }
    atomic_init(&p->running, true);
    if (airy_platform_thread_create(&p->thread, sse_loop, p) != 0) {
        airy_mtx_destroy(&p->mu);
        AIRY_FREE(p->snap);
        AIRY_FREE(p);
        return NULL;
    }
    p->started = 1;
    return p;
}

void gw_sse_halt(gw_sse_pump_t *pump)
{
    if (!pump)
        return;
    atomic_store(&pump->running, false);
    if (pump->started) {
        airy_platform_thread_join(pump->thread, NULL);
        pump->started = 0;
    }
    airy_mtx_lock(&pump->mu);
    for (gw_sse_sess_t *s = pump->head; s; s = s->next)
        s->done = 1;
    airy_mtx_unlock(&pump->mu);
    for (;;) {
        struct MHD_Connection *conn = NULL;
        airy_mtx_lock(&pump->mu);
        for (gw_sse_sess_t *s = pump->head; s; s = s->next) {
            if (s->suspended && s->conn) {
                s->suspended = 0;
                conn = s->conn;
                break;
            }
        }
        airy_mtx_unlock(&pump->mu);
        if (!conn)
            break;
        MHD_resume_connection(conn);
    }
}

void gw_sse_free(gw_sse_pump_t *pump)
{
    if (!pump)
        return;
    if (pump->started || atomic_load(&pump->running))
        gw_sse_halt(pump);
    for (;;) {
        gw_sse_sess_t *s = NULL;
        void *ctx = NULL;
        void (*fn)(void *) = NULL;
        airy_mtx_lock(&pump->mu);
        s = pump->head;
        if (s) {
            sse_unlink(pump, s);
            s->released = 1;
            s->conn = NULL;
            if (s->refs > 0)
                sse_deref(s, &ctx, &fn);
        }
        airy_mtx_unlock(&pump->mu);
        if (!s)
            break;
        sse_call_free(ctx, fn);
    }
    AIRY_FREE(pump->snap);
    airy_mtx_destroy(&pump->mu);
    AIRY_FREE(pump);
}

int gw_sse_add(gw_sse_pump_t *pump, struct MHD_Connection *conn, airy_sock_t fd,
               unsigned int period_ms, gw_sse_fill_fn fill,
               void (*cleanup)(void *), void *ctx, gw_sse_sess_t **out)
{
    if (!pump || !out || !fill)
        return -1;
    *out = NULL;
    gw_sse_sess_t *s = (gw_sse_sess_t *)AIRY_CALLOC(1, sizeof(*s));
    if (!s)
        return -1;
    uint64_t now = sse_now();
    s->pump = pump;
    s->conn = conn;
    s->fd = fd;
    s->period_ms = period_ms;
    s->fill = fill;
    s->cleanup = cleanup;
    s->ctx = ctx;
    s->last_tx = now;
    s->due = now + period_ms;
    s->refs = 1;

    airy_mtx_lock(&pump->mu);
    if (!atomic_load(&pump->running)) {
        airy_mtx_unlock(&pump->mu);
        AIRY_FREE(s);
        return -1;
    }
    s->next = pump->head;
    pump->head = s;
    airy_mtx_unlock(&pump->mu);
    *out = s;
    return 0;
}

int gw_sse_push(gw_sse_sess_t *sess, const char *data, size_t len)
{
    if (!sess || !data || len == 0)
        return -1;
    gw_sse_pump_t *p = sess->pump;
    struct MHD_Connection *conn = NULL;
    airy_mtx_lock(&p->mu);
    if (sess->released || sess->done || sse_append(sess, data, len) != 0) {
        airy_mtx_unlock(&p->mu);
        return -1;
    }
    if (sess->suspended && sess->conn) {
        sess->suspended = 0;
        conn = sess->conn;
    }
    airy_mtx_unlock(&p->mu);
    if (conn)
        MHD_resume_connection(conn);
    return 0;
}

ssize_t gw_sse_read(void *cls, uint64_t pos, char *buf, size_t max)
{
    (void)pos;
    gw_sse_sess_t *s = (gw_sse_sess_t *)cls;
    if (!s || !buf || max == 0)
        return MHD_CONTENT_READER_END_OF_STREAM;
    gw_sse_pump_t *p = s->pump;
    airy_mtx_lock(&p->mu);
    if (!s->released && s->len > s->off) {
        size_t n = s->len - s->off;
        if (n > max)
            n = max;
        AIRY_MEMCPY(buf, s->out + s->off, n);
        s->off += n;
        if (s->off == s->len) {
            s->off = 0;
            s->len = 0;
        }
        s->last_tx = sse_now();
        airy_mtx_unlock(&p->mu);
        return (ssize_t)n;
    }
    if (s->released || s->done) {
        airy_mtx_unlock(&p->mu);
        return MHD_CONTENT_READER_END_OF_STREAM;
    }
    if (s->conn) {
        s->suspended = 1;
        MHD_suspend_connection(s->conn);
    }
    airy_mtx_unlock(&p->mu);
    return 0;
}

void gw_sse_drop(void *cls)
{
    gw_sse_sess_t *s = (gw_sse_sess_t *)cls;
    if (!s)
        return;
    gw_sse_pump_t *p = s->pump;
    void *ctx = NULL;
    void (*fn)(void *) = NULL;
    airy_mtx_lock(&p->mu);
    if (!s->released) {
        s->released = 1;
        s->conn = NULL;
        sse_unlink(p, s);
        if (s->refs > 0)
            sse_deref(s, &ctx, &fn);
    }
    airy_mtx_unlock(&p->mu);
    sse_call_free(ctx, fn);
}
