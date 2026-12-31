// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/*
 * @file gateway_hall_store.c
 * @brief Gateway-side hall event recording (write side) + hall watch (read side).
 *
 * Write side: thin delegation to the single-source-of-truth hall event
 * writer (commons/utils/hall/hall_event.c). The on-disk contract — root
 * airy_data_dir()/agentrt/hall, file naming
 * ({tenant}.{task}.{category}.{ts_utc}.{seq:04u}.json), event body
 * header/access layout, gseq resumption from the disk maximum, prev_file
 * decision-chain linkage, write-role policy, atomic write and the
 * write-then-read assertion — is owned by that one mechanism. The former
 * local copy differed in two ways and was therefore dropped: gseq resumed
 * per process (ordered by scan instead) and the path-traversal check
 * duplicated hall_comp_valid; both now come from the SSoT.
 *
 * Read side: the gateway has no in-process hall handle, so hall watch
 * recursively scans the on-disk event flow, orders candidates by
 * (ts_utc, file name) and emits each envelope flattened by the commons
 * read-side primitive (hall_evt_flat_file) into the compact wire event
 * shape shared by hall.replay / hall.stream / hall.watch. seq is per-category and cannot act as a global tiebreak, so
 * the unique file name is the cursor's second key (lossless push); causal
 * order across categories is the gseq carried in the payload.
 */

// @owner: team-B
#include "gateway_hall_store.h"

#include "airy_dirent.h"
#include "airy_memory.h"
#include "hall_event.h"
#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* stat/S_ISDIR for the hall watch read-side directory walk */
#include <sys/stat.h>

int gw_hall_store_event(const char *task_id, const char *category, const char *node_id,
                        const char *content_json)
{
    return hall_evt_write(task_id, category, node_id, content_json);
}

/* ── hall watch (read side, SSE push) ─────────────────────────────── */

typedef struct {
    char ts_utc[HALL_EVT_TS_LEN];
    char name[256];
    char path[GW_HALL_PATH_MAX];
} gw_hall_cand_t;

static int gw_hall_cand_cmp(const void *a, const void *b)
{
    const gw_hall_cand_t *ca = (const gw_hall_cand_t *)a;
    const gw_hall_cand_t *cb = (const gw_hall_cand_t *)b;
    int c = strcmp(ca->ts_utc, cb->ts_utc);
    if (c != 0)
        return c;
    /* seq 只在类别目录内计数，同毫秒跨类别会撞号；文件名唯一，用它兜底
     * 才能保证游标单调且不跳过事件。 */
    return strcmp(ca->name, cb->name);
}

void gw_hall_dir_walk(const char *dir, gw_hall_walk_cb cb, void *ud)
{
    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;
        char sub[GW_HALL_PATH_MAX];
        snprintf(sub, sizeof(sub), "%s/%s", dir, ent->d_name);
        cb(dir, ent->d_name, sub, ud);
    }
    closedir(d);
}

/* 分页收集：每条待推送事件都按游标在遍历阶段过滤后再进页，旧事件不会
 * 占满候选导致游标停滞；页内保留游标之后最小的 PAGE 条，缓存到下一次
 * next 调用，避免逐个事件重复全树扫描。 */
#define GW_HALL_WATCH_PAGE 4096

typedef struct {
    gw_hall_cand_t *page;
    size_t *count;
    size_t cap;
    const char *last_ts;
    const char *last_name;
} gw_hall_watch_ctx_t;

static void heap_sift(gw_hall_cand_t *h, size_t n, size_t i)
{
    for (;;) {
        size_t l = i * 2 + 1, r = l + 1, m = i;
        if (l < n && gw_hall_cand_cmp(&h[l], &h[m]) > 0)
            m = l;
        if (r < n && gw_hall_cand_cmp(&h[r], &h[m]) > 0)
            m = r;
        if (m == i)
            return;
        gw_hall_cand_t tmp = h[i];
        h[i] = h[m];
        h[m] = tmp;
        i = m;
    }
}

static void watch_take(const char *dir, const char *n, gw_hall_watch_ctx_t *x)
{
    hall_evt_parts_t parts;
    if (hall_evt_parse(n, &parts) != 0 || parts.ts_utc_len >= HALL_EVT_TS_LEN)
        return;
    if (hall_evt_seq(n) == 0)
        return;
    gw_hall_cand_t c;
    AIRY_MEMCPY(c.ts_utc, parts.ts_utc, parts.ts_utc_len);
    c.ts_utc[parts.ts_utc_len] = '\0';
    AIRY_STRNCPY_TERM(c.name, n, sizeof(c.name));
    int gt = strcmp(c.ts_utc, x->last_ts);
    if (gt < 0 || (gt == 0 && strcmp(c.name, x->last_name) <= 0))
        return;
    snprintf(c.path, sizeof(c.path), "%s/%s", dir, n);
    if (*x->count < x->cap) {
        x->page[(*x->count)++] = c;
        if (*x->count == x->cap)
            for (size_t i = x->cap / 2; i > 0; i--)
                heap_sift(x->page, x->cap, i - 1);
        return;
    }
    if (gw_hall_cand_cmp(&c, &x->page[0]) < 0) {
        x->page[0] = c;
        heap_sift(x->page, x->cap, 0);
    }
}

static void gw_hall_watch_visit(const char *dir, const char *name, const char *sub, void *ud)
{
    gw_hall_watch_ctx_t *x = ud;
    struct stat st;
    if (stat(sub, &st) == 0 && S_ISDIR(st.st_mode))
        gw_hall_dir_walk(sub, gw_hall_watch_visit, ud);
    else if (x)
        watch_take(dir, name, x);
}

void gw_hall_watch_init(gw_hall_watch_t *w)
{
    if (!w)
        return;
    AIRY_MEMSET(w, 0, sizeof(*w));
    snprintf(w->root, sizeof(w->root), "%s/%s", airy_data_dir(), HALL_EVT_ROOT_REL);
    w->initialized = 1;
}

void gw_hall_wfree(gw_hall_watch_t *w)
{
    if (!w)
        return;
    if (w->pending)
        AIRY_FREE(w->pending);
    w->pending = NULL;
    w->pending_count = 0;
    w->pending_pos = 0;
}

static int watch_page(gw_hall_watch_t *w)
{
    gw_hall_cand_t *page =
        (gw_hall_cand_t *)AIRY_CALLOC(GW_HALL_WATCH_PAGE, sizeof(gw_hall_cand_t));
    if (!page)
        return -1;
    size_t count = 0;
    gw_hall_watch_ctx_t x = { page, &count, GW_HALL_WATCH_PAGE, w->last_ts, w->last_name };
    gw_hall_dir_walk(w->root, gw_hall_watch_visit, &x);
    if (count == 0) {
        AIRY_FREE(page);
        return 0;
    }
    qsort(page, count, sizeof(page[0]), gw_hall_cand_cmp);
    w->pending = page;
    w->pending_count = count;
    w->pending_pos = 0;
    return 1;
}

int gw_hall_watch_next(gw_hall_watch_t *w, char *out, size_t out_sz)
{
    if (!w || !out || out_sz == 0)
        return -1;
    if (!w->initialized)
        gw_hall_watch_init(w);
    if (!w->pending) {
        int pg = watch_page(w);
        if (pg <= 0)
            return pg;
    }
    gw_hall_cand_t *page = (gw_hall_cand_t *)w->pending;
    while (w->pending_pos < w->pending_count) {
        const gw_hall_cand_t *c = &page[w->pending_pos++];
        AIRY_STRNCPY_TERM(w->last_ts, c->ts_utc, sizeof(w->last_ts));
        AIRY_STRNCPY_TERM(w->last_name, c->name, sizeof(w->last_name));
        /* 推送形态与 hall.stream/replay 的 events 条目一致（SSoT）：
         * 展平规则由 hall_event.h 的读侧原语单点定义，订阅方用同一
         * 解码器消费两路数据。 */
        char *flat = hall_evt_flat_file(c->path);
        if (!flat)
            continue;
        size_t fl = strlen(flat);
        if (fl + 1 > out_sz) {
            AIRY_FREE(flat);
            continue;
        }
        AIRY_MEMCPY(out, flat, fl + 1);
        AIRY_FREE(flat);
        if (w->pending_pos >= w->pending_count)
            gw_hall_wfree(w);
        return 1;
    }
    gw_hall_wfree(w);
    return 0;
}
