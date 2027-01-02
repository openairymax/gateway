// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file test_sse_slice.c
 * @brief SSE 事件泵分片交付与心跳回归（0.1.21 §§45.23、45.148 B8-05）。
 *
 * 修复前：单帧大于 MHD 的 max 时直接返回流结束，事件被静默丢弃。
 * 本用例经真实事件泵 + 非阻塞 fill 从 socketpair 读取一条 5KB 事件，
 * 固定 256 字节调用 gw_sse_read，断言输出队列跨多次调用完整交付且逐字节
 * 等于 "data: <line>\n\n"，并在 EOF 后返回流结束；随后以短心跳周期断言
 * 空闲会话仍由泵交付 ": keepalive\n\n" 注释帧且支持分片。
 */

#ifndef _WIN32

#include "../src/gateway/hall/gateway_sse_run_stream.c"

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LINE_LEN 5000

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int idle_fill(void *ctx, gw_sse_sess_t *sess)
{
    (void)ctx;
    (void)sess;
    return 0;
}

int main(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    static char line[LINE_LEN];
    memset(line, 'a', sizeof(line));
    line[0] = '{';
    line[LINE_LEN - 1] = '}';
    CHECK(write(sv[1], line, sizeof(line)) == (ssize_t)sizeof(line));
    CHECK(write(sv[1], "\n", 1) == 1);
    CHECK(shutdown(sv[1], SHUT_WR) == 0);

    gw_sse_pump_t *pump = gw_sse_new(4, GW_SSE_KA_MS);
    CHECK(pump != NULL);
    rs_sse_ctx_t *rs = (rs_sse_ctx_t *)AIRY_CALLOC(1, sizeof(*rs));
    CHECK(rs != NULL);
    rs->fd = sv[0];
    gw_sse_sess_t *sess = NULL;
    CHECK(gw_sse_add(pump, NULL, rs->fd, 0, rs_fill_cb, rs_free_cb, rs, &sess) == 0);

    char out[LINE_LEN + 64];
    size_t total = 0;
    int calls = 0;
    for (;;) {
        ssize_t n = gw_sse_read(sess, 0, out + total, 256);
        if (n == MHD_CONTENT_READER_END_OF_STREAM)
            break;
        if (n == 0) {
            airy_sleep_ms(5);
            CHECK(++calls < 1000);
            continue;
        }
        CHECK(n > 0 && (size_t)n <= 256);
        total += (size_t)n;
        CHECK(++calls < 1000);
    }

    size_t want = 6 + sizeof(line) + 2; /* "data: " + line + "\n\n" */
    CHECK(total == want);
    CHECK(calls > 1); /* 必须分片，不能一次直拷。 */
    CHECK(memcmp(out, "data: ", 6) == 0);
    CHECK(memcmp(out + 6, line, sizeof(line)) == 0);
    CHECK(out[total - 2] == '\n' && out[total - 1] == '\n');
    gw_sse_drop(sess);
    gw_sse_free(pump);
    close(sv[1]);

    /* 心跳：无上游事件的空闲会话由泵在心跳截止点交付注释帧，
     * 超过 max 时同样经输出队列分片，不得截断或返回 0 忙等。 */
    gw_sse_pump_t *p2 = gw_sse_new(4, 30);
    CHECK(p2 != NULL);
    gw_sse_sess_t *s2 = NULL;
    CHECK(gw_sse_add(p2, NULL, AIRY_INVALID_SOCKET, 1000000u, idle_fill, NULL, NULL,
                     &s2) == 0);
    char hbout[64];
    size_t hbtotal = 0;
    const size_t hbwant = sizeof(": keepalive\n\n") - 1;
    for (int i = 0; hbtotal < hbwant && i < 200; i++) {
        ssize_t n = gw_sse_read(s2, 0, hbout + hbtotal, 8);
        CHECK(n >= 0 && (size_t)n <= 8);
        if (n == 0) {
            airy_sleep_ms(5);
            continue;
        }
        hbtotal += (size_t)n;
    }
    CHECK(hbtotal == hbwant);
    CHECK(memcmp(hbout, ": keepalive\n\n", hbtotal) == 0);
    gw_sse_drop(s2);
    gw_sse_free(p2);
    printf("sse pump slicing + keepalive: PASSED\n");
    return 0;
}

#else

#include <stdio.h>

/* Windows 面没有 socketpair(2)，本用例的分片交付无法在此平台构造输入。
 * 空 main 会以 0 退出并看起来像通过，必须显式记为 SKIP——判据缺席与
 * 判据通过是两种结论，不能共用一个退出码而不留痕。 */
int main(void)
{
    printf("SKIP: SSE slicing test needs POSIX socketpair\n");
    return 0;
}

#endif
