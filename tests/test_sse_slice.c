// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file test_sse_slice.c
 * @brief SSE 单事件超过读缓冲的分片交付回归（0.1.21 §45.23 P1-11）。
 *
 * 修复前：单帧大于 MHD 的 max 时直接返回流结束，事件被静默丢弃。
 * 本用例用 socketpair 灌入一条 5KB 事件，固定 256 字节读取，断言
 * 跨多次调用完整交付且逐字节等于 "data: <line>\n\n"；随后断言空闲
 * 到心跳点交付 ": keepalive\n\n" 注释帧且同样支持分片。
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

    rs_sse_ctx_t rs;
    memset(&rs, 0, sizeof(rs));
    rs.fd = sv[0];

    char out[LINE_LEN + 64];
    size_t total = 0;
    int calls = 0;
    for (;;) {
        ssize_t n = rs_content_reader(&rs, 0, out + total, 256);
        if (n == MHD_CONTENT_READER_END_OF_STREAM)
            break;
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

    AIRY_FREE(rs.buf);
    /* 读到 EOF 时 reader 已关闭 rs.fd 并置 -1，此处只兜底未关闭的情况。 */
    if (rs.fd >= 0)
        close(rs.fd);
    close(sv[1]);

    /* 心跳：agent_d 长时间无字节时，到心跳截止点必须交付注释帧，
     * 且超过 max 时同样走暂存分片，不得截断或返回 0 忙等。 */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    rs_sse_ctx_t hb;
    memset(&hb, 0, sizeof(hb));
    hb.fd = sv[0];
    hb.last_tx_ms = airy_time_ms() - RS_SSE_KEEPALIVE_MS - 1;
    char hbout[64];
    size_t hbtotal = 0;
    const size_t hbwant = sizeof(": keepalive\n\n") - 1;
    while (hbtotal < hbwant) {
        ssize_t n = rs_content_reader(&hb, 0, hbout + hbtotal, 8);
        CHECK(n > 0 && (size_t)n <= 8);
        hbtotal += (size_t)n;
    }
    CHECK(hbtotal == hbwant);
    CHECK(memcmp(hbout, ": keepalive\n\n", hbtotal) == 0);
    AIRY_FREE(hb.pend);
    AIRY_FREE(hb.buf);
    close(hb.fd);
    close(sv[1]);
    printf("sse large event slicing + keepalive: PASSED\n");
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
