// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file test_ws_wall_clock.c
 * @brief WebSocket 事件时间戳墙钟回归（0.1.21 §45.23 P1-10）。
 *
 * 对外事件时间戳曾取单调时钟（开机秒数），跨进程无法比较。用例断言
 * 协议对外时间源与系统墙钟一致；修复前该源为单调时钟，必然判红。
 */

#include "gateway_utils.h"

#include <assert.h>
#include <stdio.h>
#include <time.h>

int main(void)
{
    uint64_t wall_s = (uint64_t)time(NULL);
    uint64_t ms = gateway_wall_ms();

    /* 允许 5 秒容差（CI 机器时钟抖动/调用间隔）。 */
    assert(ms / 1000ULL + 5ULL >= wall_s);
    assert(ms / 1000ULL <= wall_s + 5ULL);

    printf("ws wall clock: PASSED\n");
    return 0;
}
