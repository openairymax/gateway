// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file http_gateway_sse_internal.h
 * @brief Shared includes and declarations for the gateway SSE streaming
 *        subsystem.
 *
 * The subsystem consists of three translation units:
 *   http_gateway_sse.c        — shared gw_sse_send_json_error() responder
 *   gateway_sse_hall_watch.c  — long-lived SSE subscription over hall store
 *   gateway_sse_run_stream.c  — agent.run_stream event-frame translator
 *
 * The legacy /api/v1/chat/stream orchestration modules (frame/stream/tool/
 * memory) were physically removed; the endpoint was retired (410 Gone).
 *
 * This header is PRIVATE to the SSE subsystem — never install or expose it
 * outside the gateway translation unit.
 */

#ifndef HTTP_GATEWAY_SSE_INTERNAL_H
#define HTTP_GATEWAY_SSE_INTERNAL_H

#include "http_gateway_routes.h"
#include "http_gateway_deps.h"

/* ── Constants ─────────────────────────────────────────────────────── */

/* MHD response block size for the long-lived SSE subscription endpoint. */
#define GW_SSE_BLOCK_SIZE      1024

/* ── Shared helpers (defined in http_gateway_sse.c) ────────────────── */

int gw_sse_send_json_error(http_gateway_t *gateway, struct MHD_Connection *connection,
                           int status, const char *message);

/*
 * 503 responder for a southbound service that is restarting (not broken).
 * Body is a JSON-RPC error carrying data.code=UNAVAILABLE and
 * data.retry_after_ms, plus a Retry-After header, so the client can tell
 * "come back shortly" apart from a real failure and keep the turn paused
 * instead of reporting it as failed.
 */
int gw_sse_send_unavail(http_gateway_t *gateway, struct MHD_Connection *connection,
                        int retry_ms);

struct gw_sse_sess;

/*
 * Turn a registered SSE pump session into a queued MHD streaming response:
 * builds the callback response (reader + drop destructor), attaches SSE
 * headers/CORS and accounts the request. Shared by the live SSE endpoints
 * so the stream contract has a single implementation.
 */
int gw_sse_open(http_gateway_t *gateway, struct MHD_Connection *connection,
                        struct gw_sse_sess *sess);

#endif /* HTTP_GATEWAY_SSE_INTERNAL_H */
