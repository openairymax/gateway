/* SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd. */
/* SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0 */

/*
 * @file gateway_rate_limiter.h
 * @brief Built-in gateway rate limiter.
 *
 * Token-bucket rate limiting to prevent DoS attacks and resource abuse,
 * keyed by client IP or API key.
 */

/* @owner: team-B */
#ifndef AIRY_RT_GATEWAY_RATE_LIMITER_H
#define AIRY_RT_GATEWAY_RATE_LIMITER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
  * @brief Rate limiter configuration
 */
typedef struct {
    bool enabled;
    uint32_t requests_per_second;
    uint32_t requests_per_minute;
    uint32_t requests_per_hour;
    uint32_t burst_size;
    uint32_t cleanup_interval_sec;
} gateway_rate_limit_config_t;

/**
  * @brief Rate limiter instance (opaque pointer)
 */
typedef struct gateway_rate_limiter gateway_rate_limiter_t;

/**
  * @brief Per-request rate limit decision metadata
 */
typedef struct {
    uint32_t limit;
    uint32_t remaining;
    uint64_t reset_epoch;
    uint32_t retry_after;
} gateway_rate_limit_decision_t;

/**
  * @brief Create a rate limiter
 *
  * @param config Configuration parameters
  * @return Rate limiter instance, or NULL on failure
 *
 * @ownership Caller must release via gateway_rate_limiter_destroy()
 * @threadsafe yes
 * @since 1.0.0
 */
gateway_rate_limiter_t *gateway_rate_limiter_create(const gateway_rate_limit_config_t *config);

/**
  * @brief Destroy a rate limiter
 *
 * @param limiter Rate limiter instance
 *
 * @threadsafe yes
 * @since 1.0.0
 */
void gateway_rate_limiter_destroy(gateway_rate_limiter_t *limiter);

/**
  * @brief Check whether a request is allowed
 *
 * @param limiter Rate limiter instance
  * @param client_key Client identifier (IP address or API key)
  * @return true if allowed, false if rejected
 *
 * @threadsafe yes
 * @since 1.0.0
 */
bool gateway_rate_limiter_allow(gateway_rate_limiter_t *limiter, const char *client_key);

/**
  * @brief Check a request and fill response header metadata
  *
  * @param limiter Rate limiter instance
  * @param client_key Client identifier (IP address or API key)
  * @param decision Optional decision metadata (limit/remaining/reset/retry)
  * @return true if allowed, false if rejected
  *
  * @threadsafe yes
  * @since 0.1.21
  */
bool gw_rate_check(gateway_rate_limiter_t *limiter, const char *client_key,
                   gateway_rate_limit_decision_t *decision);

/**
  * @brief Get the default configuration
 *
  * @param config Output configuration structure
 *
 * @since 1.0.0
 */
void gateway_rate_limiter_get_default_config(gateway_rate_limit_config_t *config);

/**
  * @brief Build a rate limiter from gateway environment variables
  *
  * Centralized assembly shared by every gateway transport (HTTP/1.1,
  * HTTP/2, WebSocket): returns NULL unless GATEWAY_RATE_LIMIT_ENABLED is
  * exactly "true". The optional GATEWAY_RATE_LIMIT_RPS and
  * GATEWAY_RATE_LIMIT_RPM variables override the defaults and are
  * range-validated; invalid values are ignored with a warning.
  *
  * @return Rate limiter instance, or NULL when disabled or on failure
  *
  * @ownership Caller must release via gateway_rate_limiter_destroy()
  * @threadsafe yes
  * @since 0.1.19
  */
gateway_rate_limiter_t *gw_rate_from_env(void);

#ifdef __cplusplus
}
#endif

#endif /* AIRY_RT_GATEWAY_RATE_LIMITER_H */
