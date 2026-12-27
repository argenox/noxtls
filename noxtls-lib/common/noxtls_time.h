/**
 * @file noxtls_time.h
 * @brief Platform time accessors without exposing <time.h> to callers.
 */
#ifndef NOXTLS_TIME_H_
#define NOXTLS_TIME_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Signed Unix seconds since 1970-01-01 UTC (same role as POSIX time_t). */
typedef int64_t noxtls_unix_time_t;

/**
 * @brief Current calendar time in Unix seconds.
 *
 * @details Wraps the C library time() when NOXTLS_HAVE_TIME is 1. The library uses
 * it for certificate validity checks. Builds with NOXTLS_HAVE_TIME set to 0 have no
 * clock and always get the failure value.
 * @return Seconds since 1970-01-01 UTC, or (noxtls_unix_time_t)-1 when the clock
 *         fails or the build has no time support.
 */
noxtls_unix_time_t noxtls_time_unix_seconds(void);

/**
 * @brief Best-effort microsecond tick for profiling.
 *
 * @details Source by platform: esp_timer_get_time() on ESP-IDF, the kernel uptime
 * on Zephyr, the C library clock() elsewhere when NOXTLS_HAVE_TIME is 1 (processor
 * time, not wall time). Do not use it for protocol timeouts.
 * @return Microseconds from an arbitrary starting point, or 0 when no source is available.
 */
uint64_t noxtls_time_mono_us(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TIME_H_ */
