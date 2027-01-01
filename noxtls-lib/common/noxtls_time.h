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

/** Wall-clock source: seconds since the Unix epoch (UTC), negative when unavailable. */
typedef int64_t (*noxtls_time_fn_t)(void);

/**
 * @brief Install the wall-clock source used instead of libc time().
 *
 * Call during start-up, before other threads use the library; the function is
 * then called from any thread that needs the time. It serves certificate and CRL
 * validity checks, OCSP freshness, TLS session and ticket lifetimes, also with
 * NOXTLS_HAVE_TIME 0. See also NOXTLS_TIME_NO_LIBC and
 * noxtls_time_source_configured().
 *
 * @param[in] time_fn Clock function, or NULL to restore the compile-time default.
 */
void noxtls_platform_set_time(noxtls_time_fn_t time_fn);

/**
 * @brief Current calendar time in Unix seconds.
 * @return Seconds since epoch, or (noxtls_unix_time_t)-1 on failure / no time support.
 */
noxtls_unix_time_t noxtls_time_unix_seconds(void);

/**
 * @brief Whether there is a wall clock to judge certificate, CRL and OCSP times with.
 *
 * 1 when a function is installed with noxtls_platform_set_time(), or NOXTLS_HAVE_TIME
 * is 1. 0 only in a NOXTLS_HAVE_TIME 0 build without an installed function: the
 * current-clock verification modes then skip the time checks and report it
 * (NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED). A configured clock that returns a
 * negative value is unavailable: verification fails.
 */
int noxtls_time_source_configured(void);

/**
 * @brief Monotonic microsecond tick: elapsed time, not processor time.
 *
 * ESP-IDF uses esp_timer_get_time() and Zephyr the kernel uptime. Hosted builds with
 * NOXTLS_HAVE_TIME=1 and NOXTLS_TIME_NO_LIBC=0 use QueryPerformanceCounter() on Windows
 * and clock_gettime(CLOCK_MONOTONIC) on POSIX. Other targets fall back to clock(), which
 * is only best-effort.
 * @return Microseconds from an arbitrary epoch; 0 if unavailable.
 */
uint64_t noxtls_time_mono_us(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TIME_H_ */
