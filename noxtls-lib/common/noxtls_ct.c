/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from
* Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxtls_ct.c
* Summary: Constant-time and secret-handling memory helpers
*
*/

/** @addtogroup noxtls_common */

/* clock_gettime(CLOCK_MONOTONIC) is hidden from a strict ISO C build of glibc without this. */
#if defined(__linux__) && defined(__STRICT_ANSI__) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 199309L
#endif

#include <string.h>
#include <stdint.h>

#include "noxtls_config.h"
#include "noxtls_ct.h"

/**
 * @brief Constant-time comparison of two buffers (no early exit on first difference).
 * @param[in] a First buffer; if NULL, comparison fails (non-zero return).
 * @param[in] b Second buffer; if NULL, comparison fails (non-zero return).
 * @param[in] len Number of bytes to compare.
 * @return 0 if @p a and @p b compare equal over @p len bytes; otherwise non-zero.
 */
/* SECURITY: must remain constant-time (no early exit). */
int noxtls_ct_memcmp(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *pa;
    const volatile uint8_t *pb;
    uint8_t diff = 0U;
    volatile uint8_t vdiff = 0U;
    size_t i;

    if((a == NULL) || (b == NULL)) {
        return 1;
    }

    pa = (const volatile uint8_t *)a;
    pb = (const volatile uint8_t *)b;

    for(i = 0U; i < len; i += 1U) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }

#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(diff) : : "memory");
#endif
    vdiff = diff;
    return (int)vdiff;
}

/**
 * @brief Equality test built on @ref noxtls_ct_memcmp.
 * @param[in] a First buffer.
 * @param[in] b Second buffer.
 * @param[in] len Number of bytes to compare.
 * @return 1 if buffers are equal over @p len bytes, 0 if not equal or if either pointer is NULL.
 */
int noxtls_ct_equal(const void *a, const void *b, size_t len)
{
    return (noxtls_ct_memcmp(a, b, len) == 0) ? 1 : 0;
}

/**
 * @brief Secret comparison; uses constant-time compare when `NOXTLS_CT_COMPARE` is enabled.
 * @param[in] a First buffer.
 * @param[in] b Second buffer.
 * @param[in] len Number of bytes to compare.
 * @return Same as @ref noxtls_ct_memcmp: 0 if equal over @p len bytes, otherwise non-zero. Always constant-time.
 */
int noxtls_secret_memcmp(const void *a, const void *b, size_t len)
{
    /*
     * SECURITY (NX-07): comparisons of secrets (MACs, AEAD tags, Finished
     * verify_data, PSK binders) must never short-circuit. This is intentionally
     * constant-time regardless of the side-channel performance profile; only
     * non-secret comparisons may use plain memcmp.
     */
    return noxtls_ct_memcmp(a, b, len);
}

#if defined(__GNUC__) || defined(__clang__)
/* A word that may alias any object: the wipe below stores through it. */
typedef uint32_t __attribute__((may_alias)) noxtls_wipe_word_t;
#define NOXTLS_SECURE_ZERO_WORDS 1
#else
#define NOXTLS_SECURE_ZERO_WORDS 0
#endif

/**
 * @brief Clears a buffer using a volatile store sequence to reduce risk of the compiler removing the zeroing.
 *
 * Word stores over the aligned middle of the buffer (GCC/Clang), byte stores for the
 * unaligned head and tail and on other compilers. Every store is volatile.
 *
 * @param[in,out] ptr Region to overwrite; no-op if NULL.
 * @param[in]     len Size in bytes; no-op if zero.
 * @return None.
 */
/* SECURITY: volatile walk must not be optimized away; pointer increment is intentional. */
void noxtls_secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p;
    size_t remaining = len;

    if((ptr == NULL) || (remaining == 0U)) {
        return;
    }

    p = (volatile uint8_t *)ptr;
#if NOXTLS_SECURE_ZERO_WORDS
    while((remaining > 0U) && ((((uintptr_t)p) & (sizeof(noxtls_wipe_word_t) - 1U)) != 0U)) {
        *p = 0u;
        p = &p[1];
        remaining -= 1U;
    }
    {
        volatile noxtls_wipe_word_t *w = (volatile noxtls_wipe_word_t *)(volatile void *)p;

        /* Four stores per iteration: a third of the loop overhead of one store each. */
        while(remaining >= (4U * sizeof(noxtls_wipe_word_t))) {
            w[0] = 0U;
            w[1] = 0U;
            w[2] = 0U;
            w[3] = 0U;
            w = &w[4];
            remaining -= 4U * sizeof(noxtls_wipe_word_t);
        }
        while(remaining >= sizeof(noxtls_wipe_word_t)) {
            *w = 0U;
            w = &w[1];
            remaining -= sizeof(noxtls_wipe_word_t);
        }
        p = (volatile uint8_t *)(volatile void *)w;
    }
#endif
    while(remaining > 0U) {
        *p = 0u;
        p = &p[1];
        remaining -= 1U;
    }
}

void noxtls_copy_u8(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n)
{
    size_t lim = n;

    if((dst == NULL) || (src == NULL) || (dst_cap == 0U) || (n == 0U)) {
        return;
    }
    if(lim > dst_cap) {
        lim = dst_cap;
    }
    /* The C library copy (word-wise on the targets that matter); memmove keeps the
     * behaviour defined for any overlap. */
    (void)memmove(dst, src, lim);
}

void noxtls_fill_u8(uint8_t *dst, size_t dst_cap, uint8_t fill_byte, size_t n)
{
    size_t i = 0U;
    size_t lim = n;

    if((dst == NULL) || (dst_cap == 0U) || (n == 0U)) {
        return;
    }
    if(lim > dst_cap) {
        lim = dst_cap;
    }
    for(i = 0U; i < lim; i += 1U) {
        dst[i] = fill_byte;
    }
}

void noxtls_move_u8(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n)
{
    size_t i = 0U;
    size_t lim = n;

    if((dst == NULL) || (src == NULL) || (dst_cap == 0U) || (n == 0U) ||
       ((uintptr_t)dst == (uintptr_t)src)) {
        return;
    }
    if(lim > dst_cap) {
        lim = dst_cap;
    }
    if((uintptr_t)dst < (uintptr_t)src) {
        for(i = 0U; i < lim; i += 1U) {
            dst[i] = src[i];
        }
    } else {
        i = lim;
        while(i > 0U) {
            i -= 1U;
            dst[i] = src[i];
        }
    }
}

size_t noxtls_u8_strlen(const uint8_t *s)
{
    size_t n = 0U;

    if(s == NULL) {
        return 0U;
    }
    while(s[n] != 0U) {
        n += 1U;
    }
    return n;
}

int noxtls_u8_strcmp(const uint8_t *a, const uint8_t *b)
{
    size_t i = 0U;

    if(a == b) {
        return 0;
    }
    if(a == NULL) {
        return -1;
    }
    if(b == NULL) {
        return 1;
    }
    while((a[i] != 0U) && (a[i] == b[i])) {
        i += 1U;
    }
    return (int)a[i] - (int)b[i];
}

int noxtls_u8_strncmp(const uint8_t *a, const uint8_t *b, size_t n)
{
    size_t i = 0U;

    if(n == 0U) {
        return 0;
    }
    if(a == b) {
        return 0;
    }
    if(a == NULL) {
        return -1;
    }
    if(b == NULL) {
        return 1;
    }
    while((i < n) && (a[i] != 0U) && (a[i] == b[i])) {
        i += 1U;
    }
    if(i == n) {
        return 0;
    }
    return (int)a[i] - (int)b[i];
}


#include "noxtls_time.h"
#include "noxtls_config.h"

#ifndef NOXTLS_TIME_NO_LIBC
#define NOXTLS_TIME_NO_LIBC 0
#endif
/*
 * Hosted/RTOS targets can back wall-clock and monotonic time via OS APIs.
 * Bare-metal embedded targets (such as arm-none-eabi Cortex-M) have no OS
 * clock and MISRA C:2025 Rule 21.10 prohibits <time.h>; applications on those
 * targets supply a wall clock through noxtls_platform_set_time() (or opt in
 * explicitly with NOXTLS_TIME_USE_BARE_METAL_LIBC=1).
 */
#ifndef NOXTLS_TIME_USE_BARE_METAL_LIBC
#define NOXTLS_TIME_USE_BARE_METAL_LIBC 0
#endif
#if NOXTLS_HAVE_TIME && !NOXTLS_TIME_NO_LIBC
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#define NOXTLS_TIME_WIN32 1
#elif defined(__unix__) || defined(__linux__) || defined(__APPLE__)
/* Hosted POSIX. Bare-metal C libraries may declare clock_gettime() without providing it. */
#include <time.h>
#define NOXTLS_TIME_LIBC 1
#define NOXTLS_MONO_POSIX 1
#elif defined(ESP_PLATFORM) || defined(__ZEPHYR__) || (NOXTLS_TIME_USE_BARE_METAL_LIBC != 0)
#include <time.h>
#define NOXTLS_TIME_LIBC 1
#endif
#endif

#if defined(ESP_PLATFORM)
#include "esp_timer.h"
#endif
#if defined(__ZEPHYR__)
#include <zephyr/kernel.h>
#endif

/* Installed during start-up, read afterwards. */
static noxtls_time_fn_t s_time_fn;

void noxtls_platform_set_time(noxtls_time_fn_t time_fn)
{
    s_time_fn = time_fn;
}

noxtls_unix_time_t noxtls_time_unix_seconds(void)
{
    const noxtls_time_fn_t time_fn = s_time_fn;

    if(time_fn != NULL) {
        const int64_t seconds = time_fn();
        /* A value that noxtls_unix_time_t cannot hold is unavailable, not wrapped. */
        return (seconds < 0) ? (noxtls_unix_time_t)-1 : (noxtls_unix_time_t)seconds;
    }
#if defined(NOXTLS_TIME_WIN32)
    {
        /* FILETIME counts 100 ns intervals since 1601-01-01 UTC; 1970-01-01 is 11644473600 s later. */
        const uint64_t win_to_unix_100ns = 116444736000000000ULL;
        FILETIME ft;
        uint64_t ticks;

        GetSystemTimeAsFileTime(&ft);
        ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
        if(ticks < win_to_unix_100ns) {
            return (noxtls_unix_time_t)-1;
        }
        return (noxtls_unix_time_t)((ticks - win_to_unix_100ns) / 10000000ULL);
    }
#elif defined(NOXTLS_TIME_LIBC)
    {
        time_t now = time(NULL);
        if(now == (time_t)-1) {
            return (noxtls_unix_time_t)-1;
        }
        return (noxtls_unix_time_t)now;
    }
#else
    return (noxtls_unix_time_t)-1;
#endif
}

int noxtls_time_source_configured(void)
{
#if NOXTLS_HAVE_TIME
    return 1;
#else
    return (s_time_fn != NULL) ? 1 : 0;
#endif
}

uint64_t noxtls_time_mono_us(void)
{
#if defined(ESP_PLATFORM)
    return (uint64_t)esp_timer_get_time();
#elif defined(__ZEPHYR__)
    /* RTOS monotonic time, including tickless idle; no Newlib _times stub. */
    return k_ticks_to_us_floor64(k_uptime_ticks());
#elif defined(NOXTLS_TIME_WIN32)
    {
        LARGE_INTEGER frequency;
        LARGE_INTEGER counter;
        uint64_t ticks;
        uint64_t per_second;

        if((QueryPerformanceFrequency(&frequency) == 0) || (frequency.QuadPart <= 0) ||
           (QueryPerformanceCounter(&counter) == 0)) {
            return 0U;
        }
        ticks = (uint64_t)counter.QuadPart;
        per_second = (uint64_t)frequency.QuadPart;
        /* Seconds and remainder separately: ticks * 1000000 would wrap after a few weeks. */
        return ((ticks / per_second) * 1000000U) + (((ticks % per_second) * 1000000U) / per_second);
    }
#elif defined(NOXTLS_MONO_POSIX) && defined(CLOCK_MONOTONIC)
    {
        struct timespec now;

        if(clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            return 0U;
        }
        return ((uint64_t)now.tv_sec * 1000000U) + ((uint64_t)now.tv_nsec / 1000U);
    }
#elif defined(NOXTLS_TIME_LIBC)
    {
        clock_t now = clock();
        if(now <= (clock_t)0) {
            return 0U;
        }
        return ((uint64_t)now * 1000000U) / (uint64_t)CLOCKS_PER_SEC;
    }
#else
    return 0U;
#endif
}
