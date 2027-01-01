/*
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Runtime allocator hooks, wall-clock hook and the threading API contract.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

#include "noxtls_common.h"
#include "noxtls_config.h"
#include "noxtls_memory.h"
#include "noxtls_threading.h"
#include "noxtls_time.h"

static int s_failures;

#define EXPECT(cond) do { if(!(cond)) { \
    fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, __LINE__, #cond); s_failures += 1; } } while(0)

/* ---- allocator --------------------------------------------------------- */

#if !NOXTLS_CONFIG_STATIC_MEMORY && !NOXTLS_USE_STATIC_BUFFERS
static unsigned s_callocs;
static unsigned s_frees;
static int s_fail_next;
static size_t s_last_request;
static int s_dirty_free;

/* Remembers block sizes so free can check that the library wiped the block. */
typedef struct
{
    void *ptr;
    size_t size;
} block_t;

static block_t s_blocks[16];

static void *hook_calloc(size_t n, size_t size)
{
    void *p;
    unsigned i;

    if(s_fail_next != 0) {
        s_fail_next = 0;
        return NULL;
    }
    p = calloc(n, size);
    s_callocs += 1U;
    s_last_request = n * size;
    for(i = 0U; (p != NULL) && (i < 16U); i += 1U) {
        if(s_blocks[i].ptr == NULL) {
            s_blocks[i].ptr = p;
            s_blocks[i].size = n * size;
            break;
        }
    }
    return p;
}

static void hook_free(void *p)
{
    unsigned i;
    size_t j;

    s_frees += 1U;
    for(i = 0U; i < 16U; i += 1U) {
        if(s_blocks[i].ptr == p) {
            for(j = 0U; j < s_blocks[i].size; j += 1U) {
                if(((const uint8_t *)p)[j] != 0U) {
                    s_dirty_free = 1;
                }
            }
            s_blocks[i].ptr = NULL;
        }
    }
    free(p);
}

static void test_allocator(void)
{
    uint8_t *p;
    uint8_t *q;
    noxtls_mem_error_info_t info;
    size_t i;

    EXPECT(noxtls_platform_set_allocator(hook_calloc, NULL) == NOXTLS_RETURN_INVALID_PARAM);
    EXPECT(noxtls_platform_set_allocator(NULL, hook_free) == NOXTLS_RETURN_INVALID_PARAM);
    EXPECT(noxtls_platform_set_allocator(hook_calloc, hook_free) == NOXTLS_RETURN_SUCCESS);

    p = (uint8_t *)noxtls_malloc(100U);
    EXPECT((p != NULL) && (s_callocs == 1U) && (s_last_request >= 100U));
    EXPECT(((uintptr_t)p % 8U) == 0U);
    /* Hooks cannot change while their blocks are live. */
    EXPECT(noxtls_platform_set_allocator(NULL, NULL) == NOXTLS_RETURN_FAILED);
    if(p != NULL) {
        memset(p, 0xA5, 100U);
        q = (uint8_t *)noxtls_realloc(p, 300U);
        EXPECT((q != NULL) && (s_callocs == 2U) && (s_frees == 1U));
        if(q != NULL) {
            for(i = 0U; i < 100U; i += 1U) {
                EXPECT(q[i] == 0xA5U);
            }
            p = (uint8_t *)noxtls_realloc(q, 40U);
            EXPECT((p != NULL) && (p[39] == 0xA5U));
            noxtls_free(p);
        }
    }
    EXPECT((s_callocs == 3U) && (s_frees == 3U) && (s_dirty_free == 0));

    p = (uint8_t *)noxtls_calloc(4U, 8U);
    EXPECT((p != NULL) && (p[0] == 0U) && (p[31] == 0U));
    if(p != NULL) {
        memset(p, 0x5A, 32U);
    }
    noxtls_free(p);
    noxtls_free(NULL);
    EXPECT((noxtls_calloc(SIZE_MAX, 2U) == NULL) && (noxtls_malloc(SIZE_MAX - 4U) == NULL));
    EXPECT(s_dirty_free == 0);

    /* A failing hook is reported like a failing system allocator. */
    s_fail_next = 1;
    EXPECT(noxtls_malloc(64U) == NULL);
    EXPECT(noxtls_mem_get_last_error(&info) == NOXTLS_RETURN_SUCCESS);
    EXPECT((info.reason == NOXTLS_MEM_FAILURE_SYSTEM_ALLOCATOR) && (info.requested_bytes == 64U));
    noxtls_mem_clear_last_error();

    EXPECT(noxtls_platform_set_allocator(NULL, NULL) == NOXTLS_RETURN_SUCCESS);
    i = s_callocs;
    p = (uint8_t *)noxtls_malloc(10U);
    EXPECT((p != NULL) && (s_callocs == i));
    noxtls_free(p);
}
#else
static void *hook_calloc(size_t n, size_t size)
{
    (void)n;
    (void)size;
    return NULL;
}

static void hook_free(void *p)
{
    (void)p;
}

static void test_allocator(void)
{
    EXPECT(noxtls_platform_set_allocator(hook_calloc, hook_free) == NOXTLS_RETURN_NOT_SUPPORTED);
}
#endif

/* ---- wall clock -------------------------------------------------------- */

static int64_t s_now;

static int64_t hook_time(void)
{
    return s_now;
}

static void test_time(void)
{
    s_now = 1234567890;
    noxtls_platform_set_time(hook_time);
    EXPECT(noxtls_time_unix_seconds() == 1234567890);
    s_now = 4102444800LL; /* beyond 2038 */
    EXPECT(noxtls_time_unix_seconds() == 4102444800LL);
    s_now = 0;
    EXPECT(noxtls_time_unix_seconds() == 0);
    s_now = -42;
    EXPECT(noxtls_time_unix_seconds() == (noxtls_unix_time_t)-1);
    noxtls_platform_set_time(NULL);
#if NOXTLS_HAVE_TIME && !NOXTLS_TIME_NO_LIBC
    EXPECT(noxtls_time_unix_seconds() > 1600000000);
#else
    EXPECT(noxtls_time_unix_seconds() == (noxtls_unix_time_t)-1);
#endif
}

/* ---- threading API without installed operations ------------------------ */

static noxtls_return_t dummy_init(noxtls_mutex_t *m)
{
    (void)m;
    return NOXTLS_RETURN_SUCCESS;
}

static void test_threading_api(void)
{
    noxtls_mutex_t m;
    noxtls_threading_ops_t bad = { dummy_init, NULL, NULL, NULL };

    EXPECT(noxtls_threading_set_ops(NULL) == NOXTLS_RETURN_SUCCESS);
    EXPECT(noxtls_mutex_init(NULL) == NOXTLS_RETURN_NULL);
    EXPECT(noxtls_mutex_init(&m) == NOXTLS_RETURN_SUCCESS);
    EXPECT(noxtls_mutex_lock(&m) == NOXTLS_RETURN_SUCCESS);
    EXPECT(noxtls_mutex_unlock(&m) == NOXTLS_RETURN_SUCCESS);
    EXPECT(noxtls_mutex_lock(NULL) == NOXTLS_RETURN_NULL);
    noxtls_mutex_free(&m);
    noxtls_mutex_free(NULL);
#if NOXTLS_FEATURE_THREADING
    EXPECT(noxtls_threading_set_ops(&bad) == NOXTLS_RETURN_INVALID_PARAM);
#else
    EXPECT(noxtls_threading_set_ops(&bad) == NOXTLS_RETURN_NOT_SUPPORTED);
    EXPECT(noxtls_threading_default_ops() == NULL);
#endif
}

/* ---- monotonic microsecond clock ---------------------------------------- */

#if NOXTLS_HAVE_TIME && !NOXTLS_TIME_NO_LIBC
static void sleep_ms(unsigned ms)
{
#if defined(_WIN32)
    Sleep(ms);
#else
    struct timespec ts;

    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while(nanosleep(&ts, &ts) != 0) {
    }
#endif
}

/* noxtls_time_mono_us() is elapsed time: it runs while the process sleeps (issue #244). */
static void test_time_mono(void)
{
    uint64_t before;
    uint64_t after;
    uint64_t previous;
    uint64_t now;
    uint64_t min_step = UINT64_MAX;
    unsigned steps = 0U;
    unsigned i;
    int backwards = 0;

    before = noxtls_time_mono_us();
    sleep_ms(200U);
    after = noxtls_time_mono_us();
    EXPECT(after > before);
    /* Timers may wake a little early; CPU time would advance by next to nothing. */
    EXPECT((after - before) >= 150000U);

    previous = noxtls_time_mono_us();
    for(i = 0U; (i < 2000000U) && (steps < 1000U); i += 1U) {
        now = noxtls_time_mono_us();
        if(now < previous) {
            backwards = 1;
        } else if(now > previous) {
            steps += 1U;
            if((now - previous) < min_step) {
                min_step = now - previous;
            }
        }
        previous = now;
    }
    EXPECT(backwards == 0);
    /* A microsecond clock, not the millisecond ticks of clock(). */
    EXPECT((steps > 0U) && (min_step < 1000U));
}
#endif

int main(void)
{
    test_allocator();
    test_time();
#if NOXTLS_HAVE_TIME && !NOXTLS_TIME_NO_LIBC
    test_time_mono();
#endif
    test_threading_api();
    printf("platform hooks: %s\n", (s_failures == 0) ? "PASS" : "FAIL");
    return (s_failures == 0) ? 0 : 1;
}
