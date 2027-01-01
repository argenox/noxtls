/*
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Static allocator builds with the threading layer:
 *  - the documented start-up order (mutex operations first, then noxtls_mem_init())
 *    works with the built-in adapter (issue 237);
 *  - cleanup and statistics take the allocator lock (issue 238).
 */
#include <stdint.h>
#include <stdio.h>

#include "noxtls_common.h"
#include "noxtls_memory.h"
#include "noxtls_threading.h"

static int s_failures;

#define CHECK(cond) do { if(!(cond)) { \
    fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, __LINE__, #cond); s_failures += 1; } } while(0)

/* Large enough for either static allocator. */
static uint64_t s_arena[(64U * 1024U) / sizeof(uint64_t)];

static unsigned s_locks;
static unsigned s_unlocks;

static noxtls_return_t count_init(noxtls_mutex_t *m)
{
    (void)m;
    return NOXTLS_RETURN_SUCCESS;
}

static void count_free(noxtls_mutex_t *m)
{
    (void)m;
}

static noxtls_return_t count_lock(noxtls_mutex_t *m)
{
    (void)m;
    s_locks += 1U;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t count_unlock(noxtls_mutex_t *m)
{
    (void)m;
    s_unlocks += 1U;
    return NOXTLS_RETURN_SUCCESS;
}

#define CHECK_LOCKED(call) do { \
    const unsigned before = s_locks; \
    (void)(call); \
    CHECK(s_locks > before); \
    CHECK(s_locks == s_unlocks); \
} while(0)

int main(void)
{
    static const noxtls_threading_ops_t counting = { count_init, count_free, count_lock, count_unlock };
    const noxtls_threading_ops_t *ops = noxtls_threading_default_ops();
    size_t total = 0U;
    void *p;

    CHECK(ops != NULL);
    /* Start-up order of noxtls_threading.h, twice to cover reinstallation. */
    CHECK(noxtls_threading_set_ops(ops) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_threading_set_ops(ops) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_mem_init((uint8_t *)(void *)s_arena, sizeof(s_arena)) == NOXTLS_RETURN_SUCCESS);
    p = noxtls_malloc(32U);
    CHECK(p != NULL);
    noxtls_free(p);
    CHECK(noxtls_threading_set_ops(NULL) == NOXTLS_RETURN_SUCCESS);

    CHECK(noxtls_threading_set_ops(&counting) == NOXTLS_RETURN_SUCCESS);
    CHECK_LOCKED(noxtls_mem_get_stats(&total, NULL, NULL));
#if NOXTLS_USE_STATIC_BUFFERS && !NOXTLS_CONFIG_STATIC_MEMORY
    {
        noxtls_mem_bucket_stats_t stats;

        CHECK_LOCKED(noxtls_mem_get_bucket_stats(&stats));
    }
#endif
    CHECK_LOCKED(noxtls_mem_cleanup());
    CHECK(noxtls_threading_set_ops(NULL) == NOXTLS_RETURN_SUCCESS);

    printf("static_startup_test: %d failure(s)\n", s_failures);
    return (s_failures == 0) ? 0 : 1;
}
