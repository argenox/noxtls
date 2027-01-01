/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_zephyr_threading.c
* Summary: k_mutex and realtime clock adapters for NoxTLS.
*
*****************************************************************************/

/**
 * @file noxtls_zephyr_threading.c
 * @brief Registers Zephyr mutexes and the realtime clock with NoxTLS at boot.
 *
 * Mutexes come from a static slab, so no heap is needed. The clock reports no
 * time until the application (for example through SNTP) sets
 * @c SYS_CLOCK_REALTIME to a plausible date.
 */

#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/clock.h>
#include <time.h>

#include "common/noxtls_threading.h"
#include "common/noxtls_time.h"

/* 2020-01-01T00:00:00Z: anything earlier means the clock was never set. */
#define NOXTLS_ZEPHYR_MIN_VALID_TIME INT64_C(1577836800)

K_MEM_SLAB_DEFINE_STATIC(noxtls_mutex_slab, ROUND_UP(sizeof(struct k_mutex), 4),
             CONFIG_NOXTLS_ZEPHYR_MUTEX_COUNT, 4);

/**
 * @brief Zephyr mutex init.
 * @internal
 * @param m Parameter m.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_zephyr_mutex_init(noxtls_mutex_t *m)
{
    void *block = NULL;

    if (m == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (k_mem_slab_alloc(&noxtls_mutex_slab, &block, K_NO_WAIT) != 0) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    (void)k_mutex_init(block);
    m->handle = block;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Zephyr mutex free.
 * @internal
 * @param m Parameter m.
 */
static void noxtls_zephyr_mutex_free(noxtls_mutex_t *m)
{
    if (m != NULL && m->handle != NULL) {
        k_mem_slab_free(&noxtls_mutex_slab, m->handle);
        m->handle = NULL;
    }
}

/**
 * @brief Zephyr mutex lock.
 * @internal
 * @param m Parameter m.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_zephyr_mutex_lock(noxtls_mutex_t *m)
{
    if (m == NULL || m->handle == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return k_mutex_lock(m->handle, K_FOREVER) == 0 ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

/**
 * @brief Zephyr mutex unlock.
 * @internal
 * @param m Parameter m.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_zephyr_mutex_unlock(noxtls_mutex_t *m)
{
    if (m == NULL || m->handle == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return k_mutex_unlock(m->handle) == 0 ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

/**
 * @brief Zephyr time.
 * @internal
 * @return Operation result or status value.
 */
static int64_t noxtls_zephyr_time(void)
{
    struct timespec ts;

    if (sys_clock_gettime(SYS_CLOCK_REALTIME, &ts) != 0 ||
        (int64_t)ts.tv_sec < NOXTLS_ZEPHYR_MIN_VALID_TIME) {
        return -1;
    }
    return (int64_t)ts.tv_sec;
}

/**
 * @brief Zephyr platform init.
 * @internal
 * @return Operation result or status value.
 */
static int noxtls_zephyr_platform_init(void)
{
    static const noxtls_threading_ops_t ops = {
        noxtls_zephyr_mutex_init,
        noxtls_zephyr_mutex_free,
        noxtls_zephyr_mutex_lock,
        noxtls_zephyr_mutex_unlock,
    };

    if (noxtls_threading_set_ops(&ops) != NOXTLS_RETURN_SUCCESS) {
        return -EINVAL;
    }
    noxtls_platform_set_time(noxtls_zephyr_time);
    return 0;
}

SYS_INIT(noxtls_zephyr_platform_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);
