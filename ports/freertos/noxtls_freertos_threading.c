/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_freertos_threading.c
* Summary: FreeRTOS mutexes and tick based time for NoxTLS.
*
*****************************************************************************/

#include <stddef.h>

#include "noxtls_freertos.h"
#include "common/noxtls_threading.h"
#include "common/noxtls_time.h"
#include "noxtls_port_tls.h"

#if defined(ESP_PLATFORM)
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#else
#include "FreeRTOS.h"
#include "semphr.h"
#include "task.h"
#endif

static SemaphoreHandle_t freertos_port_mutex;
static SemaphoreHandle_t freertos_time_mutex;
static int64_t freertos_time_seconds;
static uint32_t freertos_time_ticks_rem;
static TickType_t freertos_time_last_tick;

/**
 * @brief Freertos mutex init.
 * @internal
 * @param m Parameter m.
 * @return Operation result or status value.
 */
static noxtls_return_t freertos_mutex_init(noxtls_mutex_t *m)
{
    if(m == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    m->handle = xSemaphoreCreateMutex();
    return (m->handle != NULL) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
}

/**
 * @brief Freertos mutex free.
 * @internal
 * @param m Parameter m.
 */
static void freertos_mutex_free(noxtls_mutex_t *m)
{
    if((m != NULL) && (m->handle != NULL)) {
        vSemaphoreDelete((SemaphoreHandle_t)m->handle);
        m->handle = NULL;
    }
}

/**
 * @brief Freertos mutex lock.
 * @internal
 * @param m Parameter m.
 * @return Operation result or status value.
 */
static noxtls_return_t freertos_mutex_lock(noxtls_mutex_t *m)
{
    if((m == NULL) || (m->handle == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    return (xSemaphoreTake((SemaphoreHandle_t)m->handle, portMAX_DELAY) == pdTRUE) ?
           NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

/**
 * @brief Freertos mutex unlock.
 * @internal
 * @param m Parameter m.
 * @return Operation result or status value.
 */
static noxtls_return_t freertos_mutex_unlock(noxtls_mutex_t *m)
{
    if((m == NULL) || (m->handle == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    return (xSemaphoreGive((SemaphoreHandle_t)m->handle) == pdTRUE) ?
           NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

static const noxtls_threading_ops_t freertos_threading_ops = {
    freertos_mutex_init,
    freertos_mutex_free,
    freertos_mutex_lock,
    freertos_mutex_unlock
};

/**
 * @brief Freertos port lock.
 * @internal
 * @param ctx Parameter ctx.
 */
static void freertos_port_lock(void *ctx)
{
    (void)ctx;
    (void)xSemaphoreTake(freertos_port_mutex, portMAX_DELAY);
}

/**
 * @brief Freertos port unlock.
 * @internal
 * @param ctx Parameter ctx.
 */
static void freertos_port_unlock(void *ctx)
{
    (void)ctx;
    (void)xSemaphoreGive(freertos_port_mutex);
}

/**
 * @brief Freertos threading init.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_freertos_threading_init(void)
{
    if(freertos_port_mutex == NULL) {
        freertos_port_mutex = xSemaphoreCreateMutex();
        if(freertos_port_mutex == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    noxtls_port_tls_set_lock(freertos_port_lock, freertos_port_unlock, NULL);
    return noxtls_threading_set_ops(&freertos_threading_ops);
}

/* Called with freertos_time_mutex held. */
/**
 * @brief Freertos time advance.
 * @internal
 */
static void freertos_time_advance(void)
{
    TickType_t now = xTaskGetTickCount();
    uint64_t ticks = (uint64_t)(TickType_t)(now - freertos_time_last_tick) + freertos_time_ticks_rem;

    freertos_time_last_tick = now;
    uint64_t whole = ticks / (uint64_t)configTICK_RATE_HZ;

    freertos_time_seconds += (int64_t)whole;
    freertos_time_ticks_rem = (uint32_t)(ticks % (uint64_t)configTICK_RATE_HZ);
}

/**
 * @brief Freertos time now.
 * @internal
 * @return Operation result or status value.
 */
static int64_t freertos_time_now(void)
{
    int64_t now = -1;

    if((freertos_time_mutex != NULL) && (xSemaphoreTake(freertos_time_mutex, portMAX_DELAY) == pdTRUE)) {
        freertos_time_advance();
        now = freertos_time_seconds;
        (void)xSemaphoreGive(freertos_time_mutex);
    }
    return now;
}

/**
 * @brief Freertos time set.
 * @param unix_seconds Parameter unix_seconds.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_freertos_time_set(int64_t unix_seconds)
{
    if(unix_seconds < 0) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(freertos_time_mutex == NULL) {
        freertos_time_mutex = xSemaphoreCreateMutex();
        if(freertos_time_mutex == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    if(xSemaphoreTake(freertos_time_mutex, portMAX_DELAY) != pdTRUE) {
        return NOXTLS_RETURN_FAILED;
    }
    freertos_time_seconds = unix_seconds;
    freertos_time_ticks_rem = 0U;
    freertos_time_last_tick = xTaskGetTickCount();
    (void)xSemaphoreGive(freertos_time_mutex);
    noxtls_platform_set_time(freertos_time_now);
    return NOXTLS_RETURN_SUCCESS;
}
