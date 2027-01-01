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
* File:    noxtls_threading.c
* Summary: Library-wide threading layer and built-in adapters
*
*****************************************************************************/

/** @addtogroup noxtls_common */

#include "noxtls_threading.h"

#if NOXTLS_FEATURE_THREADING && NOXTLS_THREADING_PTHREAD
#include <pthread.h>
#include "noxtls_memory.h"
#endif
#if NOXTLS_FEATURE_THREADING && NOXTLS_THREADING_WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#if NOXTLS_FEATURE_THREADING

/** magic of a mutex whose adapter did not set its own marker. */
#define NOXTLS_MUTEX_MAGIC 0x4E584D58U   /* "NXMX" */

static noxtls_threading_ops_t s_ops;
static uint8_t s_ops_installed;
static noxtls_mutex_t s_locks[NOXTLS_LOCK_COUNT];
/* Set while every internal mutex exists. Adapters may allocate in mutex_init and
 * mutex_free, so the internal locks are bypassed while they are built or destroyed
 * (noxtls_threading_set_ops() runs single threaded). */
static uint8_t s_locks_ready;

noxtls_return_t noxtls_mutex_init(noxtls_mutex_t *m)
{
    noxtls_return_t rc;

    if(m == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    m->handle = NULL;
    m->magic = 0U;
    if(s_ops_installed == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    rc = s_ops.mutex_init(m);
    if((rc == NOXTLS_RETURN_SUCCESS) && (m->magic == 0U)) {
        m->magic = NOXTLS_MUTEX_MAGIC;
    }
    return rc;
}

void noxtls_mutex_free(noxtls_mutex_t *m)
{
    if(m == NULL) {
        return;
    }
    if((s_ops_installed != 0U) && (m->magic != 0U)) {
        s_ops.mutex_free(m);
    }
    m->handle = NULL;
    m->magic = 0U;
}

noxtls_return_t noxtls_mutex_lock(noxtls_mutex_t *m)
{
    if(m == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(s_ops_installed == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(m->magic == 0U) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    return s_ops.mutex_lock(m);
}

noxtls_return_t noxtls_mutex_unlock(noxtls_mutex_t *m)
{
    if(m == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(s_ops_installed == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(m->magic == 0U) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    return s_ops.mutex_unlock(m);
}

/** Destroy the internal mutexes and drop the installed operations. */
static void threading_remove_ops(void)
{
    uint32_t i;

    s_locks_ready = 0U;
    for(i = 0U; i < NOXTLS_LOCK_COUNT; i += 1U) {
        noxtls_mutex_free(&s_locks[i]);
    }
    s_ops_installed = 0U;
}

noxtls_return_t noxtls_threading_set_ops(const noxtls_threading_ops_t *ops)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    uint32_t i;

    if((ops != NULL) && ((ops->mutex_init == NULL) || (ops->mutex_free == NULL) ||
                         (ops->mutex_lock == NULL) || (ops->mutex_unlock == NULL))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    threading_remove_ops();
    if(ops == NULL) {
        return NOXTLS_RETURN_SUCCESS;
    }
    s_ops = *ops;
    s_ops_installed = 1U;
    for(i = 0U; (i < NOXTLS_LOCK_COUNT) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        rc = noxtls_mutex_init(&s_locks[i]);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        threading_remove_ops();
    } else {
        s_locks_ready = 1U;
    }
    return rc;
}

noxtls_return_t noxtls_global_lock(uint32_t id)
{
    if(id >= NOXTLS_LOCK_COUNT) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(s_locks_ready == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    return noxtls_mutex_lock(&s_locks[id]);
}

void noxtls_global_unlock(uint32_t id)
{
    if((id < NOXTLS_LOCK_COUNT) && (s_locks_ready != 0U)) {
        (void)noxtls_mutex_unlock(&s_locks[id]);
    }
}

#else /* !NOXTLS_FEATURE_THREADING */

noxtls_return_t noxtls_threading_set_ops(const noxtls_threading_ops_t *ops)
{
    return (ops == NULL) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_NOT_SUPPORTED;
}

noxtls_return_t noxtls_mutex_init(noxtls_mutex_t *m)
{
    if(m == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    m->handle = NULL;
    m->magic = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

void noxtls_mutex_free(noxtls_mutex_t *m)
{
    (void)noxtls_mutex_init(m);
}

/* cppcheck-suppress constParameterPointer ; same prototype as the threading build */
noxtls_return_t noxtls_mutex_lock(noxtls_mutex_t *m)
{
    return (m == NULL) ? NOXTLS_RETURN_NULL : NOXTLS_RETURN_SUCCESS;
}

/* cppcheck-suppress constParameterPointer ; same prototype as the threading build */
noxtls_return_t noxtls_mutex_unlock(noxtls_mutex_t *m)
{
    return (m == NULL) ? NOXTLS_RETURN_NULL : NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_THREADING */

#if NOXTLS_FEATURE_THREADING && NOXTLS_THREADING_PTHREAD

/* Storage of the library's internal mutexes. They are created by
 * noxtls_threading_set_ops(), before noxtls_mem_init(), so they must not come from
 * the library allocator. */
static pthread_mutex_t s_pthread_locks[NOXTLS_LOCK_COUNT];

/* Static storage for an internal mutex, NULL for any other mutex. */
static pthread_mutex_t *pthread_static_storage(const noxtls_mutex_t *m)
{
    pthread_mutex_t *h = NULL;
    uint32_t i;

    for(i = 0U; (i < NOXTLS_LOCK_COUNT) && (h == NULL); i += 1U) {
        if(m == &s_locks[i]) {
            h = &s_pthread_locks[i];
        }
    }
    return h;
}

static noxtls_return_t pthread_adapter_init(noxtls_mutex_t *m)
{
    pthread_mutex_t *storage = pthread_static_storage(m);
    pthread_mutex_t *h = storage;

    if(h == NULL) {
        h = (pthread_mutex_t *)noxtls_calloc(1U, sizeof(*h));
    }
    if(h == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if(pthread_mutex_init(h, NULL) != 0) {
        if(storage == NULL) {
            noxtls_free(h);
        }
        return NOXTLS_RETURN_FAILED;
    }
    m->handle = h;
    return NOXTLS_RETURN_SUCCESS;
}

static void pthread_adapter_free(noxtls_mutex_t *m)
{
    if(m->handle != NULL) {
        (void)pthread_mutex_destroy((pthread_mutex_t *)m->handle);
        if(pthread_static_storage(m) == NULL) {
            noxtls_free(m->handle);
        }
        m->handle = NULL;
    }
}

/* cppcheck-suppress constParameterPointer ; noxtls_threading_ops_t signature */
static noxtls_return_t pthread_adapter_lock(noxtls_mutex_t *m)
{
    return (pthread_mutex_lock((pthread_mutex_t *)m->handle) == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

/* cppcheck-suppress constParameterPointer ; noxtls_threading_ops_t signature */
static noxtls_return_t pthread_adapter_unlock(noxtls_mutex_t *m)
{
    return (pthread_mutex_unlock((pthread_mutex_t *)m->handle) == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

const noxtls_threading_ops_t *noxtls_threading_pthread_ops(void)
{
    static const noxtls_threading_ops_t ops = {
        pthread_adapter_init, pthread_adapter_free, pthread_adapter_lock, pthread_adapter_unlock
    };
    return &ops;
}

#else

const noxtls_threading_ops_t *noxtls_threading_pthread_ops(void)
{
    return NULL;
}

#endif

#if NOXTLS_FEATURE_THREADING && NOXTLS_THREADING_WIN32

/* An SRWLOCK is one pointer wide and needs no destruction: it lives in m->handle. */
static noxtls_return_t win32_adapter_init(noxtls_mutex_t *m)
{
    InitializeSRWLock((PSRWLOCK)(void *)&m->handle);
    return NOXTLS_RETURN_SUCCESS;
}

static void win32_adapter_free(noxtls_mutex_t *m)
{
    m->handle = NULL;
}

static noxtls_return_t win32_adapter_lock(noxtls_mutex_t *m)
{
    AcquireSRWLockExclusive((PSRWLOCK)(void *)&m->handle);
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t win32_adapter_unlock(noxtls_mutex_t *m)
{
    ReleaseSRWLockExclusive((PSRWLOCK)(void *)&m->handle);
    return NOXTLS_RETURN_SUCCESS;
}

const noxtls_threading_ops_t *noxtls_threading_win32_ops(void)
{
    static const noxtls_threading_ops_t ops = {
        win32_adapter_init, win32_adapter_free, win32_adapter_lock, win32_adapter_unlock
    };
    return &ops;
}

#else

const noxtls_threading_ops_t *noxtls_threading_win32_ops(void)
{
    return NULL;
}

#endif

const noxtls_threading_ops_t *noxtls_threading_default_ops(void)
{
    const noxtls_threading_ops_t *ops = noxtls_threading_pthread_ops();

    return (ops != NULL) ? ops : noxtls_threading_win32_ops();
}
