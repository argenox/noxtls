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
* File:    noxtls_threading.h
* Summary: Library-wide threading layer (mutex abstraction)
*
*****************************************************************************/

/** @addtogroup noxtls_common */

/**
 * @file noxtls_threading.h
 * @brief Mutex abstraction used by NoxTLS to protect process-global state.
 *
 * Configuration macros (noxtls_config.h):
 *  - NOXTLS_FEATURE_THREADING (default 0): when 0 the library takes no locks and
 *    the functions below are no-ops; the application serializes access itself.
 *  - NOXTLS_THREADING_PTHREAD (default 0): build the POSIX threads adapter.
 *  - NOXTLS_THREADING_WIN32 (default 0): build the Win32 SRWLOCK adapter.
 *  - NOXTLS_THREADING_TRUST_STORE_SLOTS (default 4): certificate verifications
 *    against the global trust store that may run at the same time.
 *
 * Start-up order, from one thread:
 *  1. noxtls_platform_set_allocator() (optional, noxtls_memory.h)
 *  2. noxtls_threading_set_ops(), for example
 *     noxtls_threading_set_ops(noxtls_threading_default_ops());
 *  3. noxtls_platform_set_time() (optional, noxtls_time.h), entropy setup and
 *     all other configuration calls.
 *
 * RTOS adapter pattern (FreeRTOS, Zephyr and others): mutex_init creates the OS
 * object, stores it in @c m->handle and returns NOXTLS_RETURN_SUCCESS; mutex_free
 * deletes it; mutex_lock blocks without a timeout; mutex_unlock releases it from
 * the owning task. The mutexes need not be recursive: the library never locks a
 * mutex it already holds. A FreeRTOS adapter uses xSemaphoreCreateMutex(),
 * xSemaphoreTake(h, portMAX_DELAY), xSemaphoreGive() and vSemaphoreDelete(); a
 * Zephyr adapter uses a struct k_mutex with k_mutex_init(), k_mutex_lock(h,
 * K_FOREVER) and k_mutex_unlock(). mutex_lock must only fail for programming
 * errors: several internal callers cannot report a failure.
 *
 * Protected by the library when NOXTLS_FEATURE_THREADING is 1: TLS 1.2 session,
 * ticket and client-session caches; TLS 1.3 server ticket store and the shared
 * PKC DRBG (the noxtls_drbg_set_lock_callbacks() hooks take precedence when
 * installed); entropy pool (likewise noxtls_entropy_set_lock_callbacks());
 * global X.509 trust store; opt-in ECC precompute caches; lazily
 * built AES and Ed25519 tables; opaque-key table; static-memory and static-pool
 * allocators and the static connection pool. Certificate failure information,
 * allocator failure information and TLS 1.3 handshake diagnostics become
 * per-thread where thread-local storage is available (NOXTLS_THREAD_LOCAL).
 *
 * Not protected (the application must handle these):
 *  - A TLS/DTLS context, hash or cipher context must be used by one thread at
 *    a time. RSA and ECC keys and certificate chains that signing, decryption
 *    and verification only read may be shared; creating, changing or freeing
 *    them needs exclusion.
 *  - Configuration setters (entropy source, DRBG lock callbacks, debug level and
 *    log file, key log path, hostname wildcard and CRL coverage options, unknown
 *    extension callback, EC-JPAKE random source, ECDHE key provider, hardware
 *    callback bindings) are called during start-up, before other threads run.
 *  - User callbacks (entropy, time, allocator, crypto provider) are called
 *    concurrently and must be thread-safe.
 *  - Hardware accelerator ports keep their own engine state; follow the port
 *    documentation. Their operation counters are approximate under concurrency.
 *  - Do not change the global trust store from inside a certificate
 *    verification callback: the change waits for that verification to finish.
 */
#ifndef NOXTLS_THREADING_H_
#define NOXTLS_THREADING_H_

#include <stdint.h>
#include <stddef.h>

#include "noxtls_common.h"
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef NOXTLS_FEATURE_THREADING
#define NOXTLS_FEATURE_THREADING 0
#endif
#ifndef NOXTLS_THREADING_PTHREAD
#define NOXTLS_THREADING_PTHREAD 0
#endif
#ifndef NOXTLS_THREADING_WIN32
#define NOXTLS_THREADING_WIN32 0
#endif
#ifndef NOXTLS_THREADING_TRUST_STORE_SLOTS
#define NOXTLS_THREADING_TRUST_STORE_SLOTS 4U
#endif

/** Mutex object. @c handle and @c magic belong to the adapter and the library. */
typedef struct noxtls_mutex {
    void *handle;
    uint32_t magic;
} noxtls_mutex_t;

/** Platform mutex operations; all four members are required. */
typedef struct noxtls_threading_ops {
    noxtls_return_t (*mutex_init)(noxtls_mutex_t *m);
    void            (*mutex_free)(noxtls_mutex_t *m);
    noxtls_return_t (*mutex_lock)(noxtls_mutex_t *m);
    noxtls_return_t (*mutex_unlock)(noxtls_mutex_t *m);
} noxtls_threading_ops_t;

/**
 * @brief Install the mutex operations and create the library's internal mutexes.
 *
 * Call before any other NoxTLS call that can run concurrently, and only while no
 * other thread is inside the library. The structure is copied.
 *
 * @param[in] ops Operations, or NULL to destroy the internal mutexes and restore
 *                the no-op behaviour.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_INVALID_PARAM when a member of
 *         @p ops is NULL; NOXTLS_RETURN_NOT_SUPPORTED for a non-NULL @p ops when
 *         NOXTLS_FEATURE_THREADING is 0; or the mutex_init error (no operations
 *         are then installed).
 */
noxtls_return_t noxtls_threading_set_ops(const noxtls_threading_ops_t *ops);

/** Built-in adapter selected by the configuration (pthread first), or NULL. */
const noxtls_threading_ops_t *noxtls_threading_default_ops(void);
/** POSIX threads adapter, or NULL unless built with NOXTLS_THREADING_PTHREAD. */
const noxtls_threading_ops_t *noxtls_threading_pthread_ops(void);
/** Win32 adapter, or NULL unless built with NOXTLS_THREADING_WIN32. */
const noxtls_threading_ops_t *noxtls_threading_win32_ops(void);

/**
 * @brief Initialize a mutex with the installed operations (no-op without any).
 * @param[out] m Mutex.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or the adapter error.
 */
noxtls_return_t noxtls_mutex_init(noxtls_mutex_t *m);
/** Destroy a mutex initialized by noxtls_mutex_init(); NULL is ignored. */
void noxtls_mutex_free(noxtls_mutex_t *m);
/**
 * @brief Lock a mutex.
 * @return NOXTLS_RETURN_SUCCESS (also when no operations are installed),
 *         NOXTLS_RETURN_NULL, NOXTLS_RETURN_NOT_INITIALIZED for a mutex that was
 *         not initialized with the installed operations, or the adapter error.
 */
noxtls_return_t noxtls_mutex_lock(noxtls_mutex_t *m);
/** Unlock a mutex held by the calling thread. Same return values as lock. */
noxtls_return_t noxtls_mutex_unlock(noxtls_mutex_t *m);

/* ---- Internal library locks ------------------------------------------- */

/** Identifiers of the library's internal mutexes (not part of the public API). */
typedef enum
{
    NOXTLS_LOCK_INIT = 0,      /* lazy one-time table construction */
    NOXTLS_LOCK_TLS12_CACHE,
    NOXTLS_LOCK_DRBG,          /* shared PKC DRBG and TLS 1.3 ticket store */
    NOXTLS_LOCK_ECC_CACHE,
    NOXTLS_LOCK_OPAQUE,
    NOXTLS_LOCK_ENTROPY,       /* entropy pool; may be taken under NOXTLS_LOCK_DRBG */
    NOXTLS_LOCK_MEM,           /* taken last: allocation happens under other locks */
    NOXTLS_LOCK_TRUST_STORE    /* first of NOXTLS_THREADING_TRUST_STORE_SLOTS */
} noxtls_lock_id_t;

#define NOXTLS_LOCK_COUNT ((uint32_t)NOXTLS_LOCK_TRUST_STORE + (uint32_t)NOXTLS_THREADING_TRUST_STORE_SLOTS)

#if NOXTLS_FEATURE_THREADING
noxtls_return_t noxtls_global_lock(uint32_t id);
void noxtls_global_unlock(uint32_t id);
#define NOXTLS_GLOBAL_LOCK(id)   ((void)noxtls_global_lock((uint32_t)(id)))
#define NOXTLS_GLOBAL_UNLOCK(id) noxtls_global_unlock((uint32_t)(id))
#else
#define NOXTLS_GLOBAL_LOCK(id)   ((void)0)
#define NOXTLS_GLOBAL_UNLOCK(id) ((void)0)
#endif

/*
 * NOXTLS_THREAD_LOCAL: storage class of per-thread diagnostics. Empty without
 * NOXTLS_FEATURE_THREADING. Set automatically for hosted Linux, Apple, BSD and
 * Windows targets; other platforms may define it (for example as _Thread_local)
 * when their toolchain supports thread-local storage.
 */
#ifndef NOXTLS_THREAD_LOCAL
#if NOXTLS_FEATURE_THREADING && (defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
    defined(_WIN32)) && !defined(__ZEPHYR__) && !defined(ESP_PLATFORM)
#if defined(_MSC_VER)
#define NOXTLS_THREAD_LOCAL __declspec(thread)
#else
#define NOXTLS_THREAD_LOCAL __thread
#endif
#define NOXTLS_HAVE_THREAD_LOCAL 1
#else
#define NOXTLS_THREAD_LOCAL
#define NOXTLS_HAVE_THREAD_LOCAL 0
#endif
#else
#define NOXTLS_HAVE_THREAD_LOCAL 1
#endif

/*
 * Ready flags of lazily built tables: check with NOXTLS_ONCE_DONE() outside the
 * NOXTLS_LOCK_INIT mutex, check again and set with NOXTLS_ONCE_SET() inside it.
 * Without acquire loads the unlocked check is skipped and the lock is always taken.
 */
#if !NOXTLS_FEATURE_THREADING
#define NOXTLS_ONCE_DONE(flag) (*(flag) != 0U)
#define NOXTLS_ONCE_SET(flag)  (*(flag) = 1U)
#elif defined(__GNUC__) || defined(__clang__)
#define NOXTLS_ONCE_DONE(flag) (__atomic_load_n((flag), __ATOMIC_ACQUIRE) != 0U)
#define NOXTLS_ONCE_SET(flag)  __atomic_store_n((flag), 1U, __ATOMIC_RELEASE)
#else
#define NOXTLS_ONCE_DONE(flag) (0)
#define NOXTLS_ONCE_SET(flag)  (*(flag) = 1U)
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_THREADING_H_ */
