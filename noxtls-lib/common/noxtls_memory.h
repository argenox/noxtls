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
* File:    noxtls_memory.h
* Summary: NoxTLS Memory Management
*
*****************************************************************************/

/**
 * @defgroup noxtls_common Common Utilities
 * @brief Memory, string helpers, debug printf, and platform compatibility.
 * @addtogroup noxtls
 */
/** @{ */

#ifndef NOXTLS_MEMORY_H_
#define NOXTLS_MEMORY_H_

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_config.h"
#include "noxtls_ct.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Static Buffer Allocator Implementation */

/* Memory alignment for allocator blocks */
#ifndef NOXTLS_MEM_ALIGNMENT
#define NOXTLS_MEM_ALIGNMENT (8U)
#endif

#ifndef NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY
#define NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY 0
#endif
#ifndef NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS
#define NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS 1
#endif
#ifndef NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID
#define NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID 2
#endif

#ifndef NOXTLS_STATIC_ALLOCATOR_MODE
#define NOXTLS_STATIC_ALLOCATOR_MODE NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID
#endif

/** Value reported by diagnostics when the system allocator is in use. */
#define NOXTLS_MEM_ALLOCATOR_MODE_SYSTEM 3U

/** Size value used when the platform cannot report an amount. */
#define NOXTLS_MEM_SIZE_UNKNOWN SIZE_MAX

#ifndef NOXTLS_MEM_BUCKET_ALIGNMENT
#define NOXTLS_MEM_BUCKET_ALIGNMENT NOXTLS_MEM_ALIGNMENT
#endif

#ifndef NOXTLS_MEM_BUCKET_COUNT
#define NOXTLS_MEM_BUCKET_COUNT 9U
#endif

#ifndef NOXTLS_MEM_BUCKET_SIZES
#define NOXTLS_MEM_BUCKET_SIZES 32U, 64U, 128U, 256U, 512U, 1024U, 2048U, 4096U, 8192U
#endif

#ifndef NOXTLS_MEM_BUCKET_COUNTS
#define NOXTLS_MEM_BUCKET_COUNTS 16U, 16U, 12U, 10U, 8U, 6U, 4U, 2U, 1U
#endif

#ifndef NOXTLS_MEM_BUCKET_MAX
#define NOXTLS_MEM_BUCKET_MAX 16U
#endif

/* Memory block header */
typedef struct mem_block_header
{
    size_t size;                    /* Size of the block (excluding header) */
    struct mem_block_header *next;   /* Next block in free list */
    uint8_t allocated;               /* 1 if allocated, 0 if free */
    uint8_t kind;                    /* Internal allocator region kind */
    uint16_t bucket_index;           /* Internal bucket index, if any */
    uint32_t magic;                  /* Internal pointer validation marker */
} mem_block_header_t;

typedef struct
{
    size_t block_size;
    size_t total_blocks;
    size_t free_blocks;
    size_t used_blocks;
} noxtls_mem_bucket_stat_t;

typedef struct
{
    uint32_t allocator_mode;
    size_t bucket_count;
    size_t fallback_size;
    size_t fallback_used;
    size_t fallback_max_used;
    noxtls_mem_bucket_stat_t buckets[NOXTLS_MEM_BUCKET_MAX];
} noxtls_mem_bucket_stats_t;

/** Allocation operation associated with the last memory failure. */
typedef enum
{
    NOXTLS_MEM_OPERATION_NONE = 0,
    NOXTLS_MEM_OPERATION_MALLOC,
    NOXTLS_MEM_OPERATION_CALLOC,
    NOXTLS_MEM_OPERATION_REALLOC,
    NOXTLS_MEM_OPERATION_INITIALIZE
} noxtls_mem_operation_t;

/** Cause recorded for the last failed allocation. */
typedef enum
{
    NOXTLS_MEM_FAILURE_NONE = 0,
    NOXTLS_MEM_FAILURE_POOL_EXHAUSTED,
    NOXTLS_MEM_FAILURE_SYSTEM_ALLOCATOR,
    NOXTLS_MEM_FAILURE_SIZE_OVERFLOW,
    NOXTLS_MEM_FAILURE_INITIALIZATION,
    NOXTLS_MEM_FAILURE_INJECTED
} noxtls_mem_failure_reason_t;

/**
 * Diagnostic details for the most recent failed allocation.
 *
 * `largest_available_block` and `minimum_additional_bytes` describe payload
 * capacity, not allocator metadata. They are `NOXTLS_MEM_SIZE_UNKNOWN` when
 * the host system allocator cannot supply that information. Source strings
 * point at static compiler-generated storage and must not be freed. The
 * record is module-wide; applications using the allocator concurrently must
 * serialize access if they need to associate a diagnostic with one thread.
 */
typedef struct
{
    noxtls_mem_operation_t operation;
    noxtls_mem_failure_reason_t reason;
    uint32_t allocator_mode;
    uint32_t source_line;
    size_t requested_bytes;
    size_t largest_available_block;
    size_t minimum_additional_bytes;
    size_t pool_capacity;
    size_t pool_used;
    const char *source_file;
    const char *source_function;
    /** Static memory: name of the region that could not satisfy the request (NULL otherwise). */
    const char *region_name;
} noxtls_mem_error_info_t;

/* Memory pool structure */
typedef struct
{
    uint8_t *buffer;                 /* The static buffer */
    size_t buffer_size;              /* Total size of buffer */
    uint8_t internal_buffer;         /* 1 if we allocated the buffer internally */
    mem_block_header_t *free_list;   /* Free block list */
    size_t total_allocated;          /* Total bytes allocated */
    size_t total_used;               /* Total bytes currently in use */
    size_t max_used;                 /* Maximum bytes used at peak */
    uint32_t allocator_mode;         /* Static allocator mode */
    size_t bucket_count;             /* Number of configured bucket classes */
    size_t bucket_sizes[NOXTLS_MEM_BUCKET_MAX];
    size_t bucket_total[NOXTLS_MEM_BUCKET_MAX];
    size_t bucket_free[NOXTLS_MEM_BUCKET_MAX];
    mem_block_header_t *bucket_free_list[NOXTLS_MEM_BUCKET_MAX];
    uint8_t *fallback_start;
    size_t fallback_size;
    size_t fallback_used;
    size_t fallback_max_used;
} mem_pool_t;

/**
 * Zero buffer then free; use for buffers that may hold keys or other sensitive data to
 * avoid leakage. (ptr may be NULL.) SECURITY (NX-10): the caller pointer is nulled after
 * free so a freed secret pointer cannot be reused (use-after-free / double-free).
 * @p ptr must be an lvalue.
 */
/* Dir 4.9: statement-expression style free+null requires a macro (lvalue assignment). */
#define NOXTLS_SECURE_FREE(ptr, size) do { if((ptr) != NULL) { noxtls_secure_zero((void*)(ptr), (size)); noxtls_free(ptr); (ptr) = NULL; } } while (0 == 1)

/* Memory Allocation Functions */
/* These functions replace malloc, free, calloc, realloc throughout the library */

/**
 * @brief Allocate a block of memory from the configured NoxTLS allocator.
 *
 * @details The backend is chosen at build time: the C library heap (default), the
 * static buffer pool (NOXTLS_USE_STATIC_BUFFERS) or static memory regions
 * (NOXTLS_CONFIG_STATIC_MEMORY). The contents of the block are not initialized.
 * A failure is recorded and can be read with noxtls_mem_get_last_error().
 * @param[in] size Number of bytes to allocate. Zero returns NULL.
 * @return Pointer to the block, aligned for any object type on the host heap and to
 *         8 bytes in the static backends. NULL when size is zero or no memory is
 *         available. Release it with noxtls_free().
 */
void *noxtls_malloc(size_t size);

/**
 * @brief Release a block obtained from noxtls_malloc(), noxtls_calloc() or noxtls_realloc().
 *
 * @details The static backends clear the whole block before it is reused. The host
 * backend clears it first when the C library can report the block size (macOS,
 * Linux, Android, Windows). With static memory, a pointer into a fixed region or
 * a released region is ignored.
 * @param[in] ptr Block to release. NULL is a no-op. The pointer must not be used afterwards.
 */
void noxtls_free(void *ptr);

/**
 * @brief Allocate a zero-filled array.
 *
 * @param[in] nmemb Number of elements.
 * @param[in] size Size of each element in bytes.
 * @return Pointer to nmemb times size zeroed bytes. NULL when the product overflows
 *         size_t (recorded as NOXTLS_MEM_FAILURE_SIZE_OVERFLOW), when the static
 *         backends are asked for zero bytes, or when no memory is available.
 *         Release it with noxtls_free().
 */
void *noxtls_calloc(size_t nmemb, size_t size);

/**
 * @brief Change the size of a block, moving it when needed.
 *
 * @details The contents are preserved up to the smaller of the old and new sizes.
 * When the block moves, the old block is cleared before it is released (static
 * backends always, host backend when the C library reports the block size). A
 * block that shrinks in place has its discarded tail cleared in the static backends.
 * @param[in] ptr Block to resize, or NULL to allocate a new block.
 * @param[in] size New size in bytes. Zero frees ptr and returns NULL.
 * @return Pointer to the resized block, which may differ from ptr. NULL on failure,
 *         in which case ptr is still valid and unchanged.
 */
void *noxtls_realloc(void *ptr, size_t size);

/** Location-aware allocation entry points used by the public macros below. */
/**
 * @brief noxtls_malloc() with the caller's source location for failure diagnostics.
 *
 * @details Normally reached through the NOXTLS_MALLOC macro, which fills in the
 * location. The strings are stored by pointer in the last-error record, so they
 * must have static storage duration.
 * @param[in] size Number of bytes to allocate. Zero returns NULL.
 * @param[in] file Source file name with static storage duration, or NULL.
 * @param[in] line Source line number, or 0.
 * @param[in] function Function name with static storage duration, or NULL.
 * @return Pointer to the block, or NULL on failure. Release it with noxtls_free().
 */
void *noxtls_malloc_at(size_t size, const char *file, uint32_t line, const char *function);
/**
 * @brief noxtls_calloc() with the caller's source location for failure diagnostics.
 *
 * @details Normally reached through the NOXTLS_CALLOC macro.
 * @param[in] nmemb Number of elements.
 * @param[in] size Size of each element in bytes.
 * @param[in] file Source file name with static storage duration, or NULL.
 * @param[in] line Source line number, or 0.
 * @param[in] function Function name with static storage duration, or NULL.
 * @return Pointer to zeroed memory, or NULL on overflow or allocation failure.
 */
void *noxtls_calloc_at(size_t nmemb, size_t size, const char *file, uint32_t line, const char *function);
/**
 * @brief noxtls_realloc() with the caller's source location for failure diagnostics.
 *
 * @details Normally reached through the NOXTLS_REALLOC macro.
 * @param[in] ptr Block to resize, or NULL to allocate a new block.
 * @param[in] size New size in bytes. Zero frees ptr and returns NULL.
 * @param[in] file Source file name with static storage duration, or NULL.
 * @param[in] line Source line number, or 0.
 * @param[in] function Function name with static storage duration, or NULL.
 * @return Pointer to the resized block, or NULL on failure with ptr unchanged.
 */
void *noxtls_realloc_at(void *ptr, size_t size, const char *file, uint32_t line, const char *function);

/**
 * @brief Copy the most recent allocation failure diagnostic.
 *
 * @details The record is module-wide, not per thread, and a later successful
 * allocation does not clear it. Call noxtls_mem_clear_last_error() before an
 * operation when only failures from that operation matter. The string pointers in
 * the record refer to static storage and must not be freed.
 * @param[out] info Caller-allocated structure that receives the record. Zeroed when no failure is recorded.
 * @return NOXTLS_RETURN_SUCCESS when a failure is available,
 *         NOXTLS_RETURN_NOT_INITIALIZED when none has been recorded, or
 *         NOXTLS_RETURN_NULL when info is NULL.
 */
noxtls_return_t noxtls_mem_get_last_error(noxtls_mem_error_info_t *info);

/**
 * @brief Clear the module-wide saved allocation failure diagnostic.
 */
void noxtls_mem_clear_last_error(void);

/* Static Buffer Management Functions */

/**
 * @brief Give the static allocator its pool. A no-op with the host heap backend.
 *
 * @details Static buffer pool (NOXTLS_USE_STATIC_BUFFERS): call once before the
 * first allocation. A NULL buffer selects the built-in pool of
 * NOXTLS_STATIC_BUFFER_SIZE bytes, and a buffer_size of 0 means
 * NOXTLS_STATIC_BUFFER_SIZE. If the call is skipped, the first allocation
 * initializes the built-in pool. Static memory (NOXTLS_CONFIG_STATIC_MEMORY):
 * replaces the global arena, which is allowed only while it holds no live block.
 * A NULL buffer selects the built-in arena of NOXTLS_STATIC_GLOBAL_POOL_SIZE bytes.
 * Host heap: nothing is stored and the call succeeds.
 * @param[in] buffer Caller-owned pool, or NULL for the built-in pool. The library keeps the pointer: the memory must stay valid and must not be used by the caller until noxtls_mem_cleanup(). With static memory it must be 8-byte aligned.
 * @param[in] buffer_size Size of buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. Static buffer pool: NOXTLS_RETURN_FAILED
 *         when already initialized, when the size is not larger than one block
 *         header, or when buffer is NULL and buffer_size exceeds
 *         NOXTLS_STATIC_BUFFER_SIZE. Static memory: NOXTLS_RETURN_FAILED while the
 *         global arena has live blocks, NOXTLS_RETURN_INVALID_PARAM for a
 *         misaligned or zero-size buffer.
 */
noxtls_return_t noxtls_mem_init(uint8_t *buffer, size_t buffer_size);

/**
 * @brief Shut the static allocator down. A no-op with the host heap backend.
 *
 * @details Static buffer pool: the whole pool, including blocks still allocated,
 * is cleared to zero and the allocator returns to the uninitialized state, so every
 * pointer obtained from it becomes invalid. Static memory: only checks that the
 * global arena holds no live block and changes nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_FAILED when the static
 *         buffer pool was not initialized, or when the static memory global arena
 *         still has live blocks.
 */
noxtls_return_t noxtls_mem_cleanup(void);

/**
 * @brief Read usage counters of the static allocator.
 *
 * @details Static buffer pool: counters of the pool. Static memory: capacity,
 * current top and high-water mark of the global arena (connection regions are read
 * with noxtls_mem_region_get_stats()). The host heap backend keeps no counters.
 * @param[out] total_allocated Receives the total bytes allocated (static memory: the arena capacity). May be NULL.
 * @param[out] total_used Receives the bytes currently in use. May be NULL.
 * @param[out] max_used Receives the peak bytes in use. May be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_FAILED when the static
 *         buffer pool is not initialized, and always with the host heap backend
 *         (the outputs are then set to 0).
 */
noxtls_return_t noxtls_mem_get_stats(size_t *total_allocated, size_t *total_used, size_t *max_used);

/**
 * @brief Read per-bucket counters of the static buffer pool.
 *
 * @details Meaningful only with NOXTLS_USE_STATIC_BUFFERS in the bucket or hybrid
 * allocator mode. The other backends have no buckets.
 * @param[out] stats Caller-allocated structure that receives the allocator mode, the bucket table and the fallback heap usage.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_FAILED when stats is NULL,
 *         when the pool is not initialized, and always with the host heap and
 *         static memory backends.
 */
noxtls_return_t noxtls_mem_get_bucket_stats(noxtls_mem_bucket_stats_t *stats);

#if NOXTLS_CONFIG_STATIC_MEMORY
#if NOXTLS_USE_STATIC_BUFFERS
#error "NOXTLS_CONFIG_STATIC_MEMORY and NOXTLS_USE_STATIC_BUFFERS are mutually exclusive"
#endif

/*
 * Static memory (NOXTLS_CONFIG_STATIC_MEMORY=1)
 *
 * Every library allocation is served by a region: a byte array whose size is fixed
 * at build time. An arena region is a bump allocator with LIFO reclamation: a block
 * is carved at the top, a freed block is wiped, and freed blocks at the top return to
 * the free space. A fixed region holds slots that the library places explicitly
 * (record buffers, handshake state); noxtls_free() on a slot pointer does nothing.
 * Allocation uses the region of the active scope (a connection, while one of its API
 * calls runs) or, outside any scope, the global arena (trust store, keys and other
 * process-wide state). An arena that cannot hold a request returns NULL and records
 * NOXTLS_MEM_FAILURE_POOL_EXHAUSTED with the region name. Nothing falls back to
 * another region or to the C library.
 */

/** Region kinds. */
#define NOXTLS_MEM_REGION_ARENA 1U
#define NOXTLS_MEM_REGION_FIXED 2U

/** Bytes of bookkeeping in front of each arena block. */
#define NOXTLS_MEM_REGION_BLOCK_HEADER 16U
/** Arena block payload alignment. */
#define NOXTLS_MEM_REGION_ALIGN 8U
/** Round a byte count up to the region alignment. */
#define NOXTLS_MEM_REGION_ALIGN_UP(n) \
    (((size_t)(n) + ((size_t)NOXTLS_MEM_REGION_ALIGN - 1U)) & ~((size_t)NOXTLS_MEM_REGION_ALIGN - 1U))
/** Arena bytes that one request of @p n payload bytes consumes. */
#define NOXTLS_MEM_REGION_COST(n) (NOXTLS_MEM_REGION_ALIGN_UP(n) + (size_t)NOXTLS_MEM_REGION_BLOCK_HEADER)

/** Connections that can hold static memory at once (caller blocks and pool blocks). */
#ifndef NOXTLS_STATIC_MAX_CONNECTIONS
#define NOXTLS_STATIC_MAX_CONNECTIONS 4U
#endif

/** Regions registered at once: the global arena plus four per connection. */
#ifndef NOXTLS_STATIC_MAX_REGIONS
#define NOXTLS_STATIC_MAX_REGIONS (1U + (4U * NOXTLS_STATIC_MAX_CONNECTIONS))
#endif

/** Certificate pools. Trust anchors installed with noxtls_x509_trust_store_set*(). */
#ifndef NOXTLS_STATIC_TRUST_ANCHORS_MAX
#define NOXTLS_STATIC_TRUST_ANCHORS_MAX 4U
#endif
/** Largest DER certificate accepted anywhere (trust anchor, peer chain, own chain).
 *  Larger certificates are refused with NOXTLS_RETURN_NOT_ENOUGH_MEMORY before any
 *  storage is used. */
#ifndef NOXTLS_STATIC_CERT_DER_MAX
#define NOXTLS_STATIC_CERT_DER_MAX 2048U
#endif
/** Most certificates in a received Certificate message (leaf plus intermediates). */
#ifndef NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX
#define NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX 4U
#endif
/** Bytes reserved per parsed certificate structure (checked against
 *  sizeof(x509_certificate_t) at build time). */
#ifndef NOXTLS_STATIC_X509_CERT_STRUCT_BYTES
#define NOXTLS_STATIC_X509_CERT_STRUCT_BYTES 512U
#endif
/** Global arena bytes beyond the trust store: keys and certificates the application
 *  parses outside a connection (for example its client key and certificate). */
#ifndef NOXTLS_STATIC_GLOBAL_EXTRA
#define NOXTLS_STATIC_GLOBAL_EXTRA 4096U
#endif

/** Certificates one chain holds (received chain or trust store). A static-memory chain
 *  allocates this capacity once; one more certificate fails with
 *  NOXTLS_RETURN_NOT_ENOUGH_MEMORY. */
#define NOXTLS_STATIC_CHAIN_CAPACITY \
    ((NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX > NOXTLS_STATIC_TRUST_ANCHORS_MAX) ? \
     NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX : NOXTLS_STATIC_TRUST_ANCHORS_MAX)

/** Trust store: the application's chain and the store's copy coexist while
 *  noxtls_x509_trust_store_set() runs (each anchor: DER copy + parsed structure). */
#define NOXTLS_STATIC_TRUST_STORE_BYTES \
    ((2U * ((NOXTLS_STATIC_TRUST_ANCHORS_MAX * NOXTLS_MEM_REGION_COST(NOXTLS_STATIC_CERT_DER_MAX)) + \
            NOXTLS_MEM_REGION_COST(NOXTLS_STATIC_CHAIN_CAPACITY * NOXTLS_STATIC_X509_CERT_STRUCT_BYTES))) + \
     NOXTLS_MEM_REGION_COST(NOXTLS_STATIC_X509_CERT_STRUCT_BYTES))

/** Process-wide arena used outside connection scopes. noxtls_mem_init() may replace
 *  it with a caller buffer while it is empty. */
#ifndef NOXTLS_STATIC_GLOBAL_POOL_SIZE
#define NOXTLS_STATIC_GLOBAL_POOL_SIZE (NOXTLS_STATIC_TRUST_STORE_BYTES + NOXTLS_STATIC_GLOBAL_EXTRA)
#endif

/** Storage class of the active-scope pointer. Empty: one scope for the process, so
 *  NoxTLS calls on different connections must be serialized (one owner task). Defining
 *  it as the compiler's thread-local keyword (_Thread_local, __thread) only routes each
 *  thread's allocations to its own scope: the region registry, the global arena and the
 *  other process-wide state (docs/static-memory.md, "Several connections") are not
 *  locked, so calls must still be serialized. */
#ifndef NOXTLS_STATIC_MEMORY_THREAD_LOCAL
#define NOXTLS_STATIC_MEMORY_THREAD_LOCAL
#endif

/** Compile-time assertion (C99): a false condition gives a negative array size. */
#define NOXTLS_STATIC_ASSERT(cond, name) typedef char noxtls_static_assert_##name[(cond) ? 1 : -1]

/** One region. Fields are read by the statistics API; callers treat it as opaque. */
typedef struct noxtls_mem_region_s
{
    uint8_t *base;          /**< First byte (8-byte aligned). */
    size_t capacity;        /**< Bytes in the region. */
    size_t top;             /**< Arena: first unused byte offset. */
    size_t last;            /**< Arena: offset of the top block header + 1 (0: empty). */
    size_t live_bytes;      /**< Arena: payload bytes allocated. */
    size_t live_blocks;     /**< Arena: blocks allocated. */
    size_t peak;            /**< Arena: high-water mark of top (headers included). */
    size_t allocations;     /**< Arena: successful allocations since initialization. */
    const char *name;       /**< Diagnostic name. */
    uint8_t kind;           /**< NOXTLS_MEM_REGION_ARENA or NOXTLS_MEM_REGION_FIXED. */
    uint8_t registered;     /**< 1 while in the registry. */
    uint8_t released;       /**< 1 after noxtls_mem_region_release(). */
    uint8_t reserved;
} noxtls_mem_region_t;

/** Regions a scope names as its own (a connection's four regions). */
#define NOXTLS_MEM_SCOPE_OWNED 4U

/** Allocation scope: allocations made while it is active use @c current. */
typedef struct noxtls_mem_scope_s
{
    noxtls_mem_region_t *current;
    /** The scope's own regions (NULL entries unused). noxtls_free() and noxtls_realloc()
     *  look a pointer up in them first, so the cost of a free does not grow with the
     *  number of connections in the registry. */
    noxtls_mem_region_t *owned[NOXTLS_MEM_SCOPE_OWNED];
} noxtls_mem_scope_t;

/** Statistics of one region. */
typedef struct
{
    size_t capacity;
    size_t used;            /**< Arena: bytes between base and top (headers included). */
    size_t peak;            /**< Arena: high-water mark of used. */
    size_t live_bytes;
    size_t live_blocks;
    size_t allocations;
} noxtls_mem_region_stats_t;

/**
 * @brief Prepare a static memory region over a caller buffer and register it.
 *
 * @details Static memory builds only. The buffer is wiped. Connection regions are
 * normally created for you by the connection memory API; call this directly only
 * for custom regions.
 * @param[out] region Caller-allocated region descriptor. The library keeps the pointer until noxtls_mem_region_deinit() or noxtls_mem_region_unregister().
 * @param[in] base Region storage, capacity bytes, aligned to NOXTLS_MEM_REGION_ALIGN (8). Caller-owned and kept by the library while the region is registered.
 * @param[in] capacity Size of base in bytes. Must be non-zero. An arena is limited to UINT32_MAX bytes.
 * @param[in] kind NOXTLS_MEM_REGION_ARENA or NOXTLS_MEM_REGION_FIXED.
 * @param[in] name Diagnostic name with static storage duration, reported in allocation failures. May be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when region or base is
 *         NULL. NOXTLS_RETURN_INVALID_PARAM for a misaligned base, zero capacity,
 *         unknown kind or oversized arena. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when
 *         NOXTLS_STATIC_MAX_REGIONS regions are already registered.
 */
noxtls_return_t noxtls_mem_region_init(noxtls_mem_region_t *region, uint8_t *base, size_t capacity,
                                       uint8_t kind, const char *name);
/**
 * @brief Wipe a region and mark it released, keeping it registered.
 *
 * @details The whole storage is cleared with noxtls_secure_zero(). Afterwards
 * noxtls_free() on a pointer into the region does nothing and an arena no longer
 * allocates.
 * @param[in,out] region Region to release. NULL is a no-op.
 */
void noxtls_mem_region_release(noxtls_mem_region_t *region);
/**
 * @brief Wipe a region and remove it from the registry.
 *
 * @details The storage and the descriptor are both cleared. The caller may reuse
 * the storage afterwards.
 * @param[in,out] region Region to remove. NULL is a no-op.
 */
void noxtls_mem_region_deinit(noxtls_mem_region_t *region);
/**
 * @brief Remove a region from the registry without touching storage that was already released.
 *
 * @details For a released region only the descriptor is cleared: the storage was
 * wiped by noxtls_mem_region_release() and another region may be using it now (a
 * handshake part shared by several connections). A region that was not released is
 * wiped as noxtls_mem_region_deinit() does.
 * @param[in,out] region Region to remove. NULL is a no-op.
 */
void noxtls_mem_region_unregister(noxtls_mem_region_t *region);
/**
 * @brief Test whether a byte range overlaps a registered region that is still live.
 *
 * @param[in] base First byte of the range. Not dereferenced.
 * @param[in] len Length of the range in bytes.
 * @return 1 when the range intersects a registered region that is not released.
 *         0 otherwise, and when base is NULL or len is 0.
 */
int noxtls_mem_region_overlaps_live(const void *base, size_t len);
/**
 * @brief Copy the usage counters of one region.
 *
 * @param[in] region Region to read.
 * @param[out] stats Caller-allocated structure that receives capacity, used and peak bytes, live bytes, live blocks and the allocation count.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when region or stats is NULL.
 */
noxtls_return_t noxtls_mem_region_get_stats(const noxtls_mem_region_t *region,
                                            noxtls_mem_region_stats_t *stats);
/**
 * @brief Test whether a pointer lies inside a region's storage.
 *
 * @param[in] region Region to test against.
 * @param[in] ptr Pointer to test. Not dereferenced.
 * @return 1 when ptr is inside the region. 0 otherwise, and when region or ptr is NULL.
 */
int noxtls_mem_region_contains(const noxtls_mem_region_t *region, const void *ptr);

/**
 * @brief Make an allocation scope active.
 *
 * @details While a scope is active, noxtls_malloc() and related calls allocate
 * from its current region. The library enters a connection's scope around each
 * API call on that connection. Pair every call with noxtls_mem_scope_exit().
 * The active scope is process-wide unless NOXTLS_STATIC_MEMORY_THREAD_LOCAL is defined.
 * @param[in] scope Scope to activate, kept by pointer until the matching exit. NULL selects the global arena.
 * @return The previously active scope, or NULL when the global arena was active.
 */
noxtls_mem_scope_t *noxtls_mem_scope_enter(noxtls_mem_scope_t *scope);
/**
 * @brief Restore the scope that was active before noxtls_mem_scope_enter().
 *
 * @param[in] previous Value returned by the matching noxtls_mem_scope_enter(). NULL selects the global arena.
 */
void noxtls_mem_scope_exit(noxtls_mem_scope_t *previous);

/**
 * @brief Get the global arena used outside any scope.
 *
 * @return Pointer to the library-owned global region descriptor. Never NULL. Use it
 *         with noxtls_mem_region_get_stats(). Do not deinitialize it.
 */
noxtls_mem_region_t *noxtls_mem_global_region(void);
/**
 * @brief Sum the live payload bytes of every registered arena.
 *
 * @return Bytes currently allocated across all arena regions. Use it for leak
 *         checks: the value returns to its starting point when everything is freed.
 */
size_t noxtls_mem_static_live_bytes(void);
/**
 * @brief Count successful arena allocations since start-up, across all regions.
 *
 * @return Number of allocations. Compare two readings to prove that a code path allocates nothing.
 */
size_t noxtls_mem_static_allocation_count(void);
#endif /* NOXTLS_CONFIG_STATIC_MEMORY */

#if !defined(NOXTLS_MEMORY_IMPLEMENTATION) && !defined(NOXTLS_DISABLE_MEMORY_LOCATION_TRACKING)
#if defined(_MSC_VER)
#define NOXTLS_MEM_CALLER_FUNCTION __FUNCTION__
#else
#define NOXTLS_MEM_CALLER_FUNCTION __func__
#endif
#define NOXTLS_MALLOC(size) \
    noxtls_malloc_at((size), __FILE__, (uint32_t)__LINE__, NOXTLS_MEM_CALLER_FUNCTION)
#define NOXTLS_CALLOC(nmemb, size) \
    noxtls_calloc_at((nmemb), (size), __FILE__, (uint32_t)__LINE__, NOXTLS_MEM_CALLER_FUNCTION)
#define NOXTLS_REALLOC(ptr, size) \
    noxtls_realloc_at((ptr), (size), __FILE__, (uint32_t)__LINE__, NOXTLS_MEM_CALLER_FUNCTION)
#else
#define NOXTLS_MALLOC(size) noxtls_malloc(size)
#define NOXTLS_CALLOC(nmemb, size) noxtls_calloc(nmemb, size)
#define NOXTLS_REALLOC(ptr, size) noxtls_realloc(ptr, size)
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* NOXTLS_MEMORY_H_ */

