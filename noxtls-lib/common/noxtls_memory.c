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
* File:    noxtls_memory.c
* Summary: NoxTLS Memory Management Implementation
*
*****************************************************************************/

/** @addtogroup noxtls_common */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define NOXTLS_MEMORY_IMPLEMENTATION 1
#include "noxtls_memory.h"
#include "noxtls_threading.h"

/* Optional platform/RTOS lock hooks protecting global allocator state (NX-B49). */
#ifndef NOXTLS_MEM_LOCK
#define NOXTLS_MEM_LOCK() NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_MEM)
#endif
#ifndef NOXTLS_MEM_UNLOCK
#define NOXTLS_MEM_UNLOCK() NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_MEM)
#endif

/* Per thread where thread-local storage is available (NOXTLS_THREAD_LOCAL). */
static NOXTLS_THREAD_LOCAL noxtls_mem_error_info_t g_noxtls_last_mem_error;
static NOXTLS_THREAD_LOCAL uint8_t g_noxtls_last_mem_error_valid;

static void noxtls_mem_record_failure(noxtls_mem_operation_t operation,
                                      noxtls_mem_failure_reason_t reason,
                                      size_t requested_bytes,
                                      size_t largest_available_block,
                                      size_t pool_capacity,
                                      size_t pool_used,
                                      uint32_t allocator_mode,
                                      const char *file,
                                      uint32_t line,
                                      const char *function)
{
    size_t additional = NOXTLS_MEM_SIZE_UNKNOWN;

    if(largest_available_block != NOXTLS_MEM_SIZE_UNKNOWN) {
        additional = requested_bytes > largest_available_block
                   ? requested_bytes - largest_available_block : 0U;
    }

    g_noxtls_last_mem_error.operation = operation;
    g_noxtls_last_mem_error.reason = reason;
    g_noxtls_last_mem_error.allocator_mode = allocator_mode;
    g_noxtls_last_mem_error.requested_bytes = requested_bytes;
    g_noxtls_last_mem_error.largest_available_block = largest_available_block;
    g_noxtls_last_mem_error.minimum_additional_bytes = additional;
    g_noxtls_last_mem_error.pool_capacity = pool_capacity;
    g_noxtls_last_mem_error.pool_used = pool_used;
    g_noxtls_last_mem_error.source_file = file;
    g_noxtls_last_mem_error.source_function = function;
    g_noxtls_last_mem_error.source_line = line;
    g_noxtls_last_mem_error.region_name = NULL;
    g_noxtls_last_mem_error_valid = 1U;
}

noxtls_return_t noxtls_mem_get_last_error(noxtls_mem_error_info_t *info)
{
    if(info == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(g_noxtls_last_mem_error_valid == 0U) {
        noxtls_secure_zero(info, (size_t)(sizeof(*info)));
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    *info = g_noxtls_last_mem_error;
    return NOXTLS_RETURN_SUCCESS;
}

void noxtls_mem_clear_last_error(void)
{
    noxtls_secure_zero(&g_noxtls_last_mem_error, (size_t)(sizeof(g_noxtls_last_mem_error)));
    g_noxtls_last_mem_error_valid = 0U;
}

#if defined(NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION)
#include "noxtls_memory_test.h"

/* Unit-test-only deterministic allocation failure control. */
static size_t g_noxtls_test_allocations_before_failure = SIZE_MAX;
static noxtls_mem_test_stats_t g_noxtls_test_stats;

void noxtls_mem_test_fail_after(size_t allocations_before_failure)
{
    g_noxtls_test_allocations_before_failure = allocations_before_failure;
}

void noxtls_mem_test_fail_reset(void)
{
    g_noxtls_test_allocations_before_failure = SIZE_MAX;
}

void noxtls_mem_test_stats_reset(void)
{
    noxtls_secure_zero(&g_noxtls_test_stats, (size_t)(sizeof(g_noxtls_test_stats)));
}

void noxtls_mem_test_get_stats(noxtls_mem_test_stats_t *stats)
{
    if(stats != NULL) {
        *stats = g_noxtls_test_stats;
    }
}

static void noxtls_mem_test_record_attempt(size_t size)
{
    g_noxtls_test_stats.allocation_attempts++;
    g_noxtls_test_stats.requested_bytes += size;
    if(size > g_noxtls_test_stats.largest_request) {
        g_noxtls_test_stats.largest_request = size;
    }
}

static void noxtls_mem_test_record_result(size_t size, const void *ptr)
{
    if(ptr != NULL) {
        g_noxtls_test_stats.successful_allocations++;
        g_noxtls_test_stats.successful_bytes += size;
    } else {
        g_noxtls_test_stats.failed_allocations++;
    }
}

static int noxtls_mem_test_should_fail(void)
{
    if(g_noxtls_test_allocations_before_failure == SIZE_MAX) {
        return 0;
    }
    if(g_noxtls_test_allocations_before_failure == 0U) {
        return 1;
    }
    g_noxtls_test_allocations_before_failure--;
    return 0;
}
#else
#define noxtls_mem_test_should_fail() 0
#define noxtls_mem_test_record_attempt(size) ((void)(size))
#define noxtls_mem_test_record_result(size, ptr) ((void)(size), (void)(ptr))
#endif

#if !NOXTLS_CONFIG_STATIC_MEMORY && !NOXTLS_USE_STATIC_BUFFERS
static void noxtls_mem_record_system_failure(noxtls_mem_operation_t operation,
                                             noxtls_mem_failure_reason_t reason,
                                             size_t requested_bytes,
                                             const char *file,
                                             uint32_t line,
                                             const char *function)
{
    size_t available = reason == (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INJECTED
                     ? 0U : NOXTLS_MEM_SIZE_UNKNOWN;
    noxtls_mem_record_failure(operation, reason, requested_bytes, available,
                              NOXTLS_MEM_SIZE_UNKNOWN, NOXTLS_MEM_SIZE_UNKNOWN,
                              NOXTLS_MEM_ALLOCATOR_MODE_SYSTEM,
                              file, line, function);
}

#endif /* !NOXTLS_CONFIG_STATIC_MEMORY && !NOXTLS_USE_STATIC_BUFFERS */

#if NOXTLS_CONFIG_STATIC_MEMORY || NOXTLS_USE_STATIC_BUFFERS
noxtls_return_t noxtls_platform_set_allocator(noxtls_calloc_fn_t calloc_fn, noxtls_free_fn_t free_fn)
{
    (void)calloc_fn;
    (void)free_fn;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}
#endif

#if NOXTLS_CONFIG_STATIC_MEMORY

/*
 * Static memory: region allocator (see noxtls_memory.h). No C library allocator is
 * referenced in this configuration; <stdlib.h> is not included.
 *
 * Arena block: a 16-byte header followed by the payload rounded up to
 * NOXTLS_MEM_REGION_ALIGN. Blocks are carved at the top of the arena and chained
 * downwards through prev, so the arena can return trailing freed blocks.
 */
typedef struct
{
    uint32_t magic;     /* NOXTLS_REGION_LIVE or NOXTLS_REGION_FREE */
    uint32_t size;      /* requested payload bytes */
    uint32_t span;      /* aligned payload bytes */
    uint32_t prev;      /* region->last before this block (offset + 1, 0: none) */
} noxtls_region_block_t;

NOXTLS_STATIC_ASSERT(sizeof(noxtls_region_block_t) == NOXTLS_MEM_REGION_BLOCK_HEADER, region_block_header);

#define NOXTLS_REGION_LIVE 0x4E58524CUL   /* "NXRL" */
#define NOXTLS_REGION_FREE 0x4E585246UL   /* "NXRF" */
/** Allocator mode reported in diagnostics for the region allocator. */
#define NOXTLS_MEM_ALLOCATOR_MODE_STATIC_REGION 4U

/* Global arena storage; uint64_t elements give the region its alignment. */
static uint64_t g_noxtls_global_storage[(NOXTLS_STATIC_GLOBAL_POOL_SIZE + 7U) / 8U];
static noxtls_mem_region_t g_noxtls_global_region;
static noxtls_mem_region_t *g_noxtls_regions[NOXTLS_STATIC_MAX_REGIONS];
static size_t g_noxtls_static_allocations;
static NOXTLS_STATIC_MEMORY_THREAD_LOCAL noxtls_mem_scope_t *g_noxtls_active_scope;

static void noxtls_region_record_failure(noxtls_mem_operation_t operation,
                                         noxtls_mem_failure_reason_t reason,
                                         const noxtls_mem_region_t *region,
                                         size_t requested,
                                         const char *file, uint32_t line, const char *function)
{
    size_t capacity = 0U;
    size_t used = 0U;
    size_t largest = 0U;

    if(region != NULL) {
        capacity = region->capacity;
        used = region->top;
        if((region->released == 0U) && (region->kind == NOXTLS_MEM_REGION_ARENA) &&
           ((region->capacity - region->top) > NOXTLS_MEM_REGION_BLOCK_HEADER)) {
            largest = (region->capacity - region->top) - NOXTLS_MEM_REGION_BLOCK_HEADER;
        }
    }
    noxtls_mem_record_failure(operation, reason, requested, largest, capacity, used,
                              NOXTLS_MEM_ALLOCATOR_MODE_STATIC_REGION, file, line, function);
    g_noxtls_last_mem_error.region_name = (region != NULL) ? region->name : NULL;
}

static noxtls_return_t noxtls_mem_region_init_unlocked(noxtls_mem_region_t *region, uint8_t *base, size_t capacity,
                                                       uint8_t kind, const char *name);

static void noxtls_region_register_global(void)
{
    if(g_noxtls_global_region.registered == 0U) {
        (void)noxtls_mem_region_init_unlocked(&g_noxtls_global_region, (uint8_t *)(void *)g_noxtls_global_storage,
                                              (size_t)sizeof(g_noxtls_global_storage), NOXTLS_MEM_REGION_ARENA, "global");
    }
}

/**
 * Region that owns @p ptr.
 *
 * The active scope's own regions are checked first, then the global arena, then the
 * registry. Storage that several connections use in turn (a shared handshake part) can
 * lie in a released region of one connection and a live region of another; the live
 * one owns it, so a released region is only returned when no live region contains
 * @p ptr (its frees are no-ops).
 */
static noxtls_mem_region_t *noxtls_region_of(const void *ptr)
{
    size_t i;
    noxtls_mem_region_t *released = NULL;

    noxtls_region_register_global();
    if(g_noxtls_active_scope != NULL) {
        for(i = 0U; i < (size_t)NOXTLS_MEM_SCOPE_OWNED; ++i) {
            noxtls_mem_region_t *own = g_noxtls_active_scope->owned[i];
            if((own != NULL) && (own->released == 0U) && (noxtls_mem_region_contains(own, ptr) != 0)) {
                return own;
            }
        }
    }
    if(noxtls_mem_region_contains(&g_noxtls_global_region, ptr) != 0) {
        return &g_noxtls_global_region;
    }
    for(i = 0U; i < (size_t)NOXTLS_STATIC_MAX_REGIONS; ++i) {
        noxtls_mem_region_t *region = g_noxtls_regions[i];
        if((region != NULL) && (noxtls_mem_region_contains(region, ptr) != 0)) {
            if(region->released == 0U) {
                return region;
            }
            released = region;
        }
    }
    return released;
}

static noxtls_mem_region_t *noxtls_region_active(void)
{
    noxtls_region_register_global();
    if((g_noxtls_active_scope != NULL) && (g_noxtls_active_scope->current != NULL)) {
        return g_noxtls_active_scope->current;
    }
    return &g_noxtls_global_region;
}

static noxtls_region_block_t *noxtls_region_block(const noxtls_mem_region_t *region, const void *ptr)
{
    uintptr_t base;
    uintptr_t at;
    size_t rel;
    size_t offset;
    size_t payload_limit;
    noxtls_region_block_t *block;

    if((region == NULL) || (region->base == NULL) || (ptr == NULL) ||
       (region->kind != NOXTLS_MEM_REGION_ARENA) || (region->top > region->capacity) ||
       (region->top < NOXTLS_MEM_REGION_BLOCK_HEADER)) {
        return NULL;
    }
    base = (uintptr_t)region->base;
    at = (uintptr_t)ptr;
    /* Overflow-safe header+payload bounds check (NX-B49). */
    if(at < base) {
        return NULL;
    }
    rel = (size_t)(at - base);
    if((rel < NOXTLS_MEM_REGION_BLOCK_HEADER) || (rel > region->top)) {
        return NULL;
    }
    offset = rel - NOXTLS_MEM_REGION_BLOCK_HEADER;
    if(((offset % NOXTLS_MEM_REGION_ALIGN) != 0U) ||
       (offset > (region->top - NOXTLS_MEM_REGION_BLOCK_HEADER))) {
        return NULL;
    }
    block = (noxtls_region_block_t *)(void *)&region->base[offset];
    payload_limit = (region->top - offset) - NOXTLS_MEM_REGION_BLOCK_HEADER;
    if((block->magic != NOXTLS_REGION_LIVE) ||
       ((size_t)block->size > (size_t)block->span) ||
       ((size_t)block->span > payload_limit)) {
        return NULL;
    }
    return block;
}

static void *noxtls_region_alloc(noxtls_mem_region_t *region, size_t size, noxtls_mem_operation_t operation,
                                 const char *file, uint32_t line, const char *function)
{
    size_t span;
    size_t max_size = (size_t)UINT32_MAX - (size_t)NOXTLS_MEM_REGION_ALIGN - (size_t)NOXTLS_MEM_REGION_BLOCK_HEADER;
    noxtls_region_block_t *block;

    if((region->released != 0U) || (region->kind != NOXTLS_MEM_REGION_ARENA) || (size > max_size) ||
       (size > region->capacity)) {
        noxtls_region_record_failure(operation, (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_POOL_EXHAUSTED,
                                     region, size, file, line, function);
        return NULL;
    }
    span = NOXTLS_MEM_REGION_ALIGN_UP(size);
    if((span < size) || (span > (size_t)UINT32_MAX) ||
       ((region->capacity - region->top) < (span + NOXTLS_MEM_REGION_BLOCK_HEADER))) {
        noxtls_region_record_failure(operation, (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_POOL_EXHAUSTED,
                                     region, size, file, line, function);
        return NULL;
    }
    block = (noxtls_region_block_t *)(void *)&region->base[region->top];
    block->magic = NOXTLS_REGION_LIVE;
    block->size = (uint32_t)size;
    block->span = (uint32_t)span;
    block->prev = (uint32_t)region->last;
    region->last = region->top + 1U;
    region->top += span + NOXTLS_MEM_REGION_BLOCK_HEADER;
    if(region->top > region->peak) {
        region->peak = region->top;
    }
    region->live_bytes += size;
    region->live_blocks += 1U;
    region->allocations += 1U;
    g_noxtls_static_allocations += 1U;
    /* Free space is always wiped (initialization, free and release), so the payload is zero. */
    return &region->base[(region->last - 1U) + NOXTLS_MEM_REGION_BLOCK_HEADER];
}

static void noxtls_region_free_block(noxtls_mem_region_t *region, noxtls_region_block_t *block)
{
    uint8_t *payload = (uint8_t *)(void *)block + NOXTLS_MEM_REGION_BLOCK_HEADER;

    noxtls_secure_zero(payload, (size_t)block->span);
    block->magic = NOXTLS_REGION_FREE;
    region->live_bytes -= (size_t)block->size;
    region->live_blocks -= 1U;
    /* Return freed blocks at the top of the arena (LIFO reclamation). */
    while(region->last != 0U) {
        noxtls_region_block_t *top_block = (noxtls_region_block_t *)(void *)&region->base[region->last - 1U];
        size_t prev;
        if(top_block->magic != NOXTLS_REGION_FREE) {
            break;
        }
        prev = (size_t)top_block->prev;
        region->top = region->last - 1U;
        noxtls_secure_zero(top_block, sizeof(*top_block));
        region->last = prev;
    }
}

static void *noxtls_static_allocate_unlocked(size_t size, noxtls_mem_operation_t operation,
                                             const char *file, uint32_t line, const char *function)
{
    void *ptr;
    noxtls_mem_region_t *region;

    if(size == 0U) {
        return NULL;
    }
    region = noxtls_region_active();
    noxtls_mem_test_record_attempt(size);
#if defined(NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION)
    if(noxtls_mem_test_should_fail() != 0) {
        noxtls_mem_test_record_result(size, NULL);
        noxtls_region_record_failure(operation, (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INJECTED,
                                     region, size, file, line, function);
        return NULL;
    }
#endif
    ptr = noxtls_region_alloc(region, size, operation, file, line, function);
    noxtls_mem_test_record_result(size, ptr);
    return ptr;
}

static void *noxtls_static_allocate(size_t size, noxtls_mem_operation_t operation,
                                    const char *file, uint32_t line, const char *function)
{
    void *ptr;

    NOXTLS_MEM_LOCK();
    ptr = noxtls_static_allocate_unlocked(size, operation, file, line, function);
    NOXTLS_MEM_UNLOCK();
    return ptr;
}

void *noxtls_malloc_at(size_t size, const char *file, uint32_t line, const char *function)
{
    return noxtls_static_allocate(size, (noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_MALLOC, file, line, function);
}

void *noxtls_malloc(size_t size)
{
    return noxtls_malloc_at(size, NULL, 0U, NULL);
}

void *noxtls_calloc_at(size_t nmemb, size_t size, const char *file, uint32_t line, const char *function)
{
    void *ptr;

    if((nmemb != 0U) && (size > (SIZE_MAX / nmemb))) {
        noxtls_region_record_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_CALLOC,
                                     (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_SIZE_OVERFLOW,
                                     NULL, SIZE_MAX, file, line, function);
        return NULL;
    }
    ptr = noxtls_static_allocate(nmemb * size, (noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_CALLOC,
                                 file, line, function);
    if(ptr != NULL) {
        noxtls_secure_zero(ptr, nmemb * size);
    }
    return ptr;
}

void *noxtls_calloc(size_t nmemb, size_t size)
{
    return noxtls_calloc_at(nmemb, size, NULL, 0U, NULL);
}

static void noxtls_static_free_unlocked(void *ptr)
{
    noxtls_mem_region_t *region;
    noxtls_region_block_t *block;

    if(ptr == NULL) {
        return;
    }
    region = noxtls_region_of(ptr);
    if(region == NULL) {
        /* Not NoxTLS storage: never touch it. */
        noxtls_region_record_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_NONE,
                                     (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INITIALIZATION,
                                     NULL, 0U, NULL, 0U, NULL);
        return;
    }
    if((region->kind == NOXTLS_MEM_REGION_FIXED) || (region->released != 0U)) {
        /* Slot storage is owned by its connection; a released region was already wiped. */
        return;
    }
    block = noxtls_region_block(region, ptr);
    if(block == NULL) {
        noxtls_region_record_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_NONE,
                                     (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INITIALIZATION,
                                     region, 0U, NULL, 0U, NULL);
        return;
    }
    noxtls_region_free_block(region, block);
}

void noxtls_free(void *ptr)
{
    if(ptr == NULL) {
        return;
    }
    NOXTLS_MEM_LOCK();
    noxtls_static_free_unlocked(ptr);
    NOXTLS_MEM_UNLOCK();
}

void *noxtls_realloc_at(void *ptr, size_t size, const char *file, uint32_t line, const char *function)
{
    noxtls_mem_region_t *region;
    noxtls_region_block_t *block;
    void *fresh = NULL;
    size_t span;
    size_t offset;

    if(ptr == NULL) {
        return noxtls_static_allocate(size, (noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                      file, line, function);
    }
    if(size == 0U) {
        noxtls_free(ptr);
        return NULL;
    }
    NOXTLS_MEM_LOCK();
    region = noxtls_region_of(ptr);
    block = (region != NULL) ? noxtls_region_block(region, ptr) : NULL;
    if((block == NULL) || (region->released != 0U)) {
        noxtls_region_record_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                     (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INITIALIZATION,
                                     region, size, file, line, function);
        NOXTLS_MEM_UNLOCK();
        return NULL;
    }
    noxtls_mem_test_record_attempt(size);
#if defined(NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION)
    if(noxtls_mem_test_should_fail() != 0) {
        noxtls_mem_test_record_result(size, NULL);
        noxtls_region_record_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                     (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INJECTED,
                                     region, size, file, line, function);
        NOXTLS_MEM_UNLOCK();
        return NULL;
    }
#endif
    {
        size_t max_size = (size_t)UINT32_MAX - (size_t)NOXTLS_MEM_REGION_ALIGN - (size_t)NOXTLS_MEM_REGION_BLOCK_HEADER;
        if((size > max_size) || (size > region->capacity)) {
            noxtls_mem_test_record_result(size, NULL);
            noxtls_region_record_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_POOL_EXHAUSTED,
                                         region, size, file, line, function);
            NOXTLS_MEM_UNLOCK();
            return NULL;
        }
    }
    offset = (size_t)((uintptr_t)block - (uintptr_t)region->base);
    span = NOXTLS_MEM_REGION_ALIGN_UP(size);
    if(((offset + 1U) == region->last) && (span >= size) && (span <= (size_t)UINT32_MAX) &&
       ((region->capacity - (offset + NOXTLS_MEM_REGION_BLOCK_HEADER)) >= span)) {
        /* Top block: resize in place. */
        uint8_t *payload = (uint8_t *)ptr;
        if(size < (size_t)block->size) {
            noxtls_secure_zero(&payload[size], (size_t)block->size - size);
        }
        if(span < (size_t)block->span) {
            noxtls_secure_zero(&payload[span], (size_t)block->span - span);
        }
        region->live_bytes = (region->live_bytes - (size_t)block->size) + size;
        block->size = (uint32_t)size;
        block->span = (uint32_t)span;
        region->top = offset + NOXTLS_MEM_REGION_BLOCK_HEADER + span;
        if(region->top > region->peak) {
            region->peak = region->top;
        }
        noxtls_mem_test_record_result(size, ptr);
        NOXTLS_MEM_UNLOCK();
        return ptr;
    }
    /* The new block comes from the region that owns the old one. */
    fresh = noxtls_region_alloc(region, size, (noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                file, line, function);
    noxtls_mem_test_record_result(size, fresh);
    if(fresh == NULL) {
        NOXTLS_MEM_UNLOCK();
        return NULL;
    }
    noxtls_copy_u8((uint8_t *)fresh, size, (const uint8_t *)ptr,
                   ((size_t)block->size < size) ? (size_t)block->size : size);
    noxtls_region_free_block(region, block);
    NOXTLS_MEM_UNLOCK();
    return fresh;
}

void *noxtls_realloc(void *ptr, size_t size)
{
    return noxtls_realloc_at(ptr, size, NULL, 0U, NULL);
}

static noxtls_return_t noxtls_mem_region_init_unlocked(noxtls_mem_region_t *region, uint8_t *base, size_t capacity,
                                                       uint8_t kind, const char *name)
{
    size_t i;
    size_t slot = (size_t)NOXTLS_STATIC_MAX_REGIONS;

    if((region == NULL) || (base == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((((uintptr_t)base % NOXTLS_MEM_REGION_ALIGN) != 0U) || (capacity == 0U) ||
       ((kind != NOXTLS_MEM_REGION_ARENA) && (kind != NOXTLS_MEM_REGION_FIXED)) ||
       ((kind == NOXTLS_MEM_REGION_ARENA) && (capacity > (size_t)UINT32_MAX))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    for(i = 0U; i < (size_t)NOXTLS_STATIC_MAX_REGIONS; ++i) {
        if(g_noxtls_regions[i] == region) {
            slot = i;
            break;
        }
        if((g_noxtls_regions[i] == NULL) && (slot == (size_t)NOXTLS_STATIC_MAX_REGIONS)) {
            slot = i;
        }
    }
    if(slot == (size_t)NOXTLS_STATIC_MAX_REGIONS) {
        noxtls_region_record_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_INITIALIZE,
                                     (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_POOL_EXHAUSTED,
                                     NULL, capacity, NULL, 0U, name);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_secure_zero(base, capacity);
    noxtls_secure_zero(region, sizeof(*region));
    region->base = base;
    region->capacity = capacity;
    region->kind = kind;
    region->name = name;
    region->registered = 1U;
    g_noxtls_regions[slot] = region;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_mem_region_init(noxtls_mem_region_t *region, uint8_t *base, size_t capacity,
                                       uint8_t kind, const char *name)
{
    noxtls_return_t rc;

    NOXTLS_MEM_LOCK();
    rc = noxtls_mem_region_init_unlocked(region, base, capacity, kind, name);
    NOXTLS_MEM_UNLOCK();
    return rc;
}

void noxtls_mem_region_release(noxtls_mem_region_t *region)
{
    NOXTLS_MEM_LOCK();
    if((region != NULL) && (region->base != NULL)) {
        noxtls_secure_zero(region->base, region->capacity);
        region->top = 0U;
        region->last = 0U;
        region->live_bytes = 0U;
        region->live_blocks = 0U;
        region->released = 1U;
    }
    NOXTLS_MEM_UNLOCK();
}

static void noxtls_mem_region_deinit_unlocked(noxtls_mem_region_t *region)
{
    size_t i;

    if(region == NULL) {
        return;
    }
    if(region->base != NULL) {
        noxtls_secure_zero(region->base, region->capacity);
    }
    for(i = 0U; i < (size_t)NOXTLS_STATIC_MAX_REGIONS; ++i) {
        if(g_noxtls_regions[i] == region) {
            g_noxtls_regions[i] = NULL;
        }
    }
    noxtls_secure_zero(region, sizeof(*region));
}

void noxtls_mem_region_deinit(noxtls_mem_region_t *region)
{
    NOXTLS_MEM_LOCK();
    noxtls_mem_region_deinit_unlocked(region);
    NOXTLS_MEM_UNLOCK();
}

void noxtls_mem_region_unregister(noxtls_mem_region_t *region)
{
    size_t i;

    NOXTLS_MEM_LOCK();
    if(region != NULL) {
        if(region->released == 0U) {
            noxtls_mem_region_deinit_unlocked(region);
        } else {
            for(i = 0U; i < (size_t)NOXTLS_STATIC_MAX_REGIONS; ++i) {
                if(g_noxtls_regions[i] == region) {
                    g_noxtls_regions[i] = NULL;
                }
            }
            noxtls_secure_zero(region, sizeof(*region));
        }
    }
    NOXTLS_MEM_UNLOCK();
}

int noxtls_mem_region_overlaps_live(const void *base, size_t len)
{
    uintptr_t start = (uintptr_t)base;
    size_t i;
    int overlaps = 0;

    if((base == NULL) || (len == 0U) || (len > (UINTPTR_MAX - start))) {
        return 0;
    }
    NOXTLS_MEM_LOCK();
    noxtls_region_register_global();
    for(i = 0U; i < (size_t)NOXTLS_STATIC_MAX_REGIONS; ++i) {
        const noxtls_mem_region_t *region = g_noxtls_regions[i];
        if((region != NULL) && (region->released == 0U) && (region->base != NULL)) {
            uintptr_t rstart = (uintptr_t)region->base;
            /* [start, start + len) and [rstart, rstart + capacity) intersect. */
            if((start < (rstart + region->capacity)) && (rstart < (start + len))) {
                overlaps = 1;
                break;
            }
        }
    }
    NOXTLS_MEM_UNLOCK();
    return overlaps;
}

noxtls_return_t noxtls_mem_region_get_stats(const noxtls_mem_region_t *region, noxtls_mem_region_stats_t *stats)
{
    if((region == NULL) || (stats == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    stats->capacity = region->capacity;
    stats->used = region->top;
    stats->peak = region->peak;
    stats->live_bytes = region->live_bytes;
    stats->live_blocks = region->live_blocks;
    stats->allocations = region->allocations;
    return NOXTLS_RETURN_SUCCESS;
}

int noxtls_mem_region_contains(const noxtls_mem_region_t *region, const void *ptr)
{
    uintptr_t at = (uintptr_t)ptr;
    uintptr_t base;

    if((region == NULL) || (region->base == NULL) || (ptr == NULL)) {
        return 0;
    }
    base = (uintptr_t)region->base;
    return ((at >= base) && ((at - base) < region->capacity)) ? 1 : 0;
}

noxtls_mem_scope_t *noxtls_mem_scope_enter(noxtls_mem_scope_t *scope)
{
    noxtls_mem_scope_t *previous = g_noxtls_active_scope;
    g_noxtls_active_scope = scope;
    return previous;
}

void noxtls_mem_scope_exit(noxtls_mem_scope_t *previous)
{
    g_noxtls_active_scope = previous;
}

noxtls_mem_region_t *noxtls_mem_global_region(void)
{
    NOXTLS_MEM_LOCK();
    noxtls_region_register_global();
    NOXTLS_MEM_UNLOCK();
    return &g_noxtls_global_region;
}

size_t noxtls_mem_static_live_bytes(void)
{
    size_t i;
    size_t live = 0U;

    NOXTLS_MEM_LOCK();
    noxtls_region_register_global();
    for(i = 0U; i < (size_t)NOXTLS_STATIC_MAX_REGIONS; ++i) {
        if((g_noxtls_regions[i] != NULL) && (g_noxtls_regions[i]->kind == NOXTLS_MEM_REGION_ARENA)) {
            live += g_noxtls_regions[i]->live_bytes;
        }
    }
    NOXTLS_MEM_UNLOCK();
    return live;
}

size_t noxtls_mem_static_allocation_count(void)
{
    return g_noxtls_static_allocations;
}

noxtls_return_t noxtls_mem_init(uint8_t *buffer, size_t buffer_size)
{
    NOXTLS_MEM_LOCK();
    noxtls_region_register_global();
    NOXTLS_MEM_UNLOCK();
    if(g_noxtls_global_region.live_blocks != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_mem_region_deinit(&g_noxtls_global_region);
    if(buffer == NULL) {
        return noxtls_mem_region_init(&g_noxtls_global_region, (uint8_t *)(void *)g_noxtls_global_storage,
                                      (size_t)sizeof(g_noxtls_global_storage), NOXTLS_MEM_REGION_ARENA, "global");
    }
    return noxtls_mem_region_init(&g_noxtls_global_region, buffer, buffer_size, NOXTLS_MEM_REGION_ARENA, "global");
}

noxtls_return_t noxtls_mem_cleanup(void)
{
    noxtls_return_t rc;

    NOXTLS_MEM_LOCK();
    noxtls_region_register_global();
    rc = (g_noxtls_global_region.live_blocks != 0U) ? NOXTLS_RETURN_FAILED : NOXTLS_RETURN_SUCCESS;
    NOXTLS_MEM_UNLOCK();
    return rc;
}

noxtls_return_t noxtls_mem_get_stats(size_t *total_allocated, size_t *total_used, size_t *max_used)
{
    NOXTLS_MEM_LOCK();
    noxtls_region_register_global();
    if(total_allocated != NULL) { *total_allocated = g_noxtls_global_region.capacity; }
    if(total_used != NULL) { *total_used = g_noxtls_global_region.top; }
    if(max_used != NULL) { *max_used = g_noxtls_global_region.peak; }
    NOXTLS_MEM_UNLOCK();
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_mem_get_bucket_stats(noxtls_mem_bucket_stats_t *stats)
{
    if(stats != NULL) {
        noxtls_secure_zero(stats, sizeof(*stats));
        stats->allocator_mode = NOXTLS_MEM_ALLOCATOR_MODE_STATIC_REGION;
    }
    return NOXTLS_RETURN_FAILED;
}

#elif NOXTLS_USE_STATIC_BUFFERS

#include "noxtls_ct.h"

static mem_pool_t g_mem_pool = {0};
static uint8_t g_mem_initialized = 0U;
/* Internal pool storage when caller passes buffer==NULL (no stdlib malloc). */
static uint8_t g_noxtls_default_pool[NOXTLS_STATIC_BUFFER_SIZE];

#define NOXTLS_MEM_BLOCK_MAGIC 0x4E584D45UL
#define NOXTLS_MEM_KIND_FALLBACK 1U
#define NOXTLS_MEM_KIND_BUCKET 2U

static size_t noxtls_mem_largest_available_block(void)
{
    size_t largest = 0U;
#if NOXTLS_STATIC_ALLOCATOR_MODE != NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY
    size_t i;
    for(i = 0U; i < g_mem_pool.bucket_count; ++i) {
        if(g_mem_pool.bucket_free_list[i] != NULL && g_mem_pool.bucket_sizes[i] > largest) {
            largest = g_mem_pool.bucket_sizes[i];
        }
    }
#endif
#if NOXTLS_STATIC_ALLOCATOR_MODE != NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS
    {
        const mem_block_header_t *block = g_mem_pool.free_list;
        while(block != NULL) {
            if(block->allocated == 0U && block->size > largest) {
                largest = block->size;
            }
            block = block->next;
        }
    }
#endif
    return largest;
}

static void noxtls_mem_record_static_failure(noxtls_mem_operation_t operation,
                                             noxtls_mem_failure_reason_t reason,
                                             size_t requested_bytes,
                                             const char *file,
                                             uint32_t line,
                                             const char *function)
{
    noxtls_mem_record_failure(operation, reason, requested_bytes,
                              noxtls_mem_largest_available_block(),
                              g_mem_pool.buffer_size, g_mem_pool.total_used,
                              (uint32_t)NOXTLS_STATIC_ALLOCATOR_MODE,
                              file, line, function);
}

#if NOXTLS_STATIC_ALLOCATOR_MODE != NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY && \
    NOXTLS_STATIC_ALLOCATOR_MODE != NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS && \
    NOXTLS_STATIC_ALLOCATOR_MODE != NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID
#error "Invalid NOXTLS_STATIC_ALLOCATOR_MODE"
#endif

#define ALIGN_SIZE_WITH(s, a) (((s) + ((a) - 1U)) & ~((a) - 1U))
#define ALIGN_SIZE(s) ALIGN_SIZE_WITH((s), NOXTLS_MEM_ALIGNMENT)

static uintptr_t noxtls_align_up_uintptr(uintptr_t value, size_t alignment)
{
    uintptr_t mask = (uintptr_t)alignment - 1U;
    return (value + mask) & ~mask;
}

static uint8_t *noxtls_align_header_for_payload(const uint8_t *cursor, size_t alignment)
{
    uintptr_t payload = noxtls_align_up_uintptr((uintptr_t)cursor + (sizeof(mem_block_header_t)), alignment);
    return (uint8_t *)(void *)(uintptr_t)(payload - (sizeof(mem_block_header_t)));
}

#if NOXTLS_STATIC_ALLOCATOR_MODE != NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS
static noxtls_return_t noxtls_mem_init_fallback(uint8_t *start, size_t size)
{
    mem_block_header_t *header;
    uint8_t *aligned_start = NULL;
    size_t skipped = 0U;

    aligned_start = noxtls_align_header_for_payload(start, NOXTLS_MEM_ALIGNMENT);
    if(((uintptr_t)aligned_start < (uintptr_t)start) || ((uintptr_t)aligned_start >= (uintptr_t)(&start[size]))) {
        return NOXTLS_RETURN_FAILED;
    }
    skipped = (size_t)((uintptr_t)aligned_start - (uintptr_t)start);
    if(size <= (skipped + (sizeof(mem_block_header_t)))) {
        return NOXTLS_RETURN_FAILED;
    }

    g_mem_pool.fallback_start = aligned_start;
    g_mem_pool.fallback_size = size - skipped;
    g_mem_pool.fallback_used = 0U;
    g_mem_pool.fallback_max_used = 0U;

    header = (mem_block_header_t *)(void *)aligned_start;
    header->size = g_mem_pool.fallback_size - (sizeof(mem_block_header_t));
    header->next = NULL;
    header->allocated = 0U;
    header->kind = NOXTLS_MEM_KIND_FALLBACK;
    header->bucket_index = 0xFFFFU;
    header->magic = NOXTLS_MEM_BLOCK_MAGIC;
    g_mem_pool.free_list = header;

    return NOXTLS_RETURN_SUCCESS;
}

static void *noxtls_mem_alloc_fallback(size_t aligned_size)
{
    mem_block_header_t *current;
    mem_block_header_t *prev;
    mem_block_header_t *new_block;
    size_t block_size = 0U;

    if(g_mem_pool.free_list == NULL) {
        return NULL;
    }
    if(aligned_size > (SIZE_MAX - (sizeof(mem_block_header_t)))) {
        return NULL;
    }
    block_size = aligned_size + (sizeof(mem_block_header_t));

    prev = NULL;
    current = g_mem_pool.free_list;
    while(current != NULL) {
        if ((current->allocated == 0U) && (current->magic == NOXTLS_MEM_BLOCK_MAGIC) && (current->size >= aligned_size)) {
            if(current->size >= ((block_size + (sizeof(mem_block_header_t))) + NOXTLS_MEM_ALIGNMENT)) {
                new_block = (mem_block_header_t *)(void *)(uintptr_t)((uintptr_t)current + (uintptr_t)block_size);
                new_block->size = current->size - block_size;
                new_block->next = current->next;
                new_block->allocated = 0U;
                new_block->kind = NOXTLS_MEM_KIND_FALLBACK;
                new_block->bucket_index = 0xFFFFU;
                new_block->magic = NOXTLS_MEM_BLOCK_MAGIC;

                if(prev == NULL) {
                    g_mem_pool.free_list = new_block;
                } else {
                    prev->next = new_block;
                }
                current->size = aligned_size;
            } else {
                if(prev == NULL) {
                    g_mem_pool.free_list = current->next;
                } else {
                    prev->next = current->next;
                }
            }

            current->allocated = 1U;
            current->next = NULL;
            current->kind = NOXTLS_MEM_KIND_FALLBACK;
            current->magic = NOXTLS_MEM_BLOCK_MAGIC;

            g_mem_pool.total_allocated += current->size;
            g_mem_pool.total_used += current->size;
            g_mem_pool.fallback_used += current->size;
            if(g_mem_pool.total_used > g_mem_pool.max_used) {
                g_mem_pool.max_used = g_mem_pool.total_used;
            }
            if(g_mem_pool.fallback_used > g_mem_pool.fallback_max_used) {
                g_mem_pool.fallback_max_used = g_mem_pool.fallback_used;
            }

            return (uint8_t *)(void *)(uintptr_t)((uintptr_t)current + (uintptr_t)(sizeof(mem_block_header_t)));
        }

        prev = current;
        current = current->next;
    }

    return NULL;
}

static void noxtls_mem_coalesce_fallback(void)
{
    mem_block_header_t *current = g_mem_pool.free_list;
    mem_block_header_t *next;
    const uint8_t *current_end = NULL;

    while((current != NULL) && (current->next != NULL)) {
        next = current->next;
        current_end = (uint8_t *)(void *)(uintptr_t)(((uintptr_t)current + (uintptr_t)(sizeof(mem_block_header_t))) + (uintptr_t)current->size);
        if((current_end == (uint8_t *)(void *)next) && (next->magic == NOXTLS_MEM_BLOCK_MAGIC) &&
       (next->allocated == 0U) && (next->kind == NOXTLS_MEM_KIND_FALLBACK)) {
            current->size += (sizeof(mem_block_header_t)) + next->size;
            current->next = next->next;
            noxtls_secure_zero((next), sizeof(*(next)));
        } else {
            current = current->next;
        }
    }
}

static void noxtls_mem_free_fallback(mem_block_header_t *header)
{
    mem_block_header_t *current;
    mem_block_header_t *prev;

    if(g_mem_pool.fallback_used >= header->size) {
        g_mem_pool.fallback_used -= header->size;
    } else {
        g_mem_pool.fallback_used = 0U;
    }

    header->allocated = 0U;
    prev = NULL;
    current = g_mem_pool.free_list;
    while((current != NULL) && ((uintptr_t)current < (uintptr_t)header)) {
        prev = current;
        current = current->next;
    }

    header->next = current;
    if(prev == NULL) {
        g_mem_pool.free_list = header;
    } else {
        prev->next = header;
    }

    (void)noxtls_mem_coalesce_fallback();
}
#endif

#if NOXTLS_STATIC_ALLOCATOR_MODE != NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY
static void *noxtls_mem_alloc_bucket(size_t aligned_size)
{
    size_t i = 0U;
    mem_block_header_t *header;

    for(i = 0U; i < g_mem_pool.bucket_count; i += 1U) {
        if((g_mem_pool.bucket_sizes[i] >= aligned_size) && (g_mem_pool.bucket_free_list[i] != NULL)) {
            header = g_mem_pool.bucket_free_list[i];
            g_mem_pool.bucket_free_list[i] = header->next;
            header->next = NULL;
            header->allocated = 1U;
            header->kind = NOXTLS_MEM_KIND_BUCKET;
            header->bucket_index = (uint16_t)i;
            header->magic = NOXTLS_MEM_BLOCK_MAGIC;
            g_mem_pool.bucket_free[i] -= 1U;

            g_mem_pool.total_allocated += header->size;
            g_mem_pool.total_used += header->size;
            if(g_mem_pool.total_used > g_mem_pool.max_used) {
                g_mem_pool.max_used = g_mem_pool.total_used;
            }

            return (uint8_t *)(void *)(uintptr_t)((uintptr_t)header + (uintptr_t)(sizeof(mem_block_header_t)));
        }
    }

    return NULL;
}

static noxtls_return_t noxtls_mem_init_buckets(uint8_t **cursor, const uint8_t *end)
{
    static const size_t bucket_sizes_cfg[NOXTLS_MEM_BUCKET_COUNT] = { NOXTLS_MEM_BUCKET_SIZES };
    static const size_t bucket_counts_cfg[NOXTLS_MEM_BUCKET_COUNT] = { NOXTLS_MEM_BUCKET_COUNTS };
    size_t i = 0U;
    size_t j = 0U;
    uint8_t *p = NULL;
    mem_block_header_t *header;

    g_mem_pool.bucket_count = NOXTLS_MEM_BUCKET_COUNT;
    for(i = 0U; i < NOXTLS_MEM_BUCKET_COUNT; i += 1U) {
        if((bucket_sizes_cfg[i] == 0U) || (bucket_counts_cfg[i] == 0U)) {
            return NOXTLS_RETURN_FAILED;
        }
        g_mem_pool.bucket_sizes[i] = ALIGN_SIZE_WITH(bucket_sizes_cfg[i], NOXTLS_MEM_BUCKET_ALIGNMENT);
        g_mem_pool.bucket_total[i] = bucket_counts_cfg[i];
        g_mem_pool.bucket_free[i] = bucket_counts_cfg[i];
        g_mem_pool.bucket_free_list[i] = NULL;

        for(j = 0U; j < bucket_counts_cfg[i]; j += 1U) {
            p = noxtls_align_header_for_payload(*cursor, NOXTLS_MEM_BUCKET_ALIGNMENT);
            if(((uintptr_t)p < (uintptr_t)(*cursor)) || ((uintptr_t)p > (uintptr_t)end) || ((size_t)((uintptr_t)end - (uintptr_t)p) < ((sizeof(mem_block_header_t)) + g_mem_pool.bucket_sizes[i]))) {
                return NOXTLS_RETURN_FAILED;
            }

            header = (mem_block_header_t *)(void *)p;
            header->size = g_mem_pool.bucket_sizes[i];
            header->allocated = 0U;
            header->kind = NOXTLS_MEM_KIND_BUCKET;
            header->bucket_index = (uint16_t)i;
            header->magic = NOXTLS_MEM_BLOCK_MAGIC;
            header->next = g_mem_pool.bucket_free_list[i];
            g_mem_pool.bucket_free_list[i] = header;

            *cursor = (uint8_t *)(void *)(uintptr_t)(((uintptr_t)p + (uintptr_t)(sizeof(mem_block_header_t))) + (uintptr_t)g_mem_pool.bucket_sizes[i]);
        }
    }

    return NOXTLS_RETURN_SUCCESS;
}
#endif

static int noxtls_mem_header_valid(const mem_block_header_t *header)
{
    uintptr_t base;
    uintptr_t h;
    size_t offset = 0U;
    size_t rem = 0U;

    if ((g_mem_initialized == 0U) || (g_mem_pool.buffer == NULL) || (header == NULL)) {
        return 0;
    }
    if(g_mem_pool.buffer_size < sizeof(mem_block_header_t)) {
        return 0;
    }
    base = (uintptr_t)g_mem_pool.buffer;
    h = (uintptr_t)header;
    /* Overflow-safe header + alignment + full payload bounds check (NX-B49). */
    if((h < base) || ((h % sizeof(void *)) != 0U)) {
        return 0;
    }
    offset = (size_t)(h - base);
    if(offset > (g_mem_pool.buffer_size - sizeof(mem_block_header_t))) {
        return 0;
    }
    if((header->magic != NOXTLS_MEM_BLOCK_MAGIC) || (header->allocated == 0U)) {
        return 0;
    }
    rem = (g_mem_pool.buffer_size - offset) - sizeof(mem_block_header_t);
    if(header->size > rem) {
        return 0;
    }
    return 1;
}

static mem_block_header_t *noxtls_mem_header_from_ptr(const void *ptr)
{
    uintptr_t base;
    uintptr_t p;

    if((g_mem_initialized == 0U) || (g_mem_pool.buffer == NULL) || (ptr == NULL)) {
        return NULL;
    }
    base = (uintptr_t)g_mem_pool.buffer;
    p = (uintptr_t)ptr;
    if((p < base) || ((size_t)(p - base) < sizeof(mem_block_header_t))) {
        return NULL;
    }
    return (mem_block_header_t *)(void *)(uintptr_t)(p - (uintptr_t)sizeof(mem_block_header_t));
}

static noxtls_return_t noxtls_mem_init_unlocked(uint8_t *buffer, size_t buffer_size)
{
    uint8_t *cursor = NULL;
    uint8_t *end = NULL;
    size_t pool_size = buffer_size;
    
    if (g_mem_initialized != 0U) {
        return NOXTLS_RETURN_FAILED; /* Already initialized */
    }
    
    if(pool_size == 0U) {
        pool_size = NOXTLS_STATIC_BUFFER_SIZE;
    }
    if(pool_size <= (size_t)sizeof(mem_block_header_t)) {
        return NOXTLS_RETURN_FAILED;
    }
    
    if(buffer == NULL) {
        if(pool_size > (size_t)NOXTLS_STATIC_BUFFER_SIZE) {
            return NOXTLS_RETURN_FAILED;
        }
        g_mem_pool.buffer = g_noxtls_default_pool;
        g_mem_pool.internal_buffer = 1U;
    } else {
        g_mem_pool.buffer = buffer;
        g_mem_pool.internal_buffer = 0U;
    }
    
    g_mem_pool.buffer_size = pool_size;
    g_mem_pool.total_allocated = 0U;
    g_mem_pool.total_used = 0U;
    g_mem_pool.max_used = 0U;
    g_mem_pool.allocator_mode = NOXTLS_STATIC_ALLOCATOR_MODE;

    cursor = g_mem_pool.buffer;
    end = &g_mem_pool.buffer[g_mem_pool.buffer_size];

#if NOXTLS_STATIC_ALLOCATOR_MODE == NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY
    if(noxtls_mem_init_fallback(cursor, (size_t)((uintptr_t)end - (uintptr_t)cursor)) != NOXTLS_RETURN_SUCCESS) {
        g_mem_pool = (mem_pool_t){0};
        return NOXTLS_RETURN_FAILED;
    }
#elif NOXTLS_STATIC_ALLOCATOR_MODE == NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS
    if(noxtls_mem_init_buckets(&cursor, end) != NOXTLS_RETURN_SUCCESS) {
        g_mem_pool = (mem_pool_t){0};
        return NOXTLS_RETURN_FAILED;
    }
#else
    if(noxtls_mem_init_buckets(&cursor, end) != NOXTLS_RETURN_SUCCESS) {
        g_mem_pool = (mem_pool_t){0};
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_mem_init_fallback(cursor, (size_t)((uintptr_t)end - (uintptr_t)cursor)) != NOXTLS_RETURN_SUCCESS) {
        g_mem_pool = (mem_pool_t){0};
        return NOXTLS_RETURN_FAILED;
    }
#endif

    g_mem_initialized = 1U;
    
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_mem_init(uint8_t *buffer, size_t buffer_size)
{
    noxtls_return_t rc;

    NOXTLS_MEM_LOCK();
    rc = noxtls_mem_init_unlocked(buffer, buffer_size);
    NOXTLS_MEM_UNLOCK();
    return rc;
}

/**
 * @brief Clears the static-buffer pool and resets allocator state.
 * @return `NOXTLS_RETURN_SUCCESS` after shutdown; `NOXTLS_RETURN_FAILED` if the pool was not initialized.
 */
noxtls_return_t noxtls_mem_cleanup(void)
{
    NOXTLS_MEM_LOCK();
    if (g_mem_initialized == 0U) {
        NOXTLS_MEM_UNLOCK();
        return NOXTLS_RETURN_FAILED;
    }
    
    if (g_mem_pool.buffer == g_noxtls_default_pool) {
        g_mem_pool.internal_buffer = 1U;
    }
    /* Blocks still allocated at shutdown may hold secrets; clear the whole pool. */
    if((g_mem_pool.buffer != NULL) && (g_mem_pool.buffer_size != 0U)) {
        noxtls_secure_zero(g_mem_pool.buffer, g_mem_pool.buffer_size);
    }
    g_mem_pool = (mem_pool_t){0};
    g_mem_initialized = 0U;
    NOXTLS_MEM_UNLOCK();
    
    return NOXTLS_RETURN_SUCCESS;
}

static void *noxtls_mem_allocate_at_unlocked(size_t size,
                                             noxtls_mem_operation_t operation,
                                             const char *file,
                                             uint32_t line,
                                             const char *function)
{
    size_t aligned_size = 0U;
    void *ptr;
    
    if (g_mem_initialized == 0U) {
        /* Auto-initialize if not already done */
        if(noxtls_mem_init_unlocked(NULL, 0) != NOXTLS_RETURN_SUCCESS) {
            noxtls_mem_record_static_failure(operation, (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INITIALIZATION,
                                             size, file, line, function);
            return NULL;
        }
    }
    
    if(size == 0U) {
        return NULL;
    }
    noxtls_mem_test_record_attempt(size);
#if defined(NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION)
    if(noxtls_mem_test_should_fail()) {
        noxtls_mem_test_record_result(size, NULL);
        noxtls_mem_record_static_failure(operation, (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INJECTED,
                                         size, file, line, function);
        return NULL;
    }
#endif
    if(size > (SIZE_MAX - (NOXTLS_MEM_ALIGNMENT - 1U))) {
        noxtls_mem_test_record_result(size, NULL);
        noxtls_mem_record_static_failure(operation, (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_SIZE_OVERFLOW,
                                         size, file, line, function);
        return NULL;
    }
    aligned_size = ALIGN_SIZE(size);

#if NOXTLS_STATIC_ALLOCATOR_MODE == NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY
    ptr = noxtls_mem_alloc_fallback(aligned_size);
#elif NOXTLS_STATIC_ALLOCATOR_MODE == NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS
    ptr = noxtls_mem_alloc_bucket(aligned_size);
#else
    ptr = noxtls_mem_alloc_bucket(aligned_size);
    if(ptr == NULL) {
        ptr = noxtls_mem_alloc_fallback(aligned_size);
    }
#endif
    noxtls_mem_test_record_result(size, ptr);
    if(ptr == NULL) {
        noxtls_mem_record_static_failure(operation, (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_POOL_EXHAUSTED,
                                         size, file, line, function);
    }
    return ptr;
}

static void *noxtls_mem_allocate_at(size_t size,
                                    noxtls_mem_operation_t operation,
                                    const char *file,
                                    uint32_t line,
                                    const char *function)
{
    void *ptr;

    NOXTLS_MEM_LOCK();
    ptr = noxtls_mem_allocate_at_unlocked(size, operation, file, line, function);
    NOXTLS_MEM_UNLOCK();
    return ptr;
}

void *noxtls_malloc_at(size_t size, const char *file, uint32_t line, const char *function)
{
    return noxtls_mem_allocate_at(size, (noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_MALLOC, file, line, function);
}

void *noxtls_malloc(size_t size)
{
    return noxtls_malloc_at(size, NULL, 0U, NULL);
}

static void noxtls_free_unlocked(void *ptr)
{
    mem_block_header_t *header;
    size_t bucket_index = 0U;
    
    if((ptr == NULL) || (g_mem_initialized == 0U)) {
        return;
    }
    
    header = noxtls_mem_header_from_ptr(ptr);
    if (noxtls_mem_header_valid(header) == 0) {
        return;
    }
    
    if(header->kind == NOXTLS_MEM_KIND_BUCKET) {
        bucket_index = header->bucket_index;
        if(bucket_index >= g_mem_pool.bucket_count) {
            return;
        }
        /* Clear the whole payload so no secret survives into the next allocation. */
        noxtls_secure_zero(ptr, header->size);
        if(g_mem_pool.total_used >= header->size) {
            g_mem_pool.total_used -= header->size;
        } else {
            g_mem_pool.total_used = 0U;
        }
        header->allocated = 0U;
        header->next = g_mem_pool.bucket_free_list[bucket_index];
        g_mem_pool.bucket_free_list[bucket_index] = header;
        g_mem_pool.bucket_free[bucket_index] += 1U;
        return;
    }

#if NOXTLS_STATIC_ALLOCATOR_MODE != NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS
    if(header->kind == NOXTLS_MEM_KIND_FALLBACK) {
        /* Clear the whole payload so no secret survives into the next allocation. */
        noxtls_secure_zero(ptr, header->size);
        if(g_mem_pool.total_used >= header->size) {
            g_mem_pool.total_used -= header->size;
        } else {
            g_mem_pool.total_used = 0U;
        }
        (void)noxtls_mem_free_fallback(header);
    }
#endif
}

/**
 * @brief Returns a static-pool allocation to the free list after clearing its whole payload.
 * @param[in,out] ptr Pointer from @ref noxtls_malloc, @ref noxtls_calloc, or @ref noxtls_realloc; no-op if NULL or invalid.
 * @return None.
 */
void noxtls_free(void *ptr)
{
    if(ptr == NULL) {
        return;
    }
    NOXTLS_MEM_LOCK();
    noxtls_free_unlocked(ptr);
    NOXTLS_MEM_UNLOCK();
}

/**
 * @brief Allocates `nmemb * size` bytes from the static pool and zero-fills the payload.
 * @param[in] nmemb Number of elements.
 * @param[in] size Size of each element in bytes.
 * @return Pointer to zeroed memory, or NULL on overflow or allocation failure.
 */
void *noxtls_calloc_at(size_t nmemb, size_t size,
                       const char *file, uint32_t line, const char *function)
{
    void *ptr;
    size_t total_size = 0U;

    if((nmemb != 0U) && (size > (SIZE_MAX / nmemb))) {
        NOXTLS_MEM_LOCK();
        noxtls_mem_record_static_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_CALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_SIZE_OVERFLOW,
                                         SIZE_MAX, file, line, function);
        NOXTLS_MEM_UNLOCK();
        return NULL;
    }
    total_size = nmemb * size;
    ptr = noxtls_mem_allocate_at(total_size, (noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_CALLOC,
                                 file, line, function);
    
    if(ptr != NULL) {
        noxtls_secure_zero((ptr), (size_t)(total_size));
    }
    
    return ptr;
}

void *noxtls_calloc(size_t nmemb, size_t size)
{
    return noxtls_calloc_at(nmemb, size, NULL, 0U, NULL);
}

/**
 * @brief Resizes a static-pool block; copies to a new block if @p size exceeds the current payload.
 * @param[in,out] ptr Existing allocation, or NULL to behave as @ref noxtls_malloc.
 * @param[in]     size New requested payload size; zero frees @p ptr and returns NULL.
 * @return Pointer to usable memory (may equal @p ptr when shrinking or in-place), or NULL on failure.
 */
void *noxtls_realloc_at(void *ptr, size_t size,
                        const char *file, uint32_t line, const char *function)
{
    const mem_block_header_t *header;
    void *new_ptr = NULL;
    size_t old_size = 0U;
    
    if(ptr == NULL) {
        return noxtls_mem_allocate_at(size, (noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                      file, line, function);
    }
    
    if(size == 0U) {
        (void)noxtls_free(ptr);
        return NULL;
    }
    
    NOXTLS_MEM_LOCK();
    if((g_mem_initialized == 0U) || (g_mem_pool.buffer == NULL)) {
        noxtls_mem_record_static_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INITIALIZATION,
                                         size, file, line, function);
        NOXTLS_MEM_UNLOCK();
        return NULL;
    }
    header = noxtls_mem_header_from_ptr(ptr);
    if ((noxtls_mem_header_valid(header) == 0) || (header->size > g_mem_pool.buffer_size)) {
        NOXTLS_MEM_UNLOCK();
        return NULL;
    }
    old_size = header->size;
    
    /* If new size fits in existing block, wipe any discarded shrinking tail (NX-B49). */
    if(size <= old_size) {
        if(size < old_size) {
            noxtls_secure_zero((uint8_t *)ptr + size, old_size - size);
        }
        NOXTLS_MEM_UNLOCK();
        return ptr;
    }
    
    /* Allocate new block */
    new_ptr = noxtls_mem_allocate_at_unlocked(size, (noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                              file, line, function);
    if(new_ptr == NULL) {
        NOXTLS_MEM_UNLOCK();
        return NULL;
    }
    
    /* Copy old data */
    noxtls_copy_u8((uint8_t *)new_ptr, (size_t)size, (const uint8_t *)ptr, (size_t)old_size);
    
    /* Free old block; noxtls_free_unlocked clears its whole payload. */
    (void)noxtls_free_unlocked(ptr);
    NOXTLS_MEM_UNLOCK();
    
    return new_ptr;
}

void *noxtls_realloc(void *ptr, size_t size)
{
    return noxtls_realloc_at(ptr, size, NULL, 0U, NULL);
}

/**
 * @brief Copies cumulative static-pool statistics (pass NULL for any output not needed).
 * @param[out] total_allocated Lifetime sum of bytes returned from successful allocations, or NULL to skip.
 * @param[out] total_used Bytes currently allocated and not freed, or NULL to skip.
 * @param[out] max_used High-water mark of in-use bytes, or NULL to skip.
 * @return `NOXTLS_RETURN_SUCCESS` if the pool is initialized; `NOXTLS_RETURN_FAILED` otherwise.
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
noxtls_return_t noxtls_mem_get_stats(size_t *total_allocated, size_t *total_used, size_t *max_used)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    NOXTLS_MEM_LOCK();
    if (g_mem_initialized == 0U) {
        NOXTLS_MEM_UNLOCK();
        return NOXTLS_RETURN_FAILED;
    }
    
    if(total_allocated != NULL) {
        *total_allocated = g_mem_pool.total_allocated;
    }
    if(total_used != NULL) {
        *total_used = g_mem_pool.total_used;
    }
    if(max_used != NULL) {
        *max_used = g_mem_pool.max_used;
    }
    
    NOXTLS_MEM_UNLOCK();
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_mem_get_bucket_stats(noxtls_mem_bucket_stats_t *stats)
{
    size_t i = 0U;

    if (stats == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    NOXTLS_MEM_LOCK();
    if (g_mem_initialized == 0U) {
        NOXTLS_MEM_UNLOCK();
        return NOXTLS_RETURN_FAILED;
    }

    noxtls_secure_zero((stats), sizeof(*(stats)));
    stats->allocator_mode = g_mem_pool.allocator_mode;
    stats->bucket_count = g_mem_pool.bucket_count;
    stats->fallback_size = g_mem_pool.fallback_size;
    stats->fallback_used = g_mem_pool.fallback_used;
    stats->fallback_max_used = g_mem_pool.fallback_max_used;

    for(i = 0U; (i < g_mem_pool.bucket_count) && (i < NOXTLS_MEM_BUCKET_MAX); i += 1U) {
        stats->buckets[i].block_size = g_mem_pool.bucket_sizes[i];
        stats->buckets[i].total_blocks = g_mem_pool.bucket_total[i];
        stats->buckets[i].free_blocks = g_mem_pool.bucket_free[i];
        stats->buckets[i].used_blocks = g_mem_pool.bucket_total[i] - g_mem_pool.bucket_free[i];
    }

    NOXTLS_MEM_UNLOCK();
    return NOXTLS_RETURN_SUCCESS;
}

#else /* !NOXTLS_USE_STATIC_BUFFERS */
#include <stdlib.h>
/* Host C libraries that can report a block's size, so freed and moved blocks are cleared. */
#if defined(__ZEPHYR__) || defined(NOXTLS_MEM_NO_HOST_BLOCK_SIZE)
/* Size not queried: noxtls_free cannot clear and noxtls_realloc uses host realloc. */
#elif defined(__APPLE__)
#include <malloc/malloc.h>
#define NOXTLS_MEM_HOST_BLOCK_SIZE(p) malloc_size(p)
#elif defined(__linux__) || defined(__ANDROID__) || defined(_WIN32)
#include <malloc.h>
#if defined(_WIN32)
#define NOXTLS_MEM_HOST_BLOCK_SIZE(p) _msize(p)
#else
#define NOXTLS_MEM_HOST_BLOCK_SIZE(p) malloc_usable_size(p)
#endif
#endif

/**
 * @brief Usable size of a host heap block, or 0 when the C library cannot report it.
 * @param[in] ptr Block returned by the host allocator, or NULL.
 * @return Number of bytes that may hold caller data, or 0.
 */
static size_t noxtls_mem_host_block_size(void *ptr)
{
    size_t n = 0U;

#if defined(NOXTLS_MEM_HOST_BLOCK_SIZE)
    if(ptr != NULL) {
        n = (size_t)NOXTLS_MEM_HOST_BLOCK_SIZE(ptr);
    }
#else
    (void)ptr;
#endif
    return n;
}

/*
 * Host allocator backend (Rule 8.6): keep definitions in this always-analyzed
 * TU. <stdlib.h> is included only in this branch so static-buffer/freestanding
 * builds never observe malloc/free (Rule 21.3 / Dir 4.12 isolation by
 * configuration). All direct stdlib calls are consolidated into the three
 * minimal wrappers below.
 */

static void *noxtls_mem_sys_malloc(size_t size)
{
    return malloc(size);
}

static void *noxtls_mem_sys_realloc(void *ptr, size_t size)
{
    return realloc(ptr, size);
}

static void noxtls_mem_sys_free(void *ptr)
{
    free(ptr);
}

/* Size header of a hooked block; 16 bytes keep the payload malloc-aligned. */
typedef struct
{
    size_t size;
    /* cppcheck-suppress unusedStructMember ; sets the header size only */
    uint8_t pad[16U - sizeof(size_t)];
} noxtls_mem_hook_header_t;

/* Installed during start-up, read afterwards; the live count is under NOXTLS_MEM_LOCK. */
static noxtls_calloc_fn_t s_hook_calloc;
static noxtls_free_fn_t s_hook_free;
static size_t s_hook_live;

noxtls_return_t noxtls_platform_set_allocator(noxtls_calloc_fn_t calloc_fn, noxtls_free_fn_t free_fn)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((calloc_fn == NULL) != (free_fn == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    NOXTLS_MEM_LOCK();
    if(s_hook_live == 0U) {
        s_hook_calloc = calloc_fn;
        s_hook_free = free_fn;
        rc = NOXTLS_RETURN_SUCCESS;
    }
    NOXTLS_MEM_UNLOCK();
    return rc;
}

/** Zeroed block of @p size bytes from the installed hook. */
static void *noxtls_mem_hook_alloc(size_t size)
{
    const size_t header_len = sizeof(noxtls_mem_hook_header_t);
    uint8_t *block;

    if(size > (SIZE_MAX - header_len)) {
        return NULL;
    }
    block = (uint8_t *)s_hook_calloc(1U, header_len + size);
    if(block == NULL) {
        return NULL;
    }
    ((noxtls_mem_hook_header_t *)(void *)block)->size = size;
    NOXTLS_MEM_LOCK();
    s_hook_live += 1U;
    NOXTLS_MEM_UNLOCK();
    block = &block[header_len];
    return block;
}

/** Wipe and release a hooked block. */
static void noxtls_mem_hook_release(void *ptr)
{
    noxtls_mem_hook_header_t *header = &((noxtls_mem_hook_header_t *)ptr)[-1];

    noxtls_secure_zero(ptr, header->size);
    noxtls_secure_zero(header, sizeof(*header));
    NOXTLS_MEM_LOCK();
    s_hook_live -= 1U;
    NOXTLS_MEM_UNLOCK();
    s_hook_free(header);
}

void *noxtls_malloc_at(size_t size, const char *file, uint32_t line, const char *function)
{
    void *ptr;

    if(size == 0U) {
        return NULL;
    }
    noxtls_mem_test_record_attempt(size);
#if defined(NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION)
    if(noxtls_mem_test_should_fail()) {
        noxtls_mem_test_record_result(size, NULL);
        noxtls_mem_record_system_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_MALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INJECTED,
                                         size, file, line, function);
        return NULL;
    }
#endif
    ptr = (s_hook_calloc != NULL) ? noxtls_mem_hook_alloc(size) : noxtls_mem_sys_malloc(size);
    noxtls_mem_test_record_result(size, ptr);
    if(ptr == NULL) {
        noxtls_mem_record_system_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_MALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_SYSTEM_ALLOCATOR,
                                         size, file, line, function);
    }
    return ptr;
}

void *noxtls_malloc(size_t size)
{
    return noxtls_malloc_at(size, NULL, 0U, NULL);
}

/**
 * @brief Clears the whole host heap block (when its size is known) and frees it.
 * @param[in,out] ptr Block from @ref noxtls_malloc, @ref noxtls_calloc or @ref noxtls_realloc, or NULL.
 * @return None.
 */
void noxtls_free(void *ptr)
{
    size_t n;

    if(s_hook_free != NULL) {
        if(ptr != NULL) {
            noxtls_mem_hook_release(ptr);
        }
        return;
    }
    n = noxtls_mem_host_block_size(ptr);
    if(n != 0U) {
        noxtls_secure_zero(ptr, n);
    }
    noxtls_mem_sys_free(ptr);
}

/**
 * @brief Allocates `nmemb * size` bytes and zero-initializes the block.
 * @param[in] nmemb Number of elements.
 * @param[in] size Element size in bytes.
 * @return Pointer to zeroed allocation, or NULL on failure or zero total size.
 */
void *noxtls_calloc_at(size_t nmemb, size_t size,
                       const char *file, uint32_t line, const char *function)
{
    size_t total_size;
    void *ptr;

    if(nmemb != 0U && size > SIZE_MAX / nmemb) {
        noxtls_mem_record_system_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_CALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_SIZE_OVERFLOW,
                                         SIZE_MAX, file, line, function);
        return NULL;
    }
    total_size = nmemb * size;
    if(total_size == 0U) {
        return (s_hook_calloc != NULL) ? noxtls_mem_hook_alloc(0U) : noxtls_mem_sys_malloc(total_size);
    }
    noxtls_mem_test_record_attempt(total_size);
#if defined(NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION)
    if(noxtls_mem_test_should_fail() != 0) {
        noxtls_mem_test_record_result(total_size, NULL);
        noxtls_mem_record_system_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_CALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INJECTED,
                                         total_size, file, line, function);
        return NULL;
    }
#endif
    if(s_hook_calloc != NULL) {
        ptr = noxtls_mem_hook_alloc(total_size);
    } else {
        ptr = noxtls_mem_sys_malloc(total_size);
        if(ptr != NULL) {
            noxtls_fill_u8((uint8_t *)ptr, total_size, 0U, total_size);
        }
    }
    noxtls_mem_test_record_result(total_size, ptr);
    if(ptr == NULL) {
        noxtls_mem_record_system_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_CALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_SYSTEM_ALLOCATOR,
                                         total_size, file, line, function);
    }
    return ptr;
}

void *noxtls_calloc(size_t nmemb, size_t size)
{
    return noxtls_calloc_at(nmemb, size, NULL, 0U, NULL);
}

/**
 * @brief Resizes a host heap block.
 *
 * When the C library reports the old block size, the block is moved by hand
 * (allocate, copy, clear, free) so the released block keeps no caller data;
 * otherwise host `realloc` is used.
 *
 * @param[in,out] ptr Existing block or NULL for a fresh allocation.
 * @param[in]     size New size; zero frees @p ptr and returns NULL.
 * @return Pointer to the resized block, or NULL on failure (@p ptr is then unchanged).
 */
void *noxtls_realloc_at(void *ptr, size_t size,
                        const char *file, uint32_t line, const char *function)
{
    void *new_ptr;
    size_t old_size = 0U;

    if(size == 0U) {
        noxtls_free(ptr);
        return NULL;
    }
    noxtls_mem_test_record_attempt(size);
#if defined(NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION)
    if(noxtls_mem_test_should_fail()) {
        noxtls_mem_test_record_result(size, NULL);
        noxtls_mem_record_system_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_INJECTED,
                                         size, file, line, function);
        return NULL;
    }
#endif
    if(s_hook_calloc != NULL) {
        new_ptr = noxtls_mem_hook_alloc(size);
        if((new_ptr != NULL) && (ptr != NULL)) {
            old_size = ((const noxtls_mem_hook_header_t *)ptr)[-1].size;
            noxtls_copy_u8((uint8_t *)new_ptr, size, (const uint8_t *)ptr, (old_size < size) ? old_size : size);
            noxtls_mem_hook_release(ptr);
        }
    } else {
        old_size = noxtls_mem_host_block_size(ptr);
        if(old_size != 0U) {
            new_ptr = noxtls_mem_sys_malloc(size);
            if(new_ptr != NULL) {
                noxtls_copy_u8((uint8_t *)new_ptr, size, (const uint8_t *)ptr, (old_size < size) ? old_size : size);
                noxtls_secure_zero(ptr, old_size);
                noxtls_mem_sys_free(ptr);
            }
        } else {
            new_ptr = noxtls_mem_sys_realloc(ptr, size);
        }
    }
    noxtls_mem_test_record_result(size, new_ptr);
    if(new_ptr == NULL) {
        noxtls_mem_record_system_failure((noxtls_mem_operation_t)NOXTLS_MEM_OPERATION_REALLOC,
                                         (noxtls_mem_failure_reason_t)NOXTLS_MEM_FAILURE_SYSTEM_ALLOCATOR,
                                         size, file, line, function);
    }
    return new_ptr;
}

void *noxtls_realloc(void *ptr, size_t size)
{
    return noxtls_realloc_at(ptr, size, NULL, 0U, NULL);
}

noxtls_return_t noxtls_mem_init(uint8_t *buffer, size_t buffer_size)
{
    (void)buffer_size;
    if(buffer != NULL) {
        /* Touch so the parameter is not const-only under Rule 8.13. */
        buffer[0] = (uint8_t)(buffer[0] ^ 0U);
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_mem_cleanup(void)
{
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_mem_get_stats(size_t *total_allocated,
                                     size_t *total_used, size_t *max_used)
{
    if(total_allocated != NULL) { *total_allocated = 0U; }
    if(total_used != NULL) { *total_used = 0U; }
    if(max_used != NULL) { *max_used = 0U; }
    return NOXTLS_RETURN_FAILED;
}

noxtls_return_t noxtls_mem_get_bucket_stats(noxtls_mem_bucket_stats_t *stats)
{
    if(stats != NULL) {
        stats->allocator_mode = 0U;
        stats->bucket_count = 0U;
        stats->fallback_size = 0U;
        stats->fallback_used = 0U;
        stats->fallback_max_used = 0U;
    }
    return NOXTLS_RETURN_FAILED;
}

#endif /* NOXTLS_CONFIG_STATIC_MEMORY / NOXTLS_USE_STATIC_BUFFERS */
