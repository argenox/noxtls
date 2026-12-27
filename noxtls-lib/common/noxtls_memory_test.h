/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* NoxTLS-Commercial
*
* Test-only controls for deterministic allocator failure injection.
*****************************************************************************/

#ifndef _NOXTLS_MEMORY_TEST_H_
#define _NOXTLS_MEMORY_TEST_H_

#include <stddef.h>

#if !defined(NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION)
#error "noxtls_memory_test.h is available only in allocator fault-injection test builds"
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct
{
    size_t allocation_attempts;
    size_t successful_allocations;
    size_t failed_allocations;
    size_t requested_bytes;
    size_t successful_bytes;
    size_t largest_request;
} noxtls_mem_test_stats_t;

/**
 * @brief Make every non-zero allocation fail after a number of allocation attempts.
 *
 * @details Test builds only (NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION). Failures are
 * recorded with reason NOXTLS_MEM_FAILURE_INJECTED.
 * @param[in] allocations_before_failure Number of allocation attempts that still succeed. Zero fails the next one.
 */
void noxtls_mem_test_fail_after(size_t allocations_before_failure);

/**
 * @brief Disable deterministic allocation failures.
 */
void noxtls_mem_test_fail_reset(void);

/**
 * @brief Reset the allocation counters without changing the configured failure point.
 */
void noxtls_mem_test_stats_reset(void);

/**
 * @brief Copy the allocation counters collected since the last statistics reset.
 *
 * @param[out] stats Caller-allocated structure that receives the counters.
 */
void noxtls_mem_test_get_stats(noxtls_mem_test_stats_t *stats);

#ifdef __cplusplus
}
#endif

#endif /* _NOXTLS_MEMORY_TEST_H_ */
