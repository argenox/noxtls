/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_sha256_backend.h
* Summary: Internal SHA-256 software backend diagnostics and controls.
*
*****************************************************************************/

#ifndef NOXTLS_SHA256_BACKEND_H_
#define NOXTLS_SHA256_BACKEND_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_sha.h"

#ifndef NOXTLS_FEATURE_SHA256_CORTEXM7
#define NOXTLS_FEATURE_SHA256_CORTEXM7 0
#endif

/**
 * @brief Name of the SHA-256 compression backend selected at run time.
 *
 * @return Pointer to a static NUL-terminated string owned by the library. Do not modify or free it.
 */
const uint8_t *noxtls_sha256_backend_name(void);
/**
 * @brief Report whether the Cortex-M7 tuned SHA-256 compression function is in use.
 *
 * @return 1 when the Cortex-M7 backend is enabled. 0 when the portable backend is in use, and
 * always 0 in builds without NOXTLS_FEATURE_SHA256_CORTEXM7.
 */
uint8_t noxtls_sha256_backend_is_cortexm7(void);
/**
 * @brief Enable or disable the Cortex-M7 tuned SHA-256 compression function at run time.
 *
 * @details The setting is one process-wide variable with no locking. Change it only while no
 * SHA-256 computation is in progress. It has no effect in builds without
 * NOXTLS_FEATURE_SHA256_CORTEXM7.
 * @param[in] enabled Non-zero selects the Cortex-M7 backend. 0 selects the portable backend.
 */
void noxtls_sha256_backend_set_cortexm7_enabled(uint8_t enabled);
#if NOXTLS_FEATURE_SHA256_CORTEXM7
/**
 * @brief Compress whole SHA-256 blocks with the Cortex-M7 tuned implementation.
 *
 * @details Internal backend entry point, only built with NOXTLS_FEATURE_SHA256_CORTEXM7.
 * Applications use noxtls_sha256_update instead.
 * @param[in,out] ctx SHA-256 or SHA-224 context whose chaining value is updated. Must not be NULL.
 * @param[in] input Whole blocks, block_count times 64 readable bytes. Must not be NULL.
 * @param[in] block_count Number of 64-byte blocks in input.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or input is NULL.
 */
noxtls_return_t noxtls_sha256_blocks_cortexm7(noxtls_sha_ctx_t *ctx,
                                              const uint8_t *input,
                                              uint32_t block_count);
#endif

#endif /* NOXTLS_SHA256_BACKEND_H_ */
