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
* File:    noxtls_blake2.h
* Summary: NoxTLS BLAKE2s and BLAKE2b (RFC 7693)
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_BLAKE2_H_
#define NOXTLS_BLAKE2_H_

#include <stdint.h>
#include "noxtls_hash.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HASH_BLAKE2S_256_OUT_LEN (32)
#define HASH_BLAKE2B_512_OUT_LEN (64)
#define BLAKE2S_BLOCK_BYTES (64U)
#define BLAKE2B_BLOCK_BYTES (128U)

/* RFC 7693 compression: noxtls_message schedule words, chaining half, full v[], sigma table */
#define BLAKE2_MSG_WORDS        16U
#define BLAKE2_CHAINING_WORDS    8U
#define BLAKE2_V_WORDS          16U
#define BLAKE2_SIGMA_ROWS       10U
#define BLAKE2S_ROUNDS          10U
#define BLAKE2B_ROUNDS          12U
#define BLAKE2S_WORD_BYTES       4U
#define BLAKE2B_WORD_BYTES       8U
/* Indices in v[] for t (byte count low/high) and final-block flag f */
#define BLAKE2_V_INDEX_T0       12U
#define BLAKE2_V_INDEX_T1       13U
#define BLAKE2_V_INDEX_F        14U

NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct {
    uint8_t is_blake2b;   /* 1 for BLAKE2b, 0 for BLAKE2s */
    uint8_t outlen;       /* digest size in bytes */
    uint16_t pad_u16;
    uint8_t buf[128];     /* block buffer */
    uint32_t buflen;      /* bytes in buf */
    uint64_t total;       /* total bytes hashed */
    union {
        uint32_t h32[8];  /* BLAKE2s state */
        uint64_t h64[8];  /* BLAKE2b state */
    } h;                  /* selected by is_blake2b */
} noxtls_blake2_ctx_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Start a new BLAKE2s-256 computation (RFC 7693, unkeyed, 32-byte digest).
 *
 * @param[out] ctx Caller-allocated BLAKE2 context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_blake2s_256_init(noxtls_blake2_ctx_t * ctx);

/**
 * @brief Start a new BLAKE2b-512 computation (RFC 7693, unkeyed, 64-byte digest).
 *
 * @param[out] ctx Caller-allocated BLAKE2 context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_blake2b_512_init(noxtls_blake2_ctx_t * ctx);

/**
 * @brief Absorb message bytes into a BLAKE2s or BLAKE2b computation.
 *
 * @details May be called any number of times between init and noxtls_blake2_finish. The last
 * block is always kept in the context until finish, as RFC 7693 requires.
 * @param[in,out] ctx Context initialised by noxtls_blake2s_256_init or noxtls_blake2b_512_init. Must not be NULL.
 * @param[in] data Message bytes, len readable bytes. Not retained. May be NULL only when len is 0.
 * @param[in] len Number of bytes in data. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero.
 * NOXTLS_RETURN_INVALID_PARAM if the context is corrupt or was not initialised.
 */
noxtls_return_t noxtls_blake2_update(noxtls_blake2_ctx_t * ctx, const uint8_t * data, uint32_t len);

/**
 * @brief Finish a BLAKE2 computation and write the digest.
 *
 * @details Initialise the context again before reuse.
 * @param[in,out] ctx Context that received the whole message. Must not be NULL.
 * @param[out] hash Receives HASH_BLAKE2S_256_OUT_LEN (32) bytes for BLAKE2s-256 or HASH_BLAKE2B_512_OUT_LEN (64) bytes for BLAKE2b-512. Caller-allocated. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL.
 * NOXTLS_RETURN_INVALID_PARAM if the context is corrupt or was not initialised.
 */
noxtls_return_t noxtls_blake2_finish(noxtls_blake2_ctx_t * ctx, uint8_t * hash);

#ifdef __cplusplus
}
#endif

#endif
