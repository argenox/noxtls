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
* File:    noxtls_sha3.h
* Summary: SHA-3 (Keccak) Hash Definitions
* Based on FIPS 202
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_SHA3_H
#define NOXTLS_SHA3_H

#include <stdint.h>
#include "noxtls_hash.h"
#include "noxtls_accel_port.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SHA3_STATE_SIZE 200U /* 1600 bits = 200 bytes */
#define SHA3_MAX_X_SIZE 5U
#define SHA3_MAX_Y_SIZE 5U
#define SHA3_MAX_RATE_BYTES       (144U)
#define SHA3_LANE_BYTES           (8U)
#define SHA3_DOMAIN_SEP           (0x06u)
#define SHA3_PAD_FINAL_BYTE       (0x80u)
#define SHA3_KECCAK_ROUNDS        (24U)
#define SHA3_RATE_224_BYTES       (144u)
#define SHA3_CAPACITY_224_BYTES   (56u)
#define SHA3_RATE_256_BYTES       (136u)
#define SHA3_CAPACITY_256_BYTES   (64U)
#define SHA3_RATE_384_BYTES       (104u)
#define SHA3_CAPACITY_384_BYTES   (96u)
#define SHA3_RATE_512_BYTES       (72u)
#define SHA3_CAPACITY_512_BYTES   (128U)
/* SHAKE256 (FIPS 202): rate 1088 bits = 136 bytes, capacity 512 bits = 64 bytes */
#define SHA3_SHAKE128_RATE_BYTES   (168u)
#define SHA3_SHAKE128_CAPACITY_BYTES (32U)
#define SHA3_SHAKE128_DOMAIN_SEP   (0x1Fu)
#define SHA3_SHAKE256_RATE_BYTES   (136u)
#define SHA3_SHAKE256_CAPACITY_BYTES (64U)
#define SHA3_SHAKE256_DOMAIN_SEP   (0x1Fu)

/* SHA-3 output lengths */
#define HASH_SHA3_224_OUT_LEN     (28)
#define HASH_SHA3_256_OUT_LEN     (32)
#define HASH_SHA3_384_OUT_LEN     (48)
#define HASH_SHA3_512_OUT_LEN     (64)

NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
/* Number of 64-bit lanes in the Keccak-f[1600] state (5 x 5). */
#define SHA3_STATE_LANES (SHA3_STATE_SIZE / SHA3_LANE_BYTES)

/*
 * Input is XORed straight into the lanes and output is read straight from
 * them (lane i holds state bytes 8i..8i+7, little-endian per FIPS 202), so
 * no separate rate buffer is kept. All fields other than state are small.
 */
typedef struct
{
    uint64_t state[SHA3_STATE_LANES]; /* 1600-bit Keccak state as 25 lanes */
    uint8_t rate;                     /* Rate in bytes (r/8, at most 168) */
    uint8_t buffer_len;               /* Absorb/squeeze position within the rate block */
    uint8_t output_len;               /* Digest length in bytes (0 for SHAKE) */
    uint8_t domain_sep;               /* Domain separation suffix (0x06 SHA-3, 0x1F SHAKE) */
    uint8_t finalized;                /* Non-zero once padding has been applied */
    uint8_t algo;                     /* noxtls_hash_algos_t value, 0 for SHAKE */
} noxtls_sha3_ctx_t;
NOXTLS_MSVC_WARNING_POP

/* SHA-3 initialization functions */
noxtls_return_t noxtls_sha3_224_init(noxtls_sha3_ctx_t * ctx);
noxtls_return_t noxtls_sha3_256_init(noxtls_sha3_ctx_t * ctx);
noxtls_return_t noxtls_sha3_384_init(noxtls_sha3_ctx_t * ctx);
noxtls_return_t noxtls_sha3_512_init(noxtls_sha3_ctx_t * ctx);

/* SHA-3 update and finish functions */
noxtls_return_t noxtls_sha3_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
noxtls_return_t noxtls_sha3_finish(noxtls_sha3_ctx_t * ctx, uint8_t * hash);

/* SHAKE256 (FIPS 202, extendable output). Used by Ed448 (RFC 8032). */
noxtls_return_t noxtls_shake128_init(noxtls_sha3_ctx_t * ctx);
noxtls_return_t noxtls_shake128_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
noxtls_return_t noxtls_shake128_final(noxtls_sha3_ctx_t * ctx);
noxtls_return_t noxtls_shake128_squeeze(noxtls_sha3_ctx_t * ctx, uint8_t * out, uint32_t out_len);

noxtls_return_t noxtls_shake256_init(noxtls_sha3_ctx_t * ctx);
noxtls_return_t noxtls_shake256_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
noxtls_return_t noxtls_shake256_final(noxtls_sha3_ctx_t * ctx);
noxtls_return_t noxtls_shake256_squeeze(noxtls_sha3_ctx_t * ctx, uint8_t * out, uint32_t out_len);

/** @brief Copy a SHA-3 or SHAKE context, including absorbed data. */
noxtls_return_t noxtls_sha3_clone(noxtls_sha3_ctx_t * dst, const noxtls_sha3_ctx_t * src);

/* Utility functions */
void noxtls_sha3_set_debug(uint8_t lvl);
noxtls_return_t noxtls_sha3_verify(const uint8_t * data, uint32_t len, const uint8_t * expected, noxtls_hash_algos_t algo);

#if NOXTLS_PORT_SHA3_ACCEL
/** @brief Optional platform hook: absorb whole rate blocks in hardware. */
noxtls_return_t noxtls_sha3_blocks_accel_port(noxtls_sha3_ctx_t * ctx, const uint8_t * input, uint32_t block_count);
/** @brief Optional platform hook: run one Keccak-f[1600] permutation in hardware. */
noxtls_return_t noxtls_keccak_permute_accel_port(uint64_t state[SHA3_STATE_LANES]);
#endif /* NOXTLS_PORT_SHA3_ACCEL */

#ifdef __cplusplus
}
#endif

/** @} */

#endif
