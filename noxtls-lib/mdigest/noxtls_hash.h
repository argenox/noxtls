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
* File:    noxtls_hash.h
* Summary: NoxTLS Generic Hash Interface Definition
*
*
*****************************************************************************/

/**
 * @defgroup noxtls_mdigest Message Digest
 * @brief Hash algorithms: MD4, MD5, SHA-1, SHA-2, SHA-3, RIPEMD-160, BLAKE2.
 * @addtogroup noxtls
 */
/** @{ */

#ifndef NOXTLS_HASH_H_
#define NOXTLS_HASH_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Byte length to bit length for Merkle-Damgard padding (octets carry 8 bits). */
#define NOXTLS_HASH_BITS_PER_BYTE (8U)
/** Bytes needed to store a 64-bit noxtls_message bit counter (SHA-1, SHA-256, MD5, etc.). */
#define NOXTLS_HASH_BITLEN_UINT64_BYTES (8U)

/**
 * Hash algorithm identifiers as unsigned macros (MISRA C:2025 Rule 10.3).
 * Numeric values match the historical enum order.
 */
typedef uint32_t noxtls_hash_algos_t;

#define NOXTLS_HASH_MD4          ((noxtls_hash_algos_t)0U)  /* MD4          RFC 1320 */
#define NOXTLS_HASH_MD5          ((noxtls_hash_algos_t)1U)  /* MD5          RFC 1321 */
#define NOXTLS_HASH_SHA1         ((noxtls_hash_algos_t)2U)  /* SHA-1        FIPS 180-4 */
#define NOXTLS_HASH_SHA_224      ((noxtls_hash_algos_t)3U)  /* SHA-224      FIPS 180-4 */
#define NOXTLS_HASH_SHA_256      ((noxtls_hash_algos_t)4U)  /* SHA-256      FIPS 180-4 */
#define NOXTLS_HASH_SHA_384      ((noxtls_hash_algos_t)5U)  /* SHA-384      FIPS 180-4 */
#define NOXTLS_HASH_SHA_512      ((noxtls_hash_algos_t)6U)  /* SHA-512      FIPS 180-4 */
#define NOXTLS_HASH_SHA_512_224  ((noxtls_hash_algos_t)7U)  /* SHA-512/224  FIPS 180-4 */
#define NOXTLS_HASH_SHA_512_256  ((noxtls_hash_algos_t)8U)  /* SHA-512/256  FIPS 180-4 */
#define NOXTLS_HASH_SHA3_224     ((noxtls_hash_algos_t)9U)  /* SHA3-224     FIPS 202 */
#define NOXTLS_HASH_SHA3_256     ((noxtls_hash_algos_t)10U) /* SHA3-256     FIPS 202 */
#define NOXTLS_HASH_SHA3_384     ((noxtls_hash_algos_t)11U) /* SHA3-384     FIPS 202 */
#define NOXTLS_HASH_SHA3_512     ((noxtls_hash_algos_t)12U) /* SHA3-512     FIPS 202 */
#define NOXTLS_HASH_RIPEMD160    ((noxtls_hash_algos_t)13U) /* RIPEMD-160   ISO/IEC 10118-3 */
#define NOXTLS_HASH_BLAKE2S_256  ((noxtls_hash_algos_t)14U) /* BLAKE2s-256  RFC 7693 */
#define NOXTLS_HASH_BLAKE2B_512  ((noxtls_hash_algos_t)15U) /* BLAKE2b-512  RFC 7693 */

/**
 * @brief Write a big-endian message bit length into the tail of a padding block.
 *
 * @details Internal helper shared by the SHA-1, SHA-2 and other Merkle-Damgard hashes.
 * Applications do not need it. The bit length is length times 8. If length_size is larger than
 * 8, the leading bytes of the field are set to zero. The call does nothing if data is NULL,
 * block_size or length_size is 0, or length_size is larger than block_size.
 * @param[in,out] data Block buffer of block_size bytes. Only the last length_size bytes are written.
 * @param[in] block_size Size of data in bytes (64 for SHA-256, 128 for SHA-512).
 * @param[in] length Message length in bytes.
 * @param[in] length_size Size of the length field in bytes (8 or 16).
 */
void noxtls_add_padding_length(uint8_t * data, uint32_t block_size, uint64_t length, uint8_t length_size);
/**
 * @brief Write a little-endian message bit length into the tail of a padding block.
 *
 * @details Internal helper for MD4, MD5 and RIPEMD-160 style padding. Applications do not need
 * it. The bit length is length times 8. The call does nothing if data is NULL, block_size or
 * length_size is 0, or length_size is larger than block_size.
 * @param[in,out] data Block buffer of block_size bytes. Only the last length_size bytes are written.
 * @param[in] block_size Size of data in bytes.
 * @param[in] length Message length in bytes.
 * @param[in] length_size Size of the length field in bytes (8).
 */
void noxtls_add_padding_length_little(uint8_t * data, uint32_t block_size, uint64_t length, uint8_t length_size);
/**
 * @brief Print a digest as lowercase hex followed by a newline.
 *
 * @details Output goes through noxtls_debug_printf. The call does nothing if hash is NULL or
 * len is 0.
 * @param[in] hash Digest bytes, len readable bytes.
 * @param[in] len Number of bytes to print.
 */
void noxtls_print_hash(const uint8_t * hash, uint16_t len);

#ifdef __cplusplus
}
#endif

#endif
