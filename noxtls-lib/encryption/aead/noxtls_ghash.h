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
* File:    noxtls_ghash.h
* Summary: GHASH universal hash used by GCM, GMAC and (as POLYVAL) GCM-SIV
*          (internal to the encryption module)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_GHASH_H_
#define NOXTLS_GHASH_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_config.h"

#ifndef NOXTLS_GCM_TABLE_BITS
#define NOXTLS_GCM_TABLE_BITS 4
#endif
#if (NOXTLS_GCM_TABLE_BITS != 0) && (NOXTLS_GCM_TABLE_BITS != 4)
#error "NOXTLS_GCM_TABLE_BITS must be 0 (bit-serial) or 4 (Shoup 4-bit table)"
#endif

/** Shoup 4-bit GHASH H-table size (H[i] = i * H). */
/* With the 4-bit table: 1 (default) keeps a second 16-entry table (the first one times x^4),
 * so that a state byte costs one 8-bit shift and two table reads instead of two 4-bit shifts:
 * about half the GHASH time for 256 B more in the key (512 B, on the stack of a one-shot GCM
 * call). 0: one table, 256 B. */
#ifndef NOXTLS_GCM_TABLE_BYTE_STEP
#define NOXTLS_GCM_TABLE_BYTE_STEP 1
#endif
#if (NOXTLS_GCM_TABLE_BYTE_STEP != 0) && (NOXTLS_GCM_TABLE_BYTE_STEP != 1)
#error "NOXTLS_GCM_TABLE_BYTE_STEP must be 0 or 1"
#endif

#define NOXTLS_GCM_HTABLE_SIZE          16U

#ifdef __cplusplus
extern "C" {
#endif

/**
 * GHASH key material for one GCM operation or context. There is no static
 * cache; the owner wipes it when the operation ends.
 */
typedef struct
{
#if NOXTLS_GCM_TABLE_BITS == 4
    uint64_t table[NOXTLS_GCM_HTABLE_SIZE][2];  /* Shoup table, H[i] = i * H */
#if NOXTLS_GCM_TABLE_BYTE_STEP
    uint64_t table4[NOXTLS_GCM_HTABLE_SIZE][2]; /* table[i] * x^4: the low nibble of a byte step */
#endif
#else
    uint64_t h[2];                              /* H as two big-endian halves */
#endif
} noxtls_ghash_key_t;

/**
 * @brief Derive the GHASH key from the 16-byte hash subkey H.
 * @param key Destination GHASH key.
 * @param h Hash subkey (E(K, 0^128)).
 */
void noxtls_ghash_key_init(noxtls_ghash_key_t *key, const uint8_t *h);

/**
 * @brief Multiply a 16-byte field element by H in place.
 * @param x Field element; replaced with x * H.
 * @param key GHASH key.
 */
void noxtls_ghash_mul(uint8_t *x, const noxtls_ghash_key_t *key);

/**
 * @brief Absorb @p blocks complete 16-byte blocks into GHASH state @p x.
 * @param x Running 16-byte GHASH state, updated in place.
 * @param key GHASH key.
 * @param data Pointer to @p blocks * 16 input bytes.
 * @param blocks Number of 16-byte blocks to absorb.
 */
void noxtls_ghash_update(uint8_t *x, const noxtls_ghash_key_t *key, const uint8_t *data, uint32_t blocks);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_GHASH_H_ */

/** @} */
