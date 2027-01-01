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
* File:    noxtls_camellia_internal.h
* Summary: Internal Camellia Definitions (RFC 3713)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_CAMELLIA_INTERNAL_H_
#define NOXTLS_CAMELLIA_INTERNAL_H_

#include <stdint.h>
#include "noxtls_camellia.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Key schedule: kw[4], ke[6], k[24] (64-bit subkeys) */
noxtls_return_t noxtls_camellia_key_schedule(const uint8_t* key, uint64_t* kw, uint64_t* ke, uint64_t* k, noxtls_camellia_type_t type);

/* Encrypt one block with an existing key schedule (output may equal data). */
noxtls_return_t noxtls_camellia_encrypt_block_scheduled(const uint64_t* kw, const uint64_t* ke, const uint64_t* k,
                                                        noxtls_camellia_type_t type,
                                                        const uint8_t* data, uint8_t* output);

/* Block encrypt/decrypt (16-byte block) */
noxtls_return_t noxtls_camellia_encrypt_block_internal(const uint8_t* key, const uint8_t* data, uint8_t* output, noxtls_camellia_type_t type);
noxtls_return_t noxtls_camellia_decrypt_block_internal(const uint8_t* key, const uint8_t* data, uint8_t* output, noxtls_camellia_type_t type);

/* Common argument validation for the one-shot mode entry points:
 * NOXTLS_RETURN_NULL for a NULL key/data/output, NOXTLS_RETURN_INVALID_KEY_SIZE
 * for an unsupported key type, NOXTLS_RETURN_SUCCESS otherwise. */
noxtls_return_t noxtls_camellia_check_oneshot_args(const uint8_t* key, const uint8_t* data, const uint8_t* output, noxtls_camellia_type_t type);

/* Increment a 128-bit CTR counter block (big-endian, wraps mod 2^128). Used by
 * both the one-shot and the streaming CTR implementations. */
void noxtls_camellia_counter_inc(uint8_t counter[NOXTLS_CAMELLIA_BLOCK_LENGTH]);

/** @} */


#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CAMELLIA_INTERNAL_H_ */
