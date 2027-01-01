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
* File:    noxtls_cert_kdf.h
* Summary: Work budget of password key derivation in the certificate formats
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_CERT_KDF_H_
#define NOXTLS_CERT_KDF_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Most password key derivation work one operation may do, in hash blocks. One hash block is one
 * iteration of one hash output: a PBKDF2 (RFC 8018) or PKCS#12 (RFC 7292 B.2) derivation costs
 * iterations * ceil(key length / hash length). The iteration count comes from the file, before
 * anything in it is authenticated, so this bounds the CPU time an attacker can cause.
 *
 * Applies to encrypted PKCS#8 (PBES2) import and export and to PKCS#12, where one import shares
 * the budget between the MAC and every encrypted part. Anything over the budget is refused before
 * the derivation starts. The default admits NOXTLS_KEY_WRITE_PBKDF2_ITERATIONS with AES-256 and
 * HMAC-SHA-256. Lower it on slow targets, or raise it to read files made with higher counts.
 */
#ifndef NOXTLS_CERT_KDF_MAX_WORK
#define NOXTLS_CERT_KDF_MAX_WORK 600000U
#endif

/**
 * @brief Output length of a PRF or KDF hash, or 0 for a hash the certificate formats do not use.
 * @internal
 *
 * @param[in] hash Hash algorithm identifier.
 * @return Computed length or value, or 0 on error.
 */
static inline uint32_t noxtls_cert_kdf_hash_len(noxtls_hash_algos_t hash)
{
    uint32_t len = 0U;

    if(hash == NOXTLS_HASH_SHA1) {
        len = 20U;
    } else if(hash == NOXTLS_HASH_SHA_224) {
        len = 28U;
    } else if(hash == NOXTLS_HASH_SHA_256) {
        len = 32U;
    } else if(hash == NOXTLS_HASH_SHA_384) {
        len = 48U;
    } else if(hash == NOXTLS_HASH_SHA_512) {
        len = 64U;
    } else {
        /* MISRA 15.7: unknown */
    }
    return len;
}

/**
 * @brief Take the cost of deriving @p out_len octets from @p budget. Returns 0, leaving @p budget as it is, when @p iterations or a length is 0 or the cost exceeds what is left.
 * @internal
 *
 * @param[in,out] budget Budget.
 * @param[in] iterations Iterations.
 * @param[in] out_len Length in bytes.
 * @param[in] hash_len Hash length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static inline int noxtls_cert_kdf_charge(uint32_t *budget, uint32_t iterations, uint32_t out_len,
                                         uint32_t hash_len)
{
    uint32_t blocks = 0U;

    if((iterations == 0U) || (out_len == 0U) || (hash_len == 0U)) {
        return 0;
    }
    blocks = 1U + ((out_len - 1U) / hash_len);
    if(iterations > (*budget / blocks)) {
        return 0;
    }
    *budget -= iterations * blocks;
    return 1;
}

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CERT_KDF_H_ */

/** @} */
