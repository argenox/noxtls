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
* File:    noxtls_kbkdf.h
* Summary: SP 800-108 KBKDF, SP 800-56C KDFs and ANSI X9.63 KDF
*
*****************************************************************************/

/**
 * @file noxtls_kbkdf.h
 * @brief Key-based key derivation: NIST SP 800-108r1 (counter and feedback
 *        modes), NIST SP 800-56C Rev. 2 (one-step and two-step) and the
 *        ANSI X9.63 KDF (also SEC 1 section 3.6.1).
 * @ingroup noxtls_kdf
 */

#ifndef NOXTLS_KBKDF_H_
#define NOXTLS_KBKDF_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/** SP 800-108 counter mode: K(i) = PRF(KI, [i] || FixedInput). */
#define NOXTLS_KBKDF_MODE_COUNTER   (1U)
/** SP 800-108 feedback mode: K(i) = PRF(KI, K(i-1) || [i] (optional) || FixedInput). */
#define NOXTLS_KBKDF_MODE_FEEDBACK  (2U)

/** PRF is HMAC with noxtls_kbkdf_params_t.hash_algo. */
#define NOXTLS_KBKDF_PRF_HMAC       (1U)
/** PRF is AES-CMAC; the key length (16, 24 or 32) selects the AES variant. Needs NOXTLS_FEATURE_AES_CMAC. */
#define NOXTLS_KBKDF_PRF_AES_CMAC   (2U)

/** Largest output in bytes: [L] (the output length in bits) is a 32-bit field. */
#define NOXTLS_KBKDF_MAX_OUTPUT     (0x1FFFFFFFU)

/** @brief SP 800-108 parameters. */
typedef struct
{
    uint32_t mode;                  /**< NOXTLS_KBKDF_MODE_* */
    uint32_t prf;                   /**< NOXTLS_KBKDF_PRF_* */
    noxtls_hash_algos_t hash_algo;  /**< HMAC digest (ignored for AES-CMAC) */
    uint32_t counter_bits;          /**< r: 8, 16, 24 or 32; 0 (no counter) is allowed in feedback mode */
    const uint8_t *iv;              /**< feedback mode K(0); may be NULL when iv_len is 0 */
    uint32_t iv_len;                /**< must be 0 in counter mode */
} noxtls_kbkdf_params_t;

/**
 * @brief SP 800-108 KDF with caller-formatted fixed input data.
 *
 * The counter, when present, is big-endian and placed before the fixed input.
 *
 * @param[in]  params    Mode, PRF, counter length and IV.
 * @param[in]  key       Key derivation key KI.
 * @param[in]  key_len   KI length in bytes (non-zero).
 * @param[in]  fixed     Fixed input data (may be NULL when fixed_len is 0).
 * @param[in]  fixed_len Fixed input length.
 * @param[out] out       Output keying material; wiped on failure.
 * @param[in]  out_len   1..NOXTLS_KBKDF_MAX_OUTPUT, and at most (2^r - 1) PRF blocks.
 */
noxtls_return_t noxtls_kbkdf_fixed(const noxtls_kbkdf_params_t *params,
                                   const uint8_t *key, uint32_t key_len,
                                   const uint8_t *fixed, uint32_t fixed_len,
                                   uint8_t *out, uint32_t out_len);

/**
 * @brief SP 800-108 KDF with the fixed input Label || 0x00 || Context || [L]_32.
 *
 * Parameters as noxtls_kbkdf_fixed().
 */
noxtls_return_t noxtls_kbkdf(const noxtls_kbkdf_params_t *params,
                             const uint8_t *key, uint32_t key_len,
                             const uint8_t *label, uint32_t label_len,
                             const uint8_t *context, uint32_t context_len,
                             uint8_t *out, uint32_t out_len);

/**
 * @brief noxtls_kbkdf_fixed() with the CMAC key control variant of SP 800-108r1.
 *
 * With AES-CMAC, a party that knows KI and can choose part of the fixed input
 * can steer the output blocks (SP 800-108r1 section 6.7 and Appendix B).
 * This variant binds K(0) = CMAC(KI, fixed input) into every block:
 * - counter mode (section 4.1):
 *   K(i) = CMAC(KI, [i]_r || fixed input || K(0));
 * - feedback mode (section 4.2): the IV is K(0),
 *   K(i) = CMAC(KI, K(i-1) || [i]_r || fixed input).
 *
 * The result differs from noxtls_kbkdf_fixed(), so both sides must agree on the
 * variant.
 *
 * @param[in] params prf must be NOXTLS_KBKDF_PRF_AES_CMAC. In feedback mode
 *                   iv_len must be 0 (the IV is computed) and counter_bits must
 *                   not be 0.
 *
 * The other parameters are those of noxtls_kbkdf_fixed().
 *
 * @return As noxtls_kbkdf_fixed(); INVALID_ALGORITHM for another PRF.
 */
noxtls_return_t noxtls_kbkdf_fixed_cmac_k0(const noxtls_kbkdf_params_t *params,
                                           const uint8_t *key, uint32_t key_len,
                                           const uint8_t *fixed, uint32_t fixed_len,
                                           uint8_t *out, uint32_t out_len);

/**
 * @brief noxtls_kbkdf_fixed_cmac_k0() with the fixed input
 *        Label || 0x00 || Context || [L]_32.
 */
noxtls_return_t noxtls_kbkdf_cmac_k0(const noxtls_kbkdf_params_t *params,
                                     const uint8_t *key, uint32_t key_len,
                                     const uint8_t *label, uint32_t label_len,
                                     const uint8_t *context, uint32_t context_len,
                                     uint8_t *out, uint32_t out_len);

/**
 * @brief SP 800-56C one-step KDF, option 1: H(counter_32 || Z || FixedInfo).
 *
 * @param[in] hash_algo Any digest noxtls_sha_init() accepts except MD4, MD5,
 *                      RIPEMD-160 and BLAKE2.
 */
noxtls_return_t noxtls_sp800_56c_one_step_hash(noxtls_hash_algos_t hash_algo,
                                               const uint8_t *z, uint32_t z_len,
                                               const uint8_t *info, uint32_t info_len,
                                               uint8_t *out, uint32_t out_len);

/**
 * @brief SP 800-56C one-step KDF, option 2: HMAC(salt, counter_32 || Z || FixedInfo).
 *
 * A NULL salt or salt_len 0 selects the default all-zero salt.
 */
noxtls_return_t noxtls_sp800_56c_one_step_hmac(noxtls_hash_algos_t hash_algo,
                                               const uint8_t *salt, uint32_t salt_len,
                                               const uint8_t *z, uint32_t z_len,
                                               const uint8_t *info, uint32_t info_len,
                                               uint8_t *out, uint32_t out_len);

/**
 * @brief SP 800-56C two-step (extract-then-expand) KDF.
 *
 * Extraction is PRF(salt, Z) with params->prf; expansion is SP 800-108 with the
 * same PRF, keyed with the extraction output, over @p info as fixed input.
 * For AES-CMAC the salt is an AES key (16, 24 or 32 bytes, default 16 zero
 * bytes) and the expansion uses AES-128. For HMAC a NULL or empty salt selects
 * the default all-zero salt.
 */
noxtls_return_t noxtls_sp800_56c_two_step(const noxtls_kbkdf_params_t *params,
                                          const uint8_t *salt, uint32_t salt_len,
                                          const uint8_t *z, uint32_t z_len,
                                          const uint8_t *info, uint32_t info_len,
                                          uint8_t *out, uint32_t out_len);

/**
 * @brief ANSI X9.63 KDF: H(Z || counter_32 || SharedInfo).
 *
 * @param[in] hash_algo As noxtls_sp800_56c_one_step_hash().
 */
noxtls_return_t noxtls_x963_kdf(noxtls_hash_algos_t hash_algo,
                                const uint8_t *z, uint32_t z_len,
                                const uint8_t *shared_info, uint32_t shared_info_len,
                                uint8_t *out, uint32_t out_len);

/** @brief Known-answer test for SP 800-108 (HMAC-SHA-256, counter mode). */
noxtls_return_t noxtls_kbkdf_self_test(void);
/** @brief Known-answer test for the SP 800-56C one-step hash KDF (SHA-256). */
noxtls_return_t noxtls_sp800_56c_self_test(void);
/** @brief Known-answer test for the X9.63 KDF (SHA-256). */
noxtls_return_t noxtls_x963_kdf_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_KBKDF_H_ */
