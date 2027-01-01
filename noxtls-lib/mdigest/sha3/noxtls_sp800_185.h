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
* File:    noxtls_sp800_185.h
* Summary: cSHAKE, KMAC and TupleHash (NIST SP 800-185)
*
*****************************************************************************/

/**
 * @file noxtls_sp800_185.h
 * @brief cSHAKE128/256, KMAC128/256, KMACXOF128/256 and TupleHash128/256
 *        (NIST SP 800-185). Needs NOXTLS_FEATURE_SHA3.
 * @ingroup noxtls_mdigest
 *
 * All lengths are in bytes; the SP 800-185 bit-length encodings are applied
 * internally. The security strength argument is 128 or 256.
 */

#ifndef NOXTLS_SP800_185_H_
#define NOXTLS_SP800_185_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_sha3.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Shortest KMAC or KMACXOF output in bytes (SP 800-185 section 8.4.2: 32 bits). */
#define NOXTLS_KMAC_MIN_OUTPUT_LEN       (4U)
/** Shortest tag in bytes that noxtls_kmac_verify() accepts. */
#define NOXTLS_KMAC_MIN_VERIFY_TAG_LEN   (16U)

/** @brief Streaming context for cSHAKE, KMAC and TupleHash. */
typedef struct
{
    noxtls_sha3_ctx_t sponge;
    uint8_t kind;   /**< private */
    uint8_t state;  /**< private */
} noxtls_sp800_185_ctx_t;

/**
 * @brief Start a cSHAKE computation with function name N and customization S.
 *
 * With both N and S empty, cSHAKE is SHAKE (SP 800-185 section 3.3).
 */
noxtls_return_t noxtls_cshake_init(noxtls_sp800_185_ctx_t *ctx, uint32_t strength,
                                   const uint8_t *name, uint32_t name_len,
                                   const uint8_t *custom, uint32_t custom_len);

/** @brief Start a KMAC (or KMACXOF) computation. */
noxtls_return_t noxtls_kmac_init(noxtls_sp800_185_ctx_t *ctx, uint32_t strength,
                                 const uint8_t *key, uint32_t key_len,
                                 const uint8_t *custom, uint32_t custom_len);

/** @brief Start a TupleHash (or TupleHashXOF) computation. */
noxtls_return_t noxtls_tuplehash_init(noxtls_sp800_185_ctx_t *ctx, uint32_t strength,
                                      const uint8_t *custom, uint32_t custom_len);

/**
 * @brief Absorb data into a cSHAKE or KMAC context.
 *
 * For TupleHash each call adds one tuple element: splitting a call changes the
 * result, and an empty element is distinct from no element.
 */
noxtls_return_t noxtls_sp800_185_update(noxtls_sp800_185_ctx_t *ctx, const uint8_t *data, uint32_t len);

/**
 * @brief Produce a fixed-length result and end the computation.
 *
 * For KMAC and TupleHash the output length is part of the input, so different
 * lengths give unrelated results. For cSHAKE this is a plain squeeze.
 *
 * A KMAC context refuses @p out_len below NOXTLS_KMAC_MIN_OUTPUT_LEN with
 * INVALID_PARAM, wipes @p out and stays usable.
 */
noxtls_return_t noxtls_sp800_185_final(noxtls_sp800_185_ctx_t *ctx, uint8_t *out, uint32_t out_len);

/**
 * @brief Produce output in XOF mode (KMACXOF, TupleHashXOF, cSHAKE).
 *
 * May be called repeatedly for more output. Do not mix with
 * noxtls_sp800_185_final().
 *
 * For KMACXOF the first call must ask for at least NOXTLS_KMAC_MIN_OUTPUT_LEN
 * bytes (INVALID_PARAM otherwise, with @p out wiped and the context unchanged).
 * Later calls may be of any length.
 */
noxtls_return_t noxtls_sp800_185_squeeze(noxtls_sp800_185_ctx_t *ctx, uint8_t *out, uint32_t out_len);

/** @brief Wipe a context. */
noxtls_return_t noxtls_sp800_185_free(noxtls_sp800_185_ctx_t *ctx);

/** @brief One-shot cSHAKE. */
noxtls_return_t noxtls_cshake(uint32_t strength,
                              const uint8_t *name, uint32_t name_len,
                              const uint8_t *custom, uint32_t custom_len,
                              const uint8_t *data, uint32_t data_len,
                              uint8_t *out, uint32_t out_len);

/**
 * @brief One-shot KMAC.
 *
 * @p out_len must be at least NOXTLS_KMAC_MIN_OUTPUT_LEN. Check received tags
 * with noxtls_kmac_verify(), not by comparing the output yourself.
 */
noxtls_return_t noxtls_kmac(uint32_t strength,
                            const uint8_t *key, uint32_t key_len,
                            const uint8_t *custom, uint32_t custom_len,
                            const uint8_t *data, uint32_t data_len,
                            uint8_t *out, uint32_t out_len);

/**
 * @brief Recompute a KMAC tag and compare it in constant time.
 *
 * @p tag_len must be at least NOXTLS_KMAC_MIN_VERIFY_TAG_LEN and is the output
 * length L of the KMAC computation, so a prefix of a longer tag does not verify.
 *
 * @return SUCCESS when the tag matches, FAILED when it does not, INVALID_PARAM
 *         for a tag that is too short or a bad strength, or NULL.
 */
noxtls_return_t noxtls_kmac_verify(uint32_t strength,
                                   const uint8_t *key, uint32_t key_len,
                                   const uint8_t *custom, uint32_t custom_len,
                                   const uint8_t *data, uint32_t data_len,
                                   const uint8_t *tag, uint32_t tag_len);

/**
 * @brief noxtls_kmac_verify() for protocols that use truncated-strength tags:
 *        accepts @p tag_len from NOXTLS_KMAC_MIN_OUTPUT_LEN.
 *
 * A short tag is much easier to forge by guessing. Use this only where the
 * protocol fixes the length and limits the number of failed attempts
 * (SP 800-185 section 8.4.2).
 */
noxtls_return_t noxtls_kmac_verify_truncated(uint32_t strength,
                                             const uint8_t *key, uint32_t key_len,
                                             const uint8_t *custom, uint32_t custom_len,
                                             const uint8_t *data, uint32_t data_len,
                                             const uint8_t *tag, uint32_t tag_len);

/** @brief Known-answer test (NIST SP 800-185 sample: KMAC128 with customization). */
noxtls_return_t noxtls_sp800_185_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SP800_185_H_ */
