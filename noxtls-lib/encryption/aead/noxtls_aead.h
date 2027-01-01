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
* File:    noxtls_aead.h
* Summary: Algorithm-independent AEAD interface
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_AEAD_H_
#define NOXTLS_AEAD_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_config.h"
#include "noxtls_aead_common.h"

#if NOXTLS_FEATURE_AEAD_API
#include "noxtls_gcm.h"
#include "noxtls_ccm.h"
#include "noxtls_chacha20_poly1305_stream.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** AEAD algorithm identifier. Values are stable. */
typedef uint32_t noxtls_aead_alg_t;
#define NOXTLS_AEAD_ALG_AES_GCM             ((noxtls_aead_alg_t)1U)
#define NOXTLS_AEAD_ALG_AES_CCM             ((noxtls_aead_alg_t)2U)
#define NOXTLS_AEAD_ALG_CHACHA20_POLY1305   ((noxtls_aead_alg_t)3U)
#define NOXTLS_AEAD_ALG_XCHACHA20_POLY1305  ((noxtls_aead_alg_t)4U)
#define NOXTLS_AEAD_ALG_ARIA_GCM            ((noxtls_aead_alg_t)5U)
#define NOXTLS_AEAD_ALG_ARIA_CCM            ((noxtls_aead_alg_t)6U)
#define NOXTLS_AEAD_ALG_CAMELLIA_GCM        ((noxtls_aead_alg_t)7U)
#define NOXTLS_AEAD_ALG_CAMELLIA_CCM        ((noxtls_aead_alg_t)8U)
#define NOXTLS_AEAD_ALG_SM4_GCM             ((noxtls_aead_alg_t)9U)
#define NOXTLS_AEAD_ALG_SM4_CCM             ((noxtls_aead_alg_t)10U)
#define NOXTLS_AEAD_ALG_AES_SIV             ((noxtls_aead_alg_t)11U)
#define NOXTLS_AEAD_ALG_AES_EAX             ((noxtls_aead_alg_t)12U)
#define NOXTLS_AEAD_ALG_AES_GCM_SIV         ((noxtls_aead_alg_t)13U)
#define NOXTLS_AEAD_ALG_AES_OCB3            ((noxtls_aead_alg_t)14U)

#if NOXTLS_FEATURE_AEAD_API
/**
 * AEAD key context. Treat the members as private; wipe with noxtls_aead_free().
 * One context runs at most one incremental operation at a time.
 */
typedef struct
{
    noxtls_aead_alg_t alg;
    uint32_t key_len;
    uint32_t tag_len;
    uint32_t active;        /* incremental operation in progress */
    uint8_t key[64];
    union
    {
#if NOXTLS_AEAD_HAVE_GCM
        noxtls_gcm_context_t gcm;
#endif
#if NOXTLS_AEAD_HAVE_CCM
        noxtls_ccm_context_t ccm;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
        noxtls_chacha20_poly1305_context_t chacha;
#endif
        uint32_t unused;
    } op;
} noxtls_aead_context_t;

/** @brief 1 when @p alg is built into this library, else 0. */
uint32_t noxtls_aead_is_supported(noxtls_aead_alg_t alg);

/**
 * @brief Bind a key and tag length to a context.
 *
 * @param ctx Context to initialize.
 * @param alg NOXTLS_AEAD_ALG_*.
 * @param key Key bytes (AES-SIV: K1 || K2, 32/48/64 bytes).
 * @param key_len Key length.
 * @param tag_len Tag length in bytes, valid for @p alg.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED,
 *         NOXTLS_RETURN_INVALID_KEY_SIZE, NOXTLS_RETURN_INVALID_PARAM or
 *         NOXTLS_RETURN_NULL.
 */
noxtls_return_t noxtls_aead_setup(noxtls_aead_context_t *ctx, noxtls_aead_alg_t alg,
                                  const uint8_t *key, uint32_t key_len, uint32_t tag_len);

/**
 * @brief One-shot encryption; writes @p len bytes of ciphertext and the tag.
 *        AES-SIV treats a non-empty nonce as its last associated data string
 *        (nonce_len 0 gives deterministic encryption).
 */
noxtls_return_t noxtls_aead_encrypt(const noxtls_aead_context_t *ctx,
                                    const uint8_t *nonce, uint32_t nonce_len,
                                    const uint8_t *aad, uint32_t aad_len,
                                    const uint8_t *plaintext, uint32_t len,
                                    uint8_t *ciphertext, uint8_t *tag);

/**
 * @brief One-shot decryption; no unverified plaintext is left in the output.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.
 */
noxtls_return_t noxtls_aead_decrypt(const noxtls_aead_context_t *ctx,
                                    const uint8_t *nonce, uint32_t nonce_len,
                                    const uint8_t *aad, uint32_t aad_len,
                                    const uint8_t *ciphertext, uint32_t len,
                                    const uint8_t *tag, uint8_t *plaintext);

/**
 * @brief Start an incremental operation (GCM, CCM, ChaCha20-Poly1305 and
 *        XChaCha20-Poly1305 only; others return NOXTLS_RETURN_NOT_SUPPORTED).
 *
 * @p aad_len and @p data_len are the total lengths and are required by CCM;
 * other algorithms ignore them. See noxtls_aead_dir_t for the decryption modes.
 */
noxtls_return_t noxtls_aead_start(noxtls_aead_context_t *ctx, noxtls_aead_dir_t dir,
                                  const uint8_t *nonce, uint32_t nonce_len,
                                  uint32_t aad_len, uint32_t data_len);

/** @brief Add associated data to the running operation. */
noxtls_return_t noxtls_aead_update_aad(noxtls_aead_context_t *ctx, const uint8_t *aad, uint32_t aad_len);

/** @brief Process @p len bytes (@p out may equal @p in). */
noxtls_return_t noxtls_aead_update(noxtls_aead_context_t *ctx, const uint8_t *in, uint32_t len, uint8_t *out);

/** @brief Finish an encryption and write tag_len bytes. */
noxtls_return_t noxtls_aead_finish(noxtls_aead_context_t *ctx, uint8_t *tag);

/** @brief Finish a decryption and verify the tag in constant time. */
noxtls_return_t noxtls_aead_verify_finish(noxtls_aead_context_t *ctx, const uint8_t *tag);

/** @brief Abandon the running operation; the key stays usable. */
void noxtls_aead_abort(noxtls_aead_context_t *ctx);

/** @brief Abort any operation and wipe the whole context. */
void noxtls_aead_free(noxtls_aead_context_t *ctx);
#endif /* NOXTLS_FEATURE_AEAD_API */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AEAD_H_ */

/** @} */
