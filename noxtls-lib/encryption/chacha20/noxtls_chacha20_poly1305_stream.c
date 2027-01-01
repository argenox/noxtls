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
* File:    noxtls_chacha20_poly1305_stream.c
* Summary: Incremental ChaCha20-Poly1305 and one-shot XChaCha20-Poly1305
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_chacha20_poly1305_stream.h"
#include "common/noxtls_ct.h"

#if NOXTLS_FEATURE_CHACHA20_POLY1305 && (NOXTLS_FEATURE_AEAD_STREAMING || NOXTLS_FEATURE_XCHACHA20_POLY1305)

#if NOXTLS_FEATURE_XCHACHA20_POLY1305
/**
 * @brief XChaCha20 key and nonce derivation: subkey = HChaCha20(key, nonce[0..15]),
 *        nonce12 = 00000000 || nonce[16..23].
 */
static noxtls_return_t xchacha_derive(const uint8_t *key, const uint8_t *nonce,
                                      uint8_t *subkey, uint8_t *nonce12)
{
    noxtls_secure_zero(nonce12, 12U);
    noxtls_copy_u8(&nonce12[4], 8U, &nonce[16], 8U);
    return noxtls_hchacha20(key, nonce, subkey);
}

noxtls_return_t noxtls_xchacha20_poly1305_encrypt(const uint8_t *key, const uint8_t *nonce,
                                                  const uint8_t *aad, uint32_t aad_len,
                                                  const uint8_t *plaintext, uint32_t plaintext_len,
                                                  uint8_t *ciphertext, uint8_t *tag)
{
    uint8_t subkey[32];
    uint8_t nonce12[12];
    noxtls_return_t rc;

    if ((key == NULL) || (nonce == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = xchacha_derive(key, nonce, subkey, nonce12);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_chacha20_poly1305_encrypt(subkey, nonce12, aad, aad_len, plaintext, plaintext_len,
                                              ciphertext, tag);
    }
    noxtls_secure_zero(subkey, sizeof(subkey));
    return rc;
}

noxtls_return_t noxtls_xchacha20_poly1305_decrypt(const uint8_t *key, const uint8_t *nonce,
                                                  const uint8_t *aad, uint32_t aad_len,
                                                  const uint8_t *ciphertext, uint32_t ciphertext_len,
                                                  const uint8_t *tag, uint8_t *plaintext)
{
    uint8_t subkey[32];
    uint8_t nonce12[12];
    noxtls_return_t rc;

    if ((key == NULL) || (nonce == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = xchacha_derive(key, nonce, subkey, nonce12);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_chacha20_poly1305_decrypt(subkey, nonce12, aad, aad_len, ciphertext, ciphertext_len,
                                              tag, plaintext);
    }
    noxtls_secure_zero(subkey, sizeof(subkey));
    return rc;
}
#endif /* NOXTLS_FEATURE_XCHACHA20_POLY1305 */

#if NOXTLS_FEATURE_AEAD_STREAMING

#define CCP_STATE_IDLE  0U
#define CCP_STATE_AAD   1U
#define CCP_STATE_DATA  2U

/** RFC 8439: at most 2^32 - 1 blocks of 64 bytes per nonce. */
#define CCP_MAX_DATA_BYTES (0xFFFFFFFFULL * 64ULL)

/** @brief Pad the Poly1305 input to a 16-byte boundary after @p len bytes. */
static noxtls_return_t ccp_pad(noxtls_chacha20_poly1305_context_t *ctx, uint64_t len)
{
    const uint8_t zeros[POLY1305_BLOCK_SIZE] = {0};
    const uint32_t rem = (uint32_t)(len & (POLY1305_BLOCK_SIZE - 1U));

    return (rem == 0U) ? NOXTLS_RETURN_SUCCESS
                       : noxtls_poly1305_update(&ctx->poly, zeros, POLY1305_BLOCK_SIZE - rem);
}

void noxtls_chacha20_poly1305_abort(noxtls_chacha20_poly1305_context_t *ctx)
{
    if (ctx != NULL) {
        noxtls_aead_sink_wipe(&ctx->sink);
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
}

noxtls_return_t noxtls_chacha20_poly1305_init(noxtls_chacha20_poly1305_context_t *ctx,
                                              const uint8_t *key,
                                              const uint8_t *nonce, uint32_t nonce_len,
                                              noxtls_aead_dir_t dir)
{
    uint8_t subkey[32];
    uint8_t nonce12[12];
    uint8_t poly_key[POLY1305_KEY_SIZE];
    noxtls_return_t rc = NOXTLS_RETURN_INVALID_PARAM;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    if ((key == NULL) || (nonce == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (dir > NOXTLS_AEAD_DECRYPT_UNVERIFIED) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    noxtls_secure_zero(subkey, sizeof(subkey));
    noxtls_secure_zero(nonce12, sizeof(nonce12));
    if (nonce_len == 12U) {
        noxtls_copy_u8(subkey, sizeof(subkey), key, sizeof(subkey));
        noxtls_copy_u8(nonce12, sizeof(nonce12), nonce, sizeof(nonce12));
        rc = NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_FEATURE_XCHACHA20_POLY1305
    if (nonce_len == NOXTLS_XCHACHA20_POLY1305_NONCE_SIZE) {
        rc = xchacha_derive(key, nonce, subkey, nonce12);
    }
#endif

    /* The Poly1305 key is the first 32 bytes of block 0. */
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(poly_key, sizeof(poly_key));
        rc = noxtls_chacha20_encrypt(subkey, nonce12, 0U, poly_key, (uint32_t)sizeof(poly_key), poly_key);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_poly1305_init(&ctx->poly, poly_key);
        }
        noxtls_secure_zero(poly_key, sizeof(poly_key));
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_chacha20_init(&ctx->chacha, subkey, nonce12, 1U);
    }
    noxtls_secure_zero(subkey, sizeof(subkey));

    if (rc == NOXTLS_RETURN_SUCCESS) {
        ctx->dir = dir;
        ctx->state = CCP_STATE_AAD;
    } else {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
    return rc;
}

noxtls_return_t noxtls_chacha20_poly1305_update_aad(noxtls_chacha20_poly1305_context_t *ctx,
                                                    const uint8_t *aad, uint32_t aad_len)
{
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if ((aad == NULL) && (aad_len > 0U)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state != CCP_STATE_AAD) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else {
        rc = noxtls_poly1305_update(&ctx->poly, aad, aad_len);
        ctx->aad_len += aad_len;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_chacha20_poly1305_abort(ctx);
    }
    return rc;
}

/** @brief Close the AAD phase. */
static noxtls_return_t ccp_begin_data(noxtls_chacha20_poly1305_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx->state == CCP_STATE_AAD) {
        rc = ccp_pad(ctx, ctx->aad_len);
        ctx->state = CCP_STATE_DATA;
    }
    return rc;
}

noxtls_return_t noxtls_chacha20_poly1305_update(noxtls_chacha20_poly1305_context_t *ctx,
                                                const uint8_t *in, uint32_t len, uint8_t *out)
{
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (((in == NULL) || (out == NULL)) && (len > 0U)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == CCP_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if ((uint64_t)len > (CCP_MAX_DATA_BYTES - ctx->data_len)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        rc = ccp_begin_data(ctx);
        if ((rc == NOXTLS_RETURN_SUCCESS) && (len > 0U)) {
            rc = noxtls_aead_sink_add(&ctx->sink, ctx->dir, out, len);
            /* Poly1305 covers the ciphertext: read it before an in-place write. */
            if ((rc == NOXTLS_RETURN_SUCCESS) && (ctx->dir != NOXTLS_AEAD_ENCRYPT)) {
                rc = noxtls_poly1305_update(&ctx->poly, in, len);
            }
            if (rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_chacha20_process(&ctx->chacha, in, out, len);
            }
            if ((rc == NOXTLS_RETURN_SUCCESS) && (ctx->dir == NOXTLS_AEAD_ENCRYPT)) {
                rc = noxtls_poly1305_update(&ctx->poly, out, len);
            }
            ctx->data_len += len;
        }
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_chacha20_poly1305_abort(ctx);
    }
    return rc;
}

/** @brief Pad, append the lengths and produce the tag. */
static noxtls_return_t ccp_tag(noxtls_chacha20_poly1305_context_t *ctx, uint8_t *tag)
{
    uint8_t lengths[POLY1305_BLOCK_SIZE];
    uint32_t i;
    noxtls_return_t rc = ccp_begin_data(ctx);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ccp_pad(ctx, ctx->data_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        for (i = 0U; i < 8U; i += 1U) {
            lengths[i] = (uint8_t)(ctx->aad_len >> (8U * i));
            lengths[8U + i] = (uint8_t)(ctx->data_len >> (8U * i));
        }
        rc = noxtls_poly1305_update(&ctx->poly, lengths, POLY1305_BLOCK_SIZE);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_poly1305_final(&ctx->poly, tag);
    }
    return rc;
}

noxtls_return_t noxtls_chacha20_poly1305_finish(noxtls_chacha20_poly1305_context_t *ctx, uint8_t *tag)
{
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (tag == NULL) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == CCP_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if (ctx->dir != NOXTLS_AEAD_ENCRYPT) {
        rc = NOXTLS_RETURN_INVALID_MODE;
    } else {
        rc = ccp_tag(ctx, tag);
    }
    noxtls_chacha20_poly1305_abort(ctx);
    return rc;
}

noxtls_return_t noxtls_chacha20_poly1305_verify_finish(noxtls_chacha20_poly1305_context_t *ctx,
                                                       const uint8_t *tag)
{
    uint8_t computed[POLY1305_TAG_SIZE];
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (tag == NULL) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == CCP_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if (ctx->dir == NOXTLS_AEAD_ENCRYPT) {
        rc = NOXTLS_RETURN_INVALID_MODE;
    } else {
        rc = ccp_tag(ctx, computed);
        int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_ct_memcmp(computed, tag, (size_t)POLY1305_TAG_SIZE) != 0) ? 1 : 0;
        }
        if(matched != 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            ctx->sink.base = NULL;
        }
        noxtls_secure_zero(computed, sizeof(computed));
    }
    noxtls_chacha20_poly1305_abort(ctx);
    return rc;
}

#endif /* NOXTLS_FEATURE_AEAD_STREAMING */
#endif /* ChaCha20-Poly1305 extensions */
