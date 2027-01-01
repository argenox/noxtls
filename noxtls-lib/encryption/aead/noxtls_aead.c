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
* File:    noxtls_aead.c
* Summary: Algorithm-independent AEAD interface
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_aead.h"

#if NOXTLS_FEATURE_AEAD_API

#include "common/noxtls_ct.h"
#if NOXTLS_FEATURE_AES_SIV
#include "noxtls_aes_siv.h"
#endif
#if NOXTLS_FEATURE_AES_EAX
#include "noxtls_aes_eax.h"
#endif
#if NOXTLS_FEATURE_AES_GCM_SIV
#include "noxtls_aes_gcm_siv.h"
#endif
#if NOXTLS_FEATURE_AES_OCB
#include "noxtls_aes_ocb.h"
#endif

/** Implementation family of an algorithm. */
#define AEAD_KIND_NONE      0U
#define AEAD_KIND_GCM       1U
#define AEAD_KIND_CCM       2U
#define AEAD_KIND_CHACHA    3U
#define AEAD_KIND_SIV       4U
#define AEAD_KIND_EAX       5U
#define AEAD_KIND_GCM_SIV   6U
#define AEAD_KIND_OCB       7U

/** @brief Family and block cipher of a built-in algorithm. */
static uint32_t aead_kind(noxtls_aead_alg_t alg, noxtls_cipher_id_t *cipher)
{
    uint32_t kind = AEAD_KIND_NONE;

    *cipher = NOXTLS_CIPHER_AES;
    switch (alg) {
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
    case NOXTLS_AEAD_ALG_AES_GCM:
        kind = AEAD_KIND_GCM;
        break;
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
    case NOXTLS_AEAD_ALG_AES_CCM:
        kind = AEAD_KIND_CCM;
        break;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case NOXTLS_AEAD_ALG_CHACHA20_POLY1305:
        kind = AEAD_KIND_CHACHA;
        break;
#if NOXTLS_FEATURE_XCHACHA20_POLY1305
    case NOXTLS_AEAD_ALG_XCHACHA20_POLY1305:
        kind = AEAD_KIND_CHACHA;
        break;
#endif
#endif
#if NOXTLS_AEAD_HAVE_ARIA
    case NOXTLS_AEAD_ALG_ARIA_GCM:
        kind = AEAD_KIND_GCM;
        *cipher = NOXTLS_CIPHER_ARIA;
        break;
    case NOXTLS_AEAD_ALG_ARIA_CCM:
        kind = AEAD_KIND_CCM;
        *cipher = NOXTLS_CIPHER_ARIA;
        break;
#endif
#if NOXTLS_AEAD_HAVE_CAMELLIA
    case NOXTLS_AEAD_ALG_CAMELLIA_GCM:
        kind = AEAD_KIND_GCM;
        *cipher = NOXTLS_CIPHER_CAMELLIA;
        break;
    case NOXTLS_AEAD_ALG_CAMELLIA_CCM:
        kind = AEAD_KIND_CCM;
        *cipher = NOXTLS_CIPHER_CAMELLIA;
        break;
#endif
#if NOXTLS_FEATURE_SM4
    case NOXTLS_AEAD_ALG_SM4_GCM:
        kind = AEAD_KIND_GCM;
        *cipher = NOXTLS_CIPHER_SM4;
        break;
    case NOXTLS_AEAD_ALG_SM4_CCM:
        kind = AEAD_KIND_CCM;
        *cipher = NOXTLS_CIPHER_SM4;
        break;
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV
    case NOXTLS_AEAD_ALG_AES_SIV:
        kind = AEAD_KIND_SIV;
        break;
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_EAX
    case NOXTLS_AEAD_ALG_AES_EAX:
        kind = AEAD_KIND_EAX;
        break;
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM_SIV
    case NOXTLS_AEAD_ALG_AES_GCM_SIV:
        kind = AEAD_KIND_GCM_SIV;
        break;
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB
    case NOXTLS_AEAD_ALG_AES_OCB3:
        kind = AEAD_KIND_OCB;
        break;
#endif
    default:
        kind = AEAD_KIND_NONE;
        break;
    }
    return kind;
}

uint32_t noxtls_aead_is_supported(noxtls_aead_alg_t alg)
{
    noxtls_cipher_id_t cipher;

    return (aead_kind(alg, &cipher) != AEAD_KIND_NONE) ? 1U : 0U;
}

static uint32_t aead_key_len_valid(uint32_t kind, noxtls_cipher_id_t cipher, uint32_t key_len)
{
    uint32_t ok;

    if (kind == AEAD_KIND_CHACHA) {
        ok = (key_len == 32U) ? 1U : 0U;
    } else if (kind == AEAD_KIND_SIV) {
        ok = ((key_len == 32U) || (key_len == 48U) || (key_len == 64U)) ? 1U : 0U;
    } else if (cipher == NOXTLS_CIPHER_SM4) {
        ok = (key_len == 16U) ? 1U : 0U;
    } else if (kind == AEAD_KIND_GCM_SIV) {
        ok = ((key_len == 16U) || (key_len == 32U)) ? 1U : 0U;
    } else {
        ok = ((key_len == 16U) || (key_len == 24U) || (key_len == 32U)) ? 1U : 0U;
    }
    return ok;
}

static uint32_t aead_tag_len_valid(uint32_t kind, uint32_t tag_len)
{
    uint32_t ok;

    switch (kind) {
    case AEAD_KIND_GCM:
        ok = ((tag_len == 4U) || (tag_len == 8U) || ((tag_len >= 12U) && (tag_len <= 16U))) ? 1U : 0U;
        break;
    case AEAD_KIND_CCM:
        ok = ((tag_len >= 4U) && (tag_len <= 16U) && ((tag_len & 1U) == 0U)) ? 1U : 0U;
        break;
    case AEAD_KIND_EAX:
    case AEAD_KIND_OCB:
        ok = ((tag_len >= 8U) && (tag_len <= 16U)) ? 1U : 0U;
        break;
    default:
        ok = (tag_len == 16U) ? 1U : 0U;
        break;
    }
    return ok;
}

void noxtls_aead_abort(noxtls_aead_context_t *ctx)
{
    noxtls_cipher_id_t cipher;

    if ((ctx == NULL) || (ctx->active == 0U)) {
        return;
    }
    switch (aead_kind(ctx->alg, &cipher)) {
#if NOXTLS_AEAD_HAVE_GCM
    case AEAD_KIND_GCM:
        noxtls_gcm_abort(&ctx->op.gcm);
        break;
#endif
#if NOXTLS_AEAD_HAVE_CCM
    case AEAD_KIND_CCM:
        noxtls_ccm_abort(&ctx->op.ccm);
        break;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case AEAD_KIND_CHACHA:
        noxtls_chacha20_poly1305_abort(&ctx->op.chacha);
        break;
#endif
    default:
        /* Only the families above run incrementally. */
        break;
    }
    ctx->active = 0U;
}

void noxtls_aead_free(noxtls_aead_context_t *ctx)
{
    if (ctx != NULL) {
        noxtls_aead_abort(ctx);
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
}

noxtls_return_t noxtls_aead_setup(noxtls_aead_context_t *ctx, noxtls_aead_alg_t alg,
                                  const uint8_t *key, uint32_t key_len, uint32_t tag_len)
{
    noxtls_cipher_id_t cipher;
    uint32_t kind;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    if (key == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    kind = aead_kind(alg, &cipher);
    if (kind == AEAD_KIND_NONE) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if (aead_key_len_valid(kind, cipher, key_len) == 0U) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }
    if (aead_tag_len_valid(kind, tag_len) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->alg = alg;
    ctx->key_len = key_len;
    ctx->tag_len = tag_len;
    noxtls_copy_u8(ctx->key, sizeof(ctx->key), key, key_len);
    return NOXTLS_RETURN_SUCCESS;
}

/** @brief Nonce length rules of the fixed-nonce algorithms. */
static uint32_t aead_nonce_len_valid(noxtls_aead_alg_t alg, uint32_t kind, uint32_t nonce_len)
{
    uint32_t ok = 1U;

    if (kind == AEAD_KIND_CHACHA) {
        ok = (nonce_len == ((alg == NOXTLS_AEAD_ALG_XCHACHA20_POLY1305) ? 24U : 12U)) ? 1U : 0U;
    } else if (kind == AEAD_KIND_GCM_SIV) {
        ok = (nonce_len == 12U) ? 1U : 0U;
    } else {
        /* Checked by the mode itself. */
    }
    return ok;
}

/** @brief One-shot dispatch; @p tag_out selects encryption. */
static noxtls_return_t aead_oneshot(const noxtls_aead_context_t *ctx,
                                    const uint8_t *nonce, uint32_t nonce_len,
                                    const uint8_t *aad, uint32_t aad_len,
                                    const uint8_t *in, uint32_t len, uint8_t *out,
                                    uint8_t *tag_out, const uint8_t *tag_in)
{
    noxtls_cipher_id_t cipher;
    uint32_t kind;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((ctx == NULL) || ((nonce == NULL) && (nonce_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    kind = aead_kind(ctx->alg, &cipher);
    if (kind == AEAD_KIND_NONE) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if (aead_nonce_len_valid(ctx->alg, kind, nonce_len) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    switch (kind) {
#if NOXTLS_AEAD_HAVE_GCM
    case AEAD_KIND_GCM:
        rc = (tag_out != NULL)
                 ? noxtls_gcm_encrypt(cipher, ctx->key, ctx->key_len, nonce, nonce_len, aad, aad_len,
                                      in, len, out, tag_out, ctx->tag_len)
                 : noxtls_gcm_decrypt(cipher, ctx->key, ctx->key_len, nonce, nonce_len, aad, aad_len,
                                      in, len, tag_in, ctx->tag_len, out);
        break;
#endif
#if NOXTLS_AEAD_HAVE_CCM
    case AEAD_KIND_CCM:
        rc = (tag_out != NULL)
                 ? noxtls_ccm_encrypt(cipher, ctx->key, ctx->key_len, nonce, nonce_len, aad, aad_len,
                                      in, len, out, tag_out, ctx->tag_len)
                 : noxtls_ccm_decrypt(cipher, ctx->key, ctx->key_len, nonce, nonce_len, aad, aad_len,
                                      in, len, tag_in, ctx->tag_len, out);
        break;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case AEAD_KIND_CHACHA:
#if NOXTLS_FEATURE_XCHACHA20_POLY1305
        if (ctx->alg == NOXTLS_AEAD_ALG_XCHACHA20_POLY1305) {
            rc = (tag_out != NULL)
                     ? noxtls_xchacha20_poly1305_encrypt(ctx->key, nonce, aad, aad_len, in, len, out, tag_out)
                     : noxtls_xchacha20_poly1305_decrypt(ctx->key, nonce, aad, aad_len, in, len, tag_in, out);
            break;
        }
#endif
        rc = (tag_out != NULL)
                 ? noxtls_chacha20_poly1305_encrypt(ctx->key, nonce, aad, aad_len, in, len, out, tag_out)
                 : noxtls_chacha20_poly1305_decrypt(ctx->key, nonce, aad, aad_len, in, len, tag_in, out);
        break;
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV
    case AEAD_KIND_SIV: {
        noxtls_aes_siv_ad_t ad[2];
        uint32_t count = 1U;

        ad[0].data = aad;
        ad[0].len = aad_len;
        ad[1].data = nonce;
        ad[1].len = nonce_len;
        if (nonce_len > 0U) {
            count = 2U;
        }
        rc = (tag_out != NULL)
                 ? noxtls_aes_siv_encrypt(ctx->key, ctx->key_len, ad, count, in, len, tag_out, out)
                 : noxtls_aes_siv_decrypt(ctx->key, ctx->key_len, ad, count, tag_in, in, len, out);
        break;
    }
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_EAX
    case AEAD_KIND_EAX:
        rc = (tag_out != NULL)
                 ? noxtls_aes_eax_encrypt(ctx->key, ctx->key_len, nonce, nonce_len, aad, aad_len,
                                          in, len, out, tag_out, ctx->tag_len)
                 : noxtls_aes_eax_decrypt(ctx->key, ctx->key_len, nonce, nonce_len, aad, aad_len,
                                          in, len, tag_in, ctx->tag_len, out);
        break;
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM_SIV
    case AEAD_KIND_GCM_SIV:
        rc = (tag_out != NULL)
                 ? noxtls_aes_gcm_siv_encrypt(ctx->key, ctx->key_len, nonce, aad, aad_len, in, len, out, tag_out)
                 : noxtls_aes_gcm_siv_decrypt(ctx->key, ctx->key_len, nonce, aad, aad_len, in, len, tag_in, out);
        break;
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB
    case AEAD_KIND_OCB:
        rc = (tag_out != NULL)
                 ? noxtls_aes_ocb_encrypt(ctx->key, ctx->key_len, nonce, nonce_len, aad, aad_len,
                                          in, len, out, tag_out, ctx->tag_len)
                 : noxtls_aes_ocb_decrypt(ctx->key, ctx->key_len, nonce, nonce_len, aad, aad_len,
                                          in, len, tag_in, ctx->tag_len, out);
        break;
#endif
    default:
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        break;
    }
    return rc;
}

noxtls_return_t noxtls_aead_encrypt(const noxtls_aead_context_t *ctx,
                                    const uint8_t *nonce, uint32_t nonce_len,
                                    const uint8_t *aad, uint32_t aad_len,
                                    const uint8_t *plaintext, uint32_t len,
                                    uint8_t *ciphertext, uint8_t *tag)
{
    if (tag == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return aead_oneshot(ctx, nonce, nonce_len, aad, aad_len, plaintext, len, ciphertext, tag, NULL);
}

noxtls_return_t noxtls_aead_decrypt(const noxtls_aead_context_t *ctx,
                                    const uint8_t *nonce, uint32_t nonce_len,
                                    const uint8_t *aad, uint32_t aad_len,
                                    const uint8_t *ciphertext, uint32_t len,
                                    const uint8_t *tag, uint8_t *plaintext)
{
    if (tag == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return aead_oneshot(ctx, nonce, nonce_len, aad, aad_len, ciphertext, len, plaintext, NULL, tag);
}

noxtls_return_t noxtls_aead_start(noxtls_aead_context_t *ctx, noxtls_aead_dir_t dir,
                                  const uint8_t *nonce, uint32_t nonce_len,
                                  uint32_t aad_len, uint32_t data_len)
{
    noxtls_cipher_id_t cipher;
    uint32_t kind;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((ctx == NULL) || (nonce == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_aead_abort(ctx);
    kind = aead_kind(ctx->alg, &cipher);
    if (kind == AEAD_KIND_NONE) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if (aead_nonce_len_valid(ctx->alg, kind, nonce_len) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    (void)aad_len;
    (void)data_len;

    switch (kind) {
#if NOXTLS_AEAD_HAVE_GCM
    case AEAD_KIND_GCM:
        rc = noxtls_gcm_init(&ctx->op.gcm, cipher, ctx->key, ctx->key_len, dir, nonce, nonce_len);
        break;
#endif
#if NOXTLS_AEAD_HAVE_CCM
    case AEAD_KIND_CCM:
        rc = noxtls_ccm_init(&ctx->op.ccm, cipher, ctx->key, ctx->key_len, dir, nonce, nonce_len,
                             aad_len, data_len, ctx->tag_len);
        break;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case AEAD_KIND_CHACHA:
        rc = noxtls_chacha20_poly1305_init(&ctx->op.chacha, ctx->key, nonce, nonce_len, dir);
        break;
#endif
    default:
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        break;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        ctx->active = 1U;
    }
    return rc;
}

/** @brief Which incremental operation is running, AEAD_KIND_NONE if none. */
static uint32_t aead_running(const noxtls_aead_context_t *ctx)
{
    noxtls_cipher_id_t cipher;

    return (ctx->active != 0U) ? aead_kind(ctx->alg, &cipher) : AEAD_KIND_NONE;
}

noxtls_return_t noxtls_aead_update_aad(noxtls_aead_context_t *ctx, const uint8_t *aad, uint32_t aad_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_INITIALIZED;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    switch (aead_running(ctx)) {
#if NOXTLS_AEAD_HAVE_GCM
    case AEAD_KIND_GCM:
        rc = noxtls_gcm_update_aad(&ctx->op.gcm, aad, aad_len);
        break;
#endif
#if NOXTLS_AEAD_HAVE_CCM
    case AEAD_KIND_CCM:
        rc = noxtls_ccm_update_aad(&ctx->op.ccm, aad, aad_len);
        break;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case AEAD_KIND_CHACHA:
        rc = noxtls_chacha20_poly1305_update_aad(&ctx->op.chacha, aad, aad_len);
        break;
#endif
    default:
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
        break;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_aead_abort(ctx);
    }
    return rc;
}

noxtls_return_t noxtls_aead_update(noxtls_aead_context_t *ctx, const uint8_t *in, uint32_t len, uint8_t *out)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_INITIALIZED;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    switch (aead_running(ctx)) {
#if NOXTLS_AEAD_HAVE_GCM
    case AEAD_KIND_GCM:
        rc = noxtls_gcm_update(&ctx->op.gcm, in, len, out);
        break;
#endif
#if NOXTLS_AEAD_HAVE_CCM
    case AEAD_KIND_CCM:
        rc = noxtls_ccm_update(&ctx->op.ccm, in, len, out);
        break;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case AEAD_KIND_CHACHA:
        rc = noxtls_chacha20_poly1305_update(&ctx->op.chacha, in, len, out);
        break;
#endif
    default:
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
        break;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_aead_abort(ctx);
    }
    return rc;
}

noxtls_return_t noxtls_aead_finish(noxtls_aead_context_t *ctx, uint8_t *tag)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_INITIALIZED;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    switch (aead_running(ctx)) {
#if NOXTLS_AEAD_HAVE_GCM
    case AEAD_KIND_GCM:
        rc = noxtls_gcm_finish(&ctx->op.gcm, tag, ctx->tag_len);
        break;
#endif
#if NOXTLS_AEAD_HAVE_CCM
    case AEAD_KIND_CCM:
        rc = noxtls_ccm_finish(&ctx->op.ccm, tag, ctx->tag_len);
        break;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case AEAD_KIND_CHACHA:
        rc = noxtls_chacha20_poly1305_finish(&ctx->op.chacha, tag);
        break;
#endif
    default:
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
        break;
    }
    ctx->active = 0U;
    return rc;
}

noxtls_return_t noxtls_aead_verify_finish(noxtls_aead_context_t *ctx, const uint8_t *tag)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_INITIALIZED;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    switch (aead_running(ctx)) {
#if NOXTLS_AEAD_HAVE_GCM
    case AEAD_KIND_GCM:
        rc = noxtls_gcm_verify_finish(&ctx->op.gcm, tag, ctx->tag_len);
        break;
#endif
#if NOXTLS_AEAD_HAVE_CCM
    case AEAD_KIND_CCM:
        rc = noxtls_ccm_verify_finish(&ctx->op.ccm, tag, ctx->tag_len);
        break;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case AEAD_KIND_CHACHA:
        rc = noxtls_chacha20_poly1305_verify_finish(&ctx->op.chacha, tag);
        break;
#endif
    default:
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
        break;
    }
    ctx->active = 0U;
    return rc;
}

#endif /* NOXTLS_FEATURE_AEAD_API */
