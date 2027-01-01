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
* File:    noxtls_gcm.c
* Summary: GCM and GMAC (NIST SP 800-38D): incremental and one-shot
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_gcm.h"
#include "common/noxtls_ct.h"

#if NOXTLS_AEAD_HAVE_GCM

#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
#include "noxtls_aes_gcm.h"
#endif

#define GCM_STATE_IDLE  0U
#define GCM_STATE_AAD   1U
#define GCM_STATE_DATA  2U

#define GCM_BLOCK       16U
/** Largest AAD in bytes (2^64 - 1 bits). */
#define GCM_MAX_AAD_BYTES 0x1FFFFFFFFFFFFFFFULL

/** @brief Store a 64-bit big-endian value. */
static void gcm_put_be64(uint8_t *p, uint64_t v)
{
    uint32_t i;

    for (i = 0U; i < 8U; i += 1U) {
        p[i] = (uint8_t)(v >> (56U - (8U * i)));
    }
}

/** @brief Increment the low 32 bits of a counter block (SP 800-38D inc32). */
static void gcm_ctr_inc32(uint8_t *ctr)
{
    uint32_t i = 16U;
    uint32_t carry = 1U;

    while (i > 12U) {
        uint32_t sum;
        i -= 1U;
        sum = (uint32_t)ctr[i] + carry;
        ctr[i] = (uint8_t)sum;
        carry = sum >> 8U;
    }
}

/** @brief Absorb bytes into GHASH, buffering a partial block. */
static void gcm_absorb(noxtls_gcm_context_t *ctx, const uint8_t *data, uint32_t len)
{
    uint32_t off = 0U;

    if (len == 0U) {
        return;
    }

    if (ctx->gbuf_len > 0U) {
        uint32_t need = GCM_BLOCK - ctx->gbuf_len;
        uint32_t take = (len < need) ? len : need;

        noxtls_copy_u8(&ctx->gbuf[ctx->gbuf_len], sizeof(ctx->gbuf) - (size_t)ctx->gbuf_len, data, (size_t)take);
        ctx->gbuf_len += take;
        off += take;
        if (ctx->gbuf_len == GCM_BLOCK) {
            noxtls_ghash_update(ctx->x, &ctx->ghash, ctx->gbuf, 1U);
            ctx->gbuf_len = 0U;
        }
    }

    if ((len - off) >= GCM_BLOCK) {
        uint32_t full_blocks = (len - off) / GCM_BLOCK;

        noxtls_ghash_update(ctx->x, &ctx->ghash, &data[off], full_blocks);
        off += full_blocks * GCM_BLOCK;
    }

    if (off < len) {
        uint32_t rem = len - off;

        noxtls_copy_u8(ctx->gbuf, sizeof(ctx->gbuf), &data[off], (size_t)rem);
        ctx->gbuf_len = rem;
    }
}

/** @brief Zero-pad and absorb the buffered partial block, if any. */
static void gcm_pad(noxtls_gcm_context_t *ctx)
{
    if (ctx->gbuf_len > 0U) {
        noxtls_block_xor(ctx->x, ctx->x, ctx->gbuf, ctx->gbuf_len);
        noxtls_ghash_mul(ctx->x, &ctx->ghash);
        ctx->gbuf_len = 0U;
    }
}

/** @brief Absorb the two 64-bit bit lengths that end a GHASH. */
static void gcm_absorb_lengths(noxtls_gcm_context_t *ctx, uint64_t first_bytes, uint64_t second_bytes)
{
    uint8_t block[GCM_BLOCK];

    gcm_put_be64(&block[0], first_bytes * 8U);
    gcm_put_be64(&block[8], second_bytes * 8U);
    noxtls_block_xor(ctx->x, ctx->x, block, GCM_BLOCK);
    noxtls_ghash_mul(ctx->x, &ctx->ghash);
}

/** @brief Apply the CTR keystream; the ciphertext side is hashed on request. */
static noxtls_return_t gcm_crypt(noxtls_gcm_context_t *ctx, const uint8_t *in, uint8_t *out, uint32_t len,
                                 uint32_t absorb_in, uint32_t absorb_out)
{
    uint32_t off = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    while ((off < len) && (rc == NOXTLS_RETURN_SUCCESS)) {
        if (ctx->ks_used == GCM_BLOCK) {
            rc = noxtls_block_encrypt(&ctx->cipher, ctx->ctr, ctx->ks);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                gcm_ctr_inc32(ctx->ctr);
                ctx->ks_used = 0U;
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t take = GCM_BLOCK - ctx->ks_used;
            if (take > (len - off)) {
                take = len - off;
            }
            if (absorb_in != 0U) {
                gcm_absorb(ctx, &in[off], take);
            }
            noxtls_block_xor(&out[off], &in[off], &ctx->ks[ctx->ks_used], take);
            if (absorb_out != 0U) {
                gcm_absorb(ctx, &out[off], take);
            }
            ctx->ks_used += take;
            off += take;
        }
    }
    return rc;
}

/** @brief Close the hash and produce the full 16-byte tag. */
static void gcm_tag(noxtls_gcm_context_t *ctx, uint8_t *tag16)
{
    gcm_pad(ctx);
    gcm_absorb_lengths(ctx, ctx->aad_len, ctx->data_len);
    noxtls_block_xor(tag16, ctx->x, ctx->ek_j0, GCM_BLOCK);
}

static uint32_t gcm_tag_len_valid(uint32_t tag_len)
{
    return ((tag_len == 4U) || (tag_len == 8U) || ((tag_len >= 12U) && (tag_len <= 16U))) ? 1U : 0U;
}

static uint32_t gcm_cipher_allowed(noxtls_cipher_id_t cipher)
{
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
    (void)cipher;
    return 1U;
#else
    return (cipher != NOXTLS_CIPHER_AES) ? 1U : 0U;
#endif
}

void noxtls_gcm_abort(noxtls_gcm_context_t *ctx)
{
    if (ctx != NULL) {
        noxtls_aead_sink_wipe(&ctx->sink);
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
}

noxtls_return_t noxtls_gcm_init(noxtls_gcm_context_t *ctx, noxtls_cipher_id_t cipher,
                                const uint8_t *key, uint32_t key_len, noxtls_aead_dir_t dir,
                                const uint8_t *iv, uint32_t iv_len)
{
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    if ((key == NULL) || (iv == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((iv_len == 0U) || (dir > NOXTLS_AEAD_DECRYPT_UNVERIFIED)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if (gcm_cipher_allowed(cipher) == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    rc = noxtls_block_key_init(&ctx->cipher, cipher, key, key_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* H = E(K, 0^128); ks doubles as the H buffer. */
        rc = noxtls_block_encrypt(&ctx->cipher, ctx->ks, ctx->ks);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_ghash_key_init(&ctx->ghash, ctx->ks);
        if (iv_len == 12U) {
            noxtls_copy_u8(ctx->ctr, sizeof(ctx->ctr), iv, 12U);
            ctx->ctr[15] = 1U;
        } else {
            gcm_absorb(ctx, iv, iv_len);
            gcm_pad(ctx);
            gcm_absorb_lengths(ctx, 0U, (uint64_t)iv_len);
            noxtls_copy_u8(ctx->ctr, sizeof(ctx->ctr), ctx->x, GCM_BLOCK);
            noxtls_secure_zero(ctx->x, sizeof(ctx->x));
        }
        rc = noxtls_block_encrypt(&ctx->cipher, ctx->ctr, ctx->ek_j0);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        gcm_ctr_inc32(ctx->ctr);
        ctx->ks_used = GCM_BLOCK;
        ctx->dir = dir;
        ctx->state = GCM_STATE_AAD;
    } else {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
    return rc;
}

noxtls_return_t noxtls_gcm_update_aad(noxtls_gcm_context_t *ctx, const uint8_t *aad, uint32_t aad_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if ((aad == NULL) && (aad_len > 0U)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state != GCM_STATE_AAD) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if ((uint64_t)aad_len > (GCM_MAX_AAD_BYTES - ctx->aad_len)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        gcm_absorb(ctx, aad, aad_len);
        ctx->aad_len += aad_len;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_gcm_abort(ctx);
    }
    return rc;
}

noxtls_return_t noxtls_gcm_update(noxtls_gcm_context_t *ctx, const uint8_t *in, uint32_t len, uint8_t *out)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (((in == NULL) || (out == NULL)) && (len > 0U)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == GCM_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if ((uint64_t)len > (NOXTLS_GCM_MAX_DATA_BYTES - ctx->data_len)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        if (ctx->state == GCM_STATE_AAD) {
            gcm_pad(ctx);
            ctx->state = GCM_STATE_DATA;
        }
        if (len > 0U) {
            rc = noxtls_aead_sink_add(&ctx->sink, ctx->dir, out, len);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                rc = gcm_crypt(ctx, in, out, len,
                               (ctx->dir != NOXTLS_AEAD_ENCRYPT) ? 1U : 0U,
                               (ctx->dir == NOXTLS_AEAD_ENCRYPT) ? 1U : 0U);
                ctx->data_len += len;
            }
        }
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_gcm_abort(ctx);
    }
    return rc;
}

noxtls_return_t noxtls_gcm_finish(noxtls_gcm_context_t *ctx, uint8_t *tag, uint32_t tag_len)
{
    uint8_t full[GCM_BLOCK];
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (tag == NULL) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == GCM_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if (ctx->dir != NOXTLS_AEAD_ENCRYPT) {
        rc = NOXTLS_RETURN_INVALID_MODE;
    } else if (gcm_tag_len_valid(tag_len) == 0U) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        gcm_tag(ctx, full);
        noxtls_copy_u8(tag, tag_len, full, tag_len);
        noxtls_secure_zero(full, sizeof(full));
    }
    noxtls_gcm_abort(ctx);
    return rc;
}

noxtls_return_t noxtls_gcm_verify_finish(noxtls_gcm_context_t *ctx, const uint8_t *tag, uint32_t tag_len)
{
    uint8_t full[GCM_BLOCK];
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (tag == NULL) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == GCM_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if (ctx->dir == NOXTLS_AEAD_ENCRYPT) {
        rc = NOXTLS_RETURN_INVALID_MODE;
    } else if (gcm_tag_len_valid(tag_len) == 0U) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        gcm_tag(ctx, full);
        if (noxtls_secret_memcmp(full, tag, (size_t)tag_len) != 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        } else {
            /* Authentic: the plaintext belongs to the caller now. */
            ctx->sink.base = NULL;
        }
        noxtls_secure_zero(full, sizeof(full));
    }
    noxtls_gcm_abort(ctx);
    return rc;
}

#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
/** @brief True when the request fits the accelerated AES-GCM one-shot API. */
static uint32_t gcm_is_aes_oneshot(noxtls_cipher_id_t cipher, uint32_t key_len, uint32_t iv_len, uint32_t tag_len)
{
    return ((cipher == NOXTLS_CIPHER_AES) && (iv_len == 12U) && (tag_len == 16U) &&
            ((key_len == 16U) || (key_len == 24U) || (key_len == 32U))) ? 1U : 0U;
}

static noxtls_aes_type_t gcm_aes_type(uint32_t key_len)
{
    return (noxtls_aes_type_t)((key_len - 16U) / 8U);
}
#endif

/** @brief Shared argument checks of the one-shot functions. */
static noxtls_return_t gcm_oneshot_args(const uint8_t *key, const uint8_t *iv,
                                        const uint8_t *aad, uint32_t aad_len,
                                        const uint8_t *in, const uint8_t *out, uint32_t len,
                                        const uint8_t *tag, uint32_t tag_len)
{
    if ((key == NULL) || (iv == NULL) || (tag == NULL) || ((aad == NULL) && (aad_len > 0U)) ||
        (((in == NULL) || (out == NULL)) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    return (gcm_tag_len_valid(tag_len) != 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_INVALID_PARAM;
}

noxtls_return_t noxtls_gcm_encrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *iv, uint32_t iv_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *plaintext, uint32_t plaintext_len,
                                   uint8_t *ciphertext,
                                   uint8_t *tag, uint32_t tag_len)
{
    noxtls_gcm_context_t ctx;
    noxtls_return_t rc;

    rc = gcm_oneshot_args(key, iv, aad, aad_len, plaintext, ciphertext, plaintext_len, tag, tag_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
    if ((gcm_is_aes_oneshot(cipher, key_len, iv_len, tag_len) != 0U) && (plaintext_len > 0U)) {
        return noxtls_aes_gcm_encrypt(key, gcm_aes_type(key_len), iv, aad, aad_len,
                                      plaintext, plaintext_len, ciphertext, tag);
    }
#endif
    rc = noxtls_gcm_init(&ctx, cipher, key, key_len, NOXTLS_AEAD_ENCRYPT, iv, iv_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_gcm_update_aad(&ctx, aad, aad_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_gcm_update(&ctx, plaintext, plaintext_len, ciphertext);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_gcm_finish(&ctx, tag, tag_len);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ciphertext, (size_t)plaintext_len);
        noxtls_secure_zero(tag, (size_t)tag_len);
    }
    noxtls_gcm_abort(&ctx);
    return rc;
}

noxtls_return_t noxtls_gcm_decrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *iv, uint32_t iv_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *ciphertext, uint32_t ciphertext_len,
                                   const uint8_t *tag, uint32_t tag_len,
                                   uint8_t *plaintext)
{
    noxtls_gcm_context_t ctx;
    uint8_t full[GCM_BLOCK];
    noxtls_return_t rc;

    rc = gcm_oneshot_args(key, iv, aad, aad_len, ciphertext, plaintext, ciphertext_len, tag, tag_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
    if ((gcm_is_aes_oneshot(cipher, key_len, iv_len, tag_len) != 0U) && (ciphertext_len > 0U)) {
        return noxtls_aes_gcm_decrypt(key, gcm_aes_type(key_len), iv, aad, aad_len,
                                      ciphertext, ciphertext_len, tag, plaintext);
    }
#endif
    rc = noxtls_gcm_init(&ctx, cipher, key, key_len, NOXTLS_AEAD_DECRYPT, iv, iv_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_gcm_update_aad(&ctx, aad, aad_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* Authenticate the whole ciphertext before writing any plaintext. */
        gcm_pad(&ctx);
        gcm_absorb(&ctx, ciphertext, ciphertext_len);
        ctx.data_len = ciphertext_len;
        gcm_tag(&ctx, full);
        if (noxtls_secret_memcmp(full, tag, (size_t)tag_len) != 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
        noxtls_secure_zero(full, sizeof(full));
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = gcm_crypt(&ctx, ciphertext, plaintext, ciphertext_len, 0U, 0U);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(plaintext, (size_t)ciphertext_len);
    }
    noxtls_gcm_abort(&ctx);
    return rc;
}

noxtls_return_t noxtls_gmac(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                            const uint8_t *iv, uint32_t iv_len,
                            const uint8_t *data, uint32_t data_len,
                            uint8_t *tag, uint32_t tag_len)
{
    return noxtls_gcm_encrypt(cipher, key, key_len, iv, iv_len, data, data_len, NULL, 0U, NULL, tag, tag_len);
}

noxtls_return_t noxtls_gmac_verify(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *iv, uint32_t iv_len,
                                   const uint8_t *data, uint32_t data_len,
                                   const uint8_t *tag, uint32_t tag_len)
{
    return noxtls_gcm_decrypt(cipher, key, key_len, iv, iv_len, data, data_len, NULL, 0U, tag, tag_len, NULL);
}

#endif /* NOXTLS_AEAD_HAVE_GCM */
