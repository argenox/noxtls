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
* File:    noxtls_ccm.c
* Summary: CCM (NIST SP 800-38C) and CCM* (IEEE 802.15.4)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_ccm.h"
#include "common/noxtls_ct.h"

#if NOXTLS_AEAD_HAVE_CCM

#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
#include "noxtls_aes_ccm.h"
#endif

#define CCM_STATE_IDLE  0U
#define CCM_STATE_AAD   1U
#define CCM_STATE_DATA  2U

#define CCM_BLOCK       16U

/** @brief Absorb bytes into the CBC-MAC. */
static noxtls_return_t ccm_absorb(noxtls_ccm_context_t *ctx, const uint8_t *data, uint32_t len)
{
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    for (i = 0U; (i < len) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        ctx->mac[ctx->mac_fill] ^= data[i];
        ctx->mac_fill += 1U;
        if (ctx->mac_fill == CCM_BLOCK) {
            rc = noxtls_block_encrypt(&ctx->cipher, ctx->mac, ctx->mac);
            ctx->mac_fill = 0U;
        }
    }
    return rc;
}

/** @brief Zero-pad the CBC-MAC input to a block boundary. */
static noxtls_return_t ccm_pad(noxtls_ccm_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx->mac_fill > 0U) {
        rc = noxtls_block_encrypt(&ctx->cipher, ctx->mac, ctx->mac);
        ctx->mac_fill = 0U;
    }
    return rc;
}

/** @brief Increment the l-byte counter at the end of the counter block. */
static void ccm_ctr_inc(uint8_t *ctr, uint32_t l)
{
    uint32_t i = 16U;
    uint32_t carry = 1U;

    while (i > (16U - l)) {
        uint32_t sum;
        i -= 1U;
        sum = (uint32_t)ctr[i] + carry;
        ctr[i] = (uint8_t)sum;
        carry = sum >> 8U;
    }
}

/** @brief Write a big-endian 32-bit value into the last bytes of a field. */
static void ccm_put_len(uint8_t *field, uint32_t field_len, uint32_t value)
{
    uint32_t i;

    for (i = 0U; i < field_len; i += 1U) {
        uint32_t shift = 8U * (field_len - 1U - i);
        field[i] = (shift < 32U) ? (uint8_t)(value >> shift) : 0U;
    }
}

static uint32_t ccm_tag_len_valid(uint32_t tag_len, uint32_t star)
{
    uint32_t ok;

    if (star != 0U) {
        ok = ((tag_len == 0U) || (tag_len == 4U) || (tag_len == 8U) || (tag_len == 16U)) ? 1U : 0U;
    } else {
        ok = ((tag_len >= 4U) && (tag_len <= 16U) && ((tag_len & 1U) == 0U)) ? 1U : 0U;
    }
    return ok;
}

static uint32_t ccm_cipher_allowed(noxtls_cipher_id_t cipher)
{
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
    (void)cipher;
    return 1U;
#else
    return (cipher != NOXTLS_CIPHER_AES) ? 1U : 0U;
#endif
}

void noxtls_ccm_abort(noxtls_ccm_context_t *ctx)
{
    if (ctx != NULL) {
        noxtls_aead_sink_wipe(&ctx->sink);
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
}

/** @brief Set up key, counter and CBC-MAC header. tag_len 0 = CCM* encryption only. */
static noxtls_return_t ccm_start(noxtls_ccm_context_t *ctx, noxtls_cipher_id_t cipher,
                                 const uint8_t *key, uint32_t key_len, noxtls_aead_dir_t dir,
                                 const uint8_t *nonce, uint32_t nonce_len,
                                 uint32_t aad_len, uint32_t data_len, uint32_t tag_len)
{
    uint8_t b0[CCM_BLOCK];
    uint8_t header[6];
    uint32_t header_len = 0U;
    uint32_t l;
    noxtls_return_t rc;

    noxtls_secure_zero(ctx, sizeof(*ctx));
    if ((key == NULL) || (nonce == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((nonce_len < 7U) || (nonce_len > 13U) || (dir > NOXTLS_AEAD_DECRYPT_UNVERIFIED)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    l = 15U - nonce_len;
    if ((l < 4U) && (data_len >= ((uint32_t)1U << (8U * l)))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if (ccm_cipher_allowed(cipher) == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    rc = noxtls_block_key_init(&ctx->cipher, cipher, key, key_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->dir = dir;
    ctx->l = l;
    ctx->tag_len = tag_len;
    ctx->data_left = data_len;
    ctx->aad_left = (tag_len == 0U) ? 0U : aad_len;
    ctx->ks_used = CCM_BLOCK;
    ctx->state = CCM_STATE_AAD;

    ctx->ctr[0] = (uint8_t)(l - 1U);
    noxtls_copy_u8(&ctx->ctr[1], sizeof(ctx->ctr) - 1U, nonce, nonce_len);
    rc = noxtls_block_encrypt(&ctx->cipher, ctx->ctr, ctx->s0);
    ccm_ctr_inc(ctx->ctr, l);

    if ((rc == NOXTLS_RETURN_SUCCESS) && (tag_len != 0U)) {
        noxtls_secure_zero(b0, sizeof(b0));
        b0[0] = (uint8_t)(((aad_len > 0U) ? 0x40U : 0U) | (((tag_len - 2U) / 2U) << 3U) | (l - 1U));
        noxtls_copy_u8(&b0[1], sizeof(b0) - 1U, nonce, nonce_len);
        ccm_put_len(&b0[16U - l], l, data_len);
        rc = ccm_absorb(ctx, b0, CCM_BLOCK);

        if ((rc == NOXTLS_RETURN_SUCCESS) && (aad_len > 0U)) {
            if (aad_len < 0xFF00U) {
                ccm_put_len(header, 2U, aad_len);
                header_len = 2U;
            } else {
                header[0] = 0xFFU;
                header[1] = 0xFEU;
                ccm_put_len(&header[2], 4U, aad_len);
                header_len = 6U;
            }
            rc = ccm_absorb(ctx, header, header_len);
        }
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
    return rc;
}

noxtls_return_t noxtls_ccm_init(noxtls_ccm_context_t *ctx, noxtls_cipher_id_t cipher,
                                const uint8_t *key, uint32_t key_len, noxtls_aead_dir_t dir,
                                const uint8_t *nonce, uint32_t nonce_len,
                                uint32_t aad_len, uint32_t data_len, uint32_t tag_len)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (ccm_tag_len_valid(tag_len, 0U) == 0U) {
        noxtls_secure_zero(ctx, sizeof(*ctx));
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return ccm_start(ctx, cipher, key, key_len, dir, nonce, nonce_len, aad_len, data_len, tag_len);
}

noxtls_return_t noxtls_ccm_update_aad(noxtls_ccm_context_t *ctx, const uint8_t *aad, uint32_t aad_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if ((aad == NULL) && (aad_len > 0U)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state != CCM_STATE_AAD) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if (aad_len > ctx->aad_left) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        ctx->aad_left -= aad_len;
        rc = ccm_absorb(ctx, aad, aad_len);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_ccm_abort(ctx);
    }
    return rc;
}

/** @brief Leave the AAD phase: all declared AAD must have arrived. */
static noxtls_return_t ccm_begin_data(noxtls_ccm_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx->state == CCM_STATE_AAD) {
        if (ctx->aad_left != 0U) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        } else {
            rc = ccm_pad(ctx);
            ctx->state = CCM_STATE_DATA;
        }
    }
    return rc;
}

/** @brief CTR transform plus CBC-MAC of the plaintext. */
static noxtls_return_t ccm_crypt(noxtls_ccm_context_t *ctx, const uint8_t *in, uint8_t *out, uint32_t len)
{
    uint32_t off = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    while ((off < len) && (rc == NOXTLS_RETURN_SUCCESS)) {
        if (ctx->ks_used == CCM_BLOCK) {
            rc = noxtls_block_encrypt(&ctx->cipher, ctx->ctr, ctx->ks);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                ccm_ctr_inc(ctx->ctr, ctx->l);
                ctx->ks_used = 0U;
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t take = CCM_BLOCK - ctx->ks_used;
            if (take > (len - off)) {
                take = len - off;
            }
            /* The MAC covers the plaintext: read it before an in-place write. */
            if ((ctx->tag_len != 0U) && (ctx->dir == NOXTLS_AEAD_ENCRYPT)) {
                rc = ccm_absorb(ctx, &in[off], take);
            }
            noxtls_block_xor(&out[off], &in[off], &ctx->ks[ctx->ks_used], take);
            if ((rc == NOXTLS_RETURN_SUCCESS) && (ctx->tag_len != 0U) && (ctx->dir != NOXTLS_AEAD_ENCRYPT)) {
                rc = ccm_absorb(ctx, &out[off], take);
            }
            ctx->ks_used += take;
            off += take;
        }
    }
    return rc;
}

noxtls_return_t noxtls_ccm_update(noxtls_ccm_context_t *ctx, const uint8_t *in, uint32_t len, uint8_t *out)
{
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (((in == NULL) || (out == NULL)) && (len > 0U)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == CCM_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if (len > ctx->data_left) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        rc = ccm_begin_data(ctx);
        if ((rc == NOXTLS_RETURN_SUCCESS) && (len > 0U)) {
            rc = noxtls_aead_sink_add(&ctx->sink, ctx->dir, out, len);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                ctx->data_left -= len;
                rc = ccm_crypt(ctx, in, out, len);
            }
        }
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_ccm_abort(ctx);
    }
    return rc;
}

/** @brief Check completeness and produce the full 16-byte tag value. */
static noxtls_return_t ccm_tag(noxtls_ccm_context_t *ctx, uint8_t *tag16)
{
    noxtls_return_t rc = ccm_begin_data(ctx);

    if ((rc == NOXTLS_RETURN_SUCCESS) && (ctx->data_left != 0U)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ccm_pad(ctx);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_block_xor(tag16, ctx->mac, ctx->s0, CCM_BLOCK);
    }
    return rc;
}

noxtls_return_t noxtls_ccm_finish(noxtls_ccm_context_t *ctx, uint8_t *tag, uint32_t tag_len)
{
    uint8_t full[CCM_BLOCK];
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (tag == NULL) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == CCM_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if (ctx->dir != NOXTLS_AEAD_ENCRYPT) {
        rc = NOXTLS_RETURN_INVALID_MODE;
    } else if (tag_len != ctx->tag_len) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        rc = ccm_tag(ctx, full);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(tag, tag_len, full, tag_len);
        }
        noxtls_secure_zero(full, sizeof(full));
    }
    noxtls_ccm_abort(ctx);
    return rc;
}

noxtls_return_t noxtls_ccm_verify_finish(noxtls_ccm_context_t *ctx, const uint8_t *tag, uint32_t tag_len)
{
    uint8_t full[CCM_BLOCK];
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (tag == NULL) {
        rc = NOXTLS_RETURN_NULL;
    } else if (ctx->state == CCM_STATE_IDLE) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    } else if (ctx->dir == NOXTLS_AEAD_ENCRYPT) {
        rc = NOXTLS_RETURN_INVALID_MODE;
    } else if (tag_len != ctx->tag_len) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        rc = ccm_tag(ctx, full);
        int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_secret_memcmp(full, tag, (size_t)tag_len) != 0) ? 1 : 0;
        }
        if(matched != 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            ctx->sink.base = NULL;
        }
        noxtls_secure_zero(full, sizeof(full));
    }
    noxtls_ccm_abort(ctx);
    return rc;
}

/** @brief One-shot worker for CCM and CCM* in either direction. */
static noxtls_return_t ccm_oneshot(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *nonce, uint32_t nonce_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *in, uint32_t len, uint8_t *out,
                                   uint8_t *tag_out, const uint8_t *tag_in, uint32_t tag_len,
                                   noxtls_aead_dir_t dir)
{
    noxtls_ccm_context_t ctx;
    noxtls_return_t rc;

    if (((aad == NULL) && (aad_len > 0U)) || (((in == NULL) || (out == NULL)) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
    if ((cipher == NOXTLS_CIPHER_AES) && (tag_len != 0U) && (len > 0U) &&
        ((key_len == 16U) || (key_len == 24U) || (key_len == 32U))) {
        const noxtls_aes_type_t type = (noxtls_aes_type_t)((key_len - 16U) / 8U);
        if (dir == NOXTLS_AEAD_ENCRYPT) {
            return noxtls_aes_ccm_encrypt(key, type, nonce, nonce_len, aad, aad_len, in, len, out, tag_out, tag_len);
        }
        return noxtls_aes_ccm_decrypt(key, type, nonce, nonce_len, aad, aad_len, in, len, tag_in, tag_len, out);
    }
#endif
    rc = ccm_start(&ctx, cipher, key, key_len, dir, nonce, nonce_len, aad_len, len, tag_len);
    if ((rc == NOXTLS_RETURN_SUCCESS) && (tag_len != 0U)) {
        rc = noxtls_ccm_update_aad(&ctx, aad, aad_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ccm_update(&ctx, in, len, out);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (tag_len == 0U) {
            /* CCM* encryption-only: there is nothing to verify. */
            ctx.sink.base = NULL;
        } else if (dir == NOXTLS_AEAD_ENCRYPT) {
            rc = noxtls_ccm_finish(&ctx, tag_out, tag_len);
        } else {
            rc = noxtls_ccm_verify_finish(&ctx, tag_in, tag_len);
        }
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)len);
        if (tag_out != NULL) {
            noxtls_secure_zero(tag_out, (size_t)tag_len);
        }
    }
    noxtls_ccm_abort(&ctx);
    return rc;
}

noxtls_return_t noxtls_ccm_encrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *nonce, uint32_t nonce_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *plaintext, uint32_t plaintext_len,
                                   uint8_t *ciphertext,
                                   uint8_t *tag, uint32_t tag_len)
{
    if ((key == NULL) || (nonce == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (ccm_tag_len_valid(tag_len, 0U) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return ccm_oneshot(cipher, key, key_len, nonce, nonce_len, aad, aad_len, plaintext, plaintext_len,
                       ciphertext, tag, NULL, tag_len, NOXTLS_AEAD_ENCRYPT);
}

noxtls_return_t noxtls_ccm_decrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *nonce, uint32_t nonce_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *ciphertext, uint32_t ciphertext_len,
                                   const uint8_t *tag, uint32_t tag_len,
                                   uint8_t *plaintext)
{
    if ((key == NULL) || (nonce == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (ccm_tag_len_valid(tag_len, 0U) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return ccm_oneshot(cipher, key, key_len, nonce, nonce_len, aad, aad_len, ciphertext, ciphertext_len,
                       plaintext, NULL, tag, tag_len, NOXTLS_AEAD_DECRYPT);
}

noxtls_return_t noxtls_ccm_star_encrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                        const uint8_t *nonce, uint32_t nonce_len,
                                        const uint8_t *aad, uint32_t aad_len,
                                        const uint8_t *plaintext, uint32_t plaintext_len,
                                        uint8_t *ciphertext,
                                        uint8_t *tag, uint32_t tag_len)
{
    if ((key == NULL) || (nonce == NULL) || ((tag == NULL) && (tag_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ccm_tag_len_valid(tag_len, 1U) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return ccm_oneshot(cipher, key, key_len, nonce, nonce_len, aad, aad_len, plaintext, plaintext_len,
                       ciphertext, tag, NULL, tag_len, NOXTLS_AEAD_ENCRYPT);
}

noxtls_return_t noxtls_ccm_star_decrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                        const uint8_t *nonce, uint32_t nonce_len,
                                        const uint8_t *aad, uint32_t aad_len,
                                        const uint8_t *ciphertext, uint32_t ciphertext_len,
                                        const uint8_t *tag, uint32_t tag_len,
                                        uint8_t *plaintext)
{
    if ((key == NULL) || (nonce == NULL) || ((tag == NULL) && (tag_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ccm_tag_len_valid(tag_len, 1U) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return ccm_oneshot(cipher, key, key_len, nonce, nonce_len, aad, aad_len, ciphertext, ciphertext_len,
                       plaintext, NULL, tag, tag_len, NOXTLS_AEAD_DECRYPT);
}

#endif /* NOXTLS_AEAD_HAVE_CCM */
