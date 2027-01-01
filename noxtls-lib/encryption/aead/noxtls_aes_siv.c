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
* File:    noxtls_aes_siv.c
* Summary: AES-SIV (RFC 5297)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_aes_siv.h"

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV

#include "noxtls_block128.h"
#include "common/noxtls_ct.h"

/** @brief One-call CMAC. */
static noxtls_return_t siv_cmac(const noxtls_block_key_t *bk, const uint8_t *data, uint32_t len, uint8_t *mac)
{
    noxtls_omac_t omac;
    noxtls_return_t rc;

    noxtls_omac_init(&omac, bk);
    rc = noxtls_omac_update(&omac, data, len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_omac_final(&omac, mac);
    }
    noxtls_secure_zero(&omac, sizeof(omac));
    return rc;
}

/** @brief S2V of RFC 5297 section 2.4 with the plaintext as last string. */
static noxtls_return_t siv_s2v(const noxtls_block_key_t *bk,
                               const noxtls_aes_siv_ad_t *ad, uint32_t ad_count,
                               const uint8_t *plaintext, uint32_t len, uint8_t *v)
{
    uint8_t d[NOXTLS_BLOCK128_BYTES];
    uint8_t mac[NOXTLS_BLOCK128_BYTES];
    uint8_t t[NOXTLS_BLOCK128_BYTES];
    noxtls_omac_t omac;
    uint32_t i;
    noxtls_return_t rc;

    noxtls_secure_zero(t, sizeof(t));
    rc = siv_cmac(bk, t, NOXTLS_BLOCK128_BYTES, d);
    for (i = 0U; (i < ad_count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        rc = siv_cmac(bk, ad[i].data, ad[i].len, mac);
        noxtls_block_dbl(d);
        noxtls_block_xor(d, d, mac, NOXTLS_BLOCK128_BYTES);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_omac_init(&omac, bk);
        if (len >= NOXTLS_BLOCK128_BYTES) {
            /* T = Sn xorend D */
            const uint32_t head = len - NOXTLS_BLOCK128_BYTES;

            rc = noxtls_omac_update(&omac, plaintext, head);
            noxtls_block_xor(t, &plaintext[head], d, NOXTLS_BLOCK128_BYTES);
        } else {
            /* T = dbl(D) xor pad(Sn) */
            noxtls_block_dbl(d);
            if (len > 0U) {
                noxtls_copy_u8(t, sizeof(t), plaintext, len);
            }
            t[len] = 0x80U;
            noxtls_block_xor(t, t, d, NOXTLS_BLOCK128_BYTES);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_omac_update(&omac, t, NOXTLS_BLOCK128_BYTES);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_omac_final(&omac, v);
        }
        noxtls_secure_zero(&omac, sizeof(omac));
    }
    noxtls_secure_zero(d, sizeof(d));
    noxtls_secure_zero(mac, sizeof(mac));
    noxtls_secure_zero(t, sizeof(t));
    return rc;
}

/** @brief CTR keyed with K2, starting at V with bits 63 and 31 cleared. */
static noxtls_return_t siv_ctr(const noxtls_block_key_t *bk, const uint8_t *v,
                               const uint8_t *in, uint8_t *out, uint32_t len)
{
    uint8_t q[NOXTLS_BLOCK128_BYTES];
    uint8_t ks[NOXTLS_BLOCK128_BYTES];
    uint32_t off = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_copy_u8(q, sizeof(q), v, sizeof(q));
    q[8] &= 0x7FU;
    q[12] &= 0x7FU;
    while ((off < len) && (rc == NOXTLS_RETURN_SUCCESS)) {
        const uint32_t take = ((len - off) < NOXTLS_BLOCK128_BYTES) ? (len - off) : NOXTLS_BLOCK128_BYTES;

        rc = noxtls_block_encrypt(bk, q, ks);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t i = NOXTLS_BLOCK128_BYTES;
            uint32_t carry = 1U;

            noxtls_block_xor(&out[off], &in[off], ks, take);
            off += take;
            while (i > 0U) {
                uint32_t sum;
                i -= 1U;
                sum = (uint32_t)q[i] + carry;
                q[i] = (uint8_t)sum;
                carry = sum >> 8U;
            }
        }
    }
    noxtls_secure_zero(ks, sizeof(ks));
    return rc;
}

/** @brief Argument checks and expansion of the two keys. */
static noxtls_return_t siv_setup(noxtls_block_key_t *mac_key, noxtls_block_key_t *ctr_key,
                                 const uint8_t *key, uint32_t key_len,
                                 const noxtls_aes_siv_ad_t *ad, uint32_t ad_count,
                                 const uint8_t *siv, const uint8_t *in, const uint8_t *out, uint32_t len)
{
    uint32_t i;
    noxtls_return_t rc;

    if ((key == NULL) || (siv == NULL) || ((ad == NULL) && (ad_count > 0U)) ||
        (((in == NULL) || (out == NULL)) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ad_count > NOXTLS_AES_SIV_MAX_AD) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    for (i = 0U; i < ad_count; i += 1U) {
        if ((ad[i].data == NULL) && (ad[i].len > 0U)) {
            return NOXTLS_RETURN_NULL;
        }
    }
    if ((key_len != 32U) && (key_len != 48U) && (key_len != 64U)) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }
    rc = noxtls_block_key_init(mac_key, NOXTLS_CIPHER_AES, key, key_len / 2U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_block_key_init(ctr_key, NOXTLS_CIPHER_AES, &key[key_len / 2U], key_len / 2U);
    }
    return rc;
}

noxtls_return_t noxtls_aes_siv_encrypt(const uint8_t *key, uint32_t key_len,
                                       const noxtls_aes_siv_ad_t *ad, uint32_t ad_count,
                                       const uint8_t *plaintext, uint32_t len,
                                       uint8_t *siv, uint8_t *ciphertext)
{
    noxtls_block_key_t mac_key;
    noxtls_block_key_t ctr_key;
    uint8_t v[NOXTLS_BLOCK128_BYTES];
    noxtls_return_t rc;

    noxtls_secure_zero(&mac_key, sizeof(mac_key));
    noxtls_secure_zero(&ctr_key, sizeof(ctr_key));
    rc = siv_setup(&mac_key, &ctr_key, key, key_len, ad, ad_count, siv, plaintext, ciphertext, len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = siv_s2v(&mac_key, ad, ad_count, plaintext, len, v);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = siv_ctr(&ctr_key, v, plaintext, ciphertext, len);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(siv, NOXTLS_AES_SIV_IV_BYTES, v, sizeof(v));
        } else {
            noxtls_secure_zero(siv, NOXTLS_AES_SIV_IV_BYTES);
            noxtls_secure_zero(ciphertext, (size_t)len);
        }
    }
    noxtls_secure_zero(&mac_key, sizeof(mac_key));
    noxtls_secure_zero(&ctr_key, sizeof(ctr_key));
    noxtls_secure_zero(v, sizeof(v));
    return rc;
}

noxtls_return_t noxtls_aes_siv_decrypt(const uint8_t *key, uint32_t key_len,
                                       const noxtls_aes_siv_ad_t *ad, uint32_t ad_count,
                                       const uint8_t *siv,
                                       const uint8_t *ciphertext, uint32_t len,
                                       uint8_t *plaintext)
{
    noxtls_block_key_t mac_key;
    noxtls_block_key_t ctr_key;
    uint8_t v[NOXTLS_BLOCK128_BYTES];
    noxtls_return_t rc;

    noxtls_secure_zero(&mac_key, sizeof(mac_key));
    noxtls_secure_zero(&ctr_key, sizeof(ctr_key));
    rc = siv_setup(&mac_key, &ctr_key, key, key_len, ad, ad_count, siv, ciphertext, plaintext, len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = siv_ctr(&ctr_key, siv, ciphertext, plaintext, len);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = siv_s2v(&mac_key, ad, ad_count, plaintext, len, v);
        }
        int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_secret_memcmp(v, siv, sizeof(v)) != 0) ? 1 : 0;
        }
        if(matched != 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(plaintext, (size_t)len);
        }
    }
    noxtls_secure_zero(&mac_key, sizeof(mac_key));
    noxtls_secure_zero(&ctr_key, sizeof(ctr_key));
    noxtls_secure_zero(v, sizeof(v));
    return rc;
}

#endif /* NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV */
