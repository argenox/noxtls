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
* File:    noxtls_aes_gcm.c
* Summary: AES-GCM mode implementation
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <string.h>
#include "noxtls_aes_gcm.h"
#if NOXTLS_FEATURE_CRYPTO_HOOKS
#include "common/noxtls_crypto_provider.h"
#endif
#include "noxtls_aes_internal.h"
#include "noxtls_aes_accel.h"
#include "../aead/noxtls_ghash.h"
#include "noxtls_common.h"
#include "common/noxtls_ct.h"
#include "noxtls_ct.h"

#if NOXTLS_FEATURE_AES_GCM

/**
 * @brief Increment the counter
 *
 * @param counter is the counter to increment
 *
 * @return None.
 */
static void gcm_inc32(uint8_t *counter)
{
    uint32_t n = (((uint32_t)counter[12]) << 24U)
               | (((uint32_t)counter[13]) << 16U)
               | (((uint32_t)counter[14]) << 8U)
               | ((uint32_t)counter[15]);
    n += 1U;
    counter[12] = (uint8_t)(n >> 24U);
    counter[13] = (uint8_t)(n >> 16U);
    counter[14] = (uint8_t)(n >> 8U);
    counter[15] = (uint8_t)n;
}

static void gcm_xor(uint8_t *out, const uint8_t *a, const uint8_t *b)
{
    uint32_t i = 0U;
    for (i = 0U; i < 16U; i += 1U) {
        out[i] = (uint8_t)(a[i] ^ b[i]);
    }
}

static void gcm_xor_inplace(uint8_t *out, const uint8_t *in)
{
    noxtls_aes_xor_block(out, out, in);
}

static void gcm_xor_stream_partial(uint8_t *out, const uint8_t *in, const uint8_t *stream, uint32_t len)
{
    uint32_t i = 0U;
    for (i = 0U; i < len; i += 1U) {
        out[i] = (uint8_t)(in[i] ^ stream[i]);
    }
}

/** Bytes in a GCM/GHASH block. */
#define NOXTLS_GCM_BLOCK_BYTES          16U

/**
 * @brief Store a uint64 as big-endian bytes.
 * @param p Destination pointer (8 bytes).
 * @param v Value to store.
 * @return None.
 */
static void gcm_store_be64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)v;
}

/**
 * @brief Update GHASH state with additional authenticated data or ciphertext.
 * @param x Running GHASH state.
 * @param key Per-operation GHASH key.
 * @param data Input bytes.
 * @param len Input length in bytes.
 * @return None.
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static void ghash_update(uint8_t *x,
                         const noxtls_ghash_key_t *key,
                         const uint8_t *data,
                         uint32_t len)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    uint8_t block[NOXTLS_GCM_BLOCK_BYTES];
    uint32_t full_blocks = len / NOXTLS_GCM_BLOCK_BYTES;
    uint32_t offset = full_blocks * NOXTLS_GCM_BLOCK_BYTES;

    if (full_blocks > 0U) {
        noxtls_ghash_update(x, key, data, full_blocks);
    }

    if (offset < len) {
        uint32_t take = len - offset;
        noxtls_secure_zero(block, (size_t)(sizeof(block)));
        noxtls_copy_u8((uint8_t *)(void *)(block), (size_t)(take), (const uint8_t *)(const void *)(&data[offset]), (size_t)(take));
        gcm_xor_inplace(x, block);
        noxtls_ghash_mul(x, key);
        noxtls_secure_zero(block, (size_t)(sizeof(block)));
    }
}

/**
 * @brief Finalize GHASH with AAD and ciphertext bit lengths.
 * @param x Running GHASH state.
 * @param key Per-operation GHASH key.
 * @param aad_bits AAD length in bits.
 * @param data_bits Ciphertext/plaintext length in bits.
 * @return None.
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static void ghash_finalize(uint8_t *x,
                           const noxtls_ghash_key_t *key,
                           uint64_t aad_bits,
                           uint64_t data_bits)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    uint8_t len_block[NOXTLS_GCM_BLOCK_BYTES];

    gcm_store_be64(&len_block[0U], aad_bits);
    gcm_store_be64(&len_block[8U], data_bits);
    gcm_xor_inplace(x, len_block);
    noxtls_ghash_mul(x, key);
}

/**
 * @brief Encrypt one block with the prepared AES context.
 *
 * @param ctx Prepared AES context
 * @param in is the input block
 * @param out is the output block
 *
 * @return NOXTLS_RETURN_SUCCESS or the block backend error.
 */
static noxtls_return_t aes_block(const noxtls_aes_context_t *ctx, const uint8_t *in, uint8_t *out)
{
    /* Prefer the configured block backend (STM32/nRF port, AES-NI, â€¦) so
     * HW builds accelerate GCM CTR/GHASH keystream, not only H7 full-AEAD. */
    return noxtls_aes_encrypt_block_ctx_nowipe_internal(ctx, in, out);
}

/**
 * @brief Per-call GCM working state, kept together so one wipe clears it all.
 */
typedef struct
{
    noxtls_aes_context_t aes;   /* expanded key schedule */
    noxtls_ghash_key_t ghash;      /* GHASH key (table or H) */
    uint8_t j0[16];             /* pre-counter block */
    uint8_t ctr[16];            /* running counter block */
    uint8_t s[16];              /* keystream / tag mask */
    uint8_t x[16];              /* GHASH accumulator */
} gcm_work_t;

/**
 * @brief Derive H and the GHASH key, set up J0, the counter and X (absorbing AAD).
 *
 * @param w Work area with a prepared AES context (wiped by the caller on every exit path).
 * @param nonce 96-bit IV
 * @param aad Additional data (may be NULL when aad_len is 0)
 * @param aad_len Additional data length
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
static noxtls_return_t gcm_setup(gcm_work_t *w, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len)
{
    noxtls_return_t rc;

    /* H = E(K, 0^128); s doubles as the H buffer and is wiped below. */
    noxtls_secure_zero(w->s, sizeof(w->s));
    rc = aes_block(&w->aes, w->s, w->s);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_ghash_key_init(&w->ghash, w->s);
        noxtls_secure_zero(w->s, sizeof(w->s));

        noxtls_copy_u8(w->j0, sizeof(w->j0), nonce, 12U);
        w->j0[12] = 0x00U;
        w->j0[13] = 0x00U;
        w->j0[14] = 0x00U;
        w->j0[15] = 0x01U;
        noxtls_copy_u8(w->ctr, sizeof(w->ctr), w->j0, 16U);
        (void)gcm_inc32(w->ctr);

        noxtls_secure_zero(w->x, sizeof(w->x));
        if ((aad != NULL) && (aad_len > 0U)) {
            ghash_update(w->x, &w->ghash, aad, aad_len);
        }
    }
    return rc;
}

/**
 * @brief CTR-encrypt/decrypt @p len bytes from @p in to @p out.
 *
 * Exact aliasing (out == in) is safe: every output byte is written only after
 * the input byte at the same position has been read. When @p ghash_out is
 * non-zero the produced bytes (ciphertext) are absorbed into GHASH.
 */
static noxtls_return_t gcm_ctr_crypt(gcm_work_t *w, const uint8_t *in, uint8_t *out, uint32_t len,
                                     uint8_t ghash_out)
{
#if (NOXTLS_FEATURE_AES_ACCEL_NI || NOXTLS_FEATURE_AES_ACCEL_APPLE)
#define GCM_CTR_BATCH_BLOCKS 8U
#else
#define GCM_CTR_BATCH_BLOCKS 4U
#endif
    /* Counter blocks of one group of up to GCM_CTR_BATCH_BLOCKS blocks, encrypted in place. */
    uint8_t stream[GCM_CTR_BATCH_BLOCKS * NOXTLS_GCM_BLOCK_BYTES];
    uint32_t offset = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    while ((rc == NOXTLS_RETURN_SUCCESS) && (offset < len)) {
        uint32_t remain = (uint32_t)(len - offset);
        uint32_t blocks = (remain + (NOXTLS_GCM_BLOCK_BYTES - 1U)) / NOXTLS_GCM_BLOCK_BYTES;
        uint32_t take = 0U;
        uint32_t b = 0U;
        uint32_t done = 0U;

        if (blocks > GCM_CTR_BATCH_BLOCKS) {
            blocks = GCM_CTR_BATCH_BLOCKS;
        }
        take = blocks * NOXTLS_GCM_BLOCK_BYTES;
        if (take > remain) {
            take = remain;
        }
        for (b = 0U; b < blocks; b += 1U) {
            (void)memcpy(&stream[(size_t)b * NOXTLS_GCM_BLOCK_BYTES], w->ctr, NOXTLS_GCM_BLOCK_BYTES);
            (void)gcm_inc32(w->ctr);
        }
        rc = noxtls_aes_encrypt_blocks_ctx_nowipe_internal(&w->aes, stream, stream, blocks);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            for (done = 0U; (done + NOXTLS_GCM_BLOCK_BYTES) <= take; done += NOXTLS_GCM_BLOCK_BYTES) {
                noxtls_aes_xor_block(&out[offset + done], &in[offset + done], &stream[done]);
            }
            if (done < take) {
                gcm_xor_stream_partial(&out[offset + done], &in[offset + done], &stream[done], take - done);
            }
            if (ghash_out != 0U) {
                ghash_update(w->x, &w->ghash, &out[offset], take);
            }
            offset += take;
        }
    }
    noxtls_secure_zero(stream, sizeof(stream));
    return rc;
}

/**
 * @brief Encrypt the data
 *
 * @param key is the key to use
 * @param type is the type of the key
 * @param nonce is the nonce to use
 * @param aad is the AAD to use
 * @param aad_len is the length of the AAD
 * @param plaintext is the plaintext to encrypt
 * @param plaintext_len is the length of the plaintext
 * @param ciphertext is the ciphertext to encrypt
 * @param tag is the tag to use
 *
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
noxtls_return_t noxtls_aes_gcm_encrypt(const uint8_t *key, noxtls_aes_type_t type,
                    const uint8_t *nonce,
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *plaintext, uint32_t plaintext_len,
                    uint8_t *ciphertext,
                    uint8_t *tag)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    gcm_work_t w;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((key == NULL) || (nonce == NULL) || (plaintext == NULL) || (ciphertext == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((aad == NULL) && (aad_len > 0U)) {
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_FEATURE_CRYPTO_HOOKS
    {
        const noxtls_crypto_hooks_t *hooks = noxtls_crypto_get_hooks();

        if (hooks->aes_gcm_encrypt != NULL) {
            const noxtls_return_t hook_result = hooks->aes_gcm_encrypt(hooks->ctx, key, 16U + (8U * (uint32_t)type), nonce, aad, aad_len,
                                                               plaintext, plaintext_len, ciphertext, tag);

            if (hook_result == NOXTLS_RETURN_SUCCESS) {
                return hook_result;
            }
            if (hook_result != NOXTLS_RETURN_NOT_SUPPORTED) {
                noxtls_secure_zero(ciphertext, plaintext_len);
                noxtls_secure_zero(tag, 16U);
                return hook_result;
            }
        }
    }
#endif

    {
        const noxtls_return_t port_result = noxtls_aes_gcm_encrypt_accel_port(
            key, type, nonce, aad, aad_len, plaintext, plaintext_len, ciphertext, tag);
        if (port_result == NOXTLS_RETURN_SUCCESS) {
            return port_result;
        }

        if (port_result != NOXTLS_RETURN_NOT_SUPPORTED) {
            noxtls_secure_zero(ciphertext, plaintext_len);
            noxtls_secure_zero(tag, 16U);
            return port_result;
        }
    }

    noxtls_secure_zero(&w, sizeof(w));
    rc = noxtls_aes_prepare_context(&w.aes, key, type);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        /* Key-size errors return before any output is written. */
        noxtls_secure_zero(&w, sizeof(w));
        return rc;
    }
    rc = gcm_setup(&w, nonce, aad, aad_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = gcm_ctr_crypt(&w, plaintext, ciphertext, plaintext_len, 1U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)ghash_finalize(w.x, &w.ghash, ((uint64_t)aad_len) * 8U, ((uint64_t)plaintext_len) * 8U);
        rc = aes_block(&w.aes, w.j0, w.s);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)gcm_xor(tag, w.x, w.s);
    } else {
        /* Never leave partial ciphertext or a tag behind. */
        noxtls_secure_zero(ciphertext, plaintext_len);
        noxtls_secure_zero(tag, 16U);
    }
    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(&w, sizeof(w));
    return rc;
}

/**
 * @brief Decrypt the data
 *
 * @param key is the key to use
 * @param type is the type of the key
 * @param nonce is the nonce to use
 * @param aad is the AAD to use
 * @param aad_len is the length of the AAD
 * @param ciphertext is the ciphertext to decrypt
 * @param ciphertext_len is the length of the ciphertext
 * @param tag is the tag to use
 * @param plaintext is the plaintext to decrypt
 *
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_BAD_DATA on auth failure
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
noxtls_return_t noxtls_aes_gcm_decrypt(const uint8_t *key, noxtls_aes_type_t type,
                    const uint8_t *nonce,
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *ciphertext, uint32_t ciphertext_len,
                    const uint8_t *tag,
                    uint8_t *plaintext)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    gcm_work_t w;
    uint8_t expected_tag[16];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((key == NULL) || (nonce == NULL) || (ciphertext == NULL) || (plaintext == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((aad == NULL) && (aad_len > 0U)) {
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_FEATURE_CRYPTO_HOOKS
    {
        const noxtls_crypto_hooks_t *hooks = noxtls_crypto_get_hooks();

        if (hooks->aes_gcm_decrypt != NULL) {
            const noxtls_return_t hook_result = hooks->aes_gcm_decrypt(hooks->ctx, key, 16U + (8U * (uint32_t)type), nonce, aad, aad_len,
                                                               ciphertext, ciphertext_len, tag, plaintext);

            if (hook_result == NOXTLS_RETURN_SUCCESS) {
                return hook_result;
            }
            if (hook_result != NOXTLS_RETURN_NOT_SUPPORTED) {
                noxtls_secure_zero(plaintext, ciphertext_len);
                return hook_result;
            }
        }
    }
#endif

    {
        noxtls_return_t port_rc = noxtls_aes_gcm_decrypt_accel_port(key, type, nonce, aad, aad_len,
                                                                     ciphertext, ciphertext_len, tag, plaintext);
        if (port_rc == NOXTLS_RETURN_SUCCESS) {
            return port_rc;
        }

        if (port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            noxtls_secure_zero(plaintext, ciphertext_len);
            return port_rc;
        }
    }

    noxtls_secure_zero(&w, sizeof(w));
    noxtls_secure_zero(expected_tag, sizeof(expected_tag));
    rc = noxtls_aes_prepare_context(&w.aes, key, type);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        /* Key-size errors return before any output is written. */
        noxtls_secure_zero(&w, sizeof(w));
        return rc;
    }
    rc = gcm_setup(&w, nonce, aad, aad_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* Authenticate the whole ciphertext before releasing any plaintext. */
        ghash_update(w.x, &w.ghash, ciphertext, ciphertext_len);
        (void)ghash_finalize(w.x, &w.ghash, ((uint64_t)aad_len) * 8U, ((uint64_t)ciphertext_len) * 8U);
        rc = aes_block(&w.aes, w.j0, w.s);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)gcm_xor(expected_tag, w.x, w.s);
        if (noxtls_secret_memcmp(expected_tag, tag, (size_t)(16)) != 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = gcm_ctr_crypt(&w, ciphertext, plaintext, ciphertext_len, 0U);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        /* Authentication or block failure: release no plaintext. */
        noxtls_secure_zero(plaintext, ciphertext_len);
    }
    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(&w, sizeof(w));
    noxtls_secure_zero(expected_tag, sizeof(expected_tag));
    return rc;
}

#endif /* NOXTLS_FEATURE_AES_GCM */
