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
* File:    noxtls_cc31x_port_aes.c
* Summary: NoxTLS AES accelerator ports on Nordic CryptoCell-310 / 312 DMA
*
*****************************************************************************/

/**
 * @file noxtls_cc31x_port_aes.c
 * @brief AES block, ECB/CBC/CTR, CMAC, CCM, and GCM hooks backed by the
 *        clean-room CryptoCell-310/312 bulk DMA driver.
 *
 * Small payloads (< NOXTLS_CC31X_AES_MIN_BYTES) and single-block ECB calls
 * intentionally return NOXTLS_RETURN_NOT_SUPPORTED so NoxTLS's Thumb-2
 * software AES serves them at lower latency than DMA setup overhead.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_aes.h"
#include "noxtls_aes_accel.h"
#include "noxtls_cc31x_dma.h"
#include "noxtls_ct.h"
#if NOXTLS_FEATURE_AES_GCM
#include "aead/noxtls_ghash.h"
#endif

/** @brief AES-128 key length in bytes. */
#define CC31X_PORT_KEY_128  16U
/** @brief AES-192 key length in bytes. */
#define CC31X_PORT_KEY_192  24U
/** @brief AES-256 key length in bytes. */
#define CC31X_PORT_KEY_256  32U

/**
 * @brief Cc31x port key len.
 * @internal
 * @param type Parameter type.
 * @return Operation result or status value.
 */
static uint32_t cc31x_port_key_len(noxtls_aes_type_t type)
{
    uint32_t len = 0U;

    if (type == NOXTLS_AES_128_BIT) {
        len = CC31X_PORT_KEY_128;
    } else if (type == NOXTLS_AES_192_BIT) {
        len = CC31X_PORT_KEY_192;
    } else if (type == NOXTLS_AES_256_BIT) {
        len = CC31X_PORT_KEY_256;
    } else {
        /* Unknown selector. */
    }
    return len;
}

/**
 * @brief Aes accel port encrypt block.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_accel_port_encrypt_block(const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type)
{
    /* Single 16-byte AES blocks are faster in Cortex-M Thumb-2 SW than CC31x DMA setup. */
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Aes accel port decrypt block.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_accel_port_decrypt_block(const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type)
{
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Aes accel port encrypt blocks.
 * @param key Parameter key.
 * @param input Parameter input.
 * @param output Parameter output.
 * @param block_count Parameter block_count.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_accel_port_encrypt_blocks(const uint8_t *key,
                                                      const uint8_t *input,
                                                      uint8_t *output,
                                                      uint32_t block_count,
                                                      noxtls_aes_type_t type)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint32_t key_len = cc31x_port_key_len(type);

    if ((key == NULL) || (input == NULL) || (output == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((key_len == 0U) ||
               (block_count > (UINT32_MAX / NOXTLS_CC31X_AES_BLOCK_BYTES)) ||
               ((block_count * NOXTLS_CC31X_AES_BLOCK_BYTES) < NOXTLS_CC31X_AES_MIN_BYTES)) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        rc = noxtls_cc31x_aes_crypt_dma(NOXTLS_CC31X_AES_OP_ECB, 0U, key, key_len, NULL,
                                        input, output, block_count * NOXTLS_CC31X_AES_BLOCK_BYTES);
    }
    return rc;
}

/**
 * @brief Aes mode accel port.
 * @param mode Parameter mode.
 * @param decrypt Parameter decrypt.
 * @param key Parameter key.
 * @param type Parameter type.
 * @param iv Parameter iv.
 * @param input Parameter input.
 * @param len Parameter len.
 * @param output Parameter output.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_mode_accel_port(noxtls_aes_accel_mode_t mode,
                                            uint8_t decrypt,
                                            const uint8_t *key,
                                            noxtls_aes_type_t type,
                                            const uint8_t *iv,
                                            const uint8_t *input,
                                            uint32_t len,
                                            uint8_t *output)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint32_t key_len = cc31x_port_key_len(type);

    if ((key != NULL) && (input != NULL) && (output != NULL) &&
        (key_len != 0U) && (len >= NOXTLS_CC31X_AES_MIN_BYTES)) {
        noxtls_cc31x_aes_op_t op = NOXTLS_CC31X_AES_OP_ECB;
        uint8_t valid_mode = 1U;

        if (mode == NOXTLS_AES_ACCEL_MODE_ECB) {
            op = NOXTLS_CC31X_AES_OP_ECB;
        } else if (mode == NOXTLS_AES_ACCEL_MODE_CBC) {
            op = NOXTLS_CC31X_AES_OP_CBC;
        } else if (mode == NOXTLS_AES_ACCEL_MODE_CTR) {
            op = NOXTLS_CC31X_AES_OP_CTR;
        } else {
            valid_mode = 0U;
        }

        if (valid_mode != 0U) {
            rc = noxtls_cc31x_aes_crypt_dma(op, decrypt, key, key_len, iv, input, output, len);
        }
    }
    return rc;
}

/**
 * @brief Aes cmac accel port.
 * @param key Parameter key.
 * @param type Parameter type.
 * @param msg Parameter msg.
 * @param msg_len Parameter msg_len.
 * @param mac Parameter mac.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_cmac_accel_port(const uint8_t *key,
                                           noxtls_aes_type_t type,
                                           const uint8_t *msg,
                                           uint32_t msg_len,
                                           uint8_t *mac)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint32_t key_len = cc31x_port_key_len(type);

    if ((key != NULL) && (mac != NULL) && (msg != NULL) &&
        (key_len != 0U) && (msg_len >= NOXTLS_CC31X_AES_MIN_BYTES)) {
        rc = noxtls_cc31x_aes_cmac_dma(key, key_len, msg, msg_len, mac);
    }
    return rc;
}

/**
 * @brief Aes ccm encrypt accel port.
 * @param key Parameter key.
 * @param type Parameter type.
 * @param nonce Parameter nonce.
 * @param nonce_len Parameter nonce_len.
 * @param aad Parameter aad.
 * @param aad_len Parameter aad_len.
 * @param plaintext Parameter plaintext.
 * @param plaintext_len Parameter plaintext_len.
 * @param ciphertext Parameter ciphertext.
 * @param tag Parameter tag.
 * @param tag_len Parameter tag_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_ccm_encrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type,
                                                  const uint8_t *nonce, uint32_t nonce_len,
                                                  const uint8_t *aad, uint32_t aad_len,
                                                  const uint8_t *plaintext, uint32_t plaintext_len,
                                                  uint8_t *ciphertext,
                                                  uint8_t *tag, uint32_t tag_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint32_t key_len = cc31x_port_key_len(type);

    if ((key_len != 0U) && (plaintext_len >= NOXTLS_CC31X_AES_MIN_BYTES)) {
        rc = noxtls_cc31x_aes_ccm_dma(0U, key, key_len, nonce, nonce_len, aad, aad_len,
                                      plaintext, ciphertext, plaintext_len, tag, tag_len);
    }
    return rc;
}

/**
 * @brief Aes ccm decrypt accel port.
 * @param key Parameter key.
 * @param type Parameter type.
 * @param nonce Parameter nonce.
 * @param nonce_len Parameter nonce_len.
 * @param aad Parameter aad.
 * @param aad_len Parameter aad_len.
 * @param ciphertext Parameter ciphertext.
 * @param ciphertext_len Parameter ciphertext_len.
 * @param tag Parameter tag.
 * @param tag_len Parameter tag_len.
 * @param plaintext Parameter plaintext.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_ccm_decrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type,
                                                  const uint8_t *nonce, uint32_t nonce_len,
                                                  const uint8_t *aad, uint32_t aad_len,
                                                  const uint8_t *ciphertext, uint32_t ciphertext_len,
                                                  const uint8_t *tag, uint32_t tag_len,
                                                  uint8_t *plaintext)
{
    uint8_t expected[NOXTLS_CC31X_AES_BLOCK_BYTES];
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint32_t key_len = cc31x_port_key_len(type);

    if ((key_len != 0U) && (tag != NULL) && (tag_len <= sizeof(expected)) &&
        (ciphertext_len >= NOXTLS_CC31X_AES_MIN_BYTES)) {
        (void)memcpy(expected, tag, (size_t)tag_len);
        rc = noxtls_cc31x_aes_ccm_dma(1U, key, key_len, nonce, nonce_len, aad, aad_len,
                                      ciphertext, plaintext, ciphertext_len, expected, tag_len);
        noxtls_secure_zero(expected, sizeof(expected));
    }
    return rc;
}

#if NOXTLS_FEATURE_AES_GCM
/**
 * @brief Cc31x gcm store be64.
 * @internal
 * @param p Parameter p.
 * @param v Parameter v.
 */
static void cc31x_gcm_store_be64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 56U);
    p[1] = (uint8_t)(v >> 48U);
    p[2] = (uint8_t)(v >> 40U);
    p[3] = (uint8_t)(v >> 32U);
    p[4] = (uint8_t)(v >> 24U);
    p[5] = (uint8_t)(v >> 16U);
    p[6] = (uint8_t)(v >> 8U);
    p[7] = (uint8_t)v;
}

/**
 * @brief Cc31x gcm ghash bytes.
 * @internal
 * @param x Parameter x.
 * @param gkey Parameter gkey.
 * @param data Parameter data.
 * @param len Parameter len.
 */
static void cc31x_gcm_ghash_bytes(uint8_t x[NOXTLS_CC31X_AES_BLOCK_BYTES],
                                  const noxtls_ghash_key_t *gkey,
                                  const uint8_t *data,
                                  uint32_t len)
{
    uint32_t full_blocks = len / NOXTLS_CC31X_AES_BLOCK_BYTES;
    uint32_t offset = full_blocks * NOXTLS_CC31X_AES_BLOCK_BYTES;

    if (full_blocks > 0U) {
        noxtls_ghash_update(x, gkey, data, full_blocks);
    }
    if (offset < len) {
        uint8_t tail[NOXTLS_CC31X_AES_BLOCK_BYTES] = { 0U };
        uint32_t rem = len - offset;
        uint32_t i = 0U;

        (void)memcpy(tail, &data[offset], (size_t)rem);
        for (i = 0U; i < NOXTLS_CC31X_AES_BLOCK_BYTES; i += 1U) {
            x[i] = (uint8_t)(x[i] ^ tail[i]);
        }
        noxtls_ghash_mul(x, gkey);
        noxtls_secure_zero(tail, sizeof(tail));
    }
}

/**
 * @brief Cc31x gcm ghash finalize.
 * @internal
 * @param x Parameter x.
 * @param gkey Parameter gkey.
 * @param aad_bits Parameter aad_bits.
 * @param data_bits Parameter data_bits.
 */
static void cc31x_gcm_ghash_finalize(uint8_t x[NOXTLS_CC31X_AES_BLOCK_BYTES],
                                     const noxtls_ghash_key_t *gkey,
                                     uint64_t aad_bits,
                                     uint64_t data_bits)
{
    uint8_t len_blk[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint32_t i = 0U;

    cc31x_gcm_store_be64(&len_blk[0], aad_bits);
    cc31x_gcm_store_be64(&len_blk[8], data_bits);
    for (i = 0U; i < NOXTLS_CC31X_AES_BLOCK_BYTES; i += 1U) {
        x[i] = (uint8_t)(x[i] ^ len_blk[i]);
    }
    noxtls_ghash_mul(x, gkey);
}
#endif /* NOXTLS_FEATURE_AES_GCM */

/**
 * @brief Aes gcm encrypt accel port.
 * @param key Parameter key.
 * @param type Parameter type.
 * @param nonce Parameter nonce.
 * @param aad Parameter aad.
 * @param aad_len Parameter aad_len.
 * @param plaintext Parameter plaintext.
 * @param plaintext_len Parameter plaintext_len.
 * @param ciphertext Parameter ciphertext.
 * @param tag Parameter tag.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_gcm_encrypt_accel_port(const uint8_t *key,
                                                   noxtls_aes_type_t type,
                                                   const uint8_t *nonce,
                                                   const uint8_t *aad,
                                                   uint32_t aad_len,
                                                   const uint8_t *plaintext,
                                                   uint32_t plaintext_len,
                                                   uint8_t *ciphertext,
                                                   uint8_t *tag)
{
#if NOXTLS_FEATURE_AES_GCM
    noxtls_ghash_key_t gkey;
    uint8_t j0[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t h[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t s0[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t x[NOXTLS_CC31X_AES_BLOCK_BYTES] = { 0U };
    uint32_t key_len = cc31x_port_key_len(type);
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((key == NULL) || (nonce == NULL) || (plaintext == NULL) || (ciphertext == NULL) || (tag == NULL) ||
        (key_len == 0U) || (plaintext_len < NOXTLS_CC31X_AES_MIN_BYTES)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    (void)memcpy(j0, nonce, 12U);
    j0[12] = 0x00U;
    j0[13] = 0x00U;
    j0[14] = 0x00U;
    j0[15] = 0x01U;

    rc = noxtls_cc31x_aes_gcm_ctr_dma(key, key_len, j0, h, s0, plaintext, ciphertext, plaintext_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t i;
        noxtls_ghash_key_init(&gkey, h);
        if ((aad != NULL) && (aad_len > 0U)) {
            cc31x_gcm_ghash_bytes(x, &gkey, aad, aad_len);
        }
        cc31x_gcm_ghash_bytes(x, &gkey, ciphertext, plaintext_len);
        cc31x_gcm_ghash_finalize(x, &gkey, ((uint64_t)aad_len) * 8ULL, ((uint64_t)plaintext_len) * 8ULL);
        for (i = 0U; i < NOXTLS_CC31X_AES_BLOCK_BYTES; i += 1U) {
            tag[i] = (uint8_t)(x[i] ^ s0[i]);
        }
        noxtls_secure_zero(&gkey, sizeof(gkey));
    }

    noxtls_secure_zero(j0, sizeof(j0));
    noxtls_secure_zero(h, sizeof(h));
    noxtls_secure_zero(s0, sizeof(s0));
    noxtls_secure_zero(x, sizeof(x));
    return rc;
#else
    (void)key;
    (void)type;
    (void)nonce;
    (void)aad;
    (void)aad_len;
    (void)plaintext;
    (void)plaintext_len;
    (void)ciphertext;
    (void)tag;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Aes gcm decrypt accel port.
 * @param key Parameter key.
 * @param type Parameter type.
 * @param nonce Parameter nonce.
 * @param aad Parameter aad.
 * @param aad_len Parameter aad_len.
 * @param ciphertext Parameter ciphertext.
 * @param ciphertext_len Parameter ciphertext_len.
 * @param tag Parameter tag.
 * @param plaintext Parameter plaintext.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_gcm_decrypt_accel_port(const uint8_t *key,
                                                   noxtls_aes_type_t type,
                                                   const uint8_t *nonce,
                                                   const uint8_t *aad,
                                                   uint32_t aad_len,
                                                   const uint8_t *ciphertext,
                                                   uint32_t ciphertext_len,
                                                   const uint8_t *tag,
                                                   uint8_t *plaintext)
{
#if NOXTLS_FEATURE_AES_GCM
    noxtls_ghash_key_t gkey;
    uint8_t j0[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t h[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t s0[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t x[NOXTLS_CC31X_AES_BLOCK_BYTES] = { 0U };
    uint8_t expected[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint32_t key_len = cc31x_port_key_len(type);
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((key == NULL) || (nonce == NULL) || (ciphertext == NULL) || (tag == NULL) || (plaintext == NULL) ||
        (key_len == 0U) || (ciphertext_len < NOXTLS_CC31X_AES_MIN_BYTES)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    (void)memcpy(j0, nonce, 12U);
    j0[12] = 0x00U;
    j0[13] = 0x00U;
    j0[14] = 0x00U;
    j0[15] = 0x01U;

    /* Authenticate ciphertext BEFORE releasing any plaintext to output. */
    rc = noxtls_cc31x_aes_gcm_ctr_dma(key, key_len, j0, h, s0, NULL, NULL, 0U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t i;
        noxtls_ghash_key_init(&gkey, h);
        if ((aad != NULL) && (aad_len > 0U)) {
            cc31x_gcm_ghash_bytes(x, &gkey, aad, aad_len);
        }
        cc31x_gcm_ghash_bytes(x, &gkey, ciphertext, ciphertext_len);
        cc31x_gcm_ghash_finalize(x, &gkey, ((uint64_t)aad_len) * 8ULL, ((uint64_t)ciphertext_len) * 8ULL);
        for (i = 0U; i < NOXTLS_CC31X_AES_BLOCK_BYTES; i += 1U) {
            expected[i] = (uint8_t)(x[i] ^ s0[i]);
        }
        noxtls_secure_zero(&gkey, sizeof(gkey));

        if (noxtls_secret_memcmp(expected, tag, NOXTLS_CC31X_AES_BLOCK_BYTES) != 0) {
            noxtls_secure_zero(plaintext, (size_t)ciphertext_len);
            rc = NOXTLS_RETURN_BAD_DATA;
        } else {
            rc = noxtls_cc31x_aes_gcm_ctr_dma(key, key_len, j0, NULL, NULL, ciphertext, plaintext, ciphertext_len);
        }
    }

    noxtls_secure_zero(j0, sizeof(j0));
    noxtls_secure_zero(h, sizeof(h));
    noxtls_secure_zero(s0, sizeof(s0));
    noxtls_secure_zero(x, sizeof(x));
    noxtls_secure_zero(expected, sizeof(expected));
    return rc;
#else
    (void)key;
    (void)type;
    (void)nonce;
    (void)aad;
    (void)aad_len;
    (void)ciphertext;
    (void)ciphertext_len;
    (void)tag;
    (void)plaintext;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
