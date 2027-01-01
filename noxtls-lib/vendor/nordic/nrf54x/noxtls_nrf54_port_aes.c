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
* File:    noxtls_nrf54_port_aes.c
* Summary: NoxTLS AES accelerator ports on the nRF54L CRACEN
*
*****************************************************************************/

/**
 * @file noxtls_nrf54_port_aes.c
 * @brief AES block, ECB / CBC / CTR, GCM and CCM accelerator ports (noxtls_aes_accel.h)
 *        served by the CRACEN BA411.
 * @ingroup noxtls_nrf54
 *
 * Every hook returns NOXTLS_RETURN_NOT_SUPPORTED when the hardware cannot
 * take the request (key size or mode not in the engine, buffer not reachable,
 * CRACEN disabled or in use), so NoxTLS falls back to its software AES. A
 * hardware failure after the output was written is reported as
 * NOXTLS_RETURN_FAILED instead, because the input may already be overwritten.
 */

#include <stddef.h>
#include <string.h>

#include "noxtls_aes.h"
#include "noxtls_aes_accel.h"
#include "common/noxtls_accel_port.h"
#if NOXTLS_PORT_CHACHA20_POLY1305_ACCEL
#include "chacha20/noxtls_chacha20_poly1305.h"
#endif
#include "noxtls_nrf54_aes.h"
#include "noxtls_nrf54_aead.h"

/** @brief AES-128 key bytes. */
#define NOXTLS_NRF54_PORT_KEY_128       16U
/** @brief AES-192 key bytes. */
#define NOXTLS_NRF54_PORT_KEY_192       24U
/** @brief AES-256 key bytes. */
#define NOXTLS_NRF54_PORT_KEY_256       32U
/** @brief GCM tag bytes of the NoxTLS GCM API. */
#define NOXTLS_NRF54_PORT_GCM_TAG       16U

/**
 * @brief Key bytes of an AES key size selector.
 * @internal
 *
 * @param[in] type Selector.
 *
 * @return 16, 24, 32, or 0 for an unknown selector.
 */
static uint32_t noxtls_nrf54_port_key_len(noxtls_aes_type_t type)
{
    uint32_t len = 0U;

    if (type == NOXTLS_AES_128_BIT) {
        len = NOXTLS_NRF54_PORT_KEY_128;
    } else if (type == NOXTLS_AES_192_BIT) {
        len = NOXTLS_NRF54_PORT_KEY_192;
    } else if (type == NOXTLS_AES_256_BIT) {
        len = NOXTLS_NRF54_PORT_KEY_256;
    } else {
        /* Unknown selector. */
    }
    return len;
}

/**
 * @brief Map a backend result of an operation that may have written its output.
 * @internal
 *
 * @param[in] rc Backend result.
 *
 * @return SUCCESS / FAILED (hardware error) / NOT_SUPPORTED (nothing done, use software).
 */
static noxtls_return_t noxtls_nrf54_port_map(noxtls_return_t rc)
{
    noxtls_return_t out = NOXTLS_RETURN_NOT_SUPPORTED;

    if (rc == NOXTLS_RETURN_SUCCESS) {
        out = NOXTLS_RETURN_SUCCESS;
    } else if ((rc == NOXTLS_RETURN_FAILED) || (rc == NOXTLS_RETURN_TIMEOUT)) {
        out = NOXTLS_RETURN_FAILED;
    } else {
        /* Not served by the hardware. */
    }
    return out;
}

/**
 * @brief One ECB block.
 * @internal
 *
 * @param[in]  key     Key.
 * @param[in]  data    Input block.
 * @param[out] output  Output block.
 * @param[in]  type    Key size selector.
 * @param[in]  decrypt Non-zero to decrypt.
 *
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_FAILED (hardware error after the output may have been
 *         written) or NOXTLS_RETURN_NOT_SUPPORTED (nothing done, software computes the block).
 */
static noxtls_return_t noxtls_nrf54_port_block(const uint8_t *key, const uint8_t *data, uint8_t *output,
                                               noxtls_aes_type_t type, uint8_t decrypt)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

#if (NOXTLS_NRF54_CONFIG_AES_MIN_BYTES > NOXTLS_NRF54_AES_BLOCK)
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    (void)decrypt;
#else
    if ((key != NULL) && (data != NULL) && (output != NULL)) {
        /* A job failure may have overwritten an in-place input: report it, never recompute. */
        rc = noxtls_nrf54_port_map(noxtls_nrf54_aes_crypt(NOXTLS_NRF54_AES_ECB, decrypt, key,
                                                          noxtls_nrf54_port_key_len(type), NULL, data, output,
                                                          NOXTLS_NRF54_AES_BLOCK));
    }
#endif
    return rc;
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
    return noxtls_nrf54_port_block(key, data, output, type, 0U);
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
    return noxtls_nrf54_port_block(key, data, output, type, 1U);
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
    noxtls_return_t rc;

    if ((key == NULL) || (input == NULL) || (output == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((block_count > (UINT32_MAX / NOXTLS_NRF54_AES_BLOCK)) ||
               ((block_count * NOXTLS_NRF54_AES_BLOCK) < (uint32_t)NOXTLS_NRF54_CONFIG_AES_MIN_BYTES)) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        rc = noxtls_nrf54_port_map(noxtls_nrf54_aes_crypt(NOXTLS_NRF54_AES_ECB, 0U, key, noxtls_nrf54_port_key_len(type),
                                                          NULL, input, output, block_count * NOXTLS_NRF54_AES_BLOCK));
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
    uint8_t chain[NOXTLS_NRF54_AES_BLOCK] = { 0U };
    noxtls_nrf54_aes_mode_t hw_mode = NOXTLS_NRF54_AES_ECB;

    if (mode == NOXTLS_AES_ACCEL_MODE_CBC) {
        hw_mode = NOXTLS_NRF54_AES_CBC;
    } else if (mode == NOXTLS_AES_ACCEL_MODE_CTR) {
        hw_mode = NOXTLS_NRF54_AES_CTR;
    } else {
        /* ECB. */
    }
    if ((key == NULL) || (input == NULL) || (output == NULL) || (len < (uint32_t)NOXTLS_NRF54_CONFIG_AES_MIN_BYTES) ||
        ((mode == NOXTLS_AES_ACCEL_MODE_CTR) && (iv == NULL)) ||
        ((mode != NOXTLS_AES_ACCEL_MODE_ECB) && (mode != NOXTLS_AES_ACCEL_MODE_CBC) &&
         (mode != NOXTLS_AES_ACCEL_MODE_CTR))) {
        /* Software keeps its own argument semantics and handles small requests. */
    } else {
        if (iv != NULL) {
            (void)memcpy(chain, iv, sizeof(chain));
        }
        rc = noxtls_nrf54_port_map(noxtls_nrf54_aes_crypt(hw_mode, decrypt, key, noxtls_nrf54_port_key_len(type),
                                                          (mode == NOXTLS_AES_ACCEL_MODE_ECB) ? NULL : chain,
                                                          input, output, len));
        noxtls_nrf54_wipe(chain, (uint32_t)sizeof(chain));
    }
    return rc;
}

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
    noxtls_return_t rc = noxtls_nrf54_aead_gcm(0U, key, noxtls_nrf54_port_key_len(type), nonce, aad, aad_len,
                                               plaintext, ciphertext, plaintext_len, tag);

    /* A failed job wipes the output, which is the plaintext when the call is in
     * place (TLS 1.3 records): a software retry would then seal zeros. */
    return noxtls_nrf54_port_map(rc);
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
    uint8_t expected[NOXTLS_NRF54_PORT_GCM_TAG];
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if (tag != NULL) {
        (void)memcpy(expected, tag, sizeof(expected));
        rc = noxtls_nrf54_aead_gcm(1U, key, noxtls_nrf54_port_key_len(type), nonce, aad, aad_len, ciphertext,
                                   plaintext, ciphertext_len, expected);
        noxtls_nrf54_wipe(expected, (uint32_t)sizeof(expected));
    }
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        rc = noxtls_nrf54_port_map(rc);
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
    return noxtls_nrf54_port_map(noxtls_nrf54_aead_ccm(0U, key, noxtls_nrf54_port_key_len(type), nonce, nonce_len, aad,
                                                       aad_len, plaintext, ciphertext, plaintext_len, tag, tag_len));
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
    uint8_t expected[NOXTLS_NRF54_AEAD_TAG_MAX];
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((tag != NULL) && (tag_len <= sizeof(expected))) {
        (void)memcpy(expected, tag, tag_len);
        rc = noxtls_nrf54_aead_ccm(1U, key, noxtls_nrf54_port_key_len(type), nonce, nonce_len, aad, aad_len,
                                   ciphertext, plaintext, ciphertext_len, expected, tag_len);
        noxtls_nrf54_wipe(expected, (uint32_t)sizeof(expected));
        if (rc != NOXTLS_RETURN_BAD_DATA) {
            rc = noxtls_nrf54_port_map(rc);
        }
    }
    return rc;
}

#if NOXTLS_PORT_AES_CMAC_ACCEL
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

    if ((key != NULL) && (mac != NULL) && ((msg != NULL) || (msg_len == 0U)) &&
        (msg_len >= (uint32_t)NOXTLS_NRF54_CONFIG_AES_MIN_BYTES)) {
        rc = noxtls_nrf54_port_map(noxtls_nrf54_aes_cmac(key, noxtls_nrf54_port_key_len(type), msg, msg_len, mac));
    }
    return rc;
}
#endif

#if NOXTLS_PORT_CHACHA20_POLY1305_ACCEL
/**
 * @brief Chacha20 poly1305 encrypt accel port.
 * @param key Parameter key.
 * @param nonce Parameter nonce.
 * @param aad Parameter aad.
 * @param aad_len Parameter aad_len.
 * @param plaintext Parameter plaintext.
 * @param plaintext_len Parameter plaintext_len.
 * @param ciphertext Parameter ciphertext.
 * @param tag Parameter tag.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_chacha20_poly1305_encrypt_accel_port(const uint8_t *key,
                                                            const uint8_t *nonce,
                                                            const uint8_t *aad,
                                                            uint32_t aad_len,
                                                            const uint8_t *plaintext,
                                                            uint32_t plaintext_len,
                                                            uint8_t *ciphertext,
                                                            uint8_t *tag)
{
    return noxtls_nrf54_port_map(noxtls_nrf54_aead_chachapoly(0U, key, nonce, aad, aad_len, plaintext, ciphertext,
                                                              plaintext_len, tag));
}

/**
 * @brief Chacha20 poly1305 decrypt accel port.
 * @param key Parameter key.
 * @param nonce Parameter nonce.
 * @param aad Parameter aad.
 * @param aad_len Parameter aad_len.
 * @param ciphertext Parameter ciphertext.
 * @param ciphertext_len Parameter ciphertext_len.
 * @param tag Parameter tag.
 * @param plaintext Parameter plaintext.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_chacha20_poly1305_decrypt_accel_port(const uint8_t *key,
                                                            const uint8_t *nonce,
                                                            const uint8_t *aad,
                                                            uint32_t aad_len,
                                                            const uint8_t *ciphertext,
                                                            uint32_t ciphertext_len,
                                                            const uint8_t *tag,
                                                            uint8_t *plaintext)
{
    uint8_t expected[NOXTLS_NRF54_AEAD_TAG_MAX];
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if (tag != NULL) {
        (void)memcpy(expected, tag, sizeof(expected));
        rc = noxtls_nrf54_aead_chachapoly(1U, key, nonce, aad, aad_len, ciphertext, plaintext, ciphertext_len, expected);
        noxtls_nrf54_wipe(expected, (uint32_t)sizeof(expected));
    }
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        rc = noxtls_nrf54_port_map(rc);
    }
    return rc;
}
#endif
