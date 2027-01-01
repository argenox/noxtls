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
* File:    noxtls_esp32_aes_accel.c
* Summary: ESP-IDF AES acceleration hook implementation (ECB, CBC, CTR, GCM)
*
*
*****************************************************************************/

#include <stdint.h>
#include <string.h>

#include "noxtls_aes_accel.h"
#include "noxtls_ct.h"

#if defined(ESP_PLATFORM)
#include "noxtls_esp_hw_accel.h"
#include "soc/soc_caps.h"
#if defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED
#include "aes/esp_aes.h"
#include "aes/esp_aes_gcm.h"

/* Stable values from mbedtls_cipher_id_t / GCM mode (see esp_aes_gcm.h). */
enum {
    NOXTLS_ESP_MBEDTLS_CIPHER_ID_AES = 2,
    NOXTLS_ESP_MBEDTLS_GCM_ENCRYPT = 1
};

#if defined(__has_include)
#if __has_include(<mbedtls/gcm.h>)
#include "mbedtls/gcm.h"
#define NOXTLS_ESP_MBEDTLS_ERR_GCM_AUTH_FAILED MBEDTLS_ERR_GCM_AUTH_FAILED
#else
/* IDF 6 / Mbed TLS 4.x: esp_aes_gcm_auth_decrypt returns PSA_ERROR_INVALID_SIGNATURE. */
#define NOXTLS_ESP_MBEDTLS_ERR_GCM_AUTH_FAILED ((int)-149)
#endif
#else
#include "mbedtls/gcm.h"
#define NOXTLS_ESP_MBEDTLS_ERR_GCM_AUTH_FAILED MBEDTLS_ERR_GCM_AUTH_FAILED
#endif
#endif
#endif

#if defined(ESP_PLATFORM) && defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_AES
/*
 * Every operation uses its own stack context: the key is loaded, used and
 * wiped within the call. There is no process-lifetime key cache and no shared
 * context, so concurrent tasks cannot use each other's key, and no key stays
 * in RAM after the operation. The AES peripheral itself is serialized by
 * ESP-IDF (esp_aes_acquire_hardware inside esp_aes_crypt_*).
 */

/**
 * @brief Map a NoxTLS AES key type to its size in bits.
 *
 * Returns 0 for unknown key types or key sizes not supported by this SoC's
 * hardware AES peripheral (e.g. AES-192 on ESP32-C3/C6/H2/S3/P4).
 *
 * @param[in] type The AES key type.
 * @return The key size in bits, or 0 if unsupported in hardware.
 */
static unsigned noxtls_aes_accel_esp_key_bits(noxtls_aes_type_t type)
{
    unsigned keybits = 0U;

    switch(type) {
        case NOXTLS_AES_128_BIT:
            keybits = 128U;
            break;
        case NOXTLS_AES_192_BIT:
#if !defined(SOC_AES_SUPPORT_AES_192) || SOC_AES_SUPPORT_AES_192
            keybits = 192U;
#else
            keybits = 0U;
#endif
            break;
        case NOXTLS_AES_256_BIT:
            keybits = 256U;
            break;
        default:
            keybits = 0U;
            break;
    }
    return keybits;
}

/**
 * @brief Run ECB over one or more blocks with a single per-call key context.
 *
 * @param[in]  key         The AES key.
 * @param[in]  input       The input blocks.
 * @param[out] output      The output blocks.
 * @param[in]  block_count The number of 16-byte blocks.
 * @param[in]  type        The AES key type.
 * @param[in]  mode        ESP_AES_ENCRYPT or ESP_AES_DECRYPT.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED,
 *         NOXTLS_RETURN_INVALID_KEY_SIZE, or NOXTLS_RETURN_FAILED.
 */
static noxtls_return_t noxtls_aes_accel_esp_ecb(const uint8_t *key,
                                                const uint8_t *input,
                                                uint8_t *output,
                                                uint32_t block_count,
                                                noxtls_aes_type_t type,
                                                int mode)
{
    esp_aes_context ctx;
    unsigned keybits = noxtls_aes_accel_esp_key_bits(type);
    noxtls_return_t ret = NOXTLS_RETURN_SUCCESS;
    uint32_t block;
    int rc;

    if(keybits == 0U) {
        if(type == NOXTLS_AES_192_BIT) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }

    esp_aes_init(&ctx);
    rc = esp_aes_setkey(&ctx, key, keybits);
    if(rc == ERR_ESP_AES_INVALID_KEY_LENGTH) {
        ret = NOXTLS_RETURN_NOT_SUPPORTED;
    } else if(rc != 0) {
        ret = NOXTLS_RETURN_FAILED;
    }

    for(block = 0U; (ret == NOXTLS_RETURN_SUCCESS) && (block < block_count); block++) {
        const uint8_t *in_block = input + ((size_t)block * NOXTLS_AES_BLOCK_LENGTH);
        uint8_t *out_block = output + ((size_t)block * NOXTLS_AES_BLOCK_LENGTH);
        if(esp_aes_crypt_ecb(&ctx, mode, in_block, out_block) != 0) {
            ret = NOXTLS_RETURN_FAILED;
        }
    }
    esp_aes_free(&ctx);
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return ret;
}
#endif

/**
 * @brief Crypt a single block using the ESP hardware AES.
 */
static noxtls_return_t noxtls_aes_accel_esp_crypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type,
                                                        int mode)
{
#if defined(ESP_PLATFORM) && defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_AES
    if(key == NULL || data == NULL || output == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return noxtls_aes_accel_esp_ecb(key, data, output, 1U, type, mode);
#else
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    (void)mode;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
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
#if defined(ESP_PLATFORM) && defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_AES
    return noxtls_aes_accel_esp_crypt_block(key, data, output, type, ESP_AES_ENCRYPT);
#else
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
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
#if defined(ESP_PLATFORM) && defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_AES
    return noxtls_aes_accel_esp_crypt_block(key, data, output, type, ESP_AES_DECRYPT);
#else
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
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
#if defined(ESP_PLATFORM) && defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_AES
    if(key == NULL || input == NULL || output == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(block_count == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(block_count > (UINT32_MAX / NOXTLS_AES_BLOCK_LENGTH)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return noxtls_aes_accel_esp_ecb(key, input, output, block_count, type, ESP_AES_ENCRYPT);
#else
    (void)key;
    (void)input;
    (void)output;
    (void)block_count;
    (void)type;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief DMA-accelerated AES ECB / CBC / CTR mode hook.
 *
 * Uses esp_aes_crypt_cbc() and esp_aes_crypt_ctr() so bulk AES streams run
 * through ESP-IDF hardware DMA rather than one ECB block at a time. Non-block
 * CBC lengths (software zero-padding contract) and unsupported key sizes
 * return NOXTLS_RETURN_NOT_SUPPORTED for clean software fallback.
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
#if defined(ESP_PLATFORM) && defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_AES
    esp_aes_context ctx;
    uint8_t iv_buf[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t stream_block[NOXTLS_AES_BLOCK_LENGTH];
    unsigned keybits;
    int esp_mode;
    int rc;
    noxtls_return_t ret = NOXTLS_RETURN_NOT_SUPPORTED;

    if((key == NULL) || (input == NULL) || (output == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    keybits = noxtls_aes_accel_esp_key_bits(type);
    if(keybits == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    esp_mode = (decrypt != 0U) ? ESP_AES_DECRYPT : ESP_AES_ENCRYPT;

    if(mode == NOXTLS_AES_ACCEL_MODE_ECB) {
        if((len % NOXTLS_AES_BLOCK_LENGTH) != 0U) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        return noxtls_aes_accel_esp_ecb(key, input, output,
                                        len / NOXTLS_AES_BLOCK_LENGTH,
                                        type, esp_mode);
    }

    if(mode == NOXTLS_AES_ACCEL_MODE_CBC) {
        /* Preserve NoxTLS software zero-padding for partial final blocks. */
        if((len % NOXTLS_AES_BLOCK_LENGTH) != 0U) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if(iv != NULL) {
            memcpy(iv_buf, iv, sizeof(iv_buf));
        } else {
            memset(iv_buf, 0, sizeof(iv_buf));
        }

        esp_aes_init(&ctx);
        rc = esp_aes_setkey(&ctx, key, keybits);
        if(rc == 0) {
            rc = esp_aes_crypt_cbc(&ctx, esp_mode, (size_t)len, iv_buf, input, output);
            ret = (rc == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
        } else if(rc == ERR_ESP_AES_INVALID_KEY_LENGTH) {
            ret = NOXTLS_RETURN_NOT_SUPPORTED;
        } else {
            ret = NOXTLS_RETURN_FAILED;
        }
        esp_aes_free(&ctx);
        noxtls_secure_zero(&ctx, sizeof(ctx));
        noxtls_secure_zero(iv_buf, sizeof(iv_buf));
        return ret;
    }

    if(mode == NOXTLS_AES_ACCEL_MODE_CTR) {
        size_t nc_off = 0U;

        if(iv == NULL) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        memcpy(iv_buf, iv, sizeof(iv_buf));
        memset(stream_block, 0, sizeof(stream_block));

        esp_aes_init(&ctx);
        rc = esp_aes_setkey(&ctx, key, keybits);
        if(rc == 0) {
            rc = esp_aes_crypt_ctr(&ctx, (size_t)len, &nc_off,
                                   iv_buf, stream_block, input, output);
            ret = (rc == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
        } else if(rc == ERR_ESP_AES_INVALID_KEY_LENGTH) {
            ret = NOXTLS_RETURN_NOT_SUPPORTED;
        } else {
            ret = NOXTLS_RETURN_FAILED;
        }
        esp_aes_free(&ctx);
        noxtls_secure_zero(&ctx, sizeof(ctx));
        noxtls_secure_zero(iv_buf, sizeof(iv_buf));
        noxtls_secure_zero(stream_block, sizeof(stream_block));
        return ret;
    }

    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    (void)mode;
    (void)decrypt;
    (void)key;
    (void)type;
    (void)iv;
    (void)input;
    (void)len;
    (void)output;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

noxtls_return_t noxtls_aes_ccm_encrypt_accel_port(const uint8_t *key,
                                                  noxtls_aes_type_t type,
                                                  const uint8_t *nonce,
                                                  uint32_t nonce_len,
                                                  const uint8_t *aad,
                                                  uint32_t aad_len,
                                                  const uint8_t *plaintext,
                                                  uint32_t plaintext_len,
                                                  uint8_t *ciphertext,
                                                  uint8_t *tag,
                                                  uint32_t tag_len)
{
    (void)key;
    (void)type;
    (void)nonce;
    (void)nonce_len;
    (void)aad;
    (void)aad_len;
    (void)plaintext;
    (void)plaintext_len;
    (void)ciphertext;
    (void)tag;
    (void)tag_len;
    /* ESP AES peripheral has no dedicated CCM engine; software CCM uses HW AES block hook. */
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

noxtls_return_t noxtls_aes_ccm_decrypt_accel_port(const uint8_t *key,
                                                  noxtls_aes_type_t type,
                                                  const uint8_t *nonce,
                                                  uint32_t nonce_len,
                                                  const uint8_t *aad,
                                                  uint32_t aad_len,
                                                  const uint8_t *ciphertext,
                                                  uint32_t ciphertext_len,
                                                  const uint8_t *tag,
                                                  uint32_t tag_len,
                                                  uint8_t *plaintext)
{
    (void)key;
    (void)type;
    (void)nonce;
    (void)nonce_len;
    (void)aad;
    (void)aad_len;
    (void)ciphertext;
    (void)ciphertext_len;
    (void)tag;
    (void)tag_len;
    (void)plaintext;
    return NOXTLS_RETURN_NOT_SUPPORTED;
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
#if defined(ESP_PLATFORM) && defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_AES
    esp_gcm_context ctx;
    unsigned key_bits;
    int rc;

    if(key == NULL || nonce == NULL || plaintext == NULL || ciphertext == NULL || tag == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    key_bits = noxtls_aes_accel_esp_key_bits(type);
    if(key_bits == 0U) {
        return (type == NOXTLS_AES_192_BIT) ? NOXTLS_RETURN_NOT_SUPPORTED
                                            : NOXTLS_RETURN_INVALID_KEY_SIZE;
    }

    esp_aes_gcm_init(&ctx);
    rc = esp_aes_gcm_setkey(&ctx, NOXTLS_ESP_MBEDTLS_CIPHER_ID_AES, key, key_bits);
    if(rc != 0) {
        esp_aes_gcm_free(&ctx);
        noxtls_secure_zero(&ctx, sizeof(ctx));
        return (rc == ERR_ESP_AES_INVALID_KEY_LENGTH) ? NOXTLS_RETURN_NOT_SUPPORTED
                                                      : NOXTLS_RETURN_FAILED;
    }

    rc = esp_aes_gcm_crypt_and_tag(&ctx, NOXTLS_ESP_MBEDTLS_GCM_ENCRYPT, (size_t)plaintext_len,
                                   nonce, 12U, aad, (size_t)aad_len,
                                   plaintext, ciphertext, 16U, tag);
    esp_aes_gcm_free(&ctx);
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return (rc == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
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
#if defined(ESP_PLATFORM) && defined(SOC_AES_SUPPORTED) && SOC_AES_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_AES
    esp_gcm_context ctx;
    unsigned key_bits;
    int rc;

    if(key == NULL || nonce == NULL || ciphertext == NULL || plaintext == NULL || tag == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    key_bits = noxtls_aes_accel_esp_key_bits(type);
    if(key_bits == 0U) {
        return (type == NOXTLS_AES_192_BIT) ? NOXTLS_RETURN_NOT_SUPPORTED
                                            : NOXTLS_RETURN_INVALID_KEY_SIZE;
    }

    esp_aes_gcm_init(&ctx);
    rc = esp_aes_gcm_setkey(&ctx, NOXTLS_ESP_MBEDTLS_CIPHER_ID_AES, key, key_bits);
    if(rc != 0) {
        esp_aes_gcm_free(&ctx);
        noxtls_secure_zero(&ctx, sizeof(ctx));
        return (rc == ERR_ESP_AES_INVALID_KEY_LENGTH) ? NOXTLS_RETURN_NOT_SUPPORTED
                                                      : NOXTLS_RETURN_FAILED;
    }

    rc = esp_aes_gcm_auth_decrypt(&ctx, (size_t)ciphertext_len, nonce, 12U,
                                  aad, (size_t)aad_len, tag, 16U, ciphertext,
                                  plaintext);
    esp_aes_gcm_free(&ctx);
    noxtls_secure_zero(&ctx, sizeof(ctx));
    if(rc == 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(rc == NOXTLS_ESP_MBEDTLS_ERR_GCM_AUTH_FAILED) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return NOXTLS_RETURN_FAILED;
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
