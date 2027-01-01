/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_aes_accel_cc13xx_port.c
* Summary: Synchronous original CC13xx callback AES block port
*****************************************************************************/
/**
 * @file noxtls_aes_accel_cc13xx_port.c
 * @brief Stage AES block outputs and propagate native accelerator failures.
 *
 * Compiled when NOXTLS_FEATURE_CC13XX_AES_ACCEL (or the umbrella
 * NOXTLS_FEATURE_CC13XX_HW_ACCEL) is enabled. A busy or unbound AES engine
 * returns NOXTLS_RETURN_NOT_SUPPORTED so the AES core uses software.
 * @ingroup noxtls_cc13xx_crypto
 */
#include "noxtls_aes_accel.h"
#include "noxtls_cc13xx_crypto.h"
#include "noxtls_memory.h"
#include "noxtls_ct.h"
#include <string.h>

/**
 * @brief Map FIPS 197 (2023) Section 3 key sizes without truncation.
 * @internal
 *
 * @param[in] type Existing AES key type.
 *
 * @return Key bytes or zero for an invalid selector.
 */
static uint32_t cc13xx_key_length(noxtls_aes_type_t type)
{
    switch (type) {
        case NOXTLS_AES_128_BIT:
            return NOXTLS_CC13XX_AES128_KEY_BYTES;
        case NOXTLS_AES_192_BIT:
            return NOXTLS_CC13XX_AES192_KEY_BYTES;
        case NOXTLS_AES_256_BIT:
            return NOXTLS_CC13XX_AES256_KEY_BYTES;
        default:
            return 0U;
    }
}

/**
 * @brief Copy one block only after callback success, then erase staging.
 * @internal
 *
 * @param[in] decrypt True for decryption.
 * @param[in] key AES key bytes.
 * @param[in] input Readable input block; exact in-place operation is allowed.
 * @param[out] output Output block, unchanged on callback failure.
 * @param[in] type AES key type.
 *
 * @return Actual callback status or malformed-input status.
 */
static noxtls_return_t cc13xx_block(bool decrypt, const uint8_t *key,
    const uint8_t *input, uint8_t *output, noxtls_aes_type_t type)
{
    uint8_t staged[NOXTLS_CC13XX_AES_BLOCK_BYTES] = {0};
    const uint32_t key_length = cc13xx_key_length(type);
    noxtls_return_t result;
    if ((key == NULL) || (input == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if (key_length == 0U) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }

    result = noxtls_cc13xx_aes_block(decrypt, key, key_length, input, staged);
    if (result == NOXTLS_RETURN_SUCCESS) {
        (void)memcpy(output, staged, sizeof(staged));
    }

    noxtls_secure_zero(staged, sizeof(staged));
    return result;
}

/** @copydoc noxtls_aes_accel_port_encrypt_block */
noxtls_return_t noxtls_aes_accel_port_encrypt_block(const uint8_t *key,
    const uint8_t *data, uint8_t *output, noxtls_aes_type_t type)
{
    return cc13xx_block(false, key, data, output, type);
}

/** @copydoc noxtls_aes_accel_port_decrypt_block */
noxtls_return_t noxtls_aes_accel_port_decrypt_block(const uint8_t *key,
    const uint8_t *data, uint8_t *output, noxtls_aes_type_t type)
{
    return cc13xx_block(true, key, data, output, type);
}

/** @copydoc noxtls_aes_accel_port_encrypt_blocks */
noxtls_return_t noxtls_aes_accel_port_encrypt_blocks(const uint8_t *key,
    const uint8_t *input, uint8_t *output, uint32_t block_count, noxtls_aes_type_t type)
{
    const uint32_t key_length = cc13xx_key_length(type);
    if ((key == NULL) || (input == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if (key_length == 0U) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }

    if (block_count > NOXTLS_CC13XX_AES_MAX_BLOCKS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* The binding holds the AES engine for the whole batch, so a busy engine
     * is reported only before progress, where software fallback is safe. */
    return noxtls_cc13xx_aes_blocks(false, key, key_length, input, output, block_count);
}

/** @copydoc noxtls_aes_gcm_encrypt_accel_port */
noxtls_return_t noxtls_aes_gcm_encrypt_accel_port(const uint8_t *key,
    noxtls_aes_type_t type, const uint8_t nonce[12], const uint8_t *aad,
    uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len,
    uint8_t *ciphertext, uint8_t tag[16])
{
    const uint32_t length = cc13xx_key_length(type);
    if (length == 0U) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }

    const noxtls_cc13xx_gcm_request_t request = {key, length, nonce, aad, aad_len,
        plaintext, ciphertext, plaintext_len, tag, NULL, false};
    return noxtls_cc13xx_aes_gcm(&request);
}

/** @copydoc noxtls_aes_gcm_decrypt_accel_port */
noxtls_return_t noxtls_aes_gcm_decrypt_accel_port(const uint8_t *key,
    noxtls_aes_type_t type, const uint8_t nonce[12], const uint8_t *aad,
    uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len,
    const uint8_t tag[16], uint8_t *plaintext)
{
    const uint32_t length = cc13xx_key_length(type);
    if (length == 0U) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }

    const noxtls_cc13xx_gcm_request_t request = {key, length, nonce, aad, aad_len,
        ciphertext, plaintext, ciphertext_len, NULL, tag, true};
    return noxtls_cc13xx_aes_gcm(&request);
}

/**
 * @brief CC13xx port stub for hardware-accelerated AES modes (unsupported).
 * @param mode AES mode identifier.
 * @param decrypt Non-zero for decryption, zero for encryption.
 * @param key Pointer to the key bytes.
 * @param type AES key size selector.
 * @param iv Pointer to the initialization vector.
 * @param input Pointer to the input buffer.
 * @param len Input length in bytes.
 * @param output Pointer to the output buffer.
 * @return NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_aes_mode_accel_port(noxtls_aes_accel_mode_t mode, uint8_t decrypt,
    const uint8_t *key, noxtls_aes_type_t type, const uint8_t *iv,
    const uint8_t *input, uint32_t len, uint8_t *output)
{
    (void)mode; (void)decrypt; (void)key; (void)type; (void)iv;
    (void)input; (void)len; (void)output;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief CC13xx port implementation for hardware-accelerated AES-CCM encryption.
 * @param key Pointer to the key bytes.
 * @param type AES key size selector.
 * @param nonce Pointer to the nonce bytes.
 * @param nonce_len Nonce length in bytes.
 * @param aad Pointer to additional authenticated data.
 * @param aad_len Length of additional authenticated data in bytes.
 * @param plaintext Pointer to the plaintext buffer.
 * @param plaintext_len Length of plaintext in bytes.
 * @param ciphertext Pointer to the output ciphertext buffer.
 * @param tag Pointer to the output authentication tag buffer.
 * @param tag_len Length of the authentication tag in bytes.
 * @return Status code from the CC13xx AES-CCM driver.
 */
noxtls_return_t noxtls_aes_ccm_encrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type,
    const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len,
    const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len)
{
    const noxtls_cc13xx_ccm_request_t request = {{key,cc13xx_key_length(type),nonce,aad,aad_len,
        plaintext,ciphertext,plaintext_len,tag,NULL,false},nonce_len,tag_len};
    return noxtls_cc13xx_aes_ccm(&request);
}

/**
 * @brief CC13xx port implementation for hardware-accelerated AES-CCM decryption.
 * @param key Pointer to the key bytes.
 * @param type AES key size selector.
 * @param nonce Pointer to the nonce bytes.
 * @param nonce_len Nonce length in bytes.
 * @param aad Pointer to additional authenticated data.
 * @param aad_len Length of additional authenticated data in bytes.
 * @param ciphertext Pointer to the ciphertext buffer.
 * @param ciphertext_len Length of ciphertext in bytes.
 * @param tag Pointer to the expected authentication tag buffer.
 * @param tag_len Length of the authentication tag in bytes.
 * @param plaintext Pointer to the output plaintext buffer.
 * @return Status code from the CC13xx AES-CCM driver.
 */
noxtls_return_t noxtls_aes_ccm_decrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type,
    const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len,
    const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint32_t tag_len,
    uint8_t *plaintext)
{
    const noxtls_cc13xx_ccm_request_t request = {{key,cc13xx_key_length(type),nonce,aad,aad_len,
        ciphertext,plaintext,ciphertext_len,NULL,tag,true},nonce_len,tag_len};
    return noxtls_cc13xx_aes_ccm(&request);
}
