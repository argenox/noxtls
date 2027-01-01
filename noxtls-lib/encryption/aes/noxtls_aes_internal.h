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
* File:    noxtls_aes_internal.h
* Summary: Internal AES functions for mode implementations
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef AES_INTERNAL_H_
#define AES_INTERNAL_H_

#include <stdint.h>
#include <string.h>
#include "noxtls_aes.h"
#include "noxtls_common.h"
#include "noxtls_ct.h"

/**
 * @brief Return an actual cipher failure after erasing bounded output spans.
 * @internal
 *
 * Every expression is evaluated once. Callers pass known writable spans; zero
 * length / NULL auxiliary output is permitted. This is not a fallback hook.
 */
#define NOXTLS_AES_CHECK(operation, output, length, auxiliary, auxiliary_length) \
    do { \
        const noxtls_return_t noxtls_block_status = (operation); \
        if (noxtls_block_status != NOXTLS_RETURN_SUCCESS) { \
            noxtls_secure_zero((output), (length)); \
            noxtls_secure_zero((auxiliary), (auxiliary_length)); \
            return noxtls_block_status; \
        } \
    } while (0 == 1)

/* Like NOXTLS_AES_CHECK, but also wipes a prepared AES context (key schedule). */
#define NOXTLS_AES_CHECK_CTX(operation, aes_ctx, output, length) \
    do { \
        const noxtls_return_t noxtls_block_status = (operation); \
        if (noxtls_block_status != NOXTLS_RETURN_SUCCESS) { \
            noxtls_secure_zero((aes_ctx), sizeof(*(aes_ctx))); \
            noxtls_secure_zero((output), (length)); \
            return noxtls_block_status; \
        } \
    } while (0 == 1)

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t noxtls_aes_accel_backend_t;
#define NOXTLS_AES_ACCEL_BACKEND_SOFTWARE ((noxtls_aes_accel_backend_t)0U) /**< Software AES implementation. */
#define NOXTLS_AES_ACCEL_BACKEND_NI       ((noxtls_aes_accel_backend_t)1U) /**< AES-NI backend. */
#define NOXTLS_AES_ACCEL_BACKEND_APPLE    ((noxtls_aes_accel_backend_t)2U) /**< Apple Silicon ARMv8 AES backend. */
#define NOXTLS_AES_ACCEL_BACKEND_PORT     ((noxtls_aes_accel_backend_t)3U) /**< Platform-specific AES backend. */
#define NOXTLS_AES_ACCEL_BACKEND_STM32    ((noxtls_aes_accel_backend_t)4U) /**< STM32 AES backend. */

/**
 * @brief Encrypt one AES block through the configured block backend.
 * @param key AES key bytes for the selected key size.
 * @param data Input plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_block_internal(const uint8_t* key, const uint8_t* data, uint8_t* output, noxtls_aes_type_t type);

/**
 * @brief Decrypt one AES block through the configured block backend.
 * @param key AES key bytes for the selected key size.
 * @param data Input ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_decrypt_block_internal(const uint8_t* key, const uint8_t* data, uint8_t* output, noxtls_aes_type_t type);

/**
 * @brief Prepare an internal AES context with cached round keys.
 * @param ctx AES context to populate.
 * @param key AES key bytes for the selected key size.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_prepare_context(noxtls_aes_context_t *ctx, const uint8_t *key, noxtls_aes_type_t type);

/**
 * @brief Encrypt one AES block through a prepared AES context.
 * @param ctx Prepared AES context with cached round keys.
 * @param data Input plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_block_ctx_internal(const noxtls_aes_context_t *ctx, const uint8_t *data, uint8_t *output);

/**
 * @brief Encrypt one AES block through the software backend only.
 * @param ctx Prepared AES context with cached software round keys.
 * @param data Input plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_block_ctx_software_internal(const noxtls_aes_context_t *ctx, const uint8_t *data, uint8_t *output);

/**
 * @brief Decrypt one AES block using a prepared AES context (same backend
 *        order as noxtls_aes_encrypt_block_ctx_internal()).
 */
noxtls_return_t noxtls_aes_decrypt_block_ctx_internal(const noxtls_aes_context_t *ctx, const uint8_t *data, uint8_t *output);

/**
 * @brief XOR two 16-byte blocks: dst = a ^ b (dst may be a or b).
 *
 * Word-wise through fixed-size copies, which compilers turn into four word
 * loads, XORs and stores on targets with unaligned access.
 */
static inline void noxtls_aes_xor_block(uint8_t *dst, const uint8_t *a, const uint8_t *b)
{
    uint32_t x[4];
    uint32_t y[4];

    (void)memcpy((uint8_t *)x, a, sizeof(x));
    (void)memcpy((uint8_t *)y, b, sizeof(y));
    x[0] ^= y[0];
    x[1] ^= y[1];
    x[2] ^= y[2];
    x[3] ^= y[3];
    (void)memcpy(dst, (const uint8_t *)x, sizeof(x));
}

/** @brief Encrypt @p blocks consecutive blocks; no stack wipe (call noxtls_aes_wipe_stack_internal() after the last call). */
noxtls_return_t noxtls_aes_encrypt_blocks_ctx_nowipe_internal(const noxtls_aes_context_t *ctx, const uint8_t *data, uint8_t *output, uint32_t blocks);
/** @brief Decrypt @p blocks consecutive blocks; no stack wipe (call noxtls_aes_wipe_stack_internal() after the last call). */
noxtls_return_t noxtls_aes_decrypt_blocks_ctx_nowipe_internal(const noxtls_aes_context_t *ctx, const uint8_t *data, uint8_t *output, uint32_t blocks);
/** @brief Build the decryption schedule (NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS words) for several decrypt calls; the caller wipes it. */
noxtls_return_t noxtls_aes_decrypt_schedule_internal(const noxtls_aes_context_t *ctx, uint32_t *dec);
/** @brief Decrypt @p blocks blocks with that schedule; no stack wipe. */
noxtls_return_t noxtls_aes_decrypt_blocks_sched_nowipe_internal(const noxtls_aes_context_t *ctx, const uint32_t *dec, const uint8_t *data, uint8_t *output, uint32_t blocks);
/** @brief Encrypt one block; no stack wipe (call noxtls_aes_wipe_stack_internal() after the last block). */
noxtls_return_t noxtls_aes_encrypt_block_ctx_nowipe_internal(const noxtls_aes_context_t *ctx, const uint8_t *data, uint8_t *output);
/** @brief Wipe the dead stack of the software block core after a run of _nowipe_ calls. */
void noxtls_aes_wipe_stack_internal(void);
/** @brief Encrypt @p blocks consecutive blocks with a prepared context (one stack wipe). */
noxtls_return_t noxtls_aes_encrypt_blocks_ctx_internal(const noxtls_aes_context_t *ctx, const uint8_t *data, uint8_t *output, uint32_t blocks);
/** @brief Decrypt @p blocks consecutive blocks with a prepared context (one decryption schedule, one stack wipe). */
noxtls_return_t noxtls_aes_decrypt_blocks_ctx_internal(const noxtls_aes_context_t *ctx, const uint8_t *data, uint8_t *output, uint32_t blocks);

/**
 * @brief Report which AES block backend is compiled as active for this target.
 * @return The selected AES acceleration backend identifier.
 */
noxtls_aes_accel_backend_t noxtls_aes_get_accel_backend(void);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* AES_INTERNAL_H_ */
