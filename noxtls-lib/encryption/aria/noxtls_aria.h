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
* File:    noxtls_aria.h
* Summary: ARIA Block Cipher Algorithm
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_ARIA_H_
#define NOXTLS_ARIA_H_

/* Standard Includes */
#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_ARIA_DEBUG (0)

#define NOXTLS_ARIA_128_ROUNDS 12
#define NOXTLS_ARIA_192_ROUNDS 14
#define NOXTLS_ARIA_256_ROUNDS 16

#define NOXTLS_ARIA_BLOCK_LENGTH 16U

/* Unsigned identifiers (MISRA C:2025 Rule 10.3); values match historical enums. */
typedef uint32_t noxtls_aria_type_t;
#define NOXTLS_ARIA_128_BIT ((noxtls_aria_type_t)0U)
#define NOXTLS_ARIA_192_BIT ((noxtls_aria_type_t)1U)
#define NOXTLS_ARIA_256_BIT ((noxtls_aria_type_t)2U)

typedef uint32_t noxtls_aria_mode_t;
#define NOXTLS_ARIA_ECB ((noxtls_aria_mode_t)0U)
#define NOXTLS_ARIA_CBC ((noxtls_aria_mode_t)1U)
#define NOXTLS_ARIA_CTR ((noxtls_aria_mode_t)2U)
#define NOXTLS_ARIA_CFB ((noxtls_aria_mode_t)3U)
#define NOXTLS_ARIA_OFB ((noxtls_aria_mode_t)4U)

typedef uint32_t noxtls_aria_operation_t;
#define NOXTLS_ARIA_OP_ENCRYPT ((noxtls_aria_operation_t)0U)
#define NOXTLS_ARIA_OP_DECRYPT ((noxtls_aria_operation_t)1U)

/* ARIA Key Schedule Structure */
typedef struct
{
    uint8_t round_key[17][16];  /* Round keys (max 16 rounds + 1 initial key) */
    int rounds;                  /* Number of rounds */
    noxtls_aria_type_t key_type;        /* Key size type */
} noxtls_aria_key_t;

/*
 * Streaming context. Only the key schedule the selected mode/operation needs
 * is kept: the decryption schedule for ECB/CBC decryption, the encryption
 * schedule otherwise (CTR/CFB/OFB decrypt with the forward cipher). The raw
 * key is not stored.
 */
typedef struct
{
    noxtls_aria_key_t sched;
    uint8_t feedback[NOXTLS_ARIA_BLOCK_LENGTH];
    uint8_t partial[NOXTLS_ARIA_BLOCK_LENGTH];
    noxtls_aria_type_t type;
    noxtls_aria_mode_t mode;
    noxtls_aria_operation_t op;
    uint8_t key_len;
    uint8_t partial_len;
    uint8_t initialized;
} noxtls_aria_context_t;

/* Core ARIA Functions */
noxtls_return_t noxtls_aria_set_encrypt_key(const uint8_t *user_key, noxtls_aria_type_t key_type, noxtls_aria_key_t *key);
noxtls_return_t noxtls_aria_set_decrypt_key(const uint8_t *user_key, noxtls_aria_type_t key_type, noxtls_aria_key_t *key);
void noxtls_aria_encrypt_block(const noxtls_aria_key_t *key, const uint8_t *in, uint8_t *out);
void noxtls_aria_decrypt_block(const noxtls_aria_key_t *key, const uint8_t *in, uint8_t *out);

/* High-level ARIA Functions */
noxtls_return_t noxtls_aria_encrypt_data(const uint8_t* key,
                      const uint8_t* data,
                      uint32_t data_len,
                      const uint8_t * iv,
                      uint8_t* output,
                      noxtls_aria_type_t type,
                      noxtls_aria_mode_t mode);

noxtls_return_t noxtls_aria_decrypt_data(const uint8_t* key,
                      const uint8_t* data,
                      uint32_t data_len,
                      const uint8_t * iv,
                      uint8_t* output,
                      noxtls_aria_type_t type,
                      noxtls_aria_mode_t mode);

noxtls_return_t noxtls_aria_self_test(void);

/* ARIA Mode-Specific Functions */
noxtls_return_t noxtls_aria_encrypt_ecb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_decrypt_ecb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_encrypt_cbc(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_decrypt_cbc(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_encrypt_ctr(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_decrypt_ctr(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_encrypt_cfb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_decrypt_cfb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_encrypt_ofb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_decrypt_ofb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

noxtls_return_t noxtls_aria_init(noxtls_aria_context_t *ctx,
              const uint8_t *key,
              const uint8_t *iv,
              noxtls_aria_type_t type,
              noxtls_aria_mode_t mode,
              noxtls_aria_operation_t op);

noxtls_return_t noxtls_aria_update(noxtls_aria_context_t *ctx,
                const uint8_t *input,
                uint32_t input_len,
                uint8_t *output,
                uint32_t *output_len);

noxtls_return_t noxtls_aria_final(noxtls_aria_context_t *ctx,
               uint8_t *output,
               uint32_t *output_len);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ARIA_H_ */

