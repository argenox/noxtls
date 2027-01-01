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
* File:    psa/crypto_struct.h
* Summary: Implementation-defined PSA structures (do not access members)
*
*****************************************************************************/

#ifndef PSA_CRYPTO_STRUCT_H
#define PSA_CRYPTO_STRUCT_H

#include <stdint.h>

#include "psa/crypto_types.h"
#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"
#include "mdigest/noxtls_sha.h"
#include "mac/noxtls_hmac.h"
#include "encryption/aes/noxtls_aes.h"
#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_AES_CMAC
#include "encryption/aes/noxtls_aes_cmac.h"
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
#include "encryption/chacha20/noxtls_chacha20.h"
#endif
#if NOXTLS_FEATURE_ARIA
#include "encryption/aria/noxtls_aria.h"
#endif
#if NOXTLS_FEATURE_CAMELLIA
#include "encryption/camellia/noxtls_camellia.h"
#endif
/* Streaming AEAD used by the multipart operation. */
#include "encryption/aead/noxtls_aead_common.h"
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
#include "encryption/aead/noxtls_gcm.h"
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
#include "encryption/aead/noxtls_ccm.h"
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
#include "encryption/chacha20/noxtls_chacha20_poly1305_stream.h"
#endif

struct psa_key_attributes_s
{
    psa_key_id_t id;
    psa_key_lifetime_t lifetime;
    psa_key_usage_t usage;
    psa_algorithm_t alg;
    size_t bits;
    psa_key_type_t type;
};

#define PSA_KEY_ATTRIBUTES_INIT { 0U, 0U, 0U, 0U, 0U, 0U }

struct psa_hash_operation_s
{
    psa_algorithm_t alg;   /* 0: inactive */
    noxtls_sha_ctx_t ctx;
};

#define PSA_HASH_OPERATION_INIT { 0U }

struct psa_mac_operation_s
{
    psa_algorithm_t alg;   /* 0: inactive */
    uint8_t is_sign;
    uint8_t mac_length;
    union
    {
        noxtls_hmac_context_t hmac;
#if NOXTLS_FEATURE_AES_CMAC
        noxtls_aes_cmac_context_t cmac;
#endif
    } ctx;
};

#define PSA_MAC_OPERATION_INIT { 0U }

struct psa_cipher_operation_s
{
    psa_algorithm_t alg;   /* 0: inactive */
    uint8_t encrypt;
    uint8_t iv_required;
    uint8_t iv_set;
    uint8_t key_length;
    uint8_t buffer_length;
    uint16_t key_type;     /* psa_key_type_t: selects the block cipher */
    uint8_t key[32];       /* held until the IV is known */
    uint8_t buffer[16];    /* partial block of ECB / CBC */
    union
    {
        noxtls_aes_context_t aes;
#if NOXTLS_FEATURE_CHACHA20_POLY1305
        noxtls_chacha20_context_t chacha;
#endif
#if NOXTLS_FEATURE_ARIA
        noxtls_aria_context_t aria;
#endif
#if NOXTLS_FEATURE_CAMELLIA
        noxtls_camellia_context_t camellia;
#endif
    } ctx;
};

#define PSA_CIPHER_OPERATION_INIT { 0U }

struct psa_aead_operation_s
{
    psa_algorithm_t alg;    /* 0: inactive; includes the tag length */
    psa_algorithm_t base;   /* same algorithm with the default tag length */
    uint8_t encrypt;
    uint8_t nonce_set;
    uint8_t lengths_set;
    uint8_t started;        /* the streaming context holds the key */
    uint8_t data_started;   /* no more associated data */
    uint8_t key_length;
    uint8_t nonce_length;
    uint8_t tag_length;
    size_t ad_expected;     /* valid when lengths_set */
    size_t data_expected;
    size_t ad_length;       /* bytes supplied so far */
    size_t data_length;
    uint8_t key[32];        /* held until the streaming context starts */
    uint8_t nonce[13];
    union
    {
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
        noxtls_gcm_context_t gcm;
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
        noxtls_ccm_context_t ccm;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
        noxtls_chacha20_poly1305_context_t chacha;
#endif
        uint32_t unused;
    } ctx;
};

#define PSA_AEAD_OPERATION_INIT { 0U }

/* Growable input buffer of the key derivation operation. */
struct noxtls_psa_buffer_s
{
    uint8_t *data;
    size_t length;
};

struct psa_key_derivation_s
{
    psa_algorithm_t alg;          /* 0: inactive; includes the agreement for combined algorithms */
    uint8_t inputs;               /* bit set of the steps received */
    uint8_t flags;
    uint8_t block_used;
    uint8_t counter;
    uint32_t block_index;         /* PBKDF2 */
    uint64_t cost;                /* PBKDF2 */
    size_t capacity;
    struct noxtls_psa_buffer_s secret;  /* HKDF PRK, PRF secret, PBKDF2 password */
    struct noxtls_psa_buffer_s salt;    /* HKDF salt, PBKDF2 salt */
    struct noxtls_psa_buffer_s label;   /* PRF label */
    struct noxtls_psa_buffer_s info;    /* HKDF info, PRF seed */
    uint8_t chain[64];                  /* PRF A(i) */
    uint8_t block[64];                  /* last output block */
};

#define PSA_KEY_DERIVATION_OPERATION_INIT { 0U }


#ifdef __cplusplus
}
#endif

#endif /* PSA_CRYPTO_STRUCT_H */
