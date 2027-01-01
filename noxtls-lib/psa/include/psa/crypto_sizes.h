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
* File:    psa/crypto_sizes.h
* Summary: PSA Crypto API 1.2 buffer size macros
*
*****************************************************************************/

#ifndef PSA_CRYPTO_SIZES_H
#define PSA_CRYPTO_SIZES_H

#include "psa/crypto_values.h"
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Largest RSA modulus of the library build (same default as pkc/rsa/noxtls_rsa.h). */
#ifndef NOXTLS_RSA_MAX_KEY_SIZE
#define NOXTLS_RSA_MAX_KEY_SIZE 4096U
#endif

#define PSA_BITS_TO_BYTES(bits)  (((bits) + 7U) / 8U)
#define PSA_BYTES_TO_BITS(bytes) ((bytes) * 8U)

#define PSA_VENDOR_RSA_MAX_KEY_BITS NOXTLS_RSA_MAX_KEY_SIZE
#define PSA_VENDOR_ECC_MAX_CURVE_BITS 521U

#define PSA_HASH_LENGTH(alg) \
    ((((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_MD5 & PSA_ALG_HASH_MASK)) ? 16U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_RIPEMD160 & PSA_ALG_HASH_MASK)) ? 20U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA_1 & PSA_ALG_HASH_MASK)) ? 20U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA_224 & PSA_ALG_HASH_MASK)) ? 28U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA_256 & PSA_ALG_HASH_MASK)) ? 32U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA_384 & PSA_ALG_HASH_MASK)) ? 48U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA_512 & PSA_ALG_HASH_MASK)) ? 64U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA_512_224 & PSA_ALG_HASH_MASK)) ? 28U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA_512_256 & PSA_ALG_HASH_MASK)) ? 32U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA3_224 & PSA_ALG_HASH_MASK)) ? 28U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA3_256 & PSA_ALG_HASH_MASK)) ? 32U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA3_384 & PSA_ALG_HASH_MASK)) ? 48U : \
     (((alg) & PSA_ALG_HASH_MASK) == (PSA_ALG_SHA3_512 & PSA_ALG_HASH_MASK)) ? 64U : 0U)
#define PSA_HASH_MAX_SIZE 64U

#define PSA_MAC_MAX_SIZE PSA_HASH_MAX_SIZE
#define PSA_MAC_LENGTH(key_type, key_bits, alg) \
    ((PSA_MAC_TRUNCATED_LENGTH(alg) != 0U) ? PSA_MAC_TRUNCATED_LENGTH(alg) : \
     PSA_ALG_IS_HMAC(alg) ? PSA_HASH_LENGTH(PSA_ALG_HMAC_GET_HASH(alg)) : \
     (((void)(key_bits)), PSA_BLOCK_CIPHER_BLOCK_LENGTH(key_type)))

#define PSA_CIPHER_IV_MAX_SIZE 16U
#define PSA_CIPHER_IV_LENGTH(key_type, alg) \
    (((alg) == PSA_ALG_STREAM_CIPHER) ? 12U : (((alg) == PSA_ALG_ECB_NO_PADDING) ? 0U : \
     PSA_BLOCK_CIPHER_BLOCK_LENGTH(key_type)))
/* Upper bounds that hold for every supported key type and mode. */
#define PSA_CIPHER_ENCRYPT_OUTPUT_SIZE(key_type, alg, input_length) \
    (((void)(key_type)), ((void)(alg)), (input_length) + 32U)
#define PSA_CIPHER_DECRYPT_OUTPUT_SIZE(key_type, alg, input_length) \
    (((void)(key_type)), ((void)(alg)), (input_length))
#define PSA_CIPHER_UPDATE_OUTPUT_SIZE(key_type, alg, input_length) \
    (((void)(key_type)), ((void)(alg)), (input_length) + 16U)
#define PSA_CIPHER_FINISH_OUTPUT_SIZE(key_type, alg) (((void)(key_type)), ((void)(alg)), 16U)

#define PSA_AEAD_NONCE_MAX_SIZE 13U
#define PSA_AEAD_TAG_MAX_SIZE   16U
#define PSA_AEAD_TAG_LENGTH(key_type, key_bits, alg) \
    (((void)(key_type)), ((void)(key_bits)), PSA_ALG_AEAD_GET_TAG_LENGTH(alg))
#define PSA_AEAD_ENCRYPT_OUTPUT_SIZE(key_type, alg, plaintext_length) \
    (((void)(key_type)), (plaintext_length) + PSA_ALG_AEAD_GET_TAG_LENGTH(alg))
/* Multipart AEAD: update() writes as much as it reads, finish() and verify()
 * never write ciphertext or plaintext. */
#define PSA_AEAD_UPDATE_OUTPUT_SIZE(key_type, alg, input_length) \
    (((void)(key_type)), ((void)(alg)), (input_length))
#define PSA_AEAD_FINISH_OUTPUT_SIZE(key_type, alg) (((void)(key_type)), ((void)(alg)), 0U)
#define PSA_AEAD_VERIFY_OUTPUT_SIZE(key_type, alg) (((void)(key_type)), ((void)(alg)), 0U)
#define PSA_AEAD_DECRYPT_OUTPUT_SIZE(key_type, alg, ciphertext_length) \
    (((void)(key_type)), ((ciphertext_length) > PSA_ALG_AEAD_GET_TAG_LENGTH(alg)) ? \
     ((ciphertext_length) - PSA_ALG_AEAD_GET_TAG_LENGTH(alg)) : 0U)

#define PSA_ECDSA_SIGNATURE_SIZE(curve_bits) (PSA_BITS_TO_BYTES(curve_bits) * 2U)
#define PSA_SIGNATURE_MAX_SIZE (PSA_BITS_TO_BYTES(PSA_VENDOR_RSA_MAX_KEY_BITS))
#define PSA_SIGN_OUTPUT_SIZE(key_type, key_bits, alg) \
    (((void)(alg)), PSA_KEY_TYPE_IS_RSA(key_type) ? PSA_BITS_TO_BYTES(key_bits) : \
     (PSA_KEY_TYPE_ECC_GET_FAMILY(key_type) == PSA_ECC_FAMILY_TWISTED_EDWARDS) ? \
     (((key_bits) == 448U) ? 114U : 64U) : PSA_ECDSA_SIGNATURE_SIZE(key_bits))

#define PSA_ASYMMETRIC_ENCRYPT_OUTPUT_MAX_SIZE PSA_BITS_TO_BYTES(PSA_VENDOR_RSA_MAX_KEY_BITS)
#define PSA_ASYMMETRIC_ENCRYPT_OUTPUT_SIZE(key_type, key_bits, alg) \
    (((void)(key_type)), ((void)(alg)), PSA_BITS_TO_BYTES(key_bits))
#define PSA_ASYMMETRIC_DECRYPT_OUTPUT_MAX_SIZE (PSA_BITS_TO_BYTES(PSA_VENDOR_RSA_MAX_KEY_BITS) - 11U)
#define PSA_ASYMMETRIC_DECRYPT_OUTPUT_SIZE(key_type, key_bits, alg) \
    (((void)(key_type)), ((void)(alg)), PSA_BITS_TO_BYTES(key_bits) - 11U)

/* Export formats: DER for RSA, raw scalar / point for elliptic curves. */
/* Longest DER RSAPrivateKey and SubjectPublicKeyInfo of the largest modulus. The
 * private key holds two full-size and five half-size integers plus headers. The
 * values are 2400 and 540 octets for a 4096 bit modulus. */
#define PSA_EXPORT_KEY_PAIR_MAX_SIZE   (((PSA_BITS_TO_BYTES(PSA_VENDOR_RSA_MAX_KEY_BITS) * 9U) / 2U) + 96U)
#define PSA_EXPORT_PUBLIC_KEY_MAX_SIZE (PSA_BITS_TO_BYTES(PSA_VENDOR_RSA_MAX_KEY_BITS) + 28U)
#define PSA_EXPORT_ASYMMETRIC_KEY_MAX_SIZE PSA_EXPORT_KEY_PAIR_MAX_SIZE
#define PSA_EXPORT_KEY_OUTPUT_SIZE(key_type, key_bits) \
    (PSA_KEY_TYPE_IS_UNSTRUCTURED(key_type) ? PSA_BITS_TO_BYTES(key_bits) : PSA_EXPORT_KEY_PAIR_MAX_SIZE)
#define PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(key_type, key_bits) \
    (PSA_KEY_TYPE_IS_ECC(key_type) ? ((PSA_BITS_TO_BYTES(key_bits) * 2U) + 1U) : PSA_EXPORT_PUBLIC_KEY_MAX_SIZE)

#define PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE PSA_BITS_TO_BYTES(PSA_VENDOR_ECC_MAX_CURVE_BITS)
#define PSA_RAW_KEY_AGREEMENT_OUTPUT_SIZE(key_type, key_bits) (((void)(key_type)), PSA_BITS_TO_BYTES(key_bits))


#ifdef __cplusplus
}
#endif

#endif /* PSA_CRYPTO_SIZES_H */
