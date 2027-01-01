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
* File:    psa/crypto_values.h
* Summary: PSA Crypto API 1.2 status codes, key types, algorithms and policies
*
*****************************************************************************/

#ifndef PSA_CRYPTO_VALUES_H
#define PSA_CRYPTO_VALUES_H

#include "psa/crypto_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define PSA_SUCCESS                     ((psa_status_t)0)
#define PSA_ERROR_GENERIC_ERROR         ((psa_status_t)-132)
#define PSA_ERROR_NOT_PERMITTED         ((psa_status_t)-133)
#define PSA_ERROR_NOT_SUPPORTED         ((psa_status_t)-134)
#define PSA_ERROR_INVALID_ARGUMENT      ((psa_status_t)-135)
#define PSA_ERROR_INVALID_HANDLE        ((psa_status_t)-136)
#define PSA_ERROR_BAD_STATE             ((psa_status_t)-137)
#define PSA_ERROR_BUFFER_TOO_SMALL      ((psa_status_t)-138)
#define PSA_ERROR_ALREADY_EXISTS        ((psa_status_t)-139)
#define PSA_ERROR_DOES_NOT_EXIST        ((psa_status_t)-140)
#define PSA_ERROR_INSUFFICIENT_MEMORY   ((psa_status_t)-141)
#define PSA_ERROR_INSUFFICIENT_STORAGE  ((psa_status_t)-142)
#define PSA_ERROR_INSUFFICIENT_DATA     ((psa_status_t)-143)
#define PSA_ERROR_SERVICE_FAILURE       ((psa_status_t)-144)
#define PSA_ERROR_COMMUNICATION_FAILURE ((psa_status_t)-145)
#define PSA_ERROR_STORAGE_FAILURE       ((psa_status_t)-146)
#define PSA_ERROR_HARDWARE_FAILURE      ((psa_status_t)-147)
#define PSA_ERROR_INSUFFICIENT_ENTROPY  ((psa_status_t)-148)
#define PSA_ERROR_INVALID_SIGNATURE     ((psa_status_t)-149)
#define PSA_ERROR_INVALID_PADDING       ((psa_status_t)-150)
#define PSA_ERROR_CORRUPTION_DETECTED   ((psa_status_t)-151)
#define PSA_ERROR_DATA_CORRUPT          ((psa_status_t)-152)
#define PSA_ERROR_DATA_INVALID          ((psa_status_t)-153)

/* Key types */
#define PSA_KEY_TYPE_NONE                  ((psa_key_type_t)0x0000U)
#define PSA_KEY_TYPE_RAW_DATA              ((psa_key_type_t)0x1001U)
#define PSA_KEY_TYPE_HMAC                  ((psa_key_type_t)0x1100U)
#define PSA_KEY_TYPE_DERIVE                ((psa_key_type_t)0x1200U)
#define PSA_KEY_TYPE_PASSWORD              ((psa_key_type_t)0x1203U)
#define PSA_KEY_TYPE_PASSWORD_HASH         ((psa_key_type_t)0x1205U)
#define PSA_KEY_TYPE_PEPPER                ((psa_key_type_t)0x1206U)
#define PSA_KEY_TYPE_AES                   ((psa_key_type_t)0x2400U)
#define PSA_KEY_TYPE_ARIA                  ((psa_key_type_t)0x2406U)
#define PSA_KEY_TYPE_DES                   ((psa_key_type_t)0x2301U)
#define PSA_KEY_TYPE_CAMELLIA              ((psa_key_type_t)0x2403U)
#define PSA_KEY_TYPE_CHACHA20              ((psa_key_type_t)0x2004U)
#define PSA_KEY_TYPE_RSA_PUBLIC_KEY        ((psa_key_type_t)0x4001U)
#define PSA_KEY_TYPE_RSA_KEY_PAIR          ((psa_key_type_t)0x7001U)
#define PSA_KEY_TYPE_ECC_PUBLIC_KEY_BASE   ((psa_key_type_t)0x4100U)
#define PSA_KEY_TYPE_ECC_KEY_PAIR_BASE     ((psa_key_type_t)0x7100U)
#define PSA_KEY_TYPE_ECC_CURVE_MASK        ((psa_key_type_t)0x00ffU)
#define PSA_KEY_TYPE_DH_PUBLIC_KEY_BASE    ((psa_key_type_t)0x4200U)
#define PSA_KEY_TYPE_DH_KEY_PAIR_BASE      ((psa_key_type_t)0x7200U)
#define PSA_KEY_TYPE_DH_GROUP_MASK         ((psa_key_type_t)0x00ffU)

#define PSA_KEY_TYPE_ECC_KEY_PAIR(curve)   ((psa_key_type_t)(PSA_KEY_TYPE_ECC_KEY_PAIR_BASE | (curve)))
#define PSA_KEY_TYPE_ECC_PUBLIC_KEY(curve) ((psa_key_type_t)(PSA_KEY_TYPE_ECC_PUBLIC_KEY_BASE | (curve)))
#define PSA_KEY_TYPE_DH_KEY_PAIR(group)    ((psa_key_type_t)(PSA_KEY_TYPE_DH_KEY_PAIR_BASE | (group)))
#define PSA_KEY_TYPE_DH_PUBLIC_KEY(group)  ((psa_key_type_t)(PSA_KEY_TYPE_DH_PUBLIC_KEY_BASE | (group)))

#define PSA_KEY_TYPE_IS_UNSTRUCTURED(type) \
    ((((type) & 0x7000U) == 0x1000U) || (((type) & 0x7000U) == 0x2000U))
#define PSA_KEY_TYPE_IS_ASYMMETRIC(type)   (((type) & 0x4000U) == 0x4000U)
#define PSA_KEY_TYPE_IS_PUBLIC_KEY(type)   (((type) & 0x7000U) == 0x4000U)
#define PSA_KEY_TYPE_IS_KEY_PAIR(type)     (((type) & 0x7000U) == 0x7000U)
#define PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(type) ((psa_key_type_t)((type) & (psa_key_type_t)~0x3000U))
#define PSA_KEY_TYPE_KEY_PAIR_OF_PUBLIC_KEY(type) ((psa_key_type_t)((type) | 0x3000U))
#define PSA_KEY_TYPE_IS_RSA(type)          (PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(type) == PSA_KEY_TYPE_RSA_PUBLIC_KEY)
#define PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type) \
    (((type) & (psa_key_type_t)~PSA_KEY_TYPE_ECC_CURVE_MASK) == PSA_KEY_TYPE_ECC_KEY_PAIR_BASE)
#define PSA_KEY_TYPE_IS_ECC_PUBLIC_KEY(type) \
    (((type) & (psa_key_type_t)~PSA_KEY_TYPE_ECC_CURVE_MASK) == PSA_KEY_TYPE_ECC_PUBLIC_KEY_BASE)
/* The two defined forms only: 0x51xx and 0x61xx are not key types. */
#define PSA_KEY_TYPE_IS_ECC(type) \
    (PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type) || PSA_KEY_TYPE_IS_ECC_PUBLIC_KEY(type))
#define PSA_KEY_TYPE_ECC_GET_FAMILY(type)  ((psa_ecc_family_t)((type) & PSA_KEY_TYPE_ECC_CURVE_MASK))

#define PSA_BLOCK_CIPHER_BLOCK_LENGTH(type) (1U << (((type) >> 8) & 7U))

/* Elliptic curve families */
#define PSA_ECC_FAMILY_SECP_K1         ((psa_ecc_family_t)0x17U)
#define PSA_ECC_FAMILY_SECP_R1         ((psa_ecc_family_t)0x12U)
#define PSA_ECC_FAMILY_SECP_R2         ((psa_ecc_family_t)0x1bU)
#define PSA_ECC_FAMILY_SECT_K1         ((psa_ecc_family_t)0x27U)
#define PSA_ECC_FAMILY_SECT_R1         ((psa_ecc_family_t)0x22U)
#define PSA_ECC_FAMILY_SECT_R2         ((psa_ecc_family_t)0x2bU)
#define PSA_ECC_FAMILY_BRAINPOOL_P_R1  ((psa_ecc_family_t)0x30U)
#define PSA_ECC_FAMILY_FRP             ((psa_ecc_family_t)0x33U)
#define PSA_ECC_FAMILY_MONTGOMERY      ((psa_ecc_family_t)0x41U)
#define PSA_ECC_FAMILY_TWISTED_EDWARDS ((psa_ecc_family_t)0x42U)

/* Finite-field Diffie-Hellman families */
#define PSA_DH_FAMILY_RFC7919          ((psa_dh_family_t)0x03U)

/* Algorithms */
#define PSA_ALG_NONE                   ((psa_algorithm_t)0)
#define PSA_ALG_VENDOR_FLAG            ((psa_algorithm_t)0x80000000U)
#define PSA_ALG_CATEGORY_MASK          ((psa_algorithm_t)0x7f000000U)
#define PSA_ALG_CATEGORY_HASH          ((psa_algorithm_t)0x02000000U)
#define PSA_ALG_CATEGORY_MAC           ((psa_algorithm_t)0x03000000U)
#define PSA_ALG_CATEGORY_CIPHER        ((psa_algorithm_t)0x04000000U)
#define PSA_ALG_CATEGORY_AEAD          ((psa_algorithm_t)0x05000000U)
#define PSA_ALG_CATEGORY_SIGN          ((psa_algorithm_t)0x06000000U)
#define PSA_ALG_CATEGORY_ASYMMETRIC_ENCRYPTION ((psa_algorithm_t)0x07000000U)
#define PSA_ALG_CATEGORY_KEY_DERIVATION ((psa_algorithm_t)0x08000000U)
#define PSA_ALG_CATEGORY_KEY_AGREEMENT ((psa_algorithm_t)0x09000000U)

#define PSA_ALG_IS_HASH(alg)   (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_HASH)
#define PSA_ALG_IS_MAC(alg)    (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_MAC)
#define PSA_ALG_IS_CIPHER(alg) (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_CIPHER)
#define PSA_ALG_IS_AEAD(alg)   (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_AEAD)
#define PSA_ALG_IS_SIGN(alg)   (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_SIGN)
#define PSA_ALG_IS_ASYMMETRIC_ENCRYPTION(alg) \
    (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_ASYMMETRIC_ENCRYPTION)
#define PSA_ALG_IS_KEY_DERIVATION(alg) \
    (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_KEY_DERIVATION)
#define PSA_ALG_IS_KEY_AGREEMENT(alg) \
    (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_KEY_AGREEMENT)

/* Hashes */
#define PSA_ALG_HASH_MASK       ((psa_algorithm_t)0x000000ffU)
#define PSA_ALG_MD5             ((psa_algorithm_t)0x02000003U)
#define PSA_ALG_RIPEMD160       ((psa_algorithm_t)0x02000004U)
#define PSA_ALG_SHA_1           ((psa_algorithm_t)0x02000005U)
#define PSA_ALG_SHA_224         ((psa_algorithm_t)0x02000008U)
#define PSA_ALG_SHA_256         ((psa_algorithm_t)0x02000009U)
#define PSA_ALG_SHA_384         ((psa_algorithm_t)0x0200000aU)
#define PSA_ALG_SHA_512         ((psa_algorithm_t)0x0200000bU)
#define PSA_ALG_SHA_512_224     ((psa_algorithm_t)0x0200000cU)
#define PSA_ALG_SHA_512_256     ((psa_algorithm_t)0x0200000dU)
#define PSA_ALG_SHA3_224        ((psa_algorithm_t)0x02000010U)
#define PSA_ALG_SHA3_256        ((psa_algorithm_t)0x02000011U)
#define PSA_ALG_SHA3_384        ((psa_algorithm_t)0x02000012U)
#define PSA_ALG_SHA3_512        ((psa_algorithm_t)0x02000013U)
#define PSA_ALG_SHAKE256_512    ((psa_algorithm_t)0x02000015U)
#define PSA_ALG_ANY_HASH        ((psa_algorithm_t)0x020000ffU)

/* MACs */
#define PSA_ALG_MAC_SUBCATEGORY_MASK            ((psa_algorithm_t)0x00c00000U)
#define PSA_ALG_HMAC_BASE                       ((psa_algorithm_t)0x03800000U)
#define PSA_ALG_HMAC(hash_alg)                  (PSA_ALG_HMAC_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_HMAC_GET_HASH(alg)              (PSA_ALG_CATEGORY_HASH | ((alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_IS_HMAC(alg) \
    (((alg) & (PSA_ALG_CATEGORY_MASK | PSA_ALG_MAC_SUBCATEGORY_MASK)) == PSA_ALG_HMAC_BASE)
#define PSA_ALG_MAC_TRUNCATION_MASK             ((psa_algorithm_t)0x003f0000U)
#define PSA_MAC_TRUNCATION_OFFSET               16
#define PSA_ALG_MAC_AT_LEAST_THIS_LENGTH_FLAG   ((psa_algorithm_t)0x00008000U)
#define PSA_ALG_TRUNCATED_MAC(mac_alg, mac_length) \
    (((mac_alg) & ~(PSA_ALG_MAC_TRUNCATION_MASK | PSA_ALG_MAC_AT_LEAST_THIS_LENGTH_FLAG)) | \
     (((psa_algorithm_t)(mac_length) << PSA_MAC_TRUNCATION_OFFSET) & PSA_ALG_MAC_TRUNCATION_MASK))
#define PSA_ALG_FULL_LENGTH_MAC(mac_alg) \
    ((mac_alg) & ~(PSA_ALG_MAC_TRUNCATION_MASK | PSA_ALG_MAC_AT_LEAST_THIS_LENGTH_FLAG))
#define PSA_MAC_TRUNCATED_LENGTH(mac_alg) \
    (((mac_alg) & PSA_ALG_MAC_TRUNCATION_MASK) >> PSA_MAC_TRUNCATION_OFFSET)
#define PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(mac_alg, min_mac_length) \
    (PSA_ALG_TRUNCATED_MAC(mac_alg, min_mac_length) | PSA_ALG_MAC_AT_LEAST_THIS_LENGTH_FLAG)
#define PSA_ALG_CBC_MAC                         ((psa_algorithm_t)0x03c00100U)
#define PSA_ALG_CMAC                            ((psa_algorithm_t)0x03c00200U)

/* Unauthenticated ciphers */
#define PSA_ALG_STREAM_CIPHER    ((psa_algorithm_t)0x04800100U)
#define PSA_ALG_CTR              ((psa_algorithm_t)0x04c01000U)
#define PSA_ALG_CFB              ((psa_algorithm_t)0x04c01100U)
#define PSA_ALG_OFB              ((psa_algorithm_t)0x04c01200U)
#define PSA_ALG_CCM_STAR_NO_TAG  ((psa_algorithm_t)0x04c01300U)
#define PSA_ALG_XTS              ((psa_algorithm_t)0x0440ff00U)
#define PSA_ALG_ECB_NO_PADDING   ((psa_algorithm_t)0x04404400U)
#define PSA_ALG_CBC_NO_PADDING   ((psa_algorithm_t)0x04404000U)
#define PSA_ALG_CBC_PKCS7        ((psa_algorithm_t)0x04404100U)

/* AEAD */
#define PSA_ALG_CCM                              ((psa_algorithm_t)0x05500100U)
#define PSA_ALG_GCM                              ((psa_algorithm_t)0x05500200U)
#define PSA_ALG_CHACHA20_POLY1305                ((psa_algorithm_t)0x05100500U)
#define PSA_ALG_AEAD_TAG_LENGTH_MASK             ((psa_algorithm_t)0x003f0000U)
#define PSA_AEAD_TAG_LENGTH_OFFSET               16
#define PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG   ((psa_algorithm_t)0x00008000U)
#define PSA_ALG_AEAD_WITH_SHORTENED_TAG(aead_alg, tag_length) \
    (((aead_alg) & ~(PSA_ALG_AEAD_TAG_LENGTH_MASK | PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG)) | \
     (((psa_algorithm_t)(tag_length) << PSA_AEAD_TAG_LENGTH_OFFSET) & PSA_ALG_AEAD_TAG_LENGTH_MASK))
#define PSA_ALG_AEAD_WITH_AT_LEAST_THIS_LENGTH_TAG(aead_alg, min_tag_length) \
    (PSA_ALG_AEAD_WITH_SHORTENED_TAG(aead_alg, min_tag_length) | PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG)
#define PSA_ALG_AEAD_GET_TAG_LENGTH(alg) \
    (((alg) & PSA_ALG_AEAD_TAG_LENGTH_MASK) >> PSA_AEAD_TAG_LENGTH_OFFSET)

/* Signatures */
#define PSA_ALG_RSA_PKCS1V15_SIGN_BASE   ((psa_algorithm_t)0x06000200U)
#define PSA_ALG_RSA_PKCS1V15_SIGN(hash_alg) (PSA_ALG_RSA_PKCS1V15_SIGN_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_RSA_PKCS1V15_SIGN_RAW    PSA_ALG_RSA_PKCS1V15_SIGN_BASE
#define PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg) (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_RSA_PKCS1V15_SIGN_BASE)
#define PSA_ALG_RSA_PSS_BASE             ((psa_algorithm_t)0x06000300U)
#define PSA_ALG_RSA_PSS_ANY_SALT_BASE    ((psa_algorithm_t)0x06001300U)
#define PSA_ALG_RSA_PSS(hash_alg)        (PSA_ALG_RSA_PSS_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_RSA_PSS_ANY_SALT(hash_alg) (PSA_ALG_RSA_PSS_ANY_SALT_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_IS_RSA_PSS_STANDARD_SALT(alg) (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_RSA_PSS_BASE)
#define PSA_ALG_IS_RSA_PSS_ANY_SALT(alg) (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_RSA_PSS_ANY_SALT_BASE)
#define PSA_ALG_IS_RSA_PSS(alg)          (PSA_ALG_IS_RSA_PSS_STANDARD_SALT(alg) || PSA_ALG_IS_RSA_PSS_ANY_SALT(alg))
#define PSA_ALG_ECDSA_BASE               ((psa_algorithm_t)0x06000600U)
#define PSA_ALG_ECDSA(hash_alg)          (PSA_ALG_ECDSA_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_ECDSA_ANY                PSA_ALG_ECDSA_BASE
#define PSA_ALG_DETERMINISTIC_ECDSA_BASE ((psa_algorithm_t)0x06000700U)
#define PSA_ALG_DETERMINISTIC_ECDSA(hash_alg) (PSA_ALG_DETERMINISTIC_ECDSA_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_IS_DETERMINISTIC_ECDSA(alg) (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_DETERMINISTIC_ECDSA_BASE)
#define PSA_ALG_IS_RANDOMIZED_ECDSA(alg) (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_ECDSA_BASE)
#define PSA_ALG_IS_ECDSA(alg)            (PSA_ALG_IS_RANDOMIZED_ECDSA(alg) || PSA_ALG_IS_DETERMINISTIC_ECDSA(alg))
#define PSA_ALG_PURE_EDDSA               ((psa_algorithm_t)0x06000800U)
#define PSA_ALG_ED25519PH                ((psa_algorithm_t)0x0600090bU)
#define PSA_ALG_ED448PH                  ((psa_algorithm_t)0x06000915U)

#define PSA_ALG_IS_HASH_AND_SIGN(alg) \
    (PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg) || PSA_ALG_IS_RSA_PSS(alg) || PSA_ALG_IS_ECDSA(alg) || \
     ((alg) == PSA_ALG_ED25519PH) || ((alg) == PSA_ALG_ED448PH))
#define PSA_ALG_SIGN_GET_HASH(alg) \
    (PSA_ALG_IS_HASH_AND_SIGN(alg) ? \
     ((((alg) & PSA_ALG_HASH_MASK) == 0U) ? PSA_ALG_NONE : (PSA_ALG_CATEGORY_HASH | ((alg) & PSA_ALG_HASH_MASK))) : \
     PSA_ALG_NONE)

/* Asymmetric encryption */
#define PSA_ALG_RSA_PKCS1V15_CRYPT  ((psa_algorithm_t)0x07000200U)
#define PSA_ALG_RSA_OAEP_BASE       ((psa_algorithm_t)0x07000300U)
#define PSA_ALG_RSA_OAEP(hash_alg)  (PSA_ALG_RSA_OAEP_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_IS_RSA_OAEP(alg)    (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_RSA_OAEP_BASE)

/* Key derivation */
#define PSA_ALG_HKDF_BASE              ((psa_algorithm_t)0x08000100U)
#define PSA_ALG_HKDF(hash_alg)         (PSA_ALG_HKDF_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_IS_HKDF(alg)           (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_HKDF_BASE)
#define PSA_ALG_TLS12_PRF_BASE         ((psa_algorithm_t)0x08000200U)
#define PSA_ALG_TLS12_PRF(hash_alg)    (PSA_ALG_TLS12_PRF_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_IS_TLS12_PRF(alg)      (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_TLS12_PRF_BASE)
#define PSA_ALG_PBKDF2_HMAC_BASE       ((psa_algorithm_t)0x08800100U)
#define PSA_ALG_PBKDF2_HMAC(hash_alg)  (PSA_ALG_PBKDF2_HMAC_BASE | ((hash_alg) & PSA_ALG_HASH_MASK))
#define PSA_ALG_IS_PBKDF2_HMAC(alg)    (((alg) & ~PSA_ALG_HASH_MASK) == PSA_ALG_PBKDF2_HMAC_BASE)

/* Key agreement */
#define PSA_ALG_FFDH                   ((psa_algorithm_t)0x09010000U)
#define PSA_ALG_ECDH                   ((psa_algorithm_t)0x09020000U)
#define PSA_ALG_KEY_AGREEMENT(ka_alg, kdf_alg)    ((ka_alg) | (kdf_alg))
#define PSA_ALG_KEY_AGREEMENT_GET_BASE(alg)       ((alg) & (psa_algorithm_t)0xffff0000U)
#define PSA_ALG_KEY_AGREEMENT_GET_KDF(alg)        ((alg) & (psa_algorithm_t)0xfe00ffffU)
#define PSA_ALG_IS_RAW_KEY_AGREEMENT(alg) \
    (PSA_ALG_IS_KEY_AGREEMENT(alg) && \
     ((PSA_ALG_KEY_AGREEMENT_GET_KDF(alg) & (psa_algorithm_t)0x00ffffffU) == 0U))

/* Key lifetimes and identifiers */
#define PSA_KEY_LIFETIME_VOLATILE          ((psa_key_lifetime_t)0x00000000U)
#define PSA_KEY_LIFETIME_PERSISTENT        ((psa_key_lifetime_t)0x00000001U)
#define PSA_KEY_PERSISTENCE_VOLATILE       ((psa_key_persistence_t)0x00U)
#define PSA_KEY_PERSISTENCE_DEFAULT        ((psa_key_persistence_t)0x01U)
#define PSA_KEY_PERSISTENCE_READ_ONLY      ((psa_key_persistence_t)0xffU)
#define PSA_KEY_LOCATION_LOCAL_STORAGE     ((psa_key_location_t)0x000000U)
#define PSA_KEY_LIFETIME_GET_PERSISTENCE(lifetime) ((psa_key_persistence_t)((lifetime) & 0x000000ffU))
#define PSA_KEY_LIFETIME_GET_LOCATION(lifetime)    ((psa_key_location_t)((lifetime) >> 8))

#define PSA_KEY_ID_NULL          ((psa_key_id_t)0)
#define PSA_KEY_ID_USER_MIN      ((psa_key_id_t)0x00000001U)
#define PSA_KEY_ID_USER_MAX      ((psa_key_id_t)0x3fffffffU)
#define PSA_KEY_ID_VENDOR_MIN    ((psa_key_id_t)0x40000000U)
#define PSA_KEY_ID_VENDOR_MAX    ((psa_key_id_t)0x7fffffffU)

/* Key usage flags */
#define PSA_KEY_USAGE_EXPORT            ((psa_key_usage_t)0x00000001U)
#define PSA_KEY_USAGE_COPY              ((psa_key_usage_t)0x00000002U)
#define PSA_KEY_USAGE_CACHE             ((psa_key_usage_t)0x00000004U)
#define PSA_KEY_USAGE_ENCRYPT           ((psa_key_usage_t)0x00000100U)
#define PSA_KEY_USAGE_DECRYPT           ((psa_key_usage_t)0x00000200U)
#define PSA_KEY_USAGE_SIGN_MESSAGE      ((psa_key_usage_t)0x00000400U)
#define PSA_KEY_USAGE_VERIFY_MESSAGE    ((psa_key_usage_t)0x00000800U)
#define PSA_KEY_USAGE_SIGN_HASH         ((psa_key_usage_t)0x00001000U)
#define PSA_KEY_USAGE_VERIFY_HASH       ((psa_key_usage_t)0x00002000U)
#define PSA_KEY_USAGE_DERIVE            ((psa_key_usage_t)0x00004000U)
#define PSA_KEY_USAGE_VERIFY_DERIVATION ((psa_key_usage_t)0x00008000U)

/* Key derivation steps */
#define PSA_KEY_DERIVATION_INPUT_SECRET       ((psa_key_derivation_step_t)0x0101U)
#define PSA_KEY_DERIVATION_INPUT_PASSWORD     ((psa_key_derivation_step_t)0x0102U)
#define PSA_KEY_DERIVATION_INPUT_OTHER_SECRET ((psa_key_derivation_step_t)0x0103U)
#define PSA_KEY_DERIVATION_INPUT_LABEL        ((psa_key_derivation_step_t)0x0201U)
#define PSA_KEY_DERIVATION_INPUT_SALT         ((psa_key_derivation_step_t)0x0202U)
#define PSA_KEY_DERIVATION_INPUT_INFO         ((psa_key_derivation_step_t)0x0203U)
#define PSA_KEY_DERIVATION_INPUT_SEED         ((psa_key_derivation_step_t)0x0204U)
#define PSA_KEY_DERIVATION_INPUT_COST         ((psa_key_derivation_step_t)0x0205U)

#define PSA_KEY_DERIVATION_UNLIMITED_CAPACITY ((size_t)(-1))


#ifdef __cplusplus
}
#endif

#endif /* PSA_CRYPTO_VALUES_H */
