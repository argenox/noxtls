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
* File:    noxtls_psa_asym.c
* Summary: PSA frontend: signatures, asymmetric encryption, raw key agreement
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_psa_internal.h"
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDSA
#include "pkc/ecdsa/noxtls_ecdsa.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
#include "pkc/ed448/noxtls_ed448.h"
#endif

/* ---- Sign / verify a hash -------------------------------------------------- */

/* A hash-and-sign algorithm that names a hash needs a digest of that length. */
static psa_status_t psa_i_check_digest(psa_algorithm_t alg, const uint8_t *hash, size_t hash_length)
{
    const psa_algorithm_t hash_alg = PSA_ALG_SIGN_GET_HASH(alg);

    if((hash == NULL) || (hash_length == 0U) || (hash_length > PSA_HASH_MAX_SIZE)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if((hash_alg != PSA_ALG_NONE) && (hash_length != PSA_HASH_LENGTH(hash_alg))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return PSA_SUCCESS;
}

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
static psa_status_t psa_i_rsa_sign(const psa_i_slot_t *slot, psa_algorithm_t alg,
                                   const uint8_t *hash, size_t hash_length,
                                   uint8_t *signature, size_t signature_size,
                                   size_t *signature_length)
{
    rsa_key_t key;
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t digest_length = 0U;
    uint32_t length;
    psa_status_t status;

    if(slot->attr.type != PSA_KEY_TYPE_RSA_KEY_PAIR) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_hash(PSA_ALG_SIGN_GET_HASH(alg), &algo, &digest_length) == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    status = psa_i_rsa_load(slot->attr.type, slot->data, slot->data_length, &key);
    if(status != PSA_SUCCESS) {
        return status;
    }
    length = key.key_bytes;
    if((signature == NULL) || (signature_size < (size_t)key.key_bytes)) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    } else if(PSA_ALG_IS_RSA_PSS(alg)) {
        /* ANY_SALT signs with a digest-length salt, as the standard-salt algorithm does. */
        status = psa_i_status(noxtls_rsa_sign_pss_digest(&key, hash, (uint32_t)hash_length,
                                                         signature, &length, algo, algo,
                                                         NOXTLS_RSA_PSS_SALTLEN_DIGEST));
    } else {
        status = psa_i_status(noxtls_rsa_sign_digest(&key, hash, (uint32_t)hash_length,
                                                     signature, &length, algo));
    }
    if(status == PSA_SUCCESS) {
        *signature_length = length;
    }
    (void)noxtls_rsa_key_free(&key);
    return status;
}

static psa_status_t psa_i_rsa_verify(const psa_i_slot_t *slot, psa_algorithm_t alg,
                                     const uint8_t *hash, size_t hash_length,
                                     const uint8_t *signature, size_t signature_length)
{
    rsa_key_t key;
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t digest_length = 0U;
    psa_status_t status;

    if(!PSA_KEY_TYPE_IS_RSA(slot->attr.type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_hash(PSA_ALG_SIGN_GET_HASH(alg), &algo, &digest_length) == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if(PSA_ALG_IS_RSA_PSS(alg) && (algo != NOXTLS_HASH_SHA1) && (algo != NOXTLS_HASH_SHA_224) &&
       (algo != NOXTLS_HASH_SHA_256) && (algo != NOXTLS_HASH_SHA_384) &&
       (algo != NOXTLS_HASH_SHA_512)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    status = psa_i_rsa_load(slot->attr.type, slot->data, slot->data_length, &key);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if((signature == NULL) || (signature_length != (size_t)key.key_bytes)) {
        status = PSA_ERROR_INVALID_SIGNATURE;
    } else {
        noxtls_return_t rc;

        if(PSA_ALG_IS_RSA_PSS(alg)) {
            rc = noxtls_rsa_verify_pss_digest_ex(&key, hash, (uint32_t)hash_length, signature,
                                                 (uint32_t)signature_length, algo, algo,
                                                 PSA_ALG_IS_RSA_PSS_ANY_SALT(alg) ?
                                                 NOXTLS_RSA_PSS_SALTLEN_AUTO :
                                                 NOXTLS_RSA_PSS_SALTLEN_DIGEST);
        } else {
            rc = noxtls_rsa_verify_digest(&key, hash, (uint32_t)hash_length, signature,
                                          (uint32_t)signature_length, algo);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            status = PSA_SUCCESS;
        } else if(rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
            status = PSA_ERROR_INSUFFICIENT_MEMORY;
        } else {
            status = PSA_ERROR_INVALID_SIGNATURE;
        }
    }
    (void)noxtls_rsa_key_free(&key);
    return status;
}
#endif /* NOXTLS_FEATURE_RSA */

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDSA
static psa_status_t psa_i_ecdsa_sign(const psa_i_slot_t *slot, psa_algorithm_t alg,
                                     const uint8_t *hash, size_t hash_length, uint8_t *signature,
                                     size_t signature_size, size_t *signature_length)
{
    ecc_key_t key;
    ecdsa_signature_t sig;
    psa_status_t status;
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t digest_length = 0U;
    const int deterministic = PSA_ALG_IS_DETERMINISTIC_ECDSA(alg) ? 1 : 0;

    /* RFC 6979 needs the hash that produced the digest. */
    int matched = (deterministic != 0) ? 1 : 0;
    if(matched != 0) {
        matched = (psa_i_hash(PSA_ALG_SIGN_GET_HASH(alg), &algo, &digest_length) == 0) ? 1 : 0;
    }
    if(matched != 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if(!PSA_KEY_TYPE_IS_ECC_KEY_PAIR(slot->attr.type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_ecc_load(slot, &key);
    if(status != PSA_SUCCESS) {
        return status;
    }
    {
        const size_t coord = key.curve->size;

        if((signature == NULL) || (signature_size < (2U * coord))) {
            status = PSA_ERROR_BUFFER_TOO_SMALL;
        } else {
            status = psa_i_status((deterministic != 0)
                ? noxtls_ecdsa_sign_digest_ex(&key, hash, (uint32_t)hash_length, &sig, algo,
                                              NOXTLS_ECDSA_NONCE_DETERMINISTIC)
                : noxtls_ecdsa_sign_digest(&key, hash, (uint32_t)hash_length, &sig));
            if(status == PSA_SUCCESS) {
                noxtls_copy_u8(signature, coord, sig.r, coord);
                noxtls_copy_u8(&signature[coord], coord, sig.s, coord);
                *signature_length = 2U * coord;
            }
            noxtls_secure_zero(&sig, sizeof(sig));
        }
    }
    (void)noxtls_ecc_key_free(&key);
    return status;
}

static psa_status_t psa_i_ecdsa_verify(const psa_i_slot_t *slot, const uint8_t *hash,
                                       size_t hash_length, const uint8_t *signature,
                                       size_t signature_length)
{
    ecc_key_t key;
    ecdsa_signature_t sig;
    psa_status_t status;

    if(!PSA_KEY_TYPE_IS_ECC(slot->attr.type) ||
       (PSA_KEY_TYPE_ECC_GET_FAMILY(slot->attr.type) == PSA_ECC_FAMILY_MONTGOMERY) ||
       (PSA_KEY_TYPE_ECC_GET_FAMILY(slot->attr.type) == PSA_ECC_FAMILY_TWISTED_EDWARDS)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_ecc_load(slot, &key);
    if(status != PSA_SUCCESS) {
        return status;
    }
    {
        const size_t coord = key.curve->size;

        if((signature == NULL) || (signature_length != (2U * coord))) {
            status = PSA_ERROR_INVALID_SIGNATURE;
        } else {
            (void)noxtls_ecdsa_signature_init(&sig, (uint32_t)coord);
            noxtls_copy_u8(sig.r, sizeof(sig.r), signature, coord);
            noxtls_copy_u8(sig.s, sizeof(sig.s), &signature[coord], coord);
            if(noxtls_ecdsa_verify_digest(&key, hash, (uint32_t)hash_length, &sig) !=
               NOXTLS_RETURN_SUCCESS) {
                status = PSA_ERROR_INVALID_SIGNATURE;
            }
        }
    }
    (void)noxtls_ecc_key_free(&key);
    return status;
}
#endif /* NOXTLS_FEATURE_ECDSA */

/* Sign a digest with an already authorized key. */
static psa_status_t psa_i_sign_digest(const psa_i_slot_t *slot, psa_algorithm_t alg,
                                      const uint8_t *hash, size_t hash_length,
                                      uint8_t *signature, size_t signature_size,
                                      size_t *signature_length)
{
    psa_status_t status = psa_i_check_digest(alg, hash, hash_length);

    if(status != PSA_SUCCESS) {
        return status;
    }
    status = PSA_ERROR_NOT_SUPPORTED;
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDSA
    if(PSA_ALG_IS_ECDSA(alg)) {
        status = psa_i_ecdsa_sign(slot, alg, hash, hash_length, signature, signature_size,
                                  signature_length);
    }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    if((PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg) && (PSA_ALG_SIGN_GET_HASH(alg) != PSA_ALG_NONE)) ||
       PSA_ALG_IS_RSA_PSS(alg)) {
        status = psa_i_rsa_sign(slot, alg, hash, hash_length, signature, signature_size,
                                signature_length);
    }
#endif
    (void)slot;
    (void)signature;
    (void)signature_size;
    (void)signature_length;
    return status;
}

static psa_status_t psa_i_verify_digest(const psa_i_slot_t *slot, psa_algorithm_t alg,
                                        const uint8_t *hash, size_t hash_length,
                                        const uint8_t *signature, size_t signature_length)
{
    psa_status_t status = psa_i_check_digest(alg, hash, hash_length);

    if(status != PSA_SUCCESS) {
        return status;
    }
    status = PSA_ERROR_NOT_SUPPORTED;
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDSA
    /* Verification of a deterministic signature is ordinary ECDSA verification. */
    if(PSA_ALG_IS_ECDSA(alg)) {
        status = psa_i_ecdsa_verify(slot, hash, hash_length, signature, signature_length);
    }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    if((PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg) && (PSA_ALG_SIGN_GET_HASH(alg) != PSA_ALG_NONE)) ||
       PSA_ALG_IS_RSA_PSS(alg)) {
        status = psa_i_rsa_verify(slot, alg, hash, hash_length, signature, signature_length);
    }
#endif
    (void)slot;
    (void)signature;
    (void)signature_length;
    return status;
}

psa_status_t psa_sign_hash(psa_key_id_t key, psa_algorithm_t alg,
                           const uint8_t *hash, size_t hash_length,
                           uint8_t *signature, size_t signature_size, size_t *signature_length)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(signature_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *signature_length = 0U;
    if(!PSA_ALG_IS_HASH_AND_SIGN(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, PSA_KEY_USAGE_SIGN_HASH, alg, &slot);
    if(status == PSA_SUCCESS) {
        status = psa_i_sign_digest(slot, alg, hash, hash_length, signature, signature_size,
                                   signature_length);
    }
    return status;
}

psa_status_t psa_verify_hash(psa_key_id_t key, psa_algorithm_t alg,
                             const uint8_t *hash, size_t hash_length,
                             const uint8_t *signature, size_t signature_length)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(!PSA_ALG_IS_HASH_AND_SIGN(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, PSA_KEY_USAGE_VERIFY_HASH, alg, &slot);
    if(status == PSA_SUCCESS) {
        status = psa_i_verify_digest(slot, alg, hash, hash_length, signature, signature_length);
    }
    return status;
}

/* ---- Sign / verify a message ----------------------------------------------- */

/* PureEdDSA over the whole message; signature NULL verifies instead. */
static psa_status_t psa_i_eddsa(const psa_i_slot_t *slot, const uint8_t *input, size_t input_length,
                                uint8_t *signature, size_t signature_size, size_t *signature_length,
                                const uint8_t *expected, size_t expected_length)
{
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;
    const uint8_t empty = 0U;
    const uint8_t *message = (input_length != 0U) ? input : &empty;
    const int sign = (signature_length != NULL) ? 1 : 0;

    if(PSA_KEY_TYPE_ECC_GET_FAMILY(slot->attr.type) != PSA_ECC_FAMILY_TWISTED_EDWARDS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if((sign != 0) && !PSA_KEY_TYPE_IS_ECC_KEY_PAIR(slot->attr.type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(input_length > 0xFFFFFFFFU) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
    if(slot->attr.bits == 255U) {
        uint8_t public_key[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
        noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

        if(sign != 0) {
            if((signature == NULL) || (signature_size < NOXTLS_ED25519_SIGNATURE_SIZE)) {
                return PSA_ERROR_BUFFER_TOO_SMALL;
            }
            status = psa_i_status(noxtls_ed25519_sign(slot->data, message, (uint32_t)input_length,
                                                      signature));
            if(status == PSA_SUCCESS) {
                *signature_length = NOXTLS_ED25519_SIGNATURE_SIZE;
            }
            return status;
        }
        if(PSA_KEY_TYPE_IS_ECC_KEY_PAIR(slot->attr.type)) {
            rc = noxtls_ed25519_public_key(slot->data, public_key);
        } else {
            noxtls_copy_u8(public_key, sizeof(public_key), slot->data, sizeof(public_key));
        }
        if((expected == NULL) || (expected_length != NOXTLS_ED25519_SIGNATURE_SIZE)) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_ed25519_verify(public_key, message, (uint32_t)input_length, expected);
        }
        return (rc == NOXTLS_RETURN_SUCCESS) ? PSA_SUCCESS : PSA_ERROR_INVALID_SIGNATURE;
    }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
    if(slot->attr.bits == 448U) {
        uint8_t public_key[NOXTLS_ED448_PUBLIC_KEY_SIZE];
        noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

        if(sign != 0) {
            if((signature == NULL) || (signature_size < NOXTLS_ED448_SIGNATURE_SIZE)) {
                return PSA_ERROR_BUFFER_TOO_SMALL;
            }
            status = psa_i_status(noxtls_ed448_sign(slot->data, message, (uint32_t)input_length,
                                                    signature));
            if(status == PSA_SUCCESS) {
                *signature_length = NOXTLS_ED448_SIGNATURE_SIZE;
            }
            return status;
        }
        if(PSA_KEY_TYPE_IS_ECC_KEY_PAIR(slot->attr.type)) {
            rc = noxtls_ed448_public_key(slot->data, public_key);
        } else {
            noxtls_copy_u8(public_key, sizeof(public_key), slot->data, sizeof(public_key));
        }
        if((expected == NULL) || (expected_length != NOXTLS_ED448_SIGNATURE_SIZE)) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_ed448_verify(public_key, message, (uint32_t)input_length, expected);
        }
        return (rc == NOXTLS_RETURN_SUCCESS) ? PSA_SUCCESS : PSA_ERROR_INVALID_SIGNATURE;
    }
#endif
    (void)message;
    (void)signature;
    (void)signature_size;
    (void)expected;
    (void)expected_length;
    return status;
}

psa_status_t psa_sign_message(psa_key_id_t key, psa_algorithm_t alg,
                              const uint8_t *input, size_t input_length,
                              uint8_t *signature, size_t signature_size, size_t *signature_length)
{
    const psa_i_slot_t *slot = NULL;
    uint8_t hash[PSA_HASH_MAX_SIZE];
    size_t hash_length = 0U;
    psa_status_t status;

    if(signature_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *signature_length = 0U;
    if(!PSA_ALG_IS_SIGN(alg) || ((input == NULL) && (input_length != 0U))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, PSA_KEY_USAGE_SIGN_MESSAGE, alg, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(alg == PSA_ALG_PURE_EDDSA) {
        return psa_i_eddsa(slot, input, input_length, signature, signature_size, signature_length,
                           NULL, 0U);
    }
    if(PSA_ALG_SIGN_GET_HASH(alg) == PSA_ALG_NONE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_hash_compute(PSA_ALG_SIGN_GET_HASH(alg), input, input_length, hash, sizeof(hash),
                              &hash_length);
    if(status == PSA_SUCCESS) {
        status = psa_i_sign_digest(slot, alg, hash, hash_length, signature, signature_size,
                                   signature_length);
    }
    noxtls_secure_zero(hash, sizeof(hash));
    return status;
}

psa_status_t psa_verify_message(psa_key_id_t key, psa_algorithm_t alg,
                                const uint8_t *input, size_t input_length,
                                const uint8_t *signature, size_t signature_length)
{
    const psa_i_slot_t *slot = NULL;
    uint8_t hash[PSA_HASH_MAX_SIZE];
    size_t hash_length = 0U;
    psa_status_t status;

    if(!PSA_ALG_IS_SIGN(alg) || ((input == NULL) && (input_length != 0U))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, PSA_KEY_USAGE_VERIFY_MESSAGE, alg, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(alg == PSA_ALG_PURE_EDDSA) {
        return psa_i_eddsa(slot, input, input_length, NULL, 0U, NULL, signature, signature_length);
    }
    if(PSA_ALG_SIGN_GET_HASH(alg) == PSA_ALG_NONE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_hash_compute(PSA_ALG_SIGN_GET_HASH(alg), input, input_length, hash, sizeof(hash),
                              &hash_length);
    if(status == PSA_SUCCESS) {
        status = psa_i_verify_digest(slot, alg, hash, hash_length, signature, signature_length);
    }
    return status;
}

/* ---- Asymmetric encryption ------------------------------------------------- */

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_RSA_OAEP
/* PSA_ALG_RSA_OAEP(hash): the message and MGF1 hashes are both hash, the salt argument is the
 * label. */
static int psa_i_oaep_hash(psa_algorithm_t alg, noxtls_hash_algos_t *algo, size_t *length)
{
    int reject = (!PSA_ALG_IS_RSA_OAEP(alg)) ? 1 : 0;
    if(reject == 0) {
        reject = (psa_i_hash(PSA_ALG_CATEGORY_HASH | (alg & PSA_ALG_HASH_MASK), algo, length) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return 0;
    }
    return ((*algo == NOXTLS_HASH_SHA1) || (*algo == NOXTLS_HASH_SHA_224) ||
            (*algo == NOXTLS_HASH_SHA_256) || (*algo == NOXTLS_HASH_SHA_384) ||
            (*algo == NOXTLS_HASH_SHA_512)) ? 1 : 0;
}

static psa_status_t psa_i_oaep_encrypt(const psa_i_slot_t *slot, psa_algorithm_t alg,
                                       const uint8_t *input, size_t input_length,
                                       const uint8_t *label, size_t label_length,
                                       uint8_t *output, size_t output_size, size_t *output_length)
{
    rsa_key_t rsa;
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t h_len = 0U;
    psa_status_t status;

    if(psa_i_oaep_hash(alg, &algo, &h_len) == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if(((input == NULL) && (input_length != 0U)) || ((label == NULL) && (label_length != 0U)) ||
       (label_length > (size_t)UINT32_MAX)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_rsa_load(slot->attr.type, slot->data, slot->data_length, &rsa);
    if(status == PSA_SUCCESS) {
        uint32_t length = rsa.key_bytes;

        if(((size_t)rsa.key_bytes < ((2U * h_len) + 2U)) ||
           (input_length > ((size_t)rsa.key_bytes - (2U * h_len) - 2U))) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        } else if((output == NULL) || (output_size < (size_t)rsa.key_bytes)) {
            status = PSA_ERROR_BUFFER_TOO_SMALL;
        } else {
            status = psa_i_status(noxtls_rsa_oaep_encrypt(&rsa, algo, algo, label,
                                                          (uint32_t)label_length, input,
                                                          (uint32_t)input_length, output, &length));
            if(status == PSA_SUCCESS) {
                *output_length = length;
            }
        }
        (void)noxtls_rsa_key_free(&rsa);
    }
    return status;
}

static psa_status_t psa_i_oaep_decrypt(const psa_i_slot_t *slot, psa_algorithm_t alg,
                                       const uint8_t *input, size_t input_length,
                                       const uint8_t *label, size_t label_length,
                                       uint8_t *output, size_t output_size, size_t *output_length)
{
    rsa_key_t rsa;
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t h_len = 0U;
    psa_status_t status;

    if(psa_i_oaep_hash(alg, &algo, &h_len) == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if((input == NULL) || ((label == NULL) && (label_length != 0U)) ||
       (label_length > (size_t)UINT32_MAX)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_rsa_load(slot->attr.type, slot->data, slot->data_length, &rsa);
    if(status == PSA_SUCCESS) {
        const uint32_t key_bytes = rsa.key_bytes;
        uint8_t *plain = (uint8_t *)NOXTLS_CALLOC(key_bytes, 1U);
        uint32_t length = key_bytes;

        if(plain == NULL) {
            status = PSA_ERROR_INSUFFICIENT_MEMORY;
        } else if((input_length != (size_t)key_bytes) || ((size_t)key_bytes < ((2U * h_len) + 2U))) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        } else if(noxtls_rsa_oaep_decrypt(&rsa, algo, algo, label, (uint32_t)label_length, input,
                                          (uint32_t)input_length, plain, &length) !=
                  NOXTLS_RETURN_SUCCESS) {
            status = PSA_ERROR_INVALID_PADDING;
        } else if((length != 0U) && ((output == NULL) || (output_size < (size_t)length))) {
            status = PSA_ERROR_BUFFER_TOO_SMALL;
        } else {
            if(length != 0U) {
                noxtls_copy_u8(output, output_size, plain, length);
            }
            *output_length = length;
        }
        if(plain != NULL) {
            noxtls_secure_zero(plain, key_bytes);
            noxtls_free(plain);
        }
        (void)noxtls_rsa_key_free(&rsa);
    }
    return status;
}
#endif /* NOXTLS_FEATURE_RSA_OAEP */

psa_status_t psa_asymmetric_encrypt(psa_key_id_t key, psa_algorithm_t alg,
                                    const uint8_t *input, size_t input_length,
                                    const uint8_t *salt, size_t salt_length,
                                    uint8_t *output, size_t output_size, size_t *output_length)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(output_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *output_length = 0U;
    if(!PSA_ALG_IS_ASYMMETRIC_ENCRYPTION(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, PSA_KEY_USAGE_ENCRYPT, alg, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(!PSA_KEY_TYPE_IS_RSA(slot->attr.type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_RSA_OAEP
    if(PSA_ALG_IS_RSA_OAEP(alg)) {
        return psa_i_oaep_encrypt(slot, alg, input, input_length, salt, salt_length,
                                  output, output_size, output_length);
    }
#endif
    if(alg != PSA_ALG_RSA_PKCS1V15_CRYPT) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if((input == NULL) || (input_length == 0U) || (salt_length != 0U)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    (void)salt;
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    {
        rsa_key_t rsa;

        status = psa_i_rsa_load(slot->attr.type, slot->data, slot->data_length, &rsa);
        if(status == PSA_SUCCESS) {
            uint32_t length = rsa.key_bytes;

            if(input_length > (size_t)(rsa.key_bytes - 11U)) {
                status = PSA_ERROR_INVALID_ARGUMENT;
            } else if((output == NULL) || (output_size < (size_t)rsa.key_bytes)) {
                status = PSA_ERROR_BUFFER_TOO_SMALL;
            } else {
                status = psa_i_status(noxtls_rsa_encrypt(&rsa, input, (uint32_t)input_length,
                                                         output, &length));
                if(status == PSA_SUCCESS) {
                    *output_length = length;
                }
            }
            (void)noxtls_rsa_key_free(&rsa);
        }
    }
#else
    (void)output;
    (void)output_size;
    status = PSA_ERROR_NOT_SUPPORTED;
#endif
    return status;
}

psa_status_t psa_asymmetric_decrypt(psa_key_id_t key, psa_algorithm_t alg,
                                    const uint8_t *input, size_t input_length,
                                    const uint8_t *salt, size_t salt_length,
                                    uint8_t *output, size_t output_size, size_t *output_length)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(output_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *output_length = 0U;
    if(!PSA_ALG_IS_ASYMMETRIC_ENCRYPTION(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, PSA_KEY_USAGE_DECRYPT, alg, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(slot->attr.type != PSA_KEY_TYPE_RSA_KEY_PAIR) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_RSA_OAEP
    if(PSA_ALG_IS_RSA_OAEP(alg)) {
        return psa_i_oaep_decrypt(slot, alg, input, input_length, salt, salt_length,
                                  output, output_size, output_length);
    }
#endif
    if(alg != PSA_ALG_RSA_PKCS1V15_CRYPT) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if((input == NULL) || (salt_length != 0U)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    (void)salt;
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    {
        rsa_key_t rsa;

        status = psa_i_rsa_load(slot->attr.type, slot->data, slot->data_length, &rsa);
        if(status == PSA_SUCCESS) {
            const uint32_t key_bytes = rsa.key_bytes;
            uint8_t *plain = (uint8_t *)NOXTLS_CALLOC(key_bytes, 1U);
            uint32_t length = key_bytes;

            if(plain == NULL) {
                status = PSA_ERROR_INSUFFICIENT_MEMORY;
            } else if(input_length != (size_t)key_bytes) {
                status = PSA_ERROR_INVALID_ARGUMENT;
            } else if(noxtls_rsa_decrypt(&rsa, input, (uint32_t)input_length, plain, &length) !=
                      NOXTLS_RETURN_SUCCESS) {
                status = PSA_ERROR_INVALID_PADDING;
            } else if((length != 0U) && ((output == NULL) || (output_size < (size_t)length))) {
                status = PSA_ERROR_BUFFER_TOO_SMALL;
            } else {
                if(length != 0U) {
                    noxtls_copy_u8(output, output_size, plain, length);
                }
                *output_length = length;
            }
            if(plain != NULL) {
                noxtls_secure_zero(plain, key_bytes);
                noxtls_free(plain);
            }
            (void)noxtls_rsa_key_free(&rsa);
        }
    }
#else
    (void)output;
    (void)output_size;
    (void)input_length;
    status = PSA_ERROR_NOT_SUPPORTED;
#endif
    return status;
}

/* ---- Raw key agreement ----------------------------------------------------- */

psa_status_t psa_raw_key_agreement(psa_algorithm_t alg, psa_key_id_t private_key,
                                   const uint8_t *peer_key, size_t peer_key_length,
                                   uint8_t *output, size_t output_size, size_t *output_length)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(output_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *output_length = 0U;
    if(!PSA_ALG_IS_RAW_KEY_AGREEMENT(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(private_key, PSA_KEY_USAGE_DERIVE, alg, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(alg != PSA_ALG_ECDH) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    return psa_i_agree(slot, peer_key, peer_key_length, output, output_size, output_length);
}
