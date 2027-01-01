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
* File:    noxtls_ecies.c
* Summary: ECIES public-key encryption (X25519 / P-256, HKDF-SHA256, AES-GCM)
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_ecies.h"
#include "noxtls_ecies_internal.h"

#if NOXTLS_FEATURE_ECIES

#include "common/noxtls_ct.h"
#include "kdf/noxtls_hkdf.h"
#include "encryption/aes/noxtls_aes_gcm.h"

#define ECIES_HAVE_X25519   (NOXTLS_FEATURE_X25519)
#define ECIES_HAVE_P256     (NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH)

#if ECIES_HAVE_X25519
#include "pkc/x25519/noxtls_x25519.h"
#endif
#if ECIES_HAVE_P256
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdh/noxtls_ecdh.h"
#endif

#define ECIES_SHARED_SIZE   (32U)
#define ECIES_IV_SIZE       (12U)
#define ECIES_MAX_KEY_SIZE  (32U)

/* Serialized public key length, or 0 when the curve is not built in. */
/**
 * @internal
 * @brief ECIES public len.
 * @param curve Elliptic curve parameters.
 * @return Computed result or status value.
 */
static uint32_t ecies_public_len(uint8_t curve)
{
    uint32_t n = 0U;

#if ECIES_HAVE_X25519
    if(curve == NOXTLS_ECIES_CURVE_X25519) {
        n = 32U;
    }
#endif
#if ECIES_HAVE_P256
    if(curve == NOXTLS_ECIES_CURVE_P256) {
        n = 65U;
    }
#endif
    (void)curve;
    return n;
}

/**
 * @internal
 * @brief ECIES key len.
 * @param aead AEAD parameter.
 * @return Computed result or status value.
 */
static uint32_t ecies_key_len(uint8_t aead)
{
    uint32_t n = 0U;

    if(aead == NOXTLS_ECIES_AES_128_GCM) {
        n = 16U;
    } else if(aead == NOXTLS_ECIES_AES_256_GCM) {
        n = 32U;
    } else {
        n = 0U;
    }
    return n;
}

/**
 * @brief ECIES overhead.
 * @param curve Elliptic curve parameters.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecies_overhead(uint8_t curve)
{
    const uint32_t n = ecies_public_len(curve);

    return (n != 0U) ? (n + NOXTLS_ECIES_TAG_SIZE) : 0U;
}

/* z = DH(sk, pk); rejects an invalid peer point and the all-zero X25519 result. */
/**
 * @internal
 * @brief ECIES Diffie-Hellman.
 * @param curve Elliptic curve parameters.
 * @param sk Sk input.
 * @param pk Pk input.
 * @param z Z parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecies_dh(uint8_t curve, const uint8_t *sk, const uint8_t *pk, uint8_t *z)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

#if ECIES_HAVE_X25519
    if(curve == NOXTLS_ECIES_CURVE_X25519) {
        rc = noxtls_x25519_shared_secret(sk, pk, z);
    }
#endif
#if ECIES_HAVE_P256
    if(curve == NOXTLS_ECIES_CURVE_P256) {
        ecc_key_t key;
        ecc_point_t peer;
        uint32_t z_len = ECIES_SHARED_SIZE;

        if(pk[0] != 0x04U) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        noxtls_secure_zero(&key, sizeof(key));
        (void)noxtls_ecc_point_init(&peer, 32U);
        noxtls_copy_u8(peer.x, sizeof(peer.x), &pk[1], 32U);
        noxtls_copy_u8(peer.y, sizeof(peer.y), &pk[33], 32U);
        rc = noxtls_ecc_key_import_private(&key, NOXTLS_ECC_SECP256R1, sk, 32U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_ecdh_compute_shared_secret(&key, &peer, z, &z_len);
        }
        (void)noxtls_ecc_key_free(&key);
    }
#endif
    (void)sk;
    (void)pk;
    (void)z;
    return rc;
}

/**
 * @brief ECIES keygen.
 * @param curve Elliptic curve parameters.
 * @param private_key Private key buffer.
 * @param public_key Public key buffer.
 * @param public_len Public len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecies_keygen(uint8_t curve, uint8_t private_key[NOXTLS_ECIES_PRIVATE_KEY_SIZE],
                                    uint8_t *public_key, uint32_t *public_len)
{
    const uint32_t pk_len = ecies_public_len(curve);
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if((private_key == NULL) || (public_key == NULL) || (public_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(pk_len == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(*public_len < pk_len) {
        *public_len = pk_len;
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
#if ECIES_HAVE_X25519
    if(curve == NOXTLS_ECIES_CURVE_X25519) {
        rc = noxtls_x25519_generate_key(private_key, public_key);
    }
#endif
#if ECIES_HAVE_P256
    if(curve == NOXTLS_ECIES_CURVE_P256) {
        ecc_key_t key;

        noxtls_secure_zero(&key, sizeof(key));
        rc = noxtls_ecc_key_generate(&key, NOXTLS_ECC_SECP256R1);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(private_key, NOXTLS_ECIES_PRIVATE_KEY_SIZE, key.d, 32U);
            public_key[0] = 0x04U;
            noxtls_copy_u8(&public_key[1], 32U, key.Q.x, 32U);
            noxtls_copy_u8(&public_key[33], 32U, key.Q.y, 32U);
        }
        (void)noxtls_ecc_key_free(&key);
    }
#endif
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *public_len = pk_len;
    } else {
        noxtls_secure_zero(private_key, NOXTLS_ECIES_PRIVATE_KEY_SIZE);
    }
    return rc;
}

/* key || iv from the encapsulation and the shared secret (see the header). */
/**
 * @internal
 * @brief ECIES derive.
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param z Z input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param okm Okm parameter.
 * @param okm_len Okm len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecies_derive(uint8_t curve, uint8_t aead, const uint8_t *enc, uint32_t enc_len,
                                    const uint8_t *z, const uint8_t *info, uint32_t info_len,
                                    uint8_t *okm, uint32_t okm_len)
{
    static const uint8_t label[15] = { 0x4EU, 0x6FU, 0x78U, 0x54U, 0x4CU, 0x53U, 0x20U, 0x45U,
                                       0x43U, 0x49U, 0x45U, 0x53U, 0x20U, 0x76U, 0x31U }; /* "NoxTLS ECIES v1" */
    uint8_t ikm[NOXTLS_ECIES_MAX_PUBLIC_KEY_SIZE + ECIES_SHARED_SIZE];
    uint8_t prk[32];
    uint8_t ids[2];
    uint32_t prk_len = (uint32_t)sizeof(prk);
    noxtls_hkdf_info_part_t parts[3];
    noxtls_return_t rc;

    noxtls_copy_u8(ikm, sizeof(ikm), enc, (size_t)enc_len);
    noxtls_copy_u8(&ikm[enc_len], sizeof(ikm) - (size_t)enc_len, z, (size_t)ECIES_SHARED_SIZE);
    rc = noxtls_hkdf_extract(NOXTLS_HASH_SHA_256, NULL, 0U, ikm, enc_len + ECIES_SHARED_SIZE,
                             prk, &prk_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ids[0] = curve;
        ids[1] = aead;
        parts[0].data = label;
        parts[0].len = (uint32_t)sizeof(label);
        parts[1].data = ids;
        parts[1].len = (uint32_t)sizeof(ids);
        parts[2].data = info;
        parts[2].len = info_len;
        rc = noxtls_hkdf_expand_parts(NOXTLS_HASH_SHA_256, prk, prk_len, parts, 3U, okm, okm_len);
    }
    noxtls_secure_zero(ikm, sizeof(ikm));
    noxtls_secure_zero(prk, sizeof(prk));
    return rc;
}

/* Encrypt with the given ephemeral key pair. */
/**
 * @internal
 * @brief ECIES seal.
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param recipient_public Recipient public input.
 * @param sk_e Sk e input.
 * @param pk_e Pk e input.
 * @param pk_len Pk len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @param out Output buffer or value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecies_seal(uint8_t curve, uint8_t aead, const uint8_t *recipient_public,
                                  const uint8_t *sk_e, const uint8_t *pk_e, uint32_t pk_len,
                                  const uint8_t *info, uint32_t info_len,
                                  const uint8_t *aad, uint32_t aad_len,
                                  const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *out)
{
    uint8_t z[ECIES_SHARED_SIZE];
    uint8_t okm[ECIES_MAX_KEY_SIZE + ECIES_IV_SIZE];
    uint8_t empty[1] = { 0U };
    const uint32_t key_len = ecies_key_len(aead);
    noxtls_return_t rc = ecies_dh(curve, sk_e, recipient_public, z);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecies_derive(curve, aead, pk_e, pk_len, z, info, info_len, okm, key_len + ECIES_IV_SIZE);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(out, (size_t)pk_len, pk_e, (size_t)pk_len);
        /* The one-shot AEAD wants a non-NULL data pointer for an empty message. */
        rc = noxtls_aes_gcm_encrypt(okm, (key_len == 16U) ? NOXTLS_AES_128_BIT : NOXTLS_AES_256_BIT,
                                    &okm[key_len], aad, aad_len,
                                    (plaintext_len != 0U) ? plaintext : empty, plaintext_len,
                                    &out[pk_len], &out[pk_len + plaintext_len]);
    }
    noxtls_secure_zero(z, sizeof(z));
    noxtls_secure_zero(okm, sizeof(okm));
    return rc;
}

/* Argument checks shared by both encryption entry points. */
/**
 * @internal
 * @brief ECIES check encrypt.
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @param out Output buffer or value.
 * @param out_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecies_check_encrypt(uint8_t curve, uint8_t aead,
                                           const uint8_t *recipient_public, uint32_t recipient_public_len,
                                           const uint8_t *info, uint32_t info_len,
                                           const uint8_t *aad, uint32_t aad_len,
                                           const uint8_t *plaintext, uint32_t plaintext_len,
                                           const uint8_t *out, uint32_t *out_len)
{
    const uint32_t pk_len = ecies_public_len(curve);
    const uint32_t overhead = pk_len + NOXTLS_ECIES_TAG_SIZE;

    if((recipient_public == NULL) || (out == NULL) || (out_len == NULL) ||
       ((info == NULL) && (info_len != 0U)) || ((aad == NULL) && (aad_len != 0U)) ||
       ((plaintext == NULL) && (plaintext_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if((pk_len == 0U) || (ecies_key_len(aead) == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((recipient_public_len != pk_len) || (plaintext_len > (0xFFFFFFFFU - overhead))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(*out_len < (plaintext_len + overhead)) {
        *out_len = plaintext_len + overhead;
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief ECIES encrypt kat.
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param ephemeral_private Ephemeral private input.
 * @param ephemeral_public Ephemeral public input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @param out Output buffer or value.
 * @param out_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecies_encrypt_kat(uint8_t curve, uint8_t aead,
                                         const uint8_t *recipient_public, uint32_t recipient_public_len,
                                         const uint8_t *ephemeral_private,
                                         const uint8_t *ephemeral_public,
                                         const uint8_t *info, uint32_t info_len,
                                         const uint8_t *aad, uint32_t aad_len,
                                         const uint8_t *plaintext, uint32_t plaintext_len,
                                         uint8_t *out, uint32_t *out_len)
{
    const uint32_t pk_len = ecies_public_len(curve);
    noxtls_return_t rc;

    if((ephemeral_private == NULL) || (ephemeral_public == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = ecies_check_encrypt(curve, aead, recipient_public, recipient_public_len, info, info_len,
                             aad, aad_len, plaintext, plaintext_len, out, out_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecies_seal(curve, aead, recipient_public, ephemeral_private, ephemeral_public, pk_len,
                        info, info_len, aad, aad_len, plaintext, plaintext_len, out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = plaintext_len + pk_len + NOXTLS_ECIES_TAG_SIZE;
    }
    return rc;
}

/**
 * @brief ECIES encrypt.
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @param out Output buffer or value.
 * @param out_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecies_encrypt(uint8_t curve, uint8_t aead,
                                     const uint8_t *recipient_public, uint32_t recipient_public_len,
                                     const uint8_t *info, uint32_t info_len,
                                     const uint8_t *aad, uint32_t aad_len,
                                     const uint8_t *plaintext, uint32_t plaintext_len,
                                     uint8_t *out, uint32_t *out_len)
{
    uint8_t sk_e[NOXTLS_ECIES_PRIVATE_KEY_SIZE];
    uint8_t pk_e[NOXTLS_ECIES_MAX_PUBLIC_KEY_SIZE];
    uint32_t pk_e_len = (uint32_t)sizeof(pk_e);
    noxtls_return_t rc = ecies_check_encrypt(curve, aead, recipient_public, recipient_public_len,
                                             info, info_len, aad, aad_len, plaintext, plaintext_len,
                                             out, out_len);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_ecies_keygen(curve, sk_e, pk_e, &pk_e_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecies_encrypt_kat(curve, aead, recipient_public, recipient_public_len, sk_e, pk_e,
                                      info, info_len, aad, aad_len, plaintext, plaintext_len,
                                      out, out_len);
    }
    noxtls_secure_zero(sk_e, sizeof(sk_e));
    return rc;
}

/**
 * @brief ECIES decrypt.
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param in Input buffer or value.
 * @param in_len Input length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecies_decrypt(uint8_t curve, uint8_t aead,
                                     const uint8_t recipient_private[NOXTLS_ECIES_PRIVATE_KEY_SIZE],
                                     const uint8_t *info, uint32_t info_len,
                                     const uint8_t *aad, uint32_t aad_len,
                                     const uint8_t *in, uint32_t in_len,
                                     uint8_t *plaintext, uint32_t *plaintext_len)
{
    const uint32_t pk_len = ecies_public_len(curve);
    const uint32_t key_len = ecies_key_len(aead);
    uint8_t z[ECIES_SHARED_SIZE];
    uint8_t okm[ECIES_MAX_KEY_SIZE + ECIES_IV_SIZE];
    uint8_t empty[1] = { 0U };
    uint32_t len;
    noxtls_return_t rc;

    if((recipient_private == NULL) || (in == NULL) || (plaintext_len == NULL) ||
       ((info == NULL) && (info_len != 0U)) || ((aad == NULL) && (aad_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if((pk_len == 0U) || (key_len == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(in_len < (pk_len + NOXTLS_ECIES_TAG_SIZE)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    len = in_len - pk_len - NOXTLS_ECIES_TAG_SIZE;
    if((plaintext == NULL) && (len != 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(*plaintext_len < len) {
        *plaintext_len = len;
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    *plaintext_len = 0U;
    rc = ecies_dh(curve, recipient_private, in, z);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecies_derive(curve, aead, in, pk_len, z, info, info_len, okm, key_len + ECIES_IV_SIZE);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_gcm_decrypt(okm, (key_len == 16U) ? NOXTLS_AES_128_BIT : NOXTLS_AES_256_BIT,
                                    &okm[key_len], aad, aad_len, &in[pk_len], len,
                                    &in[pk_len + len], (len != 0U) ? plaintext : empty);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *plaintext_len = len;
    } else {
        if(len != 0U) {
            noxtls_secure_zero(plaintext, (size_t)len);
        }
        if((rc != NOXTLS_RETURN_NOT_ENOUGH_MEMORY) && (rc != NOXTLS_RETURN_NOT_SUPPORTED)) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
    }
    noxtls_secure_zero(z, sizeof(z));
    noxtls_secure_zero(okm, sizeof(okm));
    return rc;
}

#endif /* NOXTLS_FEATURE_ECIES */
