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
* File:    noxtls_hpke.c
* Summary: Hybrid Public Key Encryption (RFC 9180)
*
*****************************************************************************/

/**
 * @file noxtls_hpke.c
 * @brief HPKE base, PSK, Auth and AuthPSK modes.
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_hpke.h"
#include "noxtls_hpke_internal.h"

#if NOXTLS_FEATURE_HPKE

#include "common/noxtls_ct.h"
#include "kdf/noxtls_hkdf.h"
#include "mac/noxtls_hmac.h"

#define NOXTLS_HPKE_HAVE_X25519   (NOXTLS_FEATURE_X25519)
#define NOXTLS_HPKE_HAVE_P256     (NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH)
#define NOXTLS_HPKE_HAVE_AES_GCM  (NOXTLS_FEATURE_AES_GCM)
#define NOXTLS_HPKE_HAVE_CHACHA   (NOXTLS_FEATURE_CHACHA20_POLY1305)

#if NOXTLS_HPKE_HAVE_X25519
#include "pkc/x25519/noxtls_x25519.h"
#endif
#if NOXTLS_HPKE_HAVE_P256
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdh/noxtls_ecdh.h"
#endif
#if NOXTLS_HPKE_HAVE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#endif
#if NOXTLS_HPKE_HAVE_CHACHA
#include "encryption/chacha20/noxtls_chacha20_poly1305.h"
#endif

#define NOXTLS_HPKE_MODE_BASE        (0U)
#define NOXTLS_HPKE_MODE_PSK         (1U)
#define NOXTLS_HPKE_MODE_AUTH        (2U)
#define NOXTLS_HPKE_MODE_AUTH_PSK    (3U)
#define NOXTLS_HPKE_ROLE_SENDER      (1U)
#define NOXTLS_HPKE_ROLE_RECEIVER    (2U)
#define NOXTLS_HPKE_NONCE_SIZE       (12U)
#define NOXTLS_HPKE_NSECRET          (32U)   /* both KEMs */
#define NOXTLS_HPKE_MAX_HASH         (48U)
#define NOXTLS_HPKE_MIN_PSK          (32U)
#define NOXTLS_HPKE_SUITE_ID_MAX     (10U)

/* suite_id: "KEM" || kem_id, or "HPKE" || kem_id || kdf_id || aead_id. */
typedef struct
{
    uint8_t bytes[NOXTLS_HPKE_SUITE_ID_MAX];
    uint32_t len;
    noxtls_hash_algos_t hash;
    uint32_t hash_len;
} noxtls_hpke_labeler_t;

/**
 * @internal
 * @brief HPKE store be16.
 * @param out Output buffer or value.
 * @param v V parameter.
 */
static void noxtls_hpke_store_be16(uint8_t *out, uint32_t v)
{
    out[0] = (uint8_t)((v >> 8U) & 0xFFU);
    out[1] = (uint8_t)(v & 0xFFU);
}

/**
 * @internal
 * @brief HPKE KEM labeler.
 * @param l L parameter.
 * @param kem_id KEM id parameter.
 */
static void noxtls_hpke_kem_labeler(noxtls_hpke_labeler_t *l, uint16_t kem_id)
{
    l->bytes[0] = 0x4bU; /* "KEM" */
    l->bytes[1] = 0x45U;
    l->bytes[2] = 0x4dU;
    noxtls_hpke_store_be16(&l->bytes[3], kem_id);
    l->len = 5U;
    l->hash = NOXTLS_HASH_SHA_256;
    l->hash_len = 32U;
}

/**
 * @internal
 * @brief HPKE suite labeler.
 * @param l L parameter.
 * @param suite Suite input.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_suite_labeler(noxtls_hpke_labeler_t *l, const noxtls_hpke_suite_t *suite)
{
    l->bytes[0] = 0x48U; /* "HPKE" */
    l->bytes[1] = 0x50U;
    l->bytes[2] = 0x4bU;
    l->bytes[3] = 0x45U;
    noxtls_hpke_store_be16(&l->bytes[4], suite->kem_id);
    noxtls_hpke_store_be16(&l->bytes[6], suite->kdf_id);
    noxtls_hpke_store_be16(&l->bytes[8], suite->aead_id);
    l->len = 10U;
    if (suite->kdf_id == NOXTLS_HPKE_KDF_HKDF_SHA256) {
        l->hash = NOXTLS_HASH_SHA_256;
        l->hash_len = 32U;
    } else if (suite->kdf_id == NOXTLS_HPKE_KDF_HKDF_SHA384) {
        l->hash = NOXTLS_HASH_SHA_384;
        l->hash_len = 48U;
    } else {
        /* Unknown KDF id: reject the suite. */
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return noxtls_hmac_get_sizes(l->hash, NULL, NULL);
}

/* AEAD key length, or 0 when the AEAD is not available. */
/**
 * @internal
 * @brief HPKE AEAD key len.
 * @param aead_id AEAD id parameter.
 * @return Computed result or status value.
 */
static uint32_t noxtls_hpke_aead_key_len(uint16_t aead_id)
{
    uint32_t n = 0U;

#if NOXTLS_HPKE_HAVE_AES_GCM
    if (aead_id == NOXTLS_HPKE_AEAD_AES_128_GCM) {
        n = 16U;
    }
    if (aead_id == NOXTLS_HPKE_AEAD_AES_256_GCM) {
        n = 32U;
    }
#endif
#if NOXTLS_HPKE_HAVE_CHACHA
    if (aead_id == NOXTLS_HPKE_AEAD_CHACHA20_POLY1305) {
        n = 32U;
    }
#endif
    return n;
}

/* Npk, or 0 when the KEM is not available. */
/**
 * @internal
 * @brief HPKE public len.
 * @param kem_id KEM id parameter.
 * @return Computed result or status value.
 */
static uint32_t noxtls_hpke_public_len(uint16_t kem_id)
{
    uint32_t n = 0U;

#if NOXTLS_HPKE_HAVE_X25519
    if (kem_id == NOXTLS_HPKE_KEM_X25519_HKDF_SHA256) {
        n = 32U;
    }
#endif
#if NOXTLS_HPKE_HAVE_P256
    if (kem_id == NOXTLS_HPKE_KEM_P256_HKDF_SHA256) {
        n = 65U;
    }
#endif
    return n;
}

/**
 * @internal
 * @brief HPKE hmac part.
 * @param hmac Hmac parameter.
 * @param data Data input.
 * @param len Length in bytes or elements.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_hmac_part(noxtls_hmac_context_t *hmac, const uint8_t *data, uint32_t len)
{
    return (len == 0U) ? NOXTLS_RETURN_SUCCESS : noxtls_hmac_update(hmac, data, len);
}

/* LabeledExtract(salt, label, ikm) = HMAC(salt, "HPKE-v1" || suite_id || label || ikm). */
/**
 * @internal
 * @brief HPKE extract.
 * @param l L input.
 * @param salt Salt buffer.
 * @param salt_len Salt length in bytes.
 * @param label Label input.
 * @param label_len Label len in bytes.
 * @param ikm Ikm input.
 * @param ikm_len Ikm len in bytes.
 * @param prk Prk parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_extract(const noxtls_hpke_labeler_t *l,
                                           const uint8_t *salt, uint32_t salt_len,
                                           const char *label, uint32_t label_len,
                                           const uint8_t *ikm, uint32_t ikm_len,
                                           uint8_t *prk)
{
    static const uint8_t version[7] = { 0x48U, 0x50U, 0x4bU, 0x45U, 0x2dU, 0x76U, 0x31U }; /* "HPKE-v1" */
    static const uint8_t zero_salt[1] = { 0U };
    noxtls_hmac_context_t hmac;
    uint32_t mac_len = l->hash_len;
    noxtls_return_t rc;

    /* HMAC zero-pads short keys, so one zero byte equals the empty salt. */
    rc = noxtls_hmac_init(&hmac, l->hash, (salt_len != 0U) ? salt : zero_salt, (salt_len != 0U) ? salt_len : 1U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_hmac_part(&hmac, version, 7U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_hmac_part(&hmac, l->bytes, l->len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_hmac_part(&hmac, (const uint8_t *)(const void *)label, label_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_hmac_part(&hmac, ikm, ikm_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_final(&hmac, prk, &mac_len);
    }
    (void)noxtls_hmac_free(&hmac);
    return rc;
}

/* LabeledExpand(prk, label, info1 || info2, L). */
/**
 * @internal
 * @brief HPKE expand.
 * @param l L input.
 * @param prk Prk input.
 * @param label Label input.
 * @param label_len Label len in bytes.
 * @param info1 Info1 input.
 * @param info1_len Info1 len in bytes.
 * @param info2 Info2 input.
 * @param info2_len Info2 len in bytes.
 * @param out Output buffer or value.
 * @param out_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_expand(const noxtls_hpke_labeler_t *l, const uint8_t *prk,
                                          const char *label, uint32_t label_len,
                                          const uint8_t *info1, uint32_t info1_len,
                                          const uint8_t *info2, uint32_t info2_len,
                                          uint8_t *out, uint32_t out_len)
{
    static const uint8_t version[7] = { 0x48U, 0x50U, 0x4bU, 0x45U, 0x2dU, 0x76U, 0x31U };
    noxtls_hkdf_info_part_t parts[6];
    uint8_t length[2];

    noxtls_hpke_store_be16(length, out_len);
    parts[0].data = length;
    parts[0].len = 2U;
    parts[1].data = version;
    parts[1].len = 7U;
    parts[2].data = l->bytes;
    parts[2].len = l->len;
    parts[3].data = (const uint8_t *)(const void *)label;
    parts[3].len = label_len;
    parts[4].data = info1;
    parts[4].len = info1_len;
    parts[5].data = info2;
    parts[5].len = info2_len;
    return noxtls_hkdf_expand_parts(l->hash, prk, l->hash_len, parts, 6U, out, out_len);
}

/* Public key of a private key, serialized (SerializePublicKey). */
/**
 * @internal
 * @brief HPKE public from private.
 * @param kem_id KEM id parameter.
 * @param sk Sk input.
 * @param pk Pk parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_public_from_private(uint16_t kem_id, const uint8_t *sk, uint8_t *pk)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

#if NOXTLS_HPKE_HAVE_X25519
    if (kem_id == NOXTLS_HPKE_KEM_X25519_HKDF_SHA256) {
        rc = noxtls_x25519_public_key(sk, pk);
    }
#endif
#if NOXTLS_HPKE_HAVE_P256
    if (kem_id == NOXTLS_HPKE_KEM_P256_HKDF_SHA256) {
        ecc_key_t key;

        noxtls_secure_zero(&key, sizeof(key));
        rc = noxtls_ecc_key_import_private(&key, NOXTLS_ECC_SECP256R1, sk, 32U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            pk[0] = 0x04U;
            noxtls_copy_u8(&pk[1], 32U, key.Q.x, 32U);
            noxtls_copy_u8(&pk[33], 32U, key.Q.y, 32U);
        }
        (void)noxtls_ecc_key_free(&key);
    }
#endif
    (void)sk;
    (void)pk;
    return rc;
}

/* DH(sk, pk) with the checks of RFC 9180 section 7.1.4. */
/**
 * @internal
 * @brief HPKE Diffie-Hellman.
 * @param kem_id KEM id parameter.
 * @param sk Sk input.
 * @param pk Pk input.
 * @param dh Diffie-Hellman parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_dh(uint16_t kem_id, const uint8_t *sk, const uint8_t *pk, uint8_t dh[32])
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

#if NOXTLS_HPKE_HAVE_X25519
    if (kem_id == NOXTLS_HPKE_KEM_X25519_HKDF_SHA256) {
        /* Rejects the all-zero result. */
        rc = noxtls_x25519_shared_secret(sk, pk, dh);
    }
#endif
#if NOXTLS_HPKE_HAVE_P256
    if (kem_id == NOXTLS_HPKE_KEM_P256_HKDF_SHA256) {
        ecc_key_t key;
        ecc_point_t peer;
        uint32_t dh_len = 32U;

        if (pk[0] != 0x04U) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        noxtls_secure_zero(&key, sizeof(key));
        (void)noxtls_ecc_point_init(&peer, 32U);
        noxtls_copy_u8(peer.x, sizeof(peer.x), &pk[1], 32U);
        noxtls_copy_u8(peer.y, sizeof(peer.y), &pk[33], 32U);
        rc = noxtls_ecc_key_import_private(&key, NOXTLS_ECC_SECP256R1, sk, 32U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            /* Validates the peer point (on curve, not the identity). */
            rc = noxtls_ecdh_compute_shared_secret(&key, &peer, dh, &dh_len);
        }
        (void)noxtls_ecc_key_free(&key);
    }
#endif
    (void)sk;
    (void)pk;
    (void)dh;
    return rc;
}

/**
 * @brief HPKE derive keypair.
 * @param kem_id KEM id parameter.
 * @param ikm Ikm input.
 * @param ikm_len Ikm len in bytes.
 * @param private_key Private key buffer.
 * @param public_key Public key buffer.
 * @param public_len Public len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_derive_keypair(uint16_t kem_id, const uint8_t *ikm, uint32_t ikm_len,
                                           uint8_t private_key[NOXTLS_HPKE_PRIVATE_KEY_SIZE],
                                           uint8_t *public_key, uint32_t *public_len)
{
    noxtls_hpke_labeler_t l;
    uint8_t dkp_prk[32];
    uint32_t pk_len = noxtls_hpke_public_len(kem_id);
    noxtls_return_t rc;

    if ((ikm == NULL) || (private_key == NULL) || (public_key == NULL) || (public_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (pk_len == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if (ikm_len < NOXTLS_HPKE_PRIVATE_KEY_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if (*public_len < pk_len) {
        *public_len = pk_len;
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    noxtls_hpke_kem_labeler(&l, kem_id);
    rc = noxtls_hpke_extract(&l, NULL, 0U, "dkp_prk", 7U, ikm, ikm_len, dkp_prk);
    if ((rc == NOXTLS_RETURN_SUCCESS) && (kem_id == NOXTLS_HPKE_KEM_X25519_HKDF_SHA256)) {
        rc = noxtls_hpke_expand(&l, dkp_prk, "sk", 2U, NULL, 0U, NULL, 0U, private_key, 32U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hpke_public_from_private(kem_id, private_key, public_key);
        }
    } else if (rc == NOXTLS_RETURN_SUCCESS) {
        /* Rejection sampling: the first candidate in [1, n - 1] wins. */
        uint32_t counter;
        uint8_t ctr;

        /* Only an out-of-range scalar advances the counter. Any other error is
         * returned, because a later candidate would give a different key pair. */
        rc = NOXTLS_RETURN_INVALID_PARAM;
        for (counter = 0U; (rc == NOXTLS_RETURN_INVALID_PARAM) && (counter < 256U); counter += 1U) {
            ctr = (uint8_t)counter;
            rc = noxtls_hpke_expand(&l, dkp_prk, "candidate", 9U, &ctr, 1U, NULL, 0U, private_key, 32U);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                /* Import rejects 0 and values >= n. */
                rc = noxtls_hpke_public_from_private(kem_id, private_key, public_key);
            }
        }
        if (rc == NOXTLS_RETURN_INVALID_PARAM) {
            rc = NOXTLS_RETURN_FAILED; /* DeriveKeyPairError */
        }
    } else {
        /* Extraction failed. */
    }
    noxtls_secure_zero(dkp_prk, sizeof(dkp_prk));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        *public_len = pk_len;
    } else {
        noxtls_secure_zero(private_key, NOXTLS_HPKE_PRIVATE_KEY_SIZE);
    }
    return rc;
}

/**
 * @brief HPKE keygen.
 * @param kem_id KEM id parameter.
 * @param private_key Private key buffer.
 * @param public_key Public key buffer.
 * @param public_len Public len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_keygen(uint16_t kem_id, uint8_t private_key[NOXTLS_HPKE_PRIVATE_KEY_SIZE],
                                   uint8_t *public_key, uint32_t *public_len)
{
    uint32_t pk_len = noxtls_hpke_public_len(kem_id);
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((private_key == NULL) || (public_key == NULL) || (public_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (pk_len == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if (*public_len < pk_len) {
        *public_len = pk_len;
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
#if NOXTLS_HPKE_HAVE_X25519
    if (kem_id == NOXTLS_HPKE_KEM_X25519_HKDF_SHA256) {
        rc = noxtls_x25519_generate_key(private_key, public_key);
    }
#endif
#if NOXTLS_HPKE_HAVE_P256
    if (kem_id == NOXTLS_HPKE_KEM_P256_HKDF_SHA256) {
        ecc_key_t key;

        noxtls_secure_zero(&key, sizeof(key));
        rc = noxtls_ecc_key_generate(&key, NOXTLS_ECC_SECP256R1);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(private_key, NOXTLS_HPKE_PRIVATE_KEY_SIZE, key.d, 32U);
            public_key[0] = 0x04U;
            noxtls_copy_u8(&public_key[1], 32U, key.Q.x, 32U);
            noxtls_copy_u8(&public_key[33], 32U, key.Q.y, 32U);
        }
        (void)noxtls_ecc_key_free(&key);
    }
#endif
    if (rc == NOXTLS_RETURN_SUCCESS) {
        *public_len = pk_len;
    }
    return rc;
}

/*
 * ExtractAndExpand(dh, kem_context). For the authenticated modes dh is
 * DH(.., pkR/pkE) || DH(.., pkS) (dh_len 64) and pk_s is appended to the context
 * enc || pkRm; otherwise pk_s is NULL.
 */
/**
 * @internal
 * @brief HPKE KEM secret.
 * @param kem_id KEM id parameter.
 * @param dh Diffie-Hellman input.
 * @param dh_len Diffie-Hellman len in bytes.
 * @param enc Enc input.
 * @param pk_r Pk r input.
 * @param pk_s Pk s input.
 * @param pk_len Pk len in bytes.
 * @param shared Shared parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_kem_secret(uint16_t kem_id, const uint8_t *dh, uint32_t dh_len,
                                              const uint8_t *enc, const uint8_t *pk_r,
                                              const uint8_t *pk_s, uint32_t pk_len,
                                              uint8_t shared[NOXTLS_HPKE_NSECRET])
{
    noxtls_hpke_labeler_t l;
    uint8_t eae_prk[32];
    uint8_t recipients[2U * NOXTLS_HPKE_MAX_PUBLIC_KEY_SIZE];
    uint32_t recipients_len = pk_len;
    noxtls_return_t rc;

    noxtls_copy_u8(recipients, sizeof(recipients), pk_r, (size_t)pk_len);
    if (pk_s != NULL) {
        noxtls_copy_u8(&recipients[pk_len], sizeof(recipients) - (size_t)pk_len, pk_s, (size_t)pk_len);
        recipients_len += pk_len;
    }
    noxtls_hpke_kem_labeler(&l, kem_id);
    rc = noxtls_hpke_extract(&l, NULL, 0U, "eae_prk", 7U, dh, dh_len, eae_prk);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_expand(&l, eae_prk, "shared_secret", 13U, enc, pk_len, recipients, recipients_len,
                                shared, NOXTLS_HPKE_NSECRET);
    }
    noxtls_secure_zero(eae_prk, sizeof(eae_prk));
    return rc;
}

/**
 * @internal
 * @brief HPKE mode has psk.
 * @param mode Mode parameter.
 * @return Computed result or status value.
 */
static int noxtls_hpke_mode_has_psk(uint8_t mode)
{
    return ((mode == NOXTLS_HPKE_MODE_PSK) || (mode == NOXTLS_HPKE_MODE_AUTH_PSK)) ? 1 : 0;
}

/**
 * @internal
 * @brief HPKE mode has auth.
 * @param mode Mode parameter.
 * @return Computed result or status value.
 */
static int noxtls_hpke_mode_has_auth(uint8_t mode)
{
    return ((mode == NOXTLS_HPKE_MODE_AUTH) || (mode == NOXTLS_HPKE_MODE_AUTH_PSK)) ? 1 : 0;
}

/* KeySchedule of RFC 9180 section 5.1. */
/**
 * @internal
 * @brief HPKE key schedule.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param mode Mode parameter.
 * @param shared Shared input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_key_schedule(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                uint8_t mode, const uint8_t shared[NOXTLS_HPKE_NSECRET],
                                                const uint8_t *info, uint32_t info_len,
                                                const uint8_t *psk, uint32_t psk_len,
                                                const uint8_t *psk_id, uint32_t psk_id_len)
{
    noxtls_hpke_labeler_t l;
    uint8_t context[1U + (2U * NOXTLS_HPKE_MAX_HASH)];
    uint8_t secret[NOXTLS_HPKE_MAX_HASH];
    uint32_t context_len;
    uint32_t key_len = noxtls_hpke_aead_key_len(suite->aead_id);
    noxtls_return_t rc = noxtls_hpke_suite_labeler(&l, suite);

    if ((rc == NOXTLS_RETURN_SUCCESS) && (key_len == 0U)) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    context_len = 1U + (2U * l.hash_len);
    context[0] = mode;
    rc = noxtls_hpke_extract(&l, NULL, 0U, "psk_id_hash", 11U, psk_id, psk_id_len, &context[1]);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_extract(&l, NULL, 0U, "info_hash", 9U, info, info_len, &context[1U + l.hash_len]);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_extract(&l, shared, NOXTLS_HPKE_NSECRET, "secret", 6U, psk, psk_len, secret);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_expand(&l, secret, "key", 3U, context, context_len, NULL, 0U, ctx->key, key_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_expand(&l, secret, "base_nonce", 10U, context, context_len, NULL, 0U,
                                ctx->base_nonce, NOXTLS_HPKE_NONCE_SIZE);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_expand(&l, secret, "exp", 3U, context, context_len, NULL, 0U,
                                ctx->exporter_secret, l.hash_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        ctx->suite = *suite;
    }
    noxtls_secure_zero(secret, sizeof(secret));
    noxtls_secure_zero(context, sizeof(context));
    return rc;
}

/**
 * @internal
 * @brief HPKE psk ok.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @return Computed result or status value.
 */
static int noxtls_hpke_psk_ok(const uint8_t *psk, uint32_t psk_len, const uint8_t *psk_id, uint32_t psk_id_len)
{
    return ((psk != NULL) && (psk_len >= NOXTLS_HPKE_MIN_PSK) && (psk_id != NULL) && (psk_id_len != 0U)) ? 1 : 0;
}

/* Sender setup once the ephemeral key pair exists. */
/**
 * @internal
 * @brief HPKE encap setup.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param pk_r Pk r input.
 * @param sk_e Sk e input.
 * @param pk_e Pk e input.
 * @param pk_len Pk len in bytes.
 * @param mode Mode parameter.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param sk_s Sk s input.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_encap_setup(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                               const uint8_t *pk_r, const uint8_t *sk_e, const uint8_t *pk_e,
                                               uint32_t pk_len, uint8_t mode,
                                               const uint8_t *info, uint32_t info_len,
                                               const uint8_t *psk, uint32_t psk_len,
                                               const uint8_t *psk_id, uint32_t psk_id_len,
                                               const uint8_t *sk_s,
                                               uint8_t *enc, uint32_t *enc_len)
{
    uint8_t dh[64];
    uint8_t pk_s[NOXTLS_HPKE_MAX_PUBLIC_KEY_SIZE];
    const uint8_t *auth_pk = NULL;
    uint32_t dh_len = 32U;
    uint8_t shared[NOXTLS_HPKE_NSECRET];
    noxtls_return_t rc;

    rc = noxtls_hpke_dh(suite->kem_id, sk_e, pk_r, dh);
    if ((rc == NOXTLS_RETURN_SUCCESS) && (sk_s != NULL)) {
        rc = noxtls_hpke_public_from_private(suite->kem_id, sk_s, pk_s);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hpke_dh(suite->kem_id, sk_s, pk_r, &dh[32]);
        }
        auth_pk = pk_s;
        dh_len = 64U;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_kem_secret(suite->kem_id, dh, dh_len, pk_e, pk_r, auth_pk, pk_len, shared);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_key_schedule(ctx, suite, mode, shared, info, info_len, psk, psk_len, psk_id, psk_id_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(enc, (size_t)*enc_len, pk_e, (size_t)pk_len);
        *enc_len = pk_len;
        ctx->role = (uint8_t)NOXTLS_HPKE_ROLE_SENDER;
    }
    noxtls_secure_zero(dh, sizeof(dh));
    noxtls_secure_zero(shared, sizeof(shared));
    return rc;
}

/* Common sender path; ikm_e non-NULL selects a deterministic ephemeral key (tests). */
/**
 * @internal
 * @brief HPKE sender.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param pk_r Pk r input.
 * @param pk_r_len Pk r len in bytes.
 * @param mode Mode parameter.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param ikm_e Ikm e input.
 * @param ikm_e_len Ikm e len in bytes.
 * @param sk_s Sk s input.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                          const uint8_t *pk_r, uint32_t pk_r_len, uint8_t mode,
                                          const uint8_t *info, uint32_t info_len,
                                          const uint8_t *psk, uint32_t psk_len,
                                          const uint8_t *psk_id, uint32_t psk_id_len,
                                          const uint8_t *ikm_e, uint32_t ikm_e_len,
                                          const uint8_t *sk_s,
                                          uint8_t *enc, uint32_t *enc_len)
{
    uint8_t sk_e[NOXTLS_HPKE_PRIVATE_KEY_SIZE];
    uint8_t pk_e[NOXTLS_HPKE_MAX_PUBLIC_KEY_SIZE];
    uint32_t pk_e_len = (uint32_t)sizeof(pk_e);
    uint32_t pk_len;
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    if ((suite == NULL) || (pk_r == NULL) || (enc == NULL) || (enc_len == NULL) ||
        ((info == NULL) && (info_len != 0U)) ||
        ((noxtls_hpke_mode_has_auth(mode) != 0) && (sk_s == NULL))) {
        return NOXTLS_RETURN_NULL;
    }
    pk_len = noxtls_hpke_public_len(suite->kem_id);
    if ((pk_len == 0U) || (noxtls_hpke_aead_key_len(suite->aead_id) == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if ((pk_r_len != pk_len) ||
        ((noxtls_hpke_mode_has_psk(mode) != 0) && (noxtls_hpke_psk_ok(psk, psk_len, psk_id, psk_id_len) == 0))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if (*enc_len < pk_len) {
        *enc_len = pk_len;
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    if (ikm_e != NULL) {
        rc = noxtls_hpke_derive_keypair(suite->kem_id, ikm_e, ikm_e_len, sk_e, pk_e, &pk_e_len);
    } else {
        rc = noxtls_hpke_keygen(suite->kem_id, sk_e, pk_e, &pk_e_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_encap_setup(ctx, suite, pk_r, sk_e, pk_e, pk_len, mode, info, info_len,
                                     psk, psk_len, psk_id, psk_id_len, sk_s, enc, enc_len);
    }
    noxtls_secure_zero(sk_e, sizeof(sk_e));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
    return rc;
}

/**
 * @internal
 * @brief HPKE receiver.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param sk_r Sk r input.
 * @param mode Mode parameter.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param pk_s Pk s input.
 * @param pk_s_len Pk s len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                            const uint8_t *enc, uint32_t enc_len,
                                            const uint8_t *sk_r, uint8_t mode,
                                            const uint8_t *info, uint32_t info_len,
                                            const uint8_t *psk, uint32_t psk_len,
                                            const uint8_t *psk_id, uint32_t psk_id_len,
                                            const uint8_t *pk_s, uint32_t pk_s_len)
{
    uint8_t pk_r[NOXTLS_HPKE_MAX_PUBLIC_KEY_SIZE];
    uint8_t dh[64];
    uint32_t dh_len = 32U;
    uint8_t shared[NOXTLS_HPKE_NSECRET];
    uint32_t pk_len;
    noxtls_return_t rc;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    if ((suite == NULL) || (enc == NULL) || (sk_r == NULL) || ((info == NULL) && (info_len != 0U)) ||
        ((noxtls_hpke_mode_has_auth(mode) != 0) && (pk_s == NULL))) {
        return NOXTLS_RETURN_NULL;
    }
    pk_len = noxtls_hpke_public_len(suite->kem_id);
    if ((pk_len == 0U) || (noxtls_hpke_aead_key_len(suite->aead_id) == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if ((enc_len != pk_len) || ((pk_s != NULL) && (pk_s_len != pk_len)) ||
        ((noxtls_hpke_mode_has_psk(mode) != 0) && (noxtls_hpke_psk_ok(psk, psk_len, psk_id, psk_id_len) == 0))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_hpke_public_from_private(suite->kem_id, sk_r, pk_r);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_dh(suite->kem_id, sk_r, enc, dh);
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (pk_s != NULL)) {
        rc = noxtls_hpke_dh(suite->kem_id, sk_r, pk_s, &dh[32]);
        dh_len = 64U;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_kem_secret(suite->kem_id, dh, dh_len, enc, pk_r, pk_s, pk_len, shared);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_key_schedule(ctx, suite, mode, shared, info, info_len, psk, psk_len, psk_id, psk_id_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        ctx->role = (uint8_t)NOXTLS_HPKE_ROLE_RECEIVER;
    } else {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
    noxtls_secure_zero(dh, sizeof(dh));
    noxtls_secure_zero(shared, sizeof(shared));
    return rc;
}

/**
 * @brief HPKE setup base sender.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_base_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                              const uint8_t *recipient_public, uint32_t recipient_public_len,
                                              const uint8_t *info, uint32_t info_len,
                                              uint8_t *enc, uint32_t *enc_len)
{
    return noxtls_hpke_sender(ctx, suite, recipient_public, recipient_public_len,
                              (uint8_t)NOXTLS_HPKE_MODE_BASE, info, info_len,
                              NULL, 0U, NULL, 0U, NULL, 0U, NULL, enc, enc_len);
}

/**
 * @brief HPKE setup psk sender.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_psk_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                             const uint8_t *recipient_public, uint32_t recipient_public_len,
                                             const uint8_t *info, uint32_t info_len,
                                             const uint8_t *psk, uint32_t psk_len,
                                             const uint8_t *psk_id, uint32_t psk_id_len,
                                             uint8_t *enc, uint32_t *enc_len)
{
    return noxtls_hpke_sender(ctx, suite, recipient_public, recipient_public_len,
                              (uint8_t)NOXTLS_HPKE_MODE_PSK, info, info_len,
                              psk, psk_len, psk_id, psk_id_len, NULL, 0U, NULL, enc, enc_len);
}

/**
 * @brief HPKE setup sender kat.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param ikm_e Ikm e input.
 * @param ikm_e_len Ikm e len in bytes.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_sender_kat(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                             const uint8_t *recipient_public, uint32_t recipient_public_len,
                                             const uint8_t *info, uint32_t info_len,
                                             const uint8_t *psk, uint32_t psk_len,
                                             const uint8_t *psk_id, uint32_t psk_id_len,
                                             const uint8_t *ikm_e, uint32_t ikm_e_len,
                                             uint8_t *enc, uint32_t *enc_len)
{
    if (ikm_e == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return noxtls_hpke_sender(ctx, suite, recipient_public, recipient_public_len,
                              (psk_len != 0U) ? (uint8_t)NOXTLS_HPKE_MODE_PSK : (uint8_t)NOXTLS_HPKE_MODE_BASE,
                              info, info_len, psk, psk_len, psk_id, psk_id_len, ikm_e, ikm_e_len, NULL,
                              enc, enc_len);
}

/**
 * @brief HPKE setup base receiver.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_base_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                const uint8_t *enc, uint32_t enc_len,
                                                const uint8_t *recipient_private,
                                                const uint8_t *info, uint32_t info_len)
{
    return noxtls_hpke_receiver(ctx, suite, enc, enc_len, recipient_private,
                                (uint8_t)NOXTLS_HPKE_MODE_BASE, info, info_len, NULL, 0U, NULL, 0U,
                                NULL, 0U);
}

/**
 * @brief HPKE setup psk receiver.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_psk_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                               const uint8_t *enc, uint32_t enc_len,
                                               const uint8_t *recipient_private,
                                               const uint8_t *info, uint32_t info_len,
                                               const uint8_t *psk, uint32_t psk_len,
                                               const uint8_t *psk_id, uint32_t psk_id_len)
{
    return noxtls_hpke_receiver(ctx, suite, enc, enc_len, recipient_private,
                                (uint8_t)NOXTLS_HPKE_MODE_PSK, info, info_len,
                                psk, psk_len, psk_id, psk_id_len, NULL, 0U);
}

/**
 * @brief HPKE setup auth sender.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param sender_private Sender private input.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_auth_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                              const uint8_t *recipient_public, uint32_t recipient_public_len,
                                              const uint8_t *info, uint32_t info_len,
                                              const uint8_t *sender_private,
                                              uint8_t *enc, uint32_t *enc_len)
{
    return noxtls_hpke_sender(ctx, suite, recipient_public, recipient_public_len,
                              (uint8_t)NOXTLS_HPKE_MODE_AUTH, info, info_len,
                              NULL, 0U, NULL, 0U, NULL, 0U, sender_private, enc, enc_len);
}

/**
 * @brief HPKE setup auth receiver.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param sender_public Sender public input.
 * @param sender_public_len Sender public len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_auth_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                const uint8_t *enc, uint32_t enc_len,
                                                const uint8_t *recipient_private,
                                                const uint8_t *info, uint32_t info_len,
                                                const uint8_t *sender_public, uint32_t sender_public_len)
{
    return noxtls_hpke_receiver(ctx, suite, enc, enc_len, recipient_private,
                                (uint8_t)NOXTLS_HPKE_MODE_AUTH, info, info_len,
                                NULL, 0U, NULL, 0U, sender_public, sender_public_len);
}

/**
 * @brief HPKE setup auth psk sender.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param sender_private Sender private input.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_auth_psk_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                  const uint8_t *recipient_public,
                                                  uint32_t recipient_public_len,
                                                  const uint8_t *info, uint32_t info_len,
                                                  const uint8_t *psk, uint32_t psk_len,
                                                  const uint8_t *psk_id, uint32_t psk_id_len,
                                                  const uint8_t *sender_private,
                                                  uint8_t *enc, uint32_t *enc_len)
{
    return noxtls_hpke_sender(ctx, suite, recipient_public, recipient_public_len,
                              (uint8_t)NOXTLS_HPKE_MODE_AUTH_PSK, info, info_len,
                              psk, psk_len, psk_id, psk_id_len, NULL, 0U, sender_private, enc, enc_len);
}

/**
 * @brief HPKE setup auth psk receiver.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param sender_public Sender public input.
 * @param sender_public_len Sender public len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_auth_psk_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                    const uint8_t *enc, uint32_t enc_len,
                                                    const uint8_t *recipient_private,
                                                    const uint8_t *info, uint32_t info_len,
                                                    const uint8_t *psk, uint32_t psk_len,
                                                    const uint8_t *psk_id, uint32_t psk_id_len,
                                                    const uint8_t *sender_public,
                                                    uint32_t sender_public_len)
{
    return noxtls_hpke_receiver(ctx, suite, enc, enc_len, recipient_private,
                                (uint8_t)NOXTLS_HPKE_MODE_AUTH_PSK, info, info_len,
                                psk, psk_len, psk_id, psk_id_len, sender_public, sender_public_len);
}

/* nonce = base_nonce XOR I2OSP(seq, Nn). */
/**
 * @internal
 * @brief HPKE nonce.
 * @param ctx Operation context.
 * @param nonce Nonce parameter.
 */
static void noxtls_hpke_nonce(const noxtls_hpke_ctx_t *ctx, uint8_t nonce[NOXTLS_HPKE_NONCE_SIZE])
{
    uint32_t i;

    noxtls_copy_u8(nonce, NOXTLS_HPKE_NONCE_SIZE, ctx->base_nonce, NOXTLS_HPKE_NONCE_SIZE);
    for (i = 0U; i < 8U; i += 1U) {
        nonce[NOXTLS_HPKE_NONCE_SIZE - 1U - i] ^= (uint8_t)((ctx->seq >> (8U * i)) & 0xFFU);
    }
}

/**
 * @internal
 * @brief HPKE AEAD.
 * @param ctx Operation context.
 * @param decrypt Decrypt parameter.
 * @param nonce Nonce input.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param in Input buffer or value.
 * @param len Length in bytes or elements.
 * @param out Output buffer or value.
 * @param tag Tag parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t noxtls_hpke_aead(const noxtls_hpke_ctx_t *ctx, int decrypt, const uint8_t *nonce,
                                        const uint8_t *aad, uint32_t aad_len,
                                        const uint8_t *in, uint32_t len, uint8_t *out, uint8_t *tag)
{
    /* The one-shot AEADs want non-NULL data pointers even for empty messages. */
    uint8_t empty[1] = { 0U };
    const uint8_t *src = (len != 0U) ? in : empty;
    uint8_t *dst = (len != 0U) ? out : empty;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

#if NOXTLS_HPKE_HAVE_AES_GCM
    if ((ctx->suite.aead_id == NOXTLS_HPKE_AEAD_AES_128_GCM) ||
        (ctx->suite.aead_id == NOXTLS_HPKE_AEAD_AES_256_GCM)) {
        noxtls_aes_type_t type = (ctx->suite.aead_id == NOXTLS_HPKE_AEAD_AES_128_GCM) ?
                                 NOXTLS_AES_128_BIT : NOXTLS_AES_256_BIT;

        rc = (decrypt != 0) ?
             noxtls_aes_gcm_decrypt(ctx->key, type, nonce, aad, aad_len, src, len, tag, dst) :
             noxtls_aes_gcm_encrypt(ctx->key, type, nonce, aad, aad_len, src, len, dst, tag);
    }
#endif
#if NOXTLS_HPKE_HAVE_CHACHA
    if (ctx->suite.aead_id == NOXTLS_HPKE_AEAD_CHACHA20_POLY1305) {
        rc = (decrypt != 0) ?
             noxtls_chacha20_poly1305_decrypt(ctx->key, nonce, aad, aad_len, src, len, tag, dst) :
             noxtls_chacha20_poly1305_encrypt(ctx->key, nonce, aad, aad_len, src, len, dst, tag);
    }
#endif
    (void)ctx;
    (void)decrypt;
    (void)nonce;
    (void)aad;
    (void)aad_len;
    (void)src;
    (void)dst;
    (void)len;
    (void)tag;
    return rc;
}

/**
 * @brief HPKE seal.
 * @param ctx Operation context.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param pt Plaintext or point structure.
 * @param pt_len Plaintext length in bytes.
 * @param ct Ciphertext buffer.
 * @param ct_len Ciphertext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_seal(noxtls_hpke_ctx_t *ctx, const uint8_t *aad, uint32_t aad_len,
                                 const uint8_t *pt, uint32_t pt_len,
                                 uint8_t *ct, uint32_t *ct_len)
{
    uint8_t nonce[NOXTLS_HPKE_NONCE_SIZE];
    noxtls_return_t rc;

    if ((ctx == NULL) || (ct == NULL) || (ct_len == NULL) ||
        ((aad == NULL) && (aad_len != 0U)) || ((pt == NULL) && (pt_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->role != (uint8_t)NOXTLS_HPKE_ROLE_SENDER) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if (pt_len > (0xFFFFFFFFU - NOXTLS_HPKE_TAG_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if (*ct_len < (pt_len + NOXTLS_HPKE_TAG_SIZE)) {
        *ct_len = pt_len + NOXTLS_HPKE_TAG_SIZE;
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    if (ctx->seq == UINT64_MAX) {
        return NOXTLS_RETURN_KEY_EXHAUSTED;
    }
    noxtls_hpke_nonce(ctx, nonce);
    rc = noxtls_hpke_aead(ctx, 0, nonce, aad, aad_len, pt, pt_len, ct, &ct[pt_len]);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        ctx->seq += 1U;
        *ct_len = pt_len + NOXTLS_HPKE_TAG_SIZE;
    }
    noxtls_secure_zero(nonce, sizeof(nonce));
    return rc;
}

/**
 * @brief HPKE open.
 * @param ctx Operation context.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param ct Ciphertext buffer.
 * @param ct_len Ciphertext length in bytes.
 * @param pt Plaintext or point structure.
 * @param pt_len Plaintext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_open(noxtls_hpke_ctx_t *ctx, const uint8_t *aad, uint32_t aad_len,
                                 const uint8_t *ct, uint32_t ct_len,
                                 uint8_t *pt, uint32_t *pt_len)
{
    uint8_t nonce[NOXTLS_HPKE_NONCE_SIZE];
    uint8_t tag[NOXTLS_HPKE_TAG_SIZE];
    uint32_t len;
    noxtls_return_t rc;

    if ((ctx == NULL) || (ct == NULL) || (pt_len == NULL) || ((aad == NULL) && (aad_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->role != (uint8_t)NOXTLS_HPKE_ROLE_RECEIVER) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if (ct_len < NOXTLS_HPKE_TAG_SIZE) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    len = ct_len - NOXTLS_HPKE_TAG_SIZE;
    if ((pt == NULL) && (len != 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if (*pt_len < len) {
        *pt_len = len;
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    if (ctx->seq == UINT64_MAX) {
        return NOXTLS_RETURN_KEY_EXHAUSTED;
    }
    noxtls_hpke_nonce(ctx, nonce);
    noxtls_copy_u8(tag, sizeof(tag), &ct[len], NOXTLS_HPKE_TAG_SIZE);
    rc = noxtls_hpke_aead(ctx, 1, nonce, aad, aad_len, ct, len, pt, tag);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        ctx->seq += 1U;
        *pt_len = len;
    } else {
        if (len != 0U) {
            noxtls_secure_zero(pt, (size_t)len);
        }
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    noxtls_secure_zero(nonce, sizeof(nonce));
    return rc;
}

/**
 * @brief HPKE export.
 * @param ctx Operation context.
 * @param exporter_context Exporter context input.
 * @param exporter_context_len Exporter context len in bytes.
 * @param out Output buffer or value.
 * @param out_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_export(const noxtls_hpke_ctx_t *ctx,
                                   const uint8_t *exporter_context, uint32_t exporter_context_len,
                                   uint8_t *out, uint32_t out_len)
{
    noxtls_hpke_labeler_t l;
    noxtls_return_t rc;

    if ((ctx == NULL) || (out == NULL) || ((exporter_context == NULL) && (exporter_context_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->role == 0U) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    rc = noxtls_hpke_suite_labeler(&l, &ctx->suite);
    if ((rc == NOXTLS_RETURN_SUCCESS) && ((out_len == 0U) || (out_len > (255U * l.hash_len)))) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hpke_expand(&l, ctx->exporter_secret, "sec", 3U, exporter_context, exporter_context_len,
                                NULL, 0U, out, out_len);
    }
    return rc;
}

/**
 * @brief HPKE free.
 * @param ctx Operation context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_free(noxtls_hpke_ctx_t *ctx)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief HPKE self test.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_self_test(void)
{
    static const uint8_t ikm_e[32] = {
        0x72U, 0x68U, 0x60U, 0x0dU, 0x40U, 0x3fU, 0xceU, 0x43U, 0x15U, 0x61U, 0xaeU, 0xf5U, 0x83U, 0xeeU, 0x16U, 0x13U,
        0x52U, 0x7cU, 0xffU, 0x65U, 0x5cU, 0x13U, 0x43U, 0xf2U, 0x98U, 0x12U, 0xe6U, 0x67U, 0x06U, 0xdfU, 0x32U, 0x34U
    };
    static const uint8_t pk_r[32] = {
        0x39U, 0x48U, 0xcfU, 0xe0U, 0xadU, 0x1dU, 0xdbU, 0x69U, 0x5dU, 0x78U, 0x0eU, 0x59U, 0x07U, 0x71U, 0x95U, 0xdaU,
        0x6cU, 0x56U, 0x50U, 0x6bU, 0x02U, 0x73U, 0x29U, 0x79U, 0x4aU, 0xb0U, 0x2bU, 0xcaU, 0x80U, 0x81U, 0x5cU, 0x4dU
    };
    /* "Ode on a Grecian Urn" */
    static const uint8_t info[20] = {
        0x4fU, 0x64U, 0x65U, 0x20U, 0x6fU, 0x6eU, 0x20U, 0x61U, 0x20U, 0x47U,
        0x72U, 0x65U, 0x63U, 0x69U, 0x61U, 0x6eU, 0x20U, 0x55U, 0x72U, 0x6eU
    };
    static const uint8_t expected_key[16] = {
        0x45U, 0x31U, 0x68U, 0x5dU, 0x41U, 0xd6U, 0x5fU, 0x03U, 0xdcU, 0x48U, 0xf6U, 0xb8U, 0x30U, 0x2cU, 0x05U, 0xb0U
    };
    noxtls_hpke_suite_t suite = { NOXTLS_HPKE_KEM_X25519_HKDF_SHA256, NOXTLS_HPKE_KDF_HKDF_SHA256,
                                  NOXTLS_HPKE_AEAD_AES_128_GCM };
    noxtls_hpke_ctx_t ctx;
    uint8_t enc[32];
    uint32_t enc_len = (uint32_t)sizeof(enc);
    noxtls_return_t rc;

    rc = noxtls_hpke_setup_sender_kat(&ctx, &suite, pk_r, 32U, info, 20U, NULL, 0U, NULL, 0U,
                                      ikm_e, 32U, enc, &enc_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(ctx.key, expected_key, sizeof(expected_key)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    (void)noxtls_hpke_free(&ctx);
    return rc;
}

#endif /* NOXTLS_FEATURE_HPKE */
