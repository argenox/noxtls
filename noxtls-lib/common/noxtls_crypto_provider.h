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
* File:    noxtls_crypto_provider.h
* Summary: Optional abstraction for PKCS#11, TPM, or other hardware crypto.
*          When a provider is set on a TLS context, private-key operations
*          (sign, decrypt) can be delegated to the provider instead of
*          software keys. Leave provider NULL to use built-in software PKC.
*
*****************************************************************************/
#ifndef NOXTLS_CRYPTO_PROVIDER_H_
#define NOXTLS_CRYPTO_PROVIDER_H_

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Hash algorithm identifier for sign/verify. Values match noxtls_hash_algos_t
 * (e.g. NOXTLS_HASH_SHA_256 = 4). Include mdigest/noxtls_hash.h for the macros.
 */
typedef unsigned int noxtls_crypto_hash_algo_t;

/**
 * Hash algorithm value meaning "the message argument is already a digest".
 * Used by the ECDSA sign callback when NoxTLS signs a transcript hash it has
 * computed itself (for example the TLS 1.2 client CertificateVerify). The
 * digest is signed as-is (an over-long digest is truncated to the curve size).
 */
#define NOXTLS_CRYPTO_HASH_PREHASHED 0xFFFFFFFFu

/**
 * Opaque handle for a private key held by the provider (e.g. PKCS#11 object
 * handle, TPM key ref). The provider interprets this when performing ops.
 */
typedef void *noxtls_crypto_key_handle_t;

/**
 * Provider-specific context (e.g. PKCS#11 session, TPM connection).
 * Passed as first argument to all ops.
 */
typedef void *noxtls_crypto_provider_ctx_t;

/**
 * RSA sign with PSS (TLS 1.3 CertificateVerify, server/client).
 * Return NOXTLS_RETURN_SUCCESS on success.
 */
typedef noxtls_return_t (*noxtls_crypto_rsa_sign_pss_t)(
    noxtls_crypto_provider_ctx_t rsa_sign_pss_prov_ctx,
    noxtls_crypto_key_handle_t rsa_sign_pss_key,
    const uint8_t *rsa_sign_pss_message,
    uint32_t rsa_sign_pss_message_len,
    uint8_t *rsa_sign_pss_signature,
    uint32_t *rsa_sign_pss_signature_len,
    noxtls_crypto_hash_algo_t rsa_sign_pss_hash_algo);

/**
 * RSA sign with PKCS#1 v1.5 (TLS 1.2 ServerKeyExchange, DHE/ECDHE).
 * Same semantics as noxtls_rsa_sign.
 */
typedef noxtls_return_t (*noxtls_crypto_rsa_sign_t)(
    noxtls_crypto_provider_ctx_t rsa_sign_prov_ctx,
    noxtls_crypto_key_handle_t rsa_sign_key,
    const uint8_t *rsa_sign_message,
    uint32_t rsa_sign_message_len,
    uint8_t *rsa_sign_signature,
    uint32_t *rsa_sign_signature_len,
    noxtls_crypto_hash_algo_t rsa_sign_hash_algo);

/**
 * RSA decrypt (TLS 1.2 RSA key exchange: Client Key Exchange).
 * ciphertext_len typically key size in bytes; plaintext_len is IN/OUT.
 */
typedef noxtls_return_t (*noxtls_crypto_rsa_decrypt_t)(
    noxtls_crypto_provider_ctx_t rsa_decrypt_prov_ctx,
    noxtls_crypto_key_handle_t rsa_decrypt_key,
    const uint8_t *rsa_decrypt_ciphertext,
    uint32_t rsa_decrypt_ciphertext_len,
    uint8_t *rsa_decrypt_plaintext,
    uint32_t *rsa_decrypt_plaintext_len);

/**
 * Optional: RSA verify (public key). Used when verifying peer certs with
 * a key held in the provider. NULL = NoxTLS uses software verify.
 */
typedef noxtls_return_t (*noxtls_crypto_rsa_verify_pss_t)(
    noxtls_crypto_provider_ctx_t rsa_verify_pss_prov_ctx,
    noxtls_crypto_key_handle_t rsa_verify_pss_key,
    const uint8_t *rsa_verify_pss_message,
    uint32_t rsa_verify_pss_message_len,
    const uint8_t *rsa_verify_pss_signature,
    uint32_t rsa_verify_pss_signature_len,
    noxtls_crypto_hash_algo_t rsa_verify_pss_hash_algo);

/**
 * Optional: ECDSA sign (TLS 1.3 client CertificateVerify with ECDSA cert).
 * NULL = use software ECDSA when client key is software.
 */
typedef noxtls_return_t (*noxtls_crypto_ecdsa_sign_t)(
    noxtls_crypto_provider_ctx_t ecdsa_sign_prov_ctx,
    noxtls_crypto_key_handle_t ecdsa_sign_key,
    const uint8_t *ecdsa_sign_message,
    uint32_t ecdsa_sign_message_len,
    uint8_t *ecdsa_sign_signature_der,
    uint32_t *ecdsa_sign_signature_der_len,
    noxtls_crypto_hash_algo_t ecdsa_sign_hash_algo);

/**
 * Optional: Ed25519 sign. NULL = use software Ed25519.
 */
typedef noxtls_return_t (*noxtls_crypto_ed25519_sign_t)(
    noxtls_crypto_provider_ctx_t ed25519_sign_prov_ctx,
    noxtls_crypto_key_handle_t ed25519_sign_key,
    const uint8_t *ed25519_sign_message,
    uint32_t ed25519_sign_message_len,
    uint8_t ed25519_sign_signature[64]);

/**
 * Optional: ML-DSA sign. signature_len is IN/OUT like RSA callbacks.
 */
typedef noxtls_return_t (*noxtls_crypto_mldsa_sign_t)(
    noxtls_crypto_provider_ctx_t mldsa_sign_prov_ctx,
    noxtls_crypto_key_handle_t mldsa_sign_key,
    uint16_t mldsa_sign_param,
    const uint8_t *mldsa_sign_message,
    uint32_t mldsa_sign_message_len,
    uint8_t *mldsa_sign_signature,
    uint32_t *mldsa_sign_signature_len);

/**
 * Optional: ML-KEM encapsulation using provider-held public key.
 */
typedef noxtls_return_t (*noxtls_crypto_mlkem_encaps_t)(
    noxtls_crypto_provider_ctx_t mlkem_encaps_prov_ctx,
    noxtls_crypto_key_handle_t mlkem_encaps_key,
    uint16_t mlkem_encaps_param,
    uint8_t *mlkem_encaps_ciphertext,
    uint32_t *mlkem_encaps_ciphertext_len,
    uint8_t mlkem_encaps_shared_secret[32]);

/**
 * Optional: ML-KEM decapsulation using provider-held private key.
 */
typedef noxtls_return_t (*noxtls_crypto_mlkem_decaps_t)(
    noxtls_crypto_provider_ctx_t mlkem_decaps_prov_ctx,
    noxtls_crypto_key_handle_t mlkem_decaps_key,
    uint16_t mlkem_decaps_param,
    const uint8_t *mlkem_decaps_ciphertext,
    uint32_t mlkem_decaps_ciphertext_len,
    uint8_t mlkem_decaps_shared_secret[32]);

/**
 * Optional: generate an ephemeral ECDH key pair inside the provider (TLS ECDHE).
 * The private key never leaves the provider. On success *ecdh_keygen_key_handle
 * identifies the new key (valid until the next keygen that reuses its storage;
 * the provider documents its limits) and ecdh_keygen_public_xy receives the
 * uncompressed point as X || Y, big endian, ecdh_keygen_public_len bytes in
 * and out (64 for secp256r1). Return NOXTLS_RETURN_NOT_SUPPORTED for a named
 * group the provider does not serve: NoxTLS then uses software.
 * ecdh_keygen_named_group is the TLS NamedGroup value (23 = secp256r1).
 */
typedef noxtls_return_t (*noxtls_crypto_ecdh_keygen_t)(
    noxtls_crypto_provider_ctx_t ecdh_keygen_prov_ctx,
    uint16_t ecdh_keygen_named_group,
    noxtls_crypto_key_handle_t *ecdh_keygen_key_handle,
    uint8_t *ecdh_keygen_public_xy,
    uint32_t *ecdh_keygen_public_len);

/**
 * Optional: ECDH shared secret between a provider-held key and a peer point
 * (X || Y, big endian). The secret is the X coordinate, ecdh_shared_secret_len
 * bytes in and out.
 */
typedef noxtls_return_t (*noxtls_crypto_ecdh_shared_t)(
    noxtls_crypto_provider_ctx_t ecdh_shared_prov_ctx,
    noxtls_crypto_key_handle_t ecdh_shared_key,
    const uint8_t *ecdh_shared_peer_xy,
    uint32_t ecdh_shared_peer_len,
    uint8_t *ecdh_shared_secret,
    uint32_t *ecdh_shared_secret_len);

/**
 * Optional: release an ephemeral ECDH key handle previously returned by
 * ecdh_keygen once its owning ecc_key_t is unbound or freed.
 */
typedef void (*noxtls_crypto_ecdh_release_t)(
    noxtls_crypto_provider_ctx_t ecdh_release_prov_ctx,
    noxtls_crypto_key_handle_t ecdh_release_key);

/**
 * Operations table for a crypto provider. Set unused ops to NULL.
 * Verify and KEM ops left NULL are done in software. RSA signing is never moved
 * to software while a provider key handle is registered: if the handshake needs
 * an RSA op the provider does not implement (for example rsa_sign_pss for a
 * TLS 1.3 RSA CertificateVerify or a TLS 1.2 PSS ServerKeyExchange), the
 * handshake fails instead of signing with a software key.
 */
typedef struct
{
    noxtls_crypto_rsa_sign_pss_t   rsa_sign_pss;
    noxtls_crypto_rsa_sign_t       rsa_sign;
    noxtls_crypto_rsa_decrypt_t    rsa_decrypt;
    noxtls_crypto_rsa_verify_pss_t rsa_verify_pss;   /* optional */
    noxtls_crypto_ecdsa_sign_t     ecdsa_sign;       /* optional */
    noxtls_crypto_ed25519_sign_t   ed25519_sign;     /* optional */
    noxtls_crypto_mldsa_sign_t     mldsa_sign;       /* optional */
    noxtls_crypto_mlkem_encaps_t   mlkem_encaps;     /* optional */
    noxtls_crypto_mlkem_decaps_t   mlkem_decaps;     /* optional */
    noxtls_crypto_ecdh_keygen_t    ecdh_keygen;      /* optional: opaque ECDHE key generation */
    noxtls_crypto_ecdh_shared_t    ecdh_shared;      /* optional: opaque ECDH */
    noxtls_crypto_ecdh_release_t   ecdh_release;     /* optional: release ephemeral ECDHE handle */
} noxtls_crypto_provider_ops_t;

/**
 * Crypto provider: context + ops. Register this on a TLS context to use
 * hardware or external keys for sign/decrypt. Leave NULL to use only software.
 */
typedef struct
{
    noxtls_crypto_provider_ctx_t       ctx;
    const noxtls_crypto_provider_ops_t *ops;
} noxtls_crypto_provider_t;

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CRYPTO_PROVIDER_H_ */
