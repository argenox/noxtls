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
* File:    noxtls_ecdsa.h
* Summary: Elliptic Curve Digital Signature Algorithm (ECDSA)
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_ECDSA_H_
#define NOXTLS_ECDSA_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "mdigest/noxtls_hash.h"

/* On-target operation diagnostics. */
#if NOXTLS_ECC_STATUS_WORDS
extern volatile int32_t noxtls_ecdsa_sign_last_rc;
extern volatile uint32_t noxtls_ecdsa_sign_last_stage;
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct
{
    uint8_t r[ECC_MAX_KEY_SIZE];
    uint8_t s[ECC_MAX_KEY_SIZE];
    uint32_t size;  /* Size in bytes */
} ecdsa_signature_t;

typedef struct
{
    uint64_t hash_prepare_us;
    uint64_t accel_port_us;
    uint64_t nonce_generate_us;
    uint64_t base_point_mul_us;
    uint64_t r_reduce_us;
    uint64_t nonce_inv_us;
    uint64_t s_compute_us;
    uint64_t self_verify_us;
    uint64_t total_us;
    uint32_t attempts;
} noxtls_ecdsa_sign_timing_t;

/** Source of the signing nonce: NOXTLS_ECDSA_NONCE_RANDOM, _DETERMINISTIC or _HEDGED. */
typedef uint32_t noxtls_ecdsa_nonce_t;

/* ECDSA Signature Operations. noxtls_ecdsa_sign() and noxtls_ecdsa_sign_digest() use
 * NOXTLS_ECDSA_NONCE_MODE and may be served by a hardware signer with its own nonce. */
/**
 * @brief ECDSA sign.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo);
/**
 * @brief ECDSA verify.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_verify(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo);
/**
 * @brief Sign / verify a precomputed message digest (1..64 bytes) instead of hashing a message
 * (e.g. TLS 1.2 CertificateVerify over a running transcript hash).
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign_digest(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len, ecdsa_signature_t *signature);
/**
 * @brief ECDSA verify digest.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_verify_digest(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len, const ecdsa_signature_t *signature);

/**
 * @brief Sign with an explicit nonce mode.
 *
 * DETERMINISTIC (RFC 6979, HMAC with @p hash_algo) and HEDGED (RFC 6979 with fresh
 * random bytes, draft-irtf-cfrg-det-sigs-with-noise) are computed in software, so
 * hardware signers are not used; RANDOM behaves like noxtls_ecdsa_sign() in random mode.
 *
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @param nonce_mode Nonce mode parameter.
 * @return As noxtls_ecdsa_sign(); NOXTLS_RETURN_INVALID_PARAM for an unknown mode;
 *         NOXTLS_RETURN_NOT_SUPPORTED without NOXTLS_FEATURE_HMAC_DRBG or for a key
 *         held by a secure element.
 */
noxtls_return_t noxtls_ecdsa_sign_ex(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len,
                                     ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo,
                                     noxtls_ecdsa_nonce_t nonce_mode);
/**
 * @brief As noxtls_ecdsa_sign_ex() over a precomputed digest; @p hash_algo names the HMAC digest
 * of the nonce generator (for RFC 6979 conformance, the hash that produced @p digest).
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @param nonce_mode Nonce mode parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign_digest_ex(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len,
                                            ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo,
                                            noxtls_ecdsa_nonce_t nonce_mode);
/**
 * @brief Hedged signature with caller-supplied noise Z (1..128 bytes).
 *
 * For callers with their own noise source and for known-answer tests. Z need not be
 * secret; a repeated Z degrades to the security of deterministic ECDSA.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @param noise Noise input.
 * @param noise_len Noise len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign_digest_noise(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len,
                                               ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo,
                                               const uint8_t *noise, uint32_t noise_len);

#if NOXTLS_FEATURE_ECC_RESTARTABLE
/**
 * @brief noxtls_ecdsa_sign_digest() in budgeted steps, nonce per NOXTLS_ECDSA_NONCE_MODE
 *        (see noxtls_ecc_restart_t).
 *
 * @param ctx Operation context.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_IN_PROGRESS to be called again with the same arguments;
 *         NOXTLS_RETURN_SUCCESS with @p signature filled; NOXTLS_RETURN_BAD_STATE when the
 *         context holds another pending operation; or an error (context wiped)
 */
noxtls_return_t noxtls_ecdsa_sign_restartable(noxtls_ecc_restart_t *ctx, const ecc_key_t *key,
                                              const uint8_t *digest, uint32_t digest_len,
                                              ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo);
/**
 * @brief noxtls_ecdsa_verify_digest() in budgeted steps.
 * @param ctx Operation context.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_verify_restartable(noxtls_ecc_restart_t *ctx, const ecc_key_t *key,
                                                const uint8_t *digest, uint32_t digest_len,
                                                const ecdsa_signature_t *signature);
#endif

/* ECDSA Signature Format */
/**
 * @brief ECDSA signature init.
 * @param sig Signature buffer or structure.
 * @param size Size in bytes or limbs.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_signature_init(ecdsa_signature_t *sig, uint32_t size);
/**
 * @brief ECDSA signature free.
 * @param sig Signature buffer or structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_signature_free(ecdsa_signature_t *sig);

/**
 * @brief Parse DER-encoded ECDSA signature (SEQUENCE of two INTEGERs r, s) into ecdsa_signature_t. coord_size is the curve size in bytes (e.g. 32 for P-256).
 * @param der DER input.
 * @param der_len DER len in bytes.
 * @param out Output buffer or value.
 * @param coord_size Coord size in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_signature_parse_der(const uint8_t *der, uint32_t der_len, ecdsa_signature_t *out, uint32_t coord_size);

/**
 * @brief Last ECDSA sign timing breakdown recorded by noxtls_ecdsa_sign().
 * @return Pointer to the resulting object, or NULL on failure.
 */
const noxtls_ecdsa_sign_timing_t *noxtls_ecdsa_last_sign_timing(void);

#ifdef __cplusplus
}
#endif

/** @} */

#endif /* NOXTLS_ECDSA_H_ */

