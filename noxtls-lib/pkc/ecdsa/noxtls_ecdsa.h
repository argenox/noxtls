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

/* ECDSA Signature Operations */
/**
 * @brief Sign a message with ECDSA: the message is hashed, then signed.
 *
 * @details The per-signature nonce is a uniformly random scalar from the PKC DRBG
 * (noxtls_ecc_random_scalar()), so an entropy source must be available. With
 * NOXTLS_FEATURE_ATECC608, a key bound with noxtls_ecc_opaque_bind() is signed by its crypto
 * provider.
 * @param[in] key ECC key with private scalar d and curve set.
 * @param[in] noxtls_message Message bytes. Must not be NULL.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives r and s (curve coordinate size each, big-endian) and size.
 *            Caller-allocated. Holds no heap memory.
 * @param[in] hash_algo Digest: NOXTLS_HASH_MD5, NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_224,
 *            NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512. The digest must be
 *            enabled in the build.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_ALGORITHM for an unknown hash_algo. NOXTLS_RETURN_NOT_SUPPORTED for
 *         a digest that ECDSA does not support or that is compiled out. NOXTLS_RETURN_FAILED or
 *         another error code for a key without a private scalar or curve, or a DRBG, allocation or
 *         arithmetic failure.
 */
noxtls_return_t noxtls_ecdsa_sign(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo);
/**
 * @brief Verify an ECDSA signature over a message.
 *
 * @details The public point is validated (noxtls_ecc_point_validate_public()) and r and s are
 * range-checked before any point arithmetic.
 * @param[in] key ECC key with public point Q and curve set. The private scalar is not used.
 * @param[in] noxtls_message Message bytes. Must not be NULL.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature with r and s as curve coordinate size big-endian values.
 * @param[in] hash_algo Digest used by the signer (same set as noxtls_ecdsa_sign()).
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_ALGORITHM or NOXTLS_RETURN_NOT_SUPPORTED for an unusable hash_algo.
 *         NOXTLS_RETURN_FAILED or another error code for an invalid public key or a signature that
 *         does not verify. Treat every value other than NOXTLS_RETURN_SUCCESS as an invalid
 *         signature.
 */
noxtls_return_t noxtls_ecdsa_verify(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo);
/**
 * @brief Sign a precomputed message digest with ECDSA.
 *
 * @details Same as noxtls_ecdsa_sign() but the caller supplies the digest, for example a running
 * TLS 1.2 transcript hash for CertificateVerify. A digest longer than the curve order is
 * truncated to its leftmost bits as FIPS 186 requires.
 * @param[in] key ECC key with private scalar d and curve set.
 * @param[in] digest Digest bytes. Must not be NULL.
 * @param[in] digest_len Digest length in bytes, 1 to 64.
 * @param[out] signature Receives r and s (curve coordinate size each, big-endian) and size.
 * @return NOXTLS_RETURN_SUCCESS on success, otherwise an error code as for noxtls_ecdsa_sign().
 */
noxtls_return_t noxtls_ecdsa_sign_digest(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len, ecdsa_signature_t *signature);
/**
 * @brief Verify an ECDSA signature against a precomputed message digest.
 *
 * @param[in] key ECC key with public point Q and curve set.
 * @param[in] digest Digest bytes. Must not be NULL.
 * @param[in] digest_len Digest length in bytes, 1 to 64.
 * @param[in] signature Signature with r and s as curve coordinate size big-endian values.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid, otherwise an error code as for
 *         noxtls_ecdsa_verify(). Treat every value other than NOXTLS_RETURN_SUCCESS as an invalid
 *         signature.
 */
noxtls_return_t noxtls_ecdsa_verify_digest(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len, const ecdsa_signature_t *signature);

/* ECDSA Signature Format */
/**
 * @brief Zero an ECDSA signature structure and set its coordinate size.
 *
 * @param[out] sig Signature structure. Caller-allocated. Holds no heap memory.
 * @param[in] size Length of r and s in bytes (the curve coordinate size, at most
 *            ECC_MAX_KEY_SIZE). The value is stored without a range check.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if sig is NULL.
 */
noxtls_return_t noxtls_ecdsa_signature_init(ecdsa_signature_t *sig, uint32_t size);
/**
 * @brief Zero an ECDSA signature structure.
 *
 * @param[in,out] sig Signature structure. r, s and size are cleared. Nothing is freed.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if sig is NULL.
 */
noxtls_return_t noxtls_ecdsa_signature_free(ecdsa_signature_t *sig);

/**
 * @brief Parse a DER ECDSA-Sig-Value (SEQUENCE of two INTEGERs r and s) into fixed-width r and s.
 *
 * @details This is the signature encoding used in X.509 certificates and TLS. Each integer is
 * right-aligned into coord_size bytes. Trailing data and integers that do not fit are rejected.
 * @param[in] der DER-encoded signature.
 * @param[in] der_len Length of der in bytes.
 * @param[out] out Receives r, s and size = coord_size. Caller-allocated.
 * @param[in] coord_size Curve coordinate size in bytes (32 for P-256, 48 for P-384, 66 for
 *            P-521). 1 to ECC_MAX_KEY_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers or a coord_size
 *         of 0 or above ECC_MAX_KEY_SIZE. NOXTLS_RETURN_BAD_DATA for malformed DER.
 */
noxtls_return_t noxtls_ecdsa_signature_parse_der(const uint8_t *der, uint32_t der_len, ecdsa_signature_t *out, uint32_t coord_size);

/**
 * @brief Return the timing breakdown of the most recent noxtls_ecdsa_sign() call.
 *
 * @details Timing is recorded only when the library is built with NOXTLS_ECDSA_PROFILE or
 * NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS. Otherwise the record is all zero. The record is process
 * global and is not protected against concurrent signers.
 * @return Pointer to a library-owned record. Never NULL. Do not free it.
 */
const noxtls_ecdsa_sign_timing_t *noxtls_ecdsa_last_sign_timing(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECDSA_H_ */

