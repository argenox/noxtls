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
* File:    noxtls_dsa.h
* Summary: Digital Signature Algorithm (DSA) per FIPS 186-4
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_DSA_H_
#define NOXTLS_DSA_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum length of DSA prime q in bytes (256-bit q). */
#define DSA_MAX_Q_BYTES 32U
/** Maximum length of DSA prime modulus p in bytes (3072-bit p). */
#define DSA_MAX_P_BYTES 384U

/**
 * DSA domain parameters and key.
 * p, q, g are the domain parameters; y is the public key; x is the private key (NULL for public-only).
 * All values are big-endian. Use noxtls_dsa_key_init / noxtls_dsa_key_free to manage storage.
 */
typedef struct
{
    uint32_t p_len;   /**< Length of p, g, and y in bytes */
    uint32_t q_len;   /**< Length of q and private key x in bytes */
    uint8_t *p;       /**< Prime modulus (domain parameter) */
    uint8_t *q;       /**< Prime order, q | (p-1) (domain parameter) */
    uint8_t *g;       /**< Generator (domain parameter) */
    uint8_t *y;       /**< Public key: y = g^x mod p */
    uint8_t *x;       /**< Private key in [1, q-1]; NULL for verification-only key */
} dsa_key_t;

/**
 * DSA signature (r, s).
 * r and s are q_len bytes each, big-endian.
 */
typedef struct
{
    uint8_t r[DSA_MAX_Q_BYTES];
    uint8_t s[DSA_MAX_Q_BYTES];
    uint32_t q_len;   /**< Actual length of r and s in bytes */
} dsa_signature_t;

/* DSA key management */
/**
 * @brief Allocate a DSA key and copy in the domain parameters p, q and g.
 *
 * @details Allocates p, g and y (p_len bytes each) and q and x (q_len bytes each). y and x are
 * zeroed: set them with noxtls_dsa_key_set_public() and noxtls_dsa_key_set_private(), or call
 * noxtls_dsa_key_generate(). The parameters are not checked for primality.
 * @param[out] key Key structure to initialize. Caller-allocated. Release with noxtls_dsa_key_free().
 * @param[in] p Prime modulus, big-endian. Copied.
 * @param[in] p_len Length of p in bytes, 1 to DSA_MAX_P_BYTES (384).
 * @param[in] q Prime order of the subgroup, big-endian. Copied.
 * @param[in] q_len Length of q in bytes, 1 to DSA_MAX_Q_BYTES (32).
 * @param[in] g Generator, big-endian. Copied.
 * @param[in] g_len Length of g in bytes. Must equal p_len (left-pad with zeros).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED for a length outside the limits or g_len different from p_len.
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if an allocation fails (the key is freed again).
 */
noxtls_return_t noxtls_dsa_key_init(dsa_key_t *key, const uint8_t *p, uint32_t p_len, const uint8_t *q, uint32_t q_len, const uint8_t *g, uint32_t g_len);
/**
 * @brief Copy a public key value y into an initialized DSA key.
 *
 * @param[in,out] key Key initialized with noxtls_dsa_key_init().
 * @param[in] y Public key y = g^x mod p, exactly key->p_len bytes, big-endian. Copied.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL or the key is
 *         not initialized.
 */
noxtls_return_t noxtls_dsa_key_set_public(dsa_key_t *key, const uint8_t *y);
/**
 * @brief Copy a private key value x into an initialized DSA key.
 *
 * @param[in,out] key Key initialized with noxtls_dsa_key_init().
 * @param[in] x Private key in [1, q-1], exactly key->q_len bytes, big-endian. Copied.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL or the key is
 *         not initialized.
 */
noxtls_return_t noxtls_dsa_key_set_private(dsa_key_t *key, const uint8_t *x);
/**
 * @brief Generate a DSA key pair (x, y) for the domain parameters already stored in the key.
 *
 * @details Draws x from a DRBG seeded by the library entropy source, reduces it into [1, q-1] and
 * computes y = g^x mod p.
 * @param[in,out] key Key initialized with noxtls_dsa_key_init(). Receives x and y.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL or not initialized.
 *         NOXTLS_RETURN_FAILED or another error code if allocation, the DRBG or the arithmetic
 *         fails. On failure x and y are wiped.
 */
noxtls_return_t noxtls_dsa_key_generate(dsa_key_t *key);
/**
 * @brief Wipe the private key and free all buffers of a DSA key.
 *
 * @param[in,out] key Key initialized with noxtls_dsa_key_init(). Buffer pointers are set to NULL and
 *            the lengths to 0. The structure itself is not freed.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL.
 */
noxtls_return_t noxtls_dsa_key_free(dsa_key_t *key);

/* DSA signature operations */
/**
 * @brief Sign a message with DSA (FIPS 186-4): the message is hashed, then signed.
 *
 * @details The per-signature nonce k is random (drawn with extra bits and reduced modulo q - 1,
 * then offset into [1, q-1]). Secret-dependent reductions and the inversion of k use constant-time
 * routines.
 * @param[in] key Key with domain parameters and private key x.
 * @param[in] noxtls_message Message bytes. Must not be NULL.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives r and s (q_len bytes each, big-endian) and q_len.
 *            Caller-allocated.
 * @param[in] hash_algo Digest: NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_224, NOXTLS_HASH_SHA_256,
 *            NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512. The leftmost q_len bytes of the digest
 *            are used.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers or a key without a
 *         private part. NOXTLS_RETURN_INVALID_ALGORITHM for an unknown hash_algo.
 *         NOXTLS_RETURN_NOT_SUPPORTED for a digest compiled out. NOXTLS_RETURN_FAILED or
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY for invalid key lengths, an even q, or an allocation,
 *         DRBG or arithmetic failure.
 */
noxtls_return_t noxtls_dsa_sign(const dsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, dsa_signature_t *signature, noxtls_hash_algos_t hash_algo);
/**
 * @brief Verify a DSA signature over a message.
 *
 * @details Domain parameters and the public key are sanity-checked (odd p and q, g and y in
 * (1, p)) and r and s must lie in [1, q-1] before any exponentiation.
 * @param[in] key Key with domain parameters and public key y. The private part is not used.
 * @param[in] noxtls_message Message bytes. Must not be NULL.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature. signature->q_len must equal key->q_len.
 * @param[in] hash_algo Digest used by the signer (same set as noxtls_dsa_sign()).
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED for inconsistent lengths, rejected parameters or a signature that
 *         does not verify. Treat every value other than NOXTLS_RETURN_SUCCESS as an invalid
 *         signature.
 */
noxtls_return_t noxtls_dsa_verify(const dsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const dsa_signature_t *signature, noxtls_hash_algos_t hash_algo);

/* DSA signature helpers */
/**
 * @brief Clear a DSA signature structure and set its component length.
 *
 * @param[out] sig Signature structure. Caller-allocated. Holds no heap memory.
 * @param[in] q_len Length of r and s in bytes, at most DSA_MAX_Q_BYTES.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if sig is NULL or q_len exceeds
 *         DSA_MAX_Q_BYTES.
 */
noxtls_return_t noxtls_dsa_signature_init(dsa_signature_t *sig, uint32_t q_len);
/**
 * @brief Clear a DSA signature structure.
 *
 * @param[in,out] sig Signature structure. r, s and q_len are zeroed. Nothing is freed.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if sig is NULL.
 */
noxtls_return_t noxtls_dsa_signature_free(dsa_signature_t *sig);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DSA_H_ */
