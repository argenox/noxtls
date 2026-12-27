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
* File:    noxtls_rsa.h
* Summary: RSA Public Key Cryptography
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_RSA_H_
#define NOXTLS_RSA_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RSA_MAX_KEY_SIZE 4096U
#define RSA_MIN_KEY_SIZE 1024U

typedef uint32_t rsa_key_size_t;
#define RSA_1024_BIT ((rsa_key_size_t)1024U)
#define RSA_2048_BIT ((rsa_key_size_t)2048U)
#define RSA_3072_BIT ((rsa_key_size_t)3072U)
#define RSA_4096_BIT ((rsa_key_size_t)4096U)

typedef struct
{
    uint8_t *n;          /* Modulus (key_bytes, big-endian) */
    uint8_t *e;          /* Public exponent (e_len bytes, big-endian) */
    uint8_t *d;          /* Private exponent (key_bytes); NULL for a public-only key */
    uint8_t *p;          /* Prime p (for CRT, key_bytes / 2); NULL for a public-only key */
    uint8_t *q;          /* Prime q (for CRT) */
    uint8_t *dp;         /* d mod (p-1) */
    uint8_t *dq;         /* d mod (q-1) */
    uint8_t *qi;         /* q^-1 mod p */
    uint32_t key_size;   /* Key size in bits */
    uint32_t key_bytes;  /* Key size in bytes */
    uint32_t e_len;      /* Length of the e buffer in bytes; key_bytes after noxtls_rsa_key_init
                          * (0 is treated as key_bytes for keys built without an init call) */
} rsa_key_t;

/**
 * Largest accepted RSA public exponent, in significant bytes (default 8, i.e. e < 2^64, the
 * OpenSSL limit for large moduli). Public-key operations run in time proportional to the
 * exponent length, so this bounds the cost of verifying with an untrusted key. Exponents in
 * use are 3 and 65537.
 */
#ifndef NOXTLS_RSA_MAX_PUBEXP_BYTES
#define NOXTLS_RSA_MAX_PUBEXP_BYTES 8U
#endif

/* RSA Key Management */
/**
 * @brief Allocate a full (private) RSA key with all components zeroed and e set to 65537.
 *
 * @details Allocates n, e and d (key_bytes each) and p, q, dp, dq and qi (key_bytes / 2 each) from the
 * library allocator. The caller then fills the components (big-endian, left-padded to the buffer
 * size), or calls noxtls_rsa_key_generate() instead, which performs this initialization itself.
 * Any previous content of key is overwritten without being freed.
 * @param[out] key Key structure to initialize. Caller-allocated. Release with noxtls_rsa_key_free().
 * @param[in] key_size Modulus size in bits: RSA_MIN_KEY_SIZE (1024) to RSA_MAX_KEY_SIZE (4096), a
 *            multiple of 16. Use the RSA_1024_BIT, RSA_2048_BIT, RSA_3072_BIT or RSA_4096_BIT constants.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL. NOXTLS_RETURN_FAILED
 *         for an unsupported key_size. NOXTLS_RETURN_NOT_ENOUGH_MEMORY if an allocation fails (the
 *         key is freed again).
 */
noxtls_return_t noxtls_rsa_key_init(rsa_key_t *key, rsa_key_size_t key_size);
/**
 * @brief Build a public-only RSA key from a modulus and public exponent.
 *
 * @details For verify, verify_pss and encrypt. Allocates only n (key_bytes) and e (e_len bytes after
 * stripping leading zeros) and copies both in; d, p, q, dp, dq and qi stay NULL. Private-key
 * operations on such a key fail with NOXTLS_RETURN_INVALID_PARAM. RSA-2048 needs 256 + 3 bytes of
 * key buffers instead of 1408 (RSA-4096: 515 instead of 2816).
 *
 * The key is validated before anything is allocated: n must be odd, and e must be odd, at least 3
 * and at most NOXTLS_RSA_MAX_PUBEXP_BYTES significant bytes. The same checks run before every
 * public-key operation, so an untrusted key (for example from a peer's certificate chain) can
 * never cost more than a short-exponent exponentiation.
 * @param[out] key Key structure to initialize. Caller-allocated. Release with noxtls_rsa_key_free().
 * @param[in] key_size Modulus size in bits (same rules as noxtls_rsa_key_init()).
 * @param[in] n Modulus, big-endian. Leading zero bytes (DER INTEGER padding) are allowed. Copied.
 * @param[in] n_len Length of n in bytes. The significant length must not exceed key_size / 8.
 * @param[in] e Public exponent, big-endian. Copied.
 * @param[in] e_len Length of e in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED for an unsupported key_size. NOXTLS_RETURN_INVALID_PARAM for an
 *         empty, zero, oversized or even n, or an e that is even, below 3 or longer than
 *         NOXTLS_RSA_MAX_PUBEXP_BYTES. NOXTLS_RETURN_NOT_ENOUGH_MEMORY if an allocation fails.
 */
noxtls_return_t noxtls_rsa_key_init_public(rsa_key_t *key, rsa_key_size_t key_size,
                                           const uint8_t *n, uint32_t n_len,
                                           const uint8_t *e, uint32_t e_len);
/**
 * @brief Generate an RSA key pair with public exponent 65537.
 *
 * @details Calls noxtls_rsa_key_init() itself, so key must not already hold allocated components.
 * The top two bits of each prime are set, so the modulus always has exactly key_size bits, and p
 * and q are checked to differ. Randomness comes from the PKC DRBG (noxtls_pkc_rng_generate()), so
 * an entropy source must be available. Generation time grows steeply with key_size and uses the
 * heap for working buffers.
 * @param[out] key Key structure to fill. Caller-allocated. Release with noxtls_rsa_key_free(), also
 *            after a failure.
 * @param[in] key_size Modulus size in bits (same rules as noxtls_rsa_key_init()).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL.
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if key allocation fails. NOXTLS_RETURN_FAILED for an
 *         unsupported key_size, a DRBG failure, a working-buffer allocation failure or failure to
 *         find primes. On failure the key components are wiped.
 */
noxtls_return_t noxtls_rsa_key_generate(rsa_key_t *key, rsa_key_size_t key_size);
/**
 * @brief Wipe and free every component of an RSA key.
 *
 * @param[in,out] key Key initialized by noxtls_rsa_key_init(), noxtls_rsa_key_init_public() or
 *            noxtls_rsa_key_generate(). Component pointers are set to NULL. The structure itself is
 *            not freed. Safe to call on a partly initialized key.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL.
 */
noxtls_return_t noxtls_rsa_key_free(rsa_key_t *key);

/* RSA Encryption/Decryption */
/**
 * @brief Encrypt with RSAES-PKCS1-v1_5 (RFC 8017) using the public key.
 *
 * @param[in] key Public or full key. Validated before use (odd n, bounded odd e).
 * @param[in] plaintext Message to encrypt.
 * @param[in] plaintext_len Message length in bytes, at most key_bytes - 11.
 * @param[out] ciphertext Receives key_bytes bytes. Caller-allocated.
 * @param[in,out] ciphertext_len In: capacity of ciphertext in bytes, at least key_bytes. Out: bytes
 *            written (key_bytes).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers or a key without n
 *         or e. NOXTLS_RETURN_INVALID_PARAM for a public key that fails validation.
 *         NOXTLS_RETURN_FAILED if the message is too long, the output buffer is too small, random
 *         padding cannot be generated or an allocation fails.
 */
noxtls_return_t noxtls_rsa_encrypt(const rsa_key_t *key, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint32_t *ciphertext_len);
/**
 * @brief Decrypt RSAES-PKCS1-v1_5 ciphertext with the private key.
 *
 * @details The private-key operation is blinded and fault-checked, and unpadding is constant time.
 * Once the private-key operation has run, min(*plaintext_len, key_bytes - 11) bytes of plaintext
 * are always written (the message followed by zeros, or zeros when the padding is invalid or the
 * message does not fit), so the work done does not depend on padding validity. The return code
 * itself reveals validity: protocol code must not branch on it in a way an attacker can observe
 * (TLS: RFC 5246 section 7.4.7.1).
 * @param[in] key Full private key (d required; CRT components used when present).
 * @param[in] ciphertext Ciphertext, big-endian, numerically below n.
 * @param[in] ciphertext_len Must equal key_bytes.
 * @param[out] plaintext Receives the message. Caller-allocated.
 * @param[in,out] plaintext_len In: capacity of plaintext in bytes. Out: message length on success,
 *            0 on failure.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM for a public-only or incomplete key. NOXTLS_RETURN_FAILED for
 *         a wrong ciphertext length, a ciphertext not below n, invalid padding, a message that does
 *         not fit, or an allocation or arithmetic failure.
 */
noxtls_return_t noxtls_rsa_decrypt(const rsa_key_t *key, const uint8_t *ciphertext, uint32_t ciphertext_len, uint8_t *plaintext, uint32_t *plaintext_len);

/**
 * @brief Decrypt RSAES-PKCS1-v1_5 ciphertext using only the CRT path (unit-test helper).
 *
 * @details Not for production use: prefer noxtls_rsa_decrypt(). Parameters are the same as for
 * noxtls_rsa_decrypt().
 * @param[in] key Full private key with CRT components p, q, dp, dq and qi.
 * @param[in] ciphertext Ciphertext, big-endian.
 * @param[in] ciphertext_len Must equal key_bytes.
 * @param[out] plaintext Receives the message. Caller-allocated.
 * @param[in,out] plaintext_len In: capacity of plaintext in bytes. Out: message length.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED if the key has no CRT components or decryption fails.
 */
noxtls_return_t noxtls_rsa_decrypt_crt_only(const rsa_key_t *key, const uint8_t *ciphertext, uint32_t ciphertext_len, uint8_t *plaintext, uint32_t *plaintext_len);

/* RSA Signatures */
/**
 * @brief Sign a message with RSASSA-PKCS1-v1_5: the message is hashed, then signed.
 *
 * @details The private-key operation is blinded and fault-checked.
 * @param[in] key Full private key.
 * @param[in] noxtls_message Message bytes. Must not be NULL.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives key_bytes bytes, big-endian. Caller-allocated.
 * @param[in,out] signature_len In: capacity of signature in bytes, at least key_bytes. Out: bytes
 *            written (key_bytes).
 * @param[in] hash_algo Digest: NOXTLS_HASH_MD5, NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_224,
 *            NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512. The digest must be
 *            enabled in the build.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM for a public-only or incomplete key.
 *         NOXTLS_RETURN_INVALID_ALGORITHM for an unknown hash_algo. NOXTLS_RETURN_NOT_SUPPORTED for
 *         a digest compiled out. NOXTLS_RETURN_FAILED if the output buffer is too small or the
 *         private-key operation fails.
 */
noxtls_return_t noxtls_rsa_sign(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo);
/**
 * @brief Verify an RSASSA-PKCS1-v1_5 signature over a message.
 *
 * @param[in] key Public or full key. Validated before use (odd n, bounded odd e).
 * @param[in] noxtls_message Message bytes. Must not be NULL.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature, big-endian, numerically below n.
 * @param[in] signature_len Must equal key_bytes.
 * @param[in] hash_algo Digest used by the signer (same set as noxtls_rsa_sign()).
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM for a public key that fails validation. NOXTLS_RETURN_FAILED
 *         for a wrong signature length, a signature that does not verify, or an internal failure.
 *         Treat every value other than NOXTLS_RETURN_SUCCESS as an invalid signature.
 */
noxtls_return_t noxtls_rsa_verify(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);
/**
 * @brief Sign a precomputed digest with RSASSA-PKCS1-v1_5.
 *
 * @details Same as noxtls_rsa_sign() but the caller supplies the digest, for example a running TLS
 * 1.2 transcript hash for CertificateVerify.
 * @param[in] key Full private key.
 * @param[in] digest Digest of the message, computed with hash_algo.
 * @param[in] digest_len Digest length in bytes. Must equal the output size of hash_algo (16, 20, 28,
 *            32, 48 or 64).
 * @param[out] signature Receives key_bytes bytes, big-endian. Caller-allocated.
 * @param[in,out] signature_len In: capacity of signature in bytes, at least key_bytes. Out: bytes
 *            written (key_bytes).
 * @param[in] hash_algo Digest that produced digest (same set as noxtls_rsa_sign()). Selects the
 *            DigestInfo prefix.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM for a public-only key or a digest_len that does not match
 *         hash_algo. NOXTLS_RETURN_INVALID_ALGORITHM for an unknown hash_algo. NOXTLS_RETURN_FAILED
 *         if the output buffer is too small or the private-key operation fails.
 */
noxtls_return_t noxtls_rsa_sign_digest(const rsa_key_t *key, const uint8_t *digest, uint32_t digest_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo);

/* RSA-PSS Signatures (RFC 8017; TLS 1.3 CertificateVerify) */
/**
 * @brief Sign a message with RSASSA-PSS (RFC 8017), MGF1 with the same hash, salt length equal to the hash length.
 *
 * @details This is the form TLS 1.3 uses for CertificateVerify (rsa_pss_rsae_sha256/384/512). The
 * salt comes from the PKC DRBG.
 * @param[in] key Full private key.
 * @param[in] noxtls_message Message bytes. Must not be NULL.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives key_bytes bytes, big-endian. Caller-allocated.
 * @param[in,out] signature_len In: capacity of signature in bytes, at least key_bytes. Out: bytes
 *            written (key_bytes).
 * @param[in] hash_algo NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM for a public-only or incomplete key.
 *         NOXTLS_RETURN_INVALID_ALGORITHM for any other hash_algo. NOXTLS_RETURN_FAILED if the
 *         output buffer is too small, the key is too small for the hash and salt, or hashing,
 *         random generation, allocation or the private-key operation fails.
 */
noxtls_return_t noxtls_rsa_sign_pss(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo);
/**
 * @brief Verify an RSASSA-PSS signature over a message (salt length equal to the hash length).
 *
 * @param[in] key Public or full key. Validated before use (odd n, bounded odd e).
 * @param[in] noxtls_message Message bytes. Must not be NULL.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature, big-endian, numerically below n.
 * @param[in] signature_len Must equal key_bytes.
 * @param[in] hash_algo NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM for a public key that fails validation.
 *         NOXTLS_RETURN_INVALID_ALGORITHM for any other hash_algo. NOXTLS_RETURN_FAILED for a wrong
 *         signature length or a signature that does not verify. Treat every value other than
 *         NOXTLS_RETURN_SUCCESS as an invalid signature.
 */
noxtls_return_t noxtls_rsa_verify_pss(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);
/**
 * @brief Verify an RSASSA-PSS signature against a precomputed digest (salt length equal to the hash length).
 *
 * @param[in] key Public or full key. Validated before use (odd n, bounded odd e).
 * @param[in] digest Digest of the message, computed with hash_algo. Must not be NULL.
 * @param[in] digest_len Digest length in bytes. Must equal the output size of hash_algo (32, 48 or
 *            64).
 * @param[in] signature Signature, big-endian, numerically below n.
 * @param[in] signature_len Must equal key_bytes.
 * @param[in] hash_algo NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM for a digest_len that does not match hash_algo or a public
 *         key that fails validation. NOXTLS_RETURN_INVALID_ALGORITHM for any other hash_algo.
 *         NOXTLS_RETURN_FAILED for a wrong signature length or a signature that does not verify.
 */
noxtls_return_t noxtls_rsa_verify_pss_digest(const rsa_key_t *key, const uint8_t *digest, uint32_t digest_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_RSA_H_ */

