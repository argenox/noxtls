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
#include "noxtls_config.h"
#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Largest RSA modulus in bits. Default 4096; may be raised to 6144 or 8192 (build knob
 * NOXTLS_CFG_RSA_MAX_KEY_SIZE). Larger values grow stack and heap use of key import.
 */
#ifndef NOXTLS_RSA_MAX_KEY_SIZE
#define NOXTLS_RSA_MAX_KEY_SIZE 4096U
#endif
#if (NOXTLS_RSA_MAX_KEY_SIZE != 4096U) && (NOXTLS_RSA_MAX_KEY_SIZE != 6144U) && (NOXTLS_RSA_MAX_KEY_SIZE != 8192U)
#error "NOXTLS_RSA_MAX_KEY_SIZE must be 4096, 6144 or 8192."
#endif
#define RSA_MAX_KEY_SIZE NOXTLS_RSA_MAX_KEY_SIZE
#define RSA_MIN_KEY_SIZE 1024U

typedef uint32_t rsa_key_size_t;
#define RSA_1024_BIT ((rsa_key_size_t)1024U)
#define RSA_2048_BIT ((rsa_key_size_t)2048U)
#define RSA_3072_BIT ((rsa_key_size_t)3072U)
#define RSA_4096_BIT ((rsa_key_size_t)4096U)
#define RSA_6144_BIT ((rsa_key_size_t)6144U)
#define RSA_8192_BIT ((rsa_key_size_t)8192U)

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
/* Full key: allocates n, e, d (key_bytes each) and p, q, dp, dq, qi (key_bytes / 2 each),
 * all zeroed except e = 65537; the caller fills the components. */
/**
 * @brief RSA key init.
 * @param key Cryptographic key structure.
 * @param key_size Key size in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_key_init(rsa_key_t *key, rsa_key_size_t key_size);
/**
 * @brief Public-only key for verify / verify_pss / encrypt: allocates only n (key_bytes) and e
 * (e_len bytes after stripping leading zeros) and copies both in; d, p, q, dp, dq and qi
 * stay NULL. Private-key operations on such a key fail with NOXTLS_RETURN_INVALID_PARAM;
 * free it with noxtls_rsa_key_free(). @p n may have leading zero bytes (DER INTEGER
 * padding); its significant length must not exceed key_size / 8.
 * RSA-2048: 256 + 3 bytes of key buffers instead of 1408 (RSA-4096: 515 instead of 2816).
 *
 * The key is validated before anything is allocated: n must be odd, and e must be odd,
 * at least 3 and at most NOXTLS_RSA_MAX_PUBEXP_BYTES significant bytes. The same checks run
 * before every public-key operation, so an untrusted key (for example from a peer's
 * certificate chain) can never cost more than a short-exponent exponentiation.
 *
 * @param key Cryptographic key structure.
 * @param key_size Key size in bytes.
 * @param n N input.
 * @param n_len N len in bytes.
 * @param e E input.
 * @param e_len E len in bytes.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL for NULL pointers; NOXTLS_RETURN_FAILED
 *         for an unsupported key_size; NOXTLS_RETURN_INVALID_PARAM for an empty/zero,
 *         oversized or even n, or an e that is even, below 3 or longer than
 *         NOXTLS_RSA_MAX_PUBEXP_BYTES; NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
noxtls_return_t noxtls_rsa_key_init_public(rsa_key_t *key, rsa_key_size_t key_size,
                                           const uint8_t *n, uint32_t n_len,
                                           const uint8_t *e, uint32_t e_len);
/**
 * @brief RSA key generate.
 * @param key Cryptographic key structure.
 * @param key_size Key size in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_key_generate(rsa_key_t *key, rsa_key_size_t key_size);
/**
 * @brief RSA key free.
 * @param key Cryptographic key structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_key_free(rsa_key_t *key);

/* RSA Encryption/Decryption */
/**
 * @brief RSA encrypt.
 * @param key Cryptographic key structure.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @param ciphertext Ciphertext buffer.
 * @param ciphertext_len Ciphertext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_encrypt(const rsa_key_t *key, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint32_t *ciphertext_len);
/**
 * @brief PKCS#1 v1.5 decryption (blinded, fault-checked; constant-time unpadding). On input
 * *plaintext_len is the size of @p plaintext. Once the private-key operation has run,
 * min(*plaintext_len, key_bytes - 11) bytes of @p plaintext are always written (the message followed by zeros, or zeros when the padding
 * is invalid or the message does not fit), so the work done does not depend on padding
 * validity; *plaintext_len is the message length on success and 0 on failure. The return
 * code itself reveals validity: protocol code must not branch on it in a way an attacker can
 * observe (TLS: RFC 5246 section 7.4.7.1).
 * @param key Cryptographic key structure.
 * @param ciphertext Ciphertext buffer.
 * @param ciphertext_len Ciphertext length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_decrypt(const rsa_key_t *key, const uint8_t *ciphertext, uint32_t ciphertext_len, uint8_t *plaintext, uint32_t *plaintext_len);

/**
 * @brief RSA decrypt using CRT path only (for unit testing).
 * Returns FAILED if key has no CRT params or CRT decryption fails.
 * @param key Cryptographic key structure.
 * @param ciphertext Ciphertext buffer.
 * @param ciphertext_len Ciphertext length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_decrypt_crt_only(const rsa_key_t *key, const uint8_t *ciphertext, uint32_t ciphertext_len, uint8_t *plaintext, uint32_t *plaintext_len);

/* RSA Signatures */
/**
 * @brief RSA sign.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_sign(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo);
/**
 * @brief RSA verify.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_verify(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);
#if NOXTLS_FEATURE_KEYGEN_PCT
/**
 * @brief Internal (pairwise consistency test): noxtls_rsa_sign() that sets @p fault when the
 * signature it made does not verify with the public key.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @param fault Optional fault-detection flag output.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_pct_sign(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len,
                                    uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo,
                                    uint32_t *fault);
#endif
/**
 * @brief PKCS#1 v1.5 signature over a precomputed digest of @p hash_algo (e.g. TLS 1.2 CertificateVerify).
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_sign_digest(const rsa_key_t *key, const uint8_t *digest, uint32_t digest_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo);

/* RSA-PSS Signatures (RFC 8017; TLS 1.3 CertificateVerify) */
/**
 * @brief RSA sign RSASSA-PSS.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_sign_pss(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo);
/**
 * @brief RSA verify RSASSA-PSS.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_verify_pss(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);
/**
 * @brief RSASSA-PSS verification against a precomputed digest of @p hash_algo (SHA-256/384/512, salt = hash length).
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_verify_pss_digest(const rsa_key_t *key, const uint8_t *digest, uint32_t digest_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);

/**
 * @brief RSASSA-PKCS1-v1_5 verification against a precomputed digest (exactly the output length of @p hash_algo).
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_verify_digest(const rsa_key_t *key, const uint8_t *digest, uint32_t digest_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);

/* RSA-PSS salt length selectors for the *_pss_ex / *_pss_digest* functions below; any other
 * value is a salt length in bytes. */
/** Salt length = digest length of the message hash (TLS 1.3 and the functions above). */
#define NOXTLS_RSA_PSS_SALTLEN_DIGEST 0xFFFFFFFFU
/** Signing only: the longest salt the modulus allows. */
#define NOXTLS_RSA_PSS_SALTLEN_MAX    0xFFFFFFFEU
/** Verification only: recover the salt length from the encoded message. */
#define NOXTLS_RSA_PSS_SALTLEN_AUTO   0xFFFFFFFDU

/**
 * @brief RSASSA-PSS with an explicit MGF1 hash and salt length. @p hash_algo and @p mgf_hash are
 * SHA-1 or SHA-224/256/384/512.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @param mgf_hash MGF1 hash algorithm identifier.
 * @param salt_len Salt length in bytes.
 * @return NOXTLS_RETURN_FAILED also when the requested salt does not fit the modulus.
 */
noxtls_return_t noxtls_rsa_sign_pss_ex(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo, noxtls_hash_algos_t mgf_hash, uint32_t salt_len);
/**
 * @brief As noxtls_rsa_sign_pss_ex() over a precomputed digest of @p hash_algo.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @param mgf_hash MGF1 hash algorithm identifier.
 * @param salt_len Salt length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_sign_pss_digest(const rsa_key_t *key, const uint8_t *digest, uint32_t digest_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo, noxtls_hash_algos_t mgf_hash, uint32_t salt_len);
/**
 * @brief RSA verify RSASSA-PSS ex.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @param mgf_hash MGF1 hash algorithm identifier.
 * @param salt_len Salt length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_verify_pss_ex(const rsa_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo, noxtls_hash_algos_t mgf_hash, uint32_t salt_len);
/**
 * @brief RSA verify RSASSA-PSS digest ex.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @param mgf_hash MGF1 hash algorithm identifier.
 * @param salt_len Salt length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_verify_pss_digest_ex(const rsa_key_t *key, const uint8_t *digest, uint32_t digest_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo, noxtls_hash_algos_t mgf_hash, uint32_t salt_len);

#if NOXTLS_FEATURE_RSA_OAEP
/**
 * @brief RSAES-OAEP encryption (RFC 8017 7.1.1). @p label may be NULL when @p label_len is 0.
 * On input *ciphertext_len is the capacity of @p ciphertext (>= key_bytes).
 * @param key Cryptographic key structure.
 * @param hash_algo Hash algorithm identifier.
 * @param mgf_hash MGF1 hash algorithm identifier.
 * @param label Label input.
 * @param label_len Label len in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @param ciphertext Ciphertext buffer.
 * @param ciphertext_len Ciphertext length in bytes.
 * @return NOXTLS_RETURN_INVALID_PARAM when the message exceeds key_bytes - 2*hLen - 2.
 */
noxtls_return_t noxtls_rsa_oaep_encrypt(const rsa_key_t *key, noxtls_hash_algos_t hash_algo, noxtls_hash_algos_t mgf_hash, const uint8_t *label, uint32_t label_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint32_t *ciphertext_len);
/**
 * @brief RSAES-OAEP decryption with constant-time decoding: every padding, label or output-size
 * failure returns NOXTLS_RETURN_FAILED after the same work. On input *plaintext_len is the
 * capacity of @p plaintext; min(*plaintext_len, key_bytes - 2*hLen - 2) bytes are always
 * written once the private-key operation has run.
 * @param key Cryptographic key structure.
 * @param hash_algo Hash algorithm identifier.
 * @param mgf_hash MGF1 hash algorithm identifier.
 * @param label Label input.
 * @param label_len Label len in bytes.
 * @param ciphertext Ciphertext buffer.
 * @param ciphertext_len Ciphertext length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_rsa_oaep_decrypt(const rsa_key_t *key, noxtls_hash_algos_t hash_algo, noxtls_hash_algos_t mgf_hash, const uint8_t *label, uint32_t label_len, const uint8_t *ciphertext, uint32_t ciphertext_len, uint8_t *plaintext, uint32_t *plaintext_len);
#endif /* NOXTLS_FEATURE_RSA_OAEP */

#ifdef __cplusplus
}
#endif

/** @} */

#endif /* NOXTLS_RSA_H_ */

