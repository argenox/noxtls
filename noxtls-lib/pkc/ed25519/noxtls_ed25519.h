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
* File:    noxtls_ed25519.h
* Summary: Ed25519 digital signatures (RFC 8032) Definitions
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_ED25519_H_
#define NOXTLS_ED25519_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "mdigest/sha512/noxtls_sha512.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Private key (seed) length in bytes (RFC 8032). */
#define NOXTLS_ED25519_PRIVATE_KEY_SIZE  32U
/** Public key / encoded point length in bytes (RFC 8032). */
#define NOXTLS_ED25519_PUBLIC_KEY_SIZE     32U
/** Signature length in bytes (R || S, RFC 8032). */
#define NOXTLS_ED25519_SIGNATURE_SIZE      64U
/** Max context string length for Ed25519ctx (RFC 8032). */
#define NOXTLS_ED25519_CONTEXT_MAX         255U
/** Field element size in bytes (same as encoded curve point, RFC 8032). */
#define NOXTLS_ED25519_FE25519_BYTES       NOXTLS_ED25519_PRIVATE_KEY_SIZE
/** SHA-512 digest length in bytes. */
#define NOXTLS_ED25519_SHA512_DIGEST_BYTES 64U
/** Wide scalar buffer (product of two 32-byte scalars, LE). */
#define NOXTLS_ED25519_SCALAR_WIDE_BYTES   64U
/** Bignum product buffer for 32-by-32 multiply modulo p. */
#define NOXTLS_ED25519_BN_PRODUCT_BYTES    64U
/** Working buffer for fe25519_add partial sum (RFC 8032 field over GF(p)). */
#define NOXTLS_ED25519_BN_SUM_WORK_BYTES   64U
/** dom2() fixed ASCII literal length (RFC 8032). */
#define NOXTLS_ED25519_DOM2_LITERAL_BYTES  32U
/** dom2() prefix length: literal + phflag octet + ctx_len octet. */
#define NOXTLS_ED25519_DOM2_PREFIX_BYTES   34U
/** Byte index of phflag in dom2() buffer (after 32-byte literal). */
#define NOXTLS_ED25519_DOM2_PHFLAG_OCTET_INDEX NOXTLS_ED25519_DOM2_LITERAL_BYTES
/** Byte index of context length octet in dom2() buffer. */
#define NOXTLS_ED25519_DOM2_CTX_LEN_OCTET_INDEX (NOXTLS_ED25519_DOM2_LITERAL_BYTES + 1U)
/** Byte index where context bytes begin in dom2() buffer. */
#define NOXTLS_ED25519_DOM2_CTX_START_OCTET_INDEX NOXTLS_ED25519_DOM2_PREFIX_BYTES
/** Maximum dom2() buffer size: prefix plus maximum context string. */
#define NOXTLS_ED25519_DOM2_BUFFER_BYTES   (NOXTLS_ED25519_DOM2_LITERAL_BYTES + 1U + 1U + NOXTLS_ED25519_CONTEXT_MAX)
/** Scalar multiplication double-and-add loop count (255-bit field, LE bits). */
#define NOXTLS_ED25519_SCALAR_MULT_BITS    256U
/** Subgroup cofactor used in verification (RFC 8032). */
#define NOXTLS_ED25519_SUBGROUP_COFACTOR   8U
/** Ed25519 pure mode phflag for dom2 (RFC 8032). */
#define NOXTLS_ED25519_PH_FLAG_PURE        0U
/** Ed25519ph mode phflag for dom2 (RFC 8032). */
#define NOXTLS_ED25519_PH_FLAG_PREHASH     1U
/** Clamp low byte of expanded scalar (RFC 8032). */
#define NOXTLS_ED25519_SCALAR_CLAMP_BYTE0_MASK   0xF8U
/** Clamp high byte of expanded scalar, AND mask (RFC 8032). */
#define NOXTLS_ED25519_SCALAR_CLAMP_BYTE31_AND  0x7FU
/** Clamp high byte of expanded scalar, OR mask (RFC 8032). */
#define NOXTLS_ED25519_SCALAR_CLAMP_BYTE31_OR   0x40U
/** Clear sign bit when decoding compressed Y (RFC 8032). */
#define NOXTLS_ED25519_COMPRESSED_Y_SIGN_MASK     0x7FU
/** DRBG output length for private seed in bits (32 bytes). */
#define NOXTLS_ED25519_DRBG_SEED_BITS       256U

/* Extended homogeneous point (X, Y, Z, T) with T = X*Y/Z. All 32-byte BE. */
typedef struct 
{ 
    uint8_t X[NOXTLS_ED25519_FE25519_BYTES];
    uint8_t Y[NOXTLS_ED25519_FE25519_BYTES];
    uint8_t Z[NOXTLS_ED25519_FE25519_BYTES];
    uint8_t T[NOXTLS_ED25519_FE25519_BYTES];
     
} ge25519_pt_t;

typedef struct
{
    uint8_t public_key[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
    uint8_t signature[NOXTLS_ED25519_SIGNATURE_SIZE];
    noxtls_sha512_ctx_t hash_ctx;
    uint8_t initialized;
} noxtls_ed25519_verify_stream_ctx_t;

/**
 * @brief Expanded Ed25519 key material for repeated signing without recomputing A=[s]B.
 *
 * Matches the wolfSSL-style cached-pubkey sign path used by the crypto benchmark:
 * expand the seed once, then sign many messages with the cached scalar and public key.
 */
typedef struct
{
    uint8_t seed[NOXTLS_ED25519_PRIVATE_KEY_SIZE];       /**< Original 32-byte seed. */
    uint8_t s[NOXTLS_ED25519_PRIVATE_KEY_SIZE];          /**< Clamped signing scalar (LE). */
    uint8_t prefix[NOXTLS_ED25519_PRIVATE_KEY_SIZE];     /**< SHA-512(seed)[32..63]. */
    uint8_t public_key[NOXTLS_ED25519_PUBLIC_KEY_SIZE];  /**< Encoded A = [s]B. */
    uint8_t ready;                                      /**< Non-zero after successful expand. */
} noxtls_ed25519_keypair_t;

/**
 * @brief Expand a 32-byte seed into a reusable keypair context for repeated signing.
 *
 * @details Caches the clamped scalar, the hash prefix and the public key A = [s]B, so
 * noxtls_ed25519_sign_keypair() does not recompute A for every signature. The context holds
 * secret material: wipe it with noxtls_secure_zero() when done.
 * @param[out] keypair Keypair context to fill. Caller-allocated.
 * @param[in] seed Private seed, 32 bytes. Copied.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another error
 *         code if hashing or the scalar multiplication fails.
 */
noxtls_return_t noxtls_ed25519_keypair_from_seed(noxtls_ed25519_keypair_t *keypair,
                                                 const uint8_t *seed);

/**
 * @brief Sign a message with a prepared keypair context (PureEdDSA, same output as noxtls_ed25519_sign()).
 *
 * @param[in] keypair Keypair context from noxtls_ed25519_keypair_from_seed().
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives the signature R || S, 64 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_NOT_INITIALIZED if the keypair was not prepared. Another error code if
 *         hashing or the scalar arithmetic fails.
 */
noxtls_return_t noxtls_ed25519_sign_keypair(const noxtls_ed25519_keypair_t *keypair,
                                           const uint8_t *noxtls_message,
                                           uint32_t message_len,
                                           uint8_t *signature);

/**
 * @brief Generate an Ed25519 key pair: draw a 32-byte seed from the PKC DRBG and derive the public key.
 *
 * @details Requires an entropy source (see noxtls_pkc_rng_generate()).
 * @param[out] private_key Receives the private seed, 32 bytes. Caller-allocated. Secret: wipe
 *            after use.
 * @param[out] public_key Receives the public key, 32 bytes (encoded point). Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. The DRBG or
 *         entropy error, or NOXTLS_RETURN_FAILED, if random generation or derivation fails. On
 *         failure the seed is wiped.
 */
noxtls_return_t noxtls_ed25519_generate_key(uint8_t *private_key,
                                            uint8_t *public_key);

/**
 * @brief Derive the public key from a 32-byte private seed (RFC 8032).
 *
 * @param[in] private_key Private seed, 32 bytes.
 * @param[out] public_key Receives the public key, 32 bytes (encoded point). Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another error
 *         code if hashing or the scalar multiplication fails.
 */
noxtls_return_t noxtls_ed25519_public_key(const uint8_t *private_key,
                                          uint8_t *public_key);

/**
 * @brief Sign a message with Ed25519 (PureEdDSA, RFC 8032).
 *
 * @details Signing is deterministic (RFC 8032): no random number generator is used. The public key
 * is recomputed from the seed on every call.
 * @param[in] private_key Private seed, 32 bytes.
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives the signature R || S, 64 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another
 *         error code if hashing or the scalar arithmetic fails.
 */
noxtls_return_t noxtls_ed25519_sign(const uint8_t *private_key,
                                    const uint8_t *noxtls_message,
                                    uint32_t message_len,
                                    uint8_t *signature);

/**
 * @brief Verify an Ed25519 signature (PureEdDSA, RFC 8032).
 *
 * @param[in] public_key Public key, 32 bytes (encoded point).
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature R || S, 64 bytes.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED if the signature, public key encoding or S range is invalid. Treat
 *         every value other than NOXTLS_RETURN_SUCCESS as an invalid signature.
 */
noxtls_return_t noxtls_ed25519_verify(const uint8_t *public_key,
                                      const uint8_t *noxtls_message,
                                      uint32_t message_len,
                                      const uint8_t *signature);

/**
 * @brief Start a streaming Ed25519 verification when the message is not available in one buffer.
 *
 * @details Copies the public key and signature into the context and starts the SHA-512 computation
 * over R, A and the message. Feed the message with noxtls_ed25519_verify_stream_update() and get the
 * verdict from noxtls_ed25519_verify_stream_final(). Only the pure variant is supported.
 * @param[out] ctx Verification context. Caller-allocated. Any previous content is overwritten.
 * @param[in] public_key Public key, 32 bytes. Copied.
 * @param[in] signature Signature R || S, 64 bytes. Copied.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another error
 *         code if the hash cannot be started.
 */
noxtls_return_t noxtls_ed25519_verify_stream_init(noxtls_ed25519_verify_stream_ctx_t *ctx,
                                                  const uint8_t *public_key,
                                                  const uint8_t *signature);
/**
 * @brief Feed the next message bytes to a streaming Ed25519 verification.
 *
 * @param[in,out] ctx Context started with noxtls_ed25519_verify_stream_init().
 * @param[in] message_part Message bytes, in order. May be NULL only if message_part_len is 0.
 * @param[in] message_part_len Length of message_part in bytes. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL or message_part is
 *         NULL with a non-zero length. NOXTLS_RETURN_FAILED if the context is not initialized.
 *         Otherwise the hash update error.
 */
noxtls_return_t noxtls_ed25519_verify_stream_update(noxtls_ed25519_verify_stream_ctx_t *ctx,
                                                    const uint8_t *message_part,
                                                    uint32_t message_part_len);
/**
 * @brief Finish a streaming Ed25519 verification and return the verdict.
 *
 * @details Do not act on any of the streamed data before this function returns
 * NOXTLS_RETURN_SUCCESS. Start again with noxtls_ed25519_verify_stream_init() to verify another message.
 * @param[in,out] ctx Context that has received the whole message.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL if ctx is NULL.
 *         NOXTLS_RETURN_FAILED if the context is not initialized or the signature is invalid.
 */
noxtls_return_t noxtls_ed25519_verify_stream_final(noxtls_ed25519_verify_stream_ctx_t *ctx);

/**
 * @brief Platform hook: verify an Ed25519 signature from k = SHA-512(dom || R || A || M).
 *
 * @details Implemented by the selected accelerator port when NOXTLS_PORT_ED25519_ACCEL is set
 * (common/noxtls_accel_port.h). Called after the S below L check (RFC 8032 section 5.1.7).
 * Applications call noxtls_ed25519_verify() instead of this function.
 * @param[in] public_key Public key A, 32 bytes.
 * @param[in] signature Signature R || S, 64 bytes.
 * @param[in] k_digest SHA-512 digest k, 64 bytes, not reduced.
 * @return NOXTLS_RETURN_SUCCESS if valid. NOXTLS_RETURN_FAILED if invalid.
 *         NOXTLS_RETURN_NOT_SUPPORTED to make the caller verify in software.
 */
noxtls_return_t noxtls_ed25519_verify_accel_port(const uint8_t public_key[NOXTLS_ED25519_PUBLIC_KEY_SIZE],
                                                 const uint8_t signature[NOXTLS_ED25519_SIGNATURE_SIZE],
                                                 const uint8_t k_digest[NOXTLS_ED25519_SHA512_DIGEST_BYTES]);

/**
 * @brief Verify an Ed25519 signature over the concatenation of two message parts.
 *
 * @details Equivalent to noxtls_ed25519_verify() over message_part_a followed by message_part_b,
 * without the caller having to join the buffers.
 * @param[in] public_key Public key, 32 bytes.
 * @param[in] message_part_a First message segment. May be NULL only if its length is 0.
 * @param[in] message_part_a_len First segment length in bytes.
 * @param[in] message_part_b Second message segment. May be NULL only if its length is 0.
 * @param[in] message_part_b_len Second segment length in bytes.
 * @param[in] signature Signature R || S, 64 bytes.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_FAILED or another error
 *         code otherwise. Treat every value other than NOXTLS_RETURN_SUCCESS as an invalid
 *         signature.
 */
noxtls_return_t noxtls_ed25519_verify_split(const uint8_t *public_key,
                                            const uint8_t *message_part_a,
                                            uint32_t message_part_a_len,
                                            const uint8_t *message_part_b,
                                            uint32_t message_part_b_len,
                                            const uint8_t *signature);

/**
 * @brief Sign with Ed25519ctx (RFC 8032): a context string is bound into the signature.
 *
 * @details Signing is deterministic (RFC 8032): no random number generator is used. The public key
 * is recomputed from the seed on every call.
 * @param[in] private_key Private seed, 32 bytes.
 * @param[in] context Context string. Must not be NULL.
 * @param[in] context_len Context length in bytes, 1 to NOXTLS_ED25519_CONTEXT_MAX (255).
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives the signature R || S, 64 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. NOXTLS_RETURN_INVALID_PARAM if context_len is 0 or above NOXTLS_ED25519_CONTEXT_MAX. Another
 *         error code if hashing or the scalar arithmetic fails.
 */
noxtls_return_t noxtls_ed25519ctx_sign(const uint8_t *private_key,
                                       const uint8_t *context,
                                       uint32_t context_len,
                                       const uint8_t *noxtls_message,
                                       uint32_t message_len,
                                       uint8_t *signature);

/**
 * @brief Verify an Ed25519ctx signature (RFC 8032) made with the same context string.
 *
 * @param[in] public_key Public key, 32 bytes (encoded point).
 * @param[in] context Context string. Must not be NULL.
 * @param[in] context_len Context length in bytes, 1 to NOXTLS_ED25519_CONTEXT_MAX (255).
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature R || S, 64 bytes.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers. NOXTLS_RETURN_INVALID_PARAM if context_len is 0 or above NOXTLS_ED25519_CONTEXT_MAX.
 *         NOXTLS_RETURN_FAILED if the signature, public key encoding or S range is invalid. Treat
 *         every value other than NOXTLS_RETURN_SUCCESS as an invalid signature.
 */
noxtls_return_t noxtls_ed25519ctx_verify(const uint8_t *public_key,
                                         const uint8_t *context,
                                         uint32_t context_len,
                                         const uint8_t *noxtls_message,
                                         uint32_t message_len,
                                         const uint8_t *signature);

/**
 * @brief Sign with Ed25519ph (RFC 8032): the SHA-512 digest of the message is signed with an empty context.
 *
 * @details Signing is deterministic (RFC 8032): no random number generator is used. The public key
 * is recomputed from the seed on every call.
 * @param[in] private_key Private seed, 32 bytes.
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives the signature R || S, 64 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another
 *         error code if hashing or the scalar arithmetic fails.
 */
noxtls_return_t noxtls_ed25519ph_sign(const uint8_t *private_key,
                                      const uint8_t *noxtls_message,
                                      uint32_t message_len,
                                      uint8_t *signature);

/**
 * @brief Verify an Ed25519ph signature (RFC 8032) over the original message.
 *
 * @param[in] public_key Public key, 32 bytes (encoded point).
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature R || S, 64 bytes.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED if the signature, public key encoding or S range is invalid. Treat
 *         every value other than NOXTLS_RETURN_SUCCESS as an invalid signature.
 */
noxtls_return_t noxtls_ed25519ph_verify(const uint8_t *public_key,
                                        const uint8_t *noxtls_message,
                                        uint32_t message_len,
                                        const uint8_t *signature);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ED25519_H_ */
