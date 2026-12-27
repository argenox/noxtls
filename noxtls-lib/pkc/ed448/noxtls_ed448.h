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
* File:    noxtls_ed448.h
* Summary: Ed448 digital signatures (RFC 8032)
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_ED448_H_
#define NOXTLS_ED448_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "mdigest/sha3/noxtls_sha3.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Private key (seed) length in bytes (RFC 8032). */
#define NOXTLS_ED448_PRIVATE_KEY_SIZE       57U
/** Public key / encoded point length in bytes (RFC 8032). */
#define NOXTLS_ED448_PUBLIC_KEY_SIZE        57U
/** Signature length in bytes (R || S, RFC 8032). */
#define NOXTLS_ED448_SIGNATURE_SIZE         114U
/** Max context string length for Ed448ctx (RFC 8032). */
#define NOXTLS_ED448_CONTEXT_MAX            255U
/** Field element size in bytes (big-endian internal limb, RFC 8032). */
#define NOXTLS_ED448_FE448_BYTES            56U
/** SHAKE256 wide output used for scalar hashing (RFC 8032). */
#define NOXTLS_ED448_SHAKE_WIDE_BYTES       114U
/** Ed448ph: first octets of SHAKE256(M) used as noxtls_message representative (RFC 8032). */
#define NOXTLS_ED448_PH_DIGEST_BYTES         64U
/** Bignum product buffer for 56-by-56 multiply modulo p. */
#define NOXTLS_ED448_BN_PRODUCT_BYTES        112U
/** dom4() fixed ASCII literal length ("SigEd448"). */
#define NOXTLS_ED448_DOM4_LITERAL_BYTES       8U
/** dom4() fixed prefix length: literal + phflag + ctx_len octets. */
#define NOXTLS_ED448_DOM4_PREFIX_BYTES       10U
/** Maximum dom4() buffer size: prefix plus maximum context string. */
#define NOXTLS_ED448_DOM4_BUFFER_BYTES      (NOXTLS_ED448_DOM4_PREFIX_BYTES + NOXTLS_ED448_CONTEXT_MAX)
/** Scalar multiplication loop count (448 scalar bits, RFC 8032). */
#define NOXTLS_ED448_SCALAR_MULT_BITS       448U
/** Ed448 pure mode phflag for dom4 (RFC 8032). */
#define NOXTLS_ED448_PH_FLAG_PURE             0U
/** Ed448ph mode phflag for dom4 (RFC 8032). */
#define NOXTLS_ED448_PH_FLAG_PREHASH         1U
/** Clamp low byte of expanded scalar (RFC 8032). */
#define NOXTLS_ED448_SCALAR_CLAMP_BYTE0_MASK    0xFCU
/** Clamp octet 55 of the expanded scalar, AND mask (RFC 8032 5.2.5: no bits cleared). */
#define NOXTLS_ED448_SCALAR_CLAMP_BYTE55_AND    0xFFU
/** Clamp octet 55 of the expanded scalar, OR mask (RFC 8032 5.2.5: highest bit set; octet 56 is cleared). */
#define NOXTLS_ED448_SCALAR_CLAMP_BYTE55_OR    0x80U
/** Reserved bits of the last encoded octet (must be zero, RFC 8032 5.2.3); bit 7 is the sign of x. */
#define NOXTLS_ED448_COMPRESSED_Y_SIGN_MASK    0x7FU
/** Cofactor ladder for verification (RFC 8032). */
#define NOXTLS_ED448_VERIFY_COFACTOR            4U
/** DRBG entropy length in bits for a 57-byte private seed. */
#define NOXTLS_ED448_DRBG_SEED_BITS           456U

typedef struct
{
    uint8_t public_key[NOXTLS_ED448_PUBLIC_KEY_SIZE];
    uint8_t signature[NOXTLS_ED448_SIGNATURE_SIZE];
    noxtls_sha3_ctx_t shake_ctx;
    uint8_t initialized;
} noxtls_ed448_verify_stream_ctx_t;

/**
 * @brief Generate an Ed448 key pair: draw a 57-byte seed from the PKC DRBG and derive the public key.
 *
 * @details Requires an entropy source (see noxtls_pkc_rng_generate()).
 * @param[out] private_key Receives the private seed, 57 bytes. Caller-allocated. Secret: wipe
 *            after use.
 * @param[out] public_key Receives the public key, 57 bytes (encoded point). Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. The DRBG or
 *         entropy error, or NOXTLS_RETURN_FAILED, if random generation or derivation fails. On
 *         failure the seed is wiped.
 */
noxtls_return_t noxtls_ed448_generate_key(uint8_t private_key[NOXTLS_ED448_PRIVATE_KEY_SIZE],
                                          uint8_t public_key[NOXTLS_ED448_PUBLIC_KEY_SIZE]);

/**
 * @brief Derive the public key from a 57-byte private seed (RFC 8032).
 *
 * @param[in] private_key Private seed, 57 bytes.
 * @param[out] public_key Receives the public key, 57 bytes (encoded point). Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another error
 *         code if hashing or the scalar multiplication fails.
 */
noxtls_return_t noxtls_ed448_public_key(const uint8_t private_key[NOXTLS_ED448_PRIVATE_KEY_SIZE],
                                        uint8_t public_key[NOXTLS_ED448_PUBLIC_KEY_SIZE]);

/**
 * @brief Sign a message with Ed448 (PureEdDSA, RFC 8032).
 *
 * @details Signing is deterministic (RFC 8032): no random number generator is used. The public key
 * is recomputed from the seed on every call.
 * @param[in] private_key Private seed, 57 bytes.
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives the signature R || S, 114 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another
 *         error code if hashing or the scalar arithmetic fails.
 */
noxtls_return_t noxtls_ed448_sign(const uint8_t private_key[NOXTLS_ED448_PRIVATE_KEY_SIZE],
                                  const uint8_t *noxtls_message,
                                  uint32_t message_len,
                                  uint8_t signature[NOXTLS_ED448_SIGNATURE_SIZE]);

/**
 * @brief Verify an Ed448 signature (PureEdDSA, RFC 8032).
 *
 * @param[in] public_key Public key, 57 bytes (encoded point).
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature R || S, 114 bytes.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED if the signature, public key encoding or S range is invalid. Treat
 *         every value other than NOXTLS_RETURN_SUCCESS as an invalid signature.
 */
noxtls_return_t noxtls_ed448_verify(const uint8_t public_key[NOXTLS_ED448_PUBLIC_KEY_SIZE],
                                    const uint8_t *noxtls_message,
                                    uint32_t message_len,
                                    const uint8_t signature[NOXTLS_ED448_SIGNATURE_SIZE]);
/**
 * @brief Start a streaming Ed448 verification when the message is not available in one buffer.
 *
 * @details Copies the public key and signature into the context and starts the SHAKE256 computation
 * over R, A and the message. Feed the message with noxtls_ed448_verify_stream_update() and get the
 * verdict from noxtls_ed448_verify_stream_final(). Only the pure variant is supported.
 * @param[out] ctx Verification context. Caller-allocated. Any previous content is overwritten.
 * @param[in] public_key Public key, 57 bytes. Copied.
 * @param[in] signature Signature R || S, 114 bytes. Copied.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another error
 *         code if the hash cannot be started.
 */
noxtls_return_t noxtls_ed448_verify_stream_init(noxtls_ed448_verify_stream_ctx_t *ctx,
                                                const uint8_t public_key[NOXTLS_ED448_PUBLIC_KEY_SIZE],
                                                const uint8_t signature[NOXTLS_ED448_SIGNATURE_SIZE]);
/**
 * @brief Feed the next message bytes to a streaming Ed448 verification.
 *
 * @param[in,out] ctx Context started with noxtls_ed448_verify_stream_init().
 * @param[in] message_part Message bytes, in order. May be NULL only if message_part_len is 0.
 * @param[in] message_part_len Length of message_part in bytes. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL or message_part is
 *         NULL with a non-zero length. NOXTLS_RETURN_FAILED if the context is not initialized.
 *         Otherwise the hash update error.
 */
noxtls_return_t noxtls_ed448_verify_stream_update(noxtls_ed448_verify_stream_ctx_t *ctx,
                                                  const uint8_t *message_part,
                                                  uint32_t message_part_len);
/**
 * @brief Finish a streaming Ed448 verification and return the verdict.
 *
 * @details Do not act on any of the streamed data before this function returns
 * NOXTLS_RETURN_SUCCESS. Start again with noxtls_ed448_verify_stream_init() to verify another message.
 * @param[in,out] ctx Context that has received the whole message.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL if ctx is NULL.
 *         NOXTLS_RETURN_FAILED if the context is not initialized or the signature is invalid.
 */
noxtls_return_t noxtls_ed448_verify_stream_final(noxtls_ed448_verify_stream_ctx_t *ctx);

/**
 * @brief Sign with Ed448ctx (RFC 8032): a context string is bound into the signature.
 *
 * @details Signing is deterministic (RFC 8032): no random number generator is used. The public key
 * is recomputed from the seed on every call.
 * @param[in] private_key Private seed, 57 bytes.
 * @param[in] context Context string. Must not be NULL.
 * @param[in] context_len Context length in bytes, 1 to NOXTLS_ED448_CONTEXT_MAX (255).
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives the signature R || S, 114 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. NOXTLS_RETURN_FAILED if context_len is 0 or above NOXTLS_ED448_CONTEXT_MAX. Another
 *         error code if hashing or the scalar arithmetic fails.
 */
noxtls_return_t noxtls_ed448ctx_sign(const uint8_t private_key[NOXTLS_ED448_PRIVATE_KEY_SIZE],
                                     const uint8_t *context,
                                     uint32_t context_len,
                                     const uint8_t *noxtls_message,
                                     uint32_t message_len,
                                     uint8_t signature[NOXTLS_ED448_SIGNATURE_SIZE]);

/**
 * @brief Verify an Ed448ctx signature (RFC 8032) made with the same context string.
 *
 * @param[in] public_key Public key, 57 bytes (encoded point).
 * @param[in] context Context string. Must not be NULL.
 * @param[in] context_len Context length in bytes, 1 to NOXTLS_ED448_CONTEXT_MAX (255).
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature R || S, 114 bytes.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers. NOXTLS_RETURN_FAILED if context_len is 0 or above NOXTLS_ED448_CONTEXT_MAX.
 *         NOXTLS_RETURN_FAILED if the signature, public key encoding or S range is invalid. Treat
 *         every value other than NOXTLS_RETURN_SUCCESS as an invalid signature.
 */
noxtls_return_t noxtls_ed448ctx_verify(const uint8_t public_key[NOXTLS_ED448_PUBLIC_KEY_SIZE],
                                       const uint8_t *context,
                                       uint32_t context_len,
                                       const uint8_t *noxtls_message,
                                       uint32_t message_len,
                                       const uint8_t signature[NOXTLS_ED448_SIGNATURE_SIZE]);

/**
 * @brief Sign with Ed448ph (RFC 8032): the first 64 bytes of SHAKE256 of the message is signed with an empty context.
 *
 * @details Signing is deterministic (RFC 8032): no random number generator is used. The public key
 * is recomputed from the seed on every call.
 * @param[in] private_key Private seed, 57 bytes.
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[out] signature Receives the signature R || S, 114 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another
 *         error code if hashing or the scalar arithmetic fails.
 */
noxtls_return_t noxtls_ed448ph_sign(const uint8_t private_key[NOXTLS_ED448_PRIVATE_KEY_SIZE],
                                    const uint8_t *noxtls_message,
                                    uint32_t message_len,
                                    uint8_t signature[NOXTLS_ED448_SIGNATURE_SIZE]);

/**
 * @brief Verify an Ed448ph signature (RFC 8032) over the original message.
 *
 * @param[in] public_key Public key, 57 bytes (encoded point).
 * @param[in] noxtls_message Message bytes. May be NULL only if message_len is 0.
 * @param[in] message_len Message length in bytes.
 * @param[in] signature Signature R || S, 114 bytes.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED if the signature, public key encoding or S range is invalid. Treat
 *         every value other than NOXTLS_RETURN_SUCCESS as an invalid signature.
 */
noxtls_return_t noxtls_ed448ph_verify(const uint8_t public_key[NOXTLS_ED448_PUBLIC_KEY_SIZE],
                                      const uint8_t *noxtls_message,
                                      uint32_t message_len,
                                      const uint8_t signature[NOXTLS_ED448_SIGNATURE_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ED448_H_ */
