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
* File:    noxtls_falcon.h
* Summary: Falcon/FN-DSA API surface.
*
*****************************************************************************/

#ifndef NOXTLS_FALCON_H_
#define NOXTLS_FALCON_H_

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif


/**
 * @brief Supported Falcon parameter sets.
 */
typedef uint32_t noxtls_falcon_param_t;
#define NOXTLS_FALCON_NONE  ((noxtls_falcon_param_t)0U)
#define NOXTLS_FALCON_512   ((noxtls_falcon_param_t)1U)
#define NOXTLS_FALCON_1024  ((noxtls_falcon_param_t)2U)

/** Maximum serialized Falcon public-key length across supported parameter sets. */
#define NOXTLS_FALCON_MAX_PUBLIC_KEY_LEN 1793u
/** Maximum serialized Falcon secret-key length across supported parameter sets. */
#define NOXTLS_FALCON_MAX_SECRET_KEY_LEN 2305u
/** Maximum serialized Falcon signature length across supported encodings. */
#define NOXTLS_FALCON_MAX_SIGNATURE_LEN 1577u

/**
 * @brief Get the exact serialized public-key length for a Falcon parameter set.
 *
 * @param[in] param Falcon parameter selector.
 * @return Public-key length in bytes, or `0` for an unsupported parameter.
 */
#if NOXTLS_FEATURE_FALCON
uint32_t noxtls_falcon_public_key_len(noxtls_falcon_param_t param);

/**
 * @brief Get the exact serialized secret-key length for a Falcon parameter set.
 *
 * @param[in] param Falcon parameter selector.
 * @return Secret-key length in bytes, or `0` for an unsupported parameter.
 */
uint32_t noxtls_falcon_secret_key_len(noxtls_falcon_param_t param);

/**
 * @brief Get the default fixed-width Falcon signature length for a parameter set.
 *
 * The current NoxTLS Falcon API uses the fixed-width padded signature form.
 *
 * @param[in] param Falcon parameter selector.
 * @return Signature length in bytes, or `0` for an unsupported parameter.
 */
uint32_t noxtls_falcon_signature_len(noxtls_falcon_param_t param);

/**
 * @brief Generate a Falcon keypair.
 *
 * @param[in] param Falcon parameter selector.
 * @param[out] public_key Output buffer for the serialized public key.
 * @param[in] public_key_len Size of `public_key` in bytes.
 * @param[out] secret_key Output buffer for the serialized secret key.
 * @param[in] secret_key_len Size of `secret_key` in bytes.
 * @return `NOXTLS_RETURN_SUCCESS` on success.
 * @return `NOXTLS_RETURN_NULL` if a required pointer is `NULL`.
 * @return `NOXTLS_RETURN_INVALID_PARAM` if `param` is unsupported.
 * @return `NOXTLS_RETURN_INVALID_BLOCK_SIZE` if a buffer length is incorrect.
 * @return `NOXTLS_RETURN_FAILED` if no valid Falcon keypair is found within the bounded retry loop.
 * @return `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY` if the configured entropy source fails.
 */
noxtls_return_t noxtls_falcon_keygen(noxtls_falcon_param_t param,
                                     uint8_t *public_key,
                                     uint32_t public_key_len,
                                     uint8_t *secret_key,
                                     uint32_t secret_key_len);

/**
 * @brief Sign a message with a Falcon secret key.
 *
 * @param[in] param Falcon parameter selector.
 * @param[in] secret_key Serialized Falcon secret key.
 * @param[in] message Message bytes to sign. May be `NULL` only when `message_len` is `0`.
 * @param[in] message_len Length of `message` in bytes.
 * @param[out] signature Output buffer for the serialized signature.
 * @param[in,out] signature_len On input, signature buffer capacity. On output, actual signature length.
 * @return `NOXTLS_RETURN_SUCCESS` on success.
 * @return `NOXTLS_RETURN_NULL` if a required pointer is `NULL`.
 * @return `NOXTLS_RETURN_INVALID_PARAM` if `param` is unsupported.
 * @return `NOXTLS_RETURN_INVALID_BLOCK_SIZE` if the output buffer is too small.
 * @return `NOXTLS_RETURN_BAD_DATA` if the serialized secret key is malformed.
 * @return `NOXTLS_RETURN_FAILED` if signing cannot produce an acceptable short signature.
 * @return `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY` if the configured entropy source fails.
 */
noxtls_return_t noxtls_falcon_sign(noxtls_falcon_param_t param,
                                   const uint8_t *secret_key,
                                   const uint8_t *message,
                                   uint32_t message_len,
                                   uint8_t *signature,
                                   uint32_t *signature_len);

/**
 * @brief Verify a Falcon signature.
 *
 * @param[in] param Falcon parameter selector.
 * @param[in] public_key Serialized Falcon public key.
 * @param[in] message Message bytes that were signed. May be `NULL` only when `message_len` is `0`.
 * @param[in] message_len Length of `message` in bytes.
 * @param[in] signature Serialized Falcon signature.
 * @param[in] signature_len Length of `signature` in bytes.
 * @return `NOXTLS_RETURN_SUCCESS` if the signature is valid.
 * @return `NOXTLS_RETURN_FAILED` if the signature is well-formed but invalid.
 * @return `NOXTLS_RETURN_BAD_DATA` if a serialized input is malformed.
 * @return `NOXTLS_RETURN_NULL` if a required pointer is `NULL`.
 * @return `NOXTLS_RETURN_INVALID_PARAM` if `param` is unsupported.
 */
noxtls_return_t noxtls_falcon_verify(noxtls_falcon_param_t param,
                                     const uint8_t *public_key,
                                     const uint8_t *message,
                                     uint32_t message_len,
                                     const uint8_t *signature,
                                     uint32_t signature_len);



/**
 * @brief Workspace size for noxtls_falcon_keygen_ex().
 *
 * Falcon working storage (NTRUSolve big integers, FFT buffers) lives in one
 * workspace instead of the call stack.  The value includes alignment slack,
 * so any byte buffer of this size can be passed.
 *
 * @param[in] param Falcon parameter selector.
 * @return Workspace length in bytes (Falcon-512: 44,040; Falcon-1024: 88,072),
 *         or `0` for an unsupported parameter.
 */
uint32_t noxtls_falcon_keygen_workspace_len(noxtls_falcon_param_t param);

/**
 * @brief Workspace size for noxtls_falcon_sign_ex() (`80 * n + 592` bytes).
 *
 * @param[in] param Falcon parameter selector.
 * @return Workspace length in bytes (Falcon-512: 41,552; Falcon-1024: 82,512),
 *         or `0` for an unsupported parameter.
 */
uint32_t noxtls_falcon_sign_workspace_len(noxtls_falcon_param_t param);

/**
 * @brief Workspace size for noxtls_falcon_verify_ex() (`6 * n + 8` bytes).
 *
 * @param[in] param Falcon parameter selector.
 * @return Workspace length in bytes (Falcon-512: 3,080; Falcon-1024: 6,152),
 *         or `0` for an unsupported parameter.
 */
uint32_t noxtls_falcon_verify_workspace_len(noxtls_falcon_param_t param);

/**
 * @brief noxtls_falcon_keygen() with optional caller-supplied workspace.
 *
 * @param[in] workspace Scratch buffer of at least noxtls_falcon_keygen_workspace_len()
 *            bytes, or `NULL` to allocate it internally with `NOXTLS_MALLOC`.
 *            The buffer is wiped before return.
 * @param[in] workspace_len Size of `workspace` in bytes (ignored when `workspace` is `NULL`).
 * @param param Algorithm parameter set identifier.
 * @param public_key Public key buffer.
 * @param public_key_len Public key len in bytes.
 * @param secret_key Secret key buffer.
 * @param secret_key_len Secret key len in bytes.
 * @return As noxtls_falcon_keygen(); additionally `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` when the
 *         internal allocation fails and `NOXTLS_RETURN_INVALID_BLOCK_SIZE` when `workspace_len`
 *         is too small.
 */
noxtls_return_t noxtls_falcon_keygen_ex(noxtls_falcon_param_t param,
                                        uint8_t *public_key,
                                        uint32_t public_key_len,
                                        uint8_t *secret_key,
                                        uint32_t secret_key_len,
                                        void *workspace,
                                        uint32_t workspace_len);

/**
 * @brief noxtls_falcon_sign() with optional caller-supplied workspace.
 *
 * @param[in] workspace Scratch buffer of at least noxtls_falcon_sign_workspace_len()
 *            bytes, or `NULL` to allocate it internally.  Wiped before return.
 * @param[in] workspace_len Size of `workspace` in bytes.
 * @param param Algorithm parameter set identifier.
 * @param secret_key Secret key buffer.
 * @param message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @return As noxtls_falcon_sign(); additionally `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` /
 *         `NOXTLS_RETURN_INVALID_BLOCK_SIZE` for workspace problems.
 */
noxtls_return_t noxtls_falcon_sign_ex(noxtls_falcon_param_t param,
                                      const uint8_t *secret_key,
                                      const uint8_t *message,
                                      uint32_t message_len,
                                      uint8_t *signature,
                                      uint32_t *signature_len,
                                      void *workspace,
                                      uint32_t workspace_len);

/**
 * @brief noxtls_falcon_verify() with optional caller-supplied workspace.
 *
 * @param[in] workspace Scratch buffer of at least noxtls_falcon_verify_workspace_len()
 *            bytes, or `NULL` to allocate it internally.
 * @param[in] workspace_len Size of `workspace` in bytes.
 * @param param Algorithm parameter set identifier.
 * @param public_key Public key buffer.
 * @param message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @return As noxtls_falcon_verify(); additionally `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` /
 *         `NOXTLS_RETURN_INVALID_BLOCK_SIZE` for workspace problems.
 */
noxtls_return_t noxtls_falcon_verify_ex(noxtls_falcon_param_t param,
                                        const uint8_t *public_key,
                                        const uint8_t *message,
                                        uint32_t message_len,
                                        const uint8_t *signature,
                                        uint32_t signature_len,
                                        void *workspace,
                                        uint32_t workspace_len);

#endif /* NOXTLS_FEATURE_FALCON */
#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_FALCON_H_ */
