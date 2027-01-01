/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_ecies_internal.h
* Summary: ECIES encryption with a chosen ephemeral key, for known-answer tests
*
*****************************************************************************/

/**
 * @file noxtls_ecies_internal.h
 * @brief Test hook. Not part of the public API: reusing an ephemeral key repeats
 *        the AES-GCM key and IV, so only known-answer tests may call this.
 */

#ifndef NOXTLS_ECIES_INTERNAL_H_
#define NOXTLS_ECIES_INTERNAL_H_

#include "noxtls_ecies.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief noxtls_ecies_encrypt() with the ephemeral key pair supplied by the caller.
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param ephemeral_private Ephemeral private input.
 * @param ephemeral_public Ephemeral public input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @param out Output buffer or value.
 * @param out_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecies_encrypt_kat(uint8_t curve, uint8_t aead,
                                         const uint8_t *recipient_public, uint32_t recipient_public_len,
                                         const uint8_t *ephemeral_private,
                                         const uint8_t *ephemeral_public,
                                         const uint8_t *info, uint32_t info_len,
                                         const uint8_t *aad, uint32_t aad_len,
                                         const uint8_t *plaintext, uint32_t plaintext_len,
                                         uint8_t *out, uint32_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECIES_INTERNAL_H_ */
