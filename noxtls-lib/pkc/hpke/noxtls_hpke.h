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
* File:    noxtls_hpke.h
* Summary: Hybrid Public Key Encryption (RFC 9180)
*
*****************************************************************************/

/**
 * @file noxtls_hpke.h
 * @brief HPKE (RFC 9180): base, PSK, Auth and AuthPSK modes.
 *
 * KEMs: DHKEM(X25519, HKDF-SHA256) and DHKEM(P-256, HKDF-SHA256).
 * KDFs: HKDF-SHA256 and HKDF-SHA384.
 * AEADs: AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.
 * Each is available when the underlying primitive is compiled in; a suite that
 * is not returns NOXTLS_RETURN_NOT_SUPPORTED.
 */

#ifndef NOXTLS_HPKE_H_
#define NOXTLS_HPKE_H_

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* KEM identifiers (RFC 9180 section 7.1). */
#define NOXTLS_HPKE_KEM_P256_HKDF_SHA256     (0x0010U)
#define NOXTLS_HPKE_KEM_X25519_HKDF_SHA256   (0x0020U)
/* KDF identifiers (section 7.2). */
#define NOXTLS_HPKE_KDF_HKDF_SHA256          (0x0001U)
#define NOXTLS_HPKE_KDF_HKDF_SHA384          (0x0002U)
/* AEAD identifiers (section 7.3). */
#define NOXTLS_HPKE_AEAD_AES_128_GCM         (0x0001U)
#define NOXTLS_HPKE_AEAD_AES_256_GCM         (0x0002U)
#define NOXTLS_HPKE_AEAD_CHACHA20_POLY1305   (0x0003U)

/** Largest serialized public key and encapsulated key (P-256, uncompressed). */
#define NOXTLS_HPKE_MAX_PUBLIC_KEY_SIZE      (65U)
/** Private key size of both KEMs (P-256: big-endian scalar; X25519: RFC 7748). */
#define NOXTLS_HPKE_PRIVATE_KEY_SIZE         (32U)
/** AEAD tag size of every supported suite. */
#define NOXTLS_HPKE_TAG_SIZE                 (16U)

/** @brief Cipher suite. */
typedef struct
{
    uint16_t kem_id;
    uint16_t kdf_id;
    uint16_t aead_id;
} noxtls_hpke_suite_t;

/** @brief Sender or receiver context; wipe with noxtls_hpke_free(). Fields are private. */
typedef struct
{
    uint8_t key[32];
    uint8_t base_nonce[12];
    uint8_t exporter_secret[48];
    uint64_t seq;
    noxtls_hpke_suite_t suite;
    uint8_t role;
} noxtls_hpke_ctx_t;

/**
 * @brief Generate a recipient key pair.
 *
 * @param[in]     kem_id      NOXTLS_HPKE_KEM_*.
 * @param[out]    private_key NOXTLS_HPKE_PRIVATE_KEY_SIZE bytes.
 * @param[out]    public_key  Serialized public key (32 or 65 bytes).
 * @param[in,out] public_len  Buffer size in; bytes written out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_keygen(uint16_t kem_id, uint8_t private_key[NOXTLS_HPKE_PRIVATE_KEY_SIZE],
                                   uint8_t *public_key, uint32_t *public_len);

/**
 * @brief DeriveKeyPair(ikm) of RFC 9180 section 7.1.3. @p ikm must hold at
 *        least 32 bytes of entropy.
 * @param kem_id KEM id parameter.
 * @param ikm Ikm input.
 * @param ikm_len Ikm len in bytes.
 * @param private_key Private key buffer.
 * @param public_key Public key buffer.
 * @param public_len Public len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_derive_keypair(uint16_t kem_id, const uint8_t *ikm, uint32_t ikm_len,
                                           uint8_t private_key[NOXTLS_HPKE_PRIVATE_KEY_SIZE],
                                           uint8_t *public_key, uint32_t *public_len);

/**
 * @brief SetupBaseS: encapsulate to @p recipient_public and set up a sender context.
 *
 * @param[out]    enc     Encapsulated key to send to the recipient.
 * @param[in,out] enc_len Buffer size in; bytes written out.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_base_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                              const uint8_t *recipient_public, uint32_t recipient_public_len,
                                              const uint8_t *info, uint32_t info_len,
                                              uint8_t *enc, uint32_t *enc_len);

/**
 * @brief SetupBaseR with the recipient private key (NOXTLS_HPKE_PRIVATE_KEY_SIZE bytes).
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_base_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                const uint8_t *enc, uint32_t enc_len,
                                                const uint8_t *recipient_private,
                                                const uint8_t *info, uint32_t info_len);

/**
 * @brief SetupPSKS. The PSK must have at least 32 bytes (RFC 9180 section 9.5)
 *        and the PSK id must not be empty.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_psk_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                             const uint8_t *recipient_public, uint32_t recipient_public_len,
                                             const uint8_t *info, uint32_t info_len,
                                             const uint8_t *psk, uint32_t psk_len,
                                             const uint8_t *psk_id, uint32_t psk_id_len,
                                             uint8_t *enc, uint32_t *enc_len);

/**
 * @brief SetupPSKR.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_psk_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                               const uint8_t *enc, uint32_t enc_len,
                                               const uint8_t *recipient_private,
                                               const uint8_t *info, uint32_t info_len,
                                               const uint8_t *psk, uint32_t psk_len,
                                               const uint8_t *psk_id, uint32_t psk_id_len);

/**
 * @brief SetupAuthS: as base mode, and the recipient also learns that the sender
 *        holds @p sender_private (NOXTLS_HPKE_PRIVATE_KEY_SIZE bytes).
 *
 * This authentication does not protect against an attacker who holds the
 * recipient private key (key compromise impersonation, RFC 9180 section 9.1).
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param sender_private Sender private input.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_auth_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                              const uint8_t *recipient_public, uint32_t recipient_public_len,
                                              const uint8_t *info, uint32_t info_len,
                                              const uint8_t *sender_private,
                                              uint8_t *enc, uint32_t *enc_len);

/**
 * @brief SetupAuthR with the expected sender public key. A wrong sender key is
 *        not reported here: the first noxtls_hpke_open() fails.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param sender_public Sender public input.
 * @param sender_public_len Sender public len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_auth_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                const uint8_t *enc, uint32_t enc_len,
                                                const uint8_t *recipient_private,
                                                const uint8_t *info, uint32_t info_len,
                                                const uint8_t *sender_public, uint32_t sender_public_len);

/**
 * @brief SetupAuthPSKS; PSK rules as for noxtls_hpke_setup_psk_sender().
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param sender_private Sender private input.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_auth_psk_sender(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                  const uint8_t *recipient_public,
                                                  uint32_t recipient_public_len,
                                                  const uint8_t *info, uint32_t info_len,
                                                  const uint8_t *psk, uint32_t psk_len,
                                                  const uint8_t *psk_id, uint32_t psk_id_len,
                                                  const uint8_t *sender_private,
                                                  uint8_t *enc, uint32_t *enc_len);

/**
 * @brief SetupAuthPSKR.
 * @param ctx Operation context.
 * @param suite Suite input.
 * @param enc Enc input.
 * @param enc_len Enc len in bytes.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param psk Psk input.
 * @param psk_len Psk len in bytes.
 * @param psk_id Psk id input.
 * @param psk_id_len Psk id len in bytes.
 * @param sender_public Sender public input.
 * @param sender_public_len Sender public len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_auth_psk_receiver(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                                    const uint8_t *enc, uint32_t enc_len,
                                                    const uint8_t *recipient_private,
                                                    const uint8_t *info, uint32_t info_len,
                                                    const uint8_t *psk, uint32_t psk_len,
                                                    const uint8_t *psk_id, uint32_t psk_id_len,
                                                    const uint8_t *sender_public,
                                                    uint32_t sender_public_len);

/**
 * @brief Seal the next message of a sender context.
 *
 * @param[out]    ct     Ciphertext followed by the tag (pt_len + 16 bytes).
 *                       May equal @p pt.
 * @param[in,out] ct_len Buffer size in; bytes written out.
 * @param ctx Operation context.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param pt Plaintext or point structure.
 * @param pt_len Plaintext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_seal(noxtls_hpke_ctx_t *ctx, const uint8_t *aad, uint32_t aad_len,
                                 const uint8_t *pt, uint32_t pt_len,
                                 uint8_t *ct, uint32_t *ct_len);

/**
 * @brief Open the next message of a receiver context.
 *
 * @param ctx Operation context.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param ct Ciphertext buffer.
 * @param ct_len Ciphertext length in bytes.
 * @param pt Plaintext or point structure.
 * @param pt_len Plaintext length in bytes.
 * @return SUCCESS, or BAD_DATA on authentication failure; the sequence number
 *         advances only on success.
 */
noxtls_return_t noxtls_hpke_open(noxtls_hpke_ctx_t *ctx, const uint8_t *aad, uint32_t aad_len,
                                 const uint8_t *ct, uint32_t ct_len,
                                 uint8_t *pt, uint32_t *pt_len);

/**
 * @brief Secret export (section 5.3). @p out_len is at most 255 * Nh.
 * @param ctx Operation context.
 * @param exporter_context Exporter context input.
 * @param exporter_context_len Exporter context len in bytes.
 * @param out Output buffer or value.
 * @param out_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_export(const noxtls_hpke_ctx_t *ctx,
                                   const uint8_t *exporter_context, uint32_t exporter_context_len,
                                   uint8_t *out, uint32_t out_len);

/**
 * @brief Wipe a context.
 * @param ctx Operation context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_free(noxtls_hpke_ctx_t *ctx);

/**
 * @brief Known-answer test (RFC 9180 appendix A.1.1: X25519, HKDF-SHA256,
 *        AES-128-GCM). NOT_SUPPORTED when that suite is not compiled in.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_HPKE_H_ */
