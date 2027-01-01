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
* File:    noxtls_hpke_internal.h
* Summary: HPKE deterministic setup for known-answer tests
*
*****************************************************************************/

/**
 * @file noxtls_hpke_internal.h
 * @brief Test hook: sender setup with a chosen ephemeral key.
 *
 * Not part of the public API. Reusing an ephemeral key destroys the security of
 * HPKE; only known-answer tests may call this.
 */

#ifndef NOXTLS_HPKE_INTERNAL_H_
#define NOXTLS_HPKE_INTERNAL_H_

#include "noxtls_hpke.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief SetupBaseS / SetupPSKS (psk_len selects) with an ephemeral key derived
 *        from @p ikm_e by DeriveKeyPair.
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
 * @param ikm_e Ikm e input.
 * @param ikm_e_len Ikm e len in bytes.
 * @param enc Enc parameter.
 * @param enc_len Enc len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hpke_setup_sender_kat(noxtls_hpke_ctx_t *ctx, const noxtls_hpke_suite_t *suite,
                                             const uint8_t *recipient_public, uint32_t recipient_public_len,
                                             const uint8_t *info, uint32_t info_len,
                                             const uint8_t *psk, uint32_t psk_len,
                                             const uint8_t *psk_id, uint32_t psk_id_len,
                                             const uint8_t *ikm_e, uint32_t ikm_e_len,
                                             uint8_t *enc, uint32_t *enc_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_HPKE_INTERNAL_H_ */
