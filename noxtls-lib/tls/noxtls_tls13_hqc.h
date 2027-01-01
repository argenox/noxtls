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
* File:    noxtls_tls13_hqc.h
* Summary: TLS 1.3 HQC and hybrid HQC key share internal declarations
*
*****************************************************************************/
#ifndef NOXTLS_TLS13_HQC_H_
#define NOXTLS_TLS13_HQC_H_

#include "noxtls_tls13.h"
#include "pkc/hqc/noxtls_hqc.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The HQC hybrid groups use private-use code points (0xFE55 to 0xFE58), so no standard fixes
 * their format. Client share: HQC public key, ML-KEM encapsulation key, ECDH share. Server
 * share: HQC ciphertext, ML-KEM ciphertext, ECDH share. The (EC)DHE input of the key
 * schedule is the plain concatenation, unhashed, of the HQC secret, the ML-KEM secret and
 * the ECDH secret, each present only when the group has that component.
 */
typedef struct {
    uint16_t group;
    noxtls_hqc_param_t hqc;
    noxtls_mlkem_param_t mlkem;
    uint32_t ecdh_len;
} tls13_hqc_group_t;

/**
 * @brief Handle TLS 1.3 HQC group.
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Pointer to the result on success, or NULL on failure.
 */
const tls13_hqc_group_t *tls13_hqc_group(uint16_t group);
/**
 * @brief Handle TLS 1.3 HQC client share length.
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_hqc_client_share_len(const tls13_hqc_group_t *group);
/**
 * @brief Handle TLS 1.3 HQC server share length.
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_hqc_server_share_len(const tls13_hqc_group_t *group);
/**
 * @brief Construct TLS 1.3 HQC client share.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_hqc_make_client_share(tls13_context_t *ctx);
/**
 * @brief Handle TLS 1.3 HQC server Encapsulate.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] peer Peer.
 * @param[out] output Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_hqc_server_encaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer,
                                         uint8_t *output);
/**
 * @brief Handle TLS 1.3 HQC client Decapsulate.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] peer Peer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_hqc_client_decaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer);

#ifdef __cplusplus
}
#endif

#endif
