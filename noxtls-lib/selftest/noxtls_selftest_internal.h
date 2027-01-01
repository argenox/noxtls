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
* File:    noxtls_selftest_internal.h
* Summary: Self-test internals: one function per table row
*
*****************************************************************************/

#ifndef NOXTLS_SELFTEST_INTERNAL_H_
#define NOXTLS_SELFTEST_INTERNAL_H_

#include <stddef.h>
#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @return NOXTLS_RETURN_SUCCESS when @p len bytes of @p got equal @p want. */
noxtls_return_t noxtls_st_equal(const uint8_t *got, const uint8_t *want, size_t len);

/* Symmetric ciphers (noxtls_selftest_sym.c) */
noxtls_return_t noxtls_st_aes_ecb(void);
noxtls_return_t noxtls_st_aes_cbc(void);
noxtls_return_t noxtls_st_aes_ctr(void);
noxtls_return_t noxtls_st_aes_cfb(void);
noxtls_return_t noxtls_st_aes_ofb(void);
noxtls_return_t noxtls_st_aes_gcm(void);
noxtls_return_t noxtls_st_aes_ccm(void);
noxtls_return_t noxtls_st_aes_xts(void);
noxtls_return_t noxtls_st_aes_cmac(void);
noxtls_return_t noxtls_st_aead_streaming(void);
noxtls_return_t noxtls_st_aes_siv(void);
noxtls_return_t noxtls_st_aes_ocb(void);
noxtls_return_t noxtls_st_xchacha20_poly1305(void);

/* Hashes, MACs, KDFs, DRBG (noxtls_selftest_hash.c) */
noxtls_return_t noxtls_st_sha1(void);
noxtls_return_t noxtls_st_sha2_256(void);
noxtls_return_t noxtls_st_sha2_512(void);
noxtls_return_t noxtls_st_sha3(void);
noxtls_return_t noxtls_st_shake(void);
noxtls_return_t noxtls_st_other_hash(void);
noxtls_return_t noxtls_st_hmac(void);
noxtls_return_t noxtls_st_hkdf(void);
noxtls_return_t noxtls_st_ctr_drbg(void);

/* Public key (noxtls_selftest_pkc.c) */
noxtls_return_t noxtls_st_rsa_sign(void);
noxtls_return_t noxtls_st_rsa_decrypt(void);
noxtls_return_t noxtls_st_rsa_oaep(void);
noxtls_return_t noxtls_st_ecdsa(void);
noxtls_return_t noxtls_st_ecdh(void);
noxtls_return_t noxtls_st_ed25519(void);
#if NOXTLS_FEATURE_ED448
noxtls_return_t noxtls_st_ed448(void);
#endif
noxtls_return_t noxtls_st_x25519(void);
noxtls_return_t noxtls_st_x448(void);
noxtls_return_t noxtls_st_dh(void);

/* Post-quantum (noxtls_selftest_pqc.c) */
noxtls_return_t noxtls_st_mlkem(void);
noxtls_return_t noxtls_st_mldsa(void);
noxtls_return_t noxtls_st_slhdsa(void);
noxtls_return_t noxtls_st_falcon(void);
noxtls_return_t noxtls_st_lms(void);
noxtls_return_t noxtls_st_xmss(void);
noxtls_return_t noxtls_st_hqc(void);


#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SELFTEST_INTERNAL_H_ */
