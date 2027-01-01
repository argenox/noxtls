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
* File:    noxtls_selftest_pqc.c
* Summary: Post-quantum known-answer tests (NIST ACVP and reference vectors)
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_selftest_internal.h"

#if NOXTLS_FEATURE_PKC && \
    (NOXTLS_FEATURE_ML_KEM || NOXTLS_FEATURE_ML_DSA || NOXTLS_FEATURE_SLH_DSA || \
     NOXTLS_FEATURE_FALCON || NOXTLS_FEATURE_LMS_HSS || NOXTLS_FEATURE_XMSS || NOXTLS_FEATURE_HQC)

#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "mdigest/noxtls_hash.h"
#include "mdigest/noxtls_sha.h"
#if NOXTLS_FEATURE_ML_KEM
#include "pkc/mlkem/noxtls_mlkem.h"
#endif
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif
#if NOXTLS_FEATURE_SLH_DSA
#include "pkc/slhdsa/noxtls_slhdsa.h"
#endif
#if NOXTLS_FEATURE_FALCON
#include "pkc/falcon/noxtls_falcon.h"
#endif
#if NOXTLS_FEATURE_LMS_HSS
#include "pkc/lms/noxtls_lms.h"
#endif
#if NOXTLS_FEATURE_XMSS
#include "pkc/xmss/noxtls_xmss.h"
#endif
#if NOXTLS_FEATURE_HQC
#include "pkc/hqc/noxtls_hqc.h"
#endif
#include "noxtls_selftest_vectors_pq.h"

#if NOXTLS_FEATURE_SHA3
/* SHA3-256(data) == md */
static NOXTLS_UNUSED_ATTR noxtls_return_t st_sha3_check(const uint8_t *data, uint32_t len, const uint8_t *md)
{
    noxtls_sha_ctx_t ctx;
    uint8_t out[32];
    noxtls_return_t rc = noxtls_sha_init(&ctx, NOXTLS_HASH_SHA3_256);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha_update(&ctx, data, len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha_finish(&ctx, out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, md, sizeof(out));
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_ML_KEM
/* ML-KEM-512: key generation and encapsulation KATs, then a decapsulation round trip. */
noxtls_return_t noxtls_st_mlkem(void)
{
    const uint32_t ek_len = noxtls_mlkem_public_key_len(NOXTLS_MLKEM_512);
    const uint32_t dk_len = noxtls_mlkem_secret_key_len(NOXTLS_MLKEM_512);
    const uint32_t ct_len = noxtls_mlkem_ciphertext_len(NOXTLS_MLKEM_512);
    const uint32_t total = ek_len + dk_len + ct_len;
    uint8_t *buf = (uint8_t *)NOXTLS_CALLOC(total, 1U);
    uint8_t *ek;
    uint8_t *dk;
    uint8_t *ct;
    uint8_t ss[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    uint8_t ss2[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    noxtls_return_t rc;

    if(buf == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    ek = buf;
    dk = &buf[ek_len];
    ct = &buf[ek_len + dk_len];

    rc = noxtls_mlkem_keygen_derand(NOXTLS_MLKEM_512, st_mlkem_d, st_mlkem_z, ek, dk);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(ek, ek_len, st_mlkem_ek_md);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(dk, dk_len, st_mlkem_dk_md);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_encaps_derand(NOXTLS_MLKEM_512, st_mlkem_enc_ek, st_mlkem_enc_m, ct, ss);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(ct, ct_len, st_mlkem_enc_c_md);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(ss, st_mlkem_enc_k, sizeof(ss));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_encaps_derand(NOXTLS_MLKEM_512, ek, st_mlkem_enc_m, ct, ss);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_decaps(NOXTLS_MLKEM_512, ek, dk, ct, ss2);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(ss2, ss, sizeof(ss));
    }
    noxtls_secure_zero(ss, sizeof(ss));
    noxtls_secure_zero(ss2, sizeof(ss2));
    NOXTLS_SECURE_FREE(buf, total);
    return rc;
}
#endif

#if NOXTLS_FEATURE_ML_DSA
/* ML-DSA-44: key generation and deterministic signing KATs, then verification. */
noxtls_return_t noxtls_st_mldsa(void)
{
    static const uint8_t rnd[NOXTLS_MLDSA_RND_LEN] = { 0U };
    const uint32_t pk_len = noxtls_mldsa_public_key_len(NOXTLS_MLDSA_44);
    const uint32_t sk_len = noxtls_mldsa_secret_key_len(NOXTLS_MLDSA_44);
    const uint32_t sig_cap = noxtls_mldsa_signature_len(NOXTLS_MLDSA_44);
    const uint32_t total = pk_len + sk_len + sig_cap;
    uint32_t sig_len = sig_cap;
    uint8_t *buf = (uint8_t *)NOXTLS_CALLOC(total, 1U);
    uint8_t *pk;
    uint8_t *sk;
    uint8_t *sig;
    noxtls_return_t rc;

    if(buf == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    pk = buf;
    sk = &buf[pk_len];
    sig = &buf[pk_len + sk_len];

    rc = noxtls_mldsa_keygen_ex(NOXTLS_MLDSA_44, st_mldsa_seed, pk, sk, NULL, 0U);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(pk, pk_len, st_mldsa_pk_md);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(sk, sk_len, st_mldsa_sk_md);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mldsa_sign_ex(NOXTLS_MLDSA_44, st_mldsa_sg_sk, st_mldsa_sg_msg,
                                  (uint32_t)sizeof(st_mldsa_sg_msg), st_mldsa_sg_ctx,
                                  (uint32_t)sizeof(st_mldsa_sg_ctx), rnd, sig, &sig_len, NULL, 0U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(sig, sig_len, st_mldsa_sg_md);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        sig_len = sig_cap;
        rc = noxtls_mldsa_sign_ex(NOXTLS_MLDSA_44, sk, st_mldsa_sg_msg,
                                  (uint32_t)sizeof(st_mldsa_sg_msg), NULL, 0U, rnd, sig, &sig_len,
                                  NULL, 0U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mldsa_verify_ex(NOXTLS_MLDSA_44, pk, st_mldsa_sg_msg,
                                    (uint32_t)sizeof(st_mldsa_sg_msg), NULL, 0U, sig, sig_len,
                                    NULL, 0U);
    }
    NOXTLS_SECURE_FREE(buf, total);
    return rc;
}
#endif

#if NOXTLS_FEATURE_SLH_DSA
/* SLH-DSA-SHA2-128f: key generation and deterministic signing KATs, then verification. */
noxtls_return_t noxtls_st_slhdsa(void)
{
    /* M' of the pure external interface: 0x00 || len(ctx) || ctx || M */
    uint8_t mprime[2U + sizeof(st_slhdsa_ctx) + sizeof(st_slhdsa_msg)];
    uint8_t pk[32];
    uint8_t sk[64];
    const uint32_t sig_cap = noxtls_slhdsa_signature_len(NOXTLS_SLHDSA_SHA2_128F);
    uint32_t sig_len = sig_cap;
    uint8_t *sig = (uint8_t *)NOXTLS_CALLOC(sig_cap, 1U);
    noxtls_return_t rc;

    if(sig == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    mprime[0] = 0U;
    mprime[1] = (uint8_t)sizeof(st_slhdsa_ctx);
    noxtls_copy_u8(&mprime[2], sizeof(st_slhdsa_ctx), st_slhdsa_ctx, sizeof(st_slhdsa_ctx));
    noxtls_copy_u8(&mprime[2U + sizeof(st_slhdsa_ctx)], sizeof(st_slhdsa_msg), st_slhdsa_msg,
                   sizeof(st_slhdsa_msg));

    rc = noxtls_slhdsa_keygen_from_seed(NOXTLS_SLHDSA_SHA2_128F, st_slhdsa_seeds,
                                        &st_slhdsa_seeds[16], &st_slhdsa_seeds[32], pk, sk);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(pk, st_slhdsa_pk, sizeof(st_slhdsa_pk));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_slhdsa_sign_internal(NOXTLS_SLHDSA_SHA2_128F, st_slhdsa_sk, mprime,
                                         (uint32_t)sizeof(mprime), NULL, sig, &sig_len);
    }
#if NOXTLS_FEATURE_SHA3
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(sig, sig_len, st_slhdsa_sig_md);
    }
#endif
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* PK.seed || PK.root is the second half of the secret key. */
        rc = noxtls_slhdsa_verify_internal(NOXTLS_SLHDSA_SHA2_128F, &st_slhdsa_sk[32], mprime,
                                           (uint32_t)sizeof(mprime), sig, sig_len);
    }
    noxtls_secure_zero(sk, sizeof(sk));
    NOXTLS_SECURE_FREE(sig, sig_cap);
    return rc;
}
#endif

#if NOXTLS_FEATURE_FALCON
noxtls_return_t noxtls_st_falcon(void)
{
    return noxtls_falcon_verify(NOXTLS_FALCON_512, st_falcon_pk, st_falcon_msg,
                                (uint32_t)sizeof(st_falcon_msg), st_falcon_sig,
                                (uint32_t)sizeof(st_falcon_sig));
}
#endif

#if NOXTLS_FEATURE_LMS_HSS
noxtls_return_t noxtls_st_lms(void)
{
    return noxtls_hss_verify(NOXTLS_LMS_FORMAT_HSS, st_lms_pk, (uint32_t)sizeof(st_lms_pk),
                             st_lms_msg, (uint32_t)sizeof(st_lms_msg),
                             st_lms_sig, (uint32_t)sizeof(st_lms_sig));
}
#endif

#if NOXTLS_FEATURE_XMSS
noxtls_return_t noxtls_st_xmss(void)
{
#if NOXTLS_XMSS_HAVE_SHAKE
    return noxtls_xmss_verify(NOXTLS_XMSS_SHAKE256_10_192, st_xmss_pk, st_xmss_msg,
                              (uint32_t)sizeof(st_xmss_msg), st_xmss_sig, (uint32_t)sizeof(st_xmss_sig));
#else
    /* The embedded vector needs SHAKE256; report it rather than pass untested. */
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif

#if NOXTLS_FEATURE_HQC
/* HQC-128 key generation, encapsulation and decapsulation KAT. */
noxtls_return_t noxtls_st_hqc(void)
{
    const uint32_t pk_len = noxtls_hqc_public_key_len(NOXTLS_HQC_128);
    const uint32_t ct_len = noxtls_hqc_ciphertext_len(NOXTLS_HQC_128);
    const uint32_t total = pk_len + ct_len;
    uint8_t *buf = (uint8_t *)NOXTLS_CALLOC(total, 1U);
    uint8_t *pk;
    uint8_t *ct;
    uint8_t sk[NOXTLS_HQC_SECRET_KEY_LEN];
    uint8_t ss[NOXTLS_HQC_SHARED_SECRET_LEN];
    noxtls_return_t rc;

    if(buf == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    pk = buf;
    ct = &buf[pk_len];

    rc = noxtls_hqc_keygen_derand(NOXTLS_HQC_128, st_hqc_seed, (uint32_t)sizeof(st_hqc_seed),
                                  pk, pk_len, sk, (uint32_t)sizeof(sk));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(pk, pk_len, st_hqc_pk_md);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hqc_encaps_derand(NOXTLS_HQC_128, pk, pk_len, st_hqc_m,
                                      noxtls_hqc_message_len(NOXTLS_HQC_128), st_hqc_salt,
                                      (uint32_t)sizeof(st_hqc_salt), ct, ct_len, ss,
                                      (uint32_t)sizeof(ss));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_sha3_check(ct, ct_len, st_hqc_ct_md);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(ss, st_hqc_ss, sizeof(ss));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ss, sizeof(ss));
        rc = noxtls_hqc_decaps(NOXTLS_HQC_128, sk, (uint32_t)sizeof(sk), ct, ct_len, ss,
                               (uint32_t)sizeof(ss));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(ss, st_hqc_ss, sizeof(ss));
    }
    noxtls_secure_zero(sk, sizeof(sk));
    noxtls_secure_zero(ss, sizeof(ss));
    NOXTLS_SECURE_FREE(buf, total);
    return rc;
}
#endif

#endif
