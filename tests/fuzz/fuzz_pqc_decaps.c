/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_pqc_decaps.c
* Summary: libFuzzer target for post-quantum decapsulation and signature
*          verification: HQC-128/192/256, ML-KEM-512/768/1024, ML-DSA-44/65/87.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_common.h"

#if NOXTLS_FEATURE_HQC
#include "pkc/hqc/noxtls_hqc.h"
#endif
#if NOXTLS_FEATURE_ML_KEM
#include "pkc/mlkem/noxtls_mlkem.h"
#endif
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif

#define FUZZ_MAX_PQC_INPUT 32768U

static int g_pqc_initialized = 0;

#if NOXTLS_FEATURE_HQC
static uint8_t g_hqc_pk[3][NOXTLS_HQC_MAX_PUBLIC_KEY_LEN];
static uint8_t g_hqc_sk[3][NOXTLS_HQC_SECRET_KEY_LEN];
static const noxtls_hqc_param_t g_hqc_params[3] = {
    NOXTLS_HQC_128, NOXTLS_HQC_192, NOXTLS_HQC_256
};
#endif

#if NOXTLS_FEATURE_ML_KEM
static uint8_t g_mlkem_pk[3][NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
static uint8_t g_mlkem_sk[3][NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
static const noxtls_mlkem_param_t g_mlkem_params[3] = {
    NOXTLS_MLKEM_512, NOXTLS_MLKEM_768, NOXTLS_MLKEM_1024
};
#endif

#if NOXTLS_FEATURE_ML_DSA
static uint8_t g_mldsa_pk[3][NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
static uint8_t g_mldsa_sk[3][NOXTLS_MLDSA_MAX_SECRET_KEY_LEN];
static uint32_t g_mldsa_ws[(NOXTLS_MLDSA_MAX_WORKSPACE_LEN + 3U) / 4U];
static const noxtls_mldsa_param_t g_mldsa_params[3] = {
    NOXTLS_MLDSA_44, NOXTLS_MLDSA_65, NOXTLS_MLDSA_87
};
#endif

static void init_fixed_keypairs(void)
{
    uint8_t seed[32];
    uint8_t seed_z[32];
    size_t i;

    if (g_pqc_initialized) {
        return;
    }

    for (i = 0U; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0xA5U ^ (uint8_t)(i * 7U));
        seed_z[i] = (uint8_t)(0x5AU ^ (uint8_t)(i * 13U));
    }

#if NOXTLS_FEATURE_HQC
    for (i = 0U; i < 3U; i++) {
        seed[0] = (uint8_t)(0x10U + i);
        (void)noxtls_hqc_keygen_derand(g_hqc_params[i],
                                       seed, (uint32_t)sizeof(seed),
                                       g_hqc_pk[i], (uint32_t)sizeof(g_hqc_pk[i]),
                                       g_hqc_sk[i], (uint32_t)sizeof(g_hqc_sk[i]));
    }
#endif

#if NOXTLS_FEATURE_ML_KEM
    for (i = 0U; i < 3U; i++) {
        seed[0] = (uint8_t)(0x20U + i);
        seed_z[0] = (uint8_t)(0x30U + i);
        (void)noxtls_mlkem_keygen_derand(g_mlkem_params[i],
                                         seed, seed_z,
                                         g_mlkem_pk[i], g_mlkem_sk[i]);
    }
#endif

#if NOXTLS_FEATURE_ML_DSA
    for (i = 0U; i < 3U; i++) {
        seed[0] = (uint8_t)(0x40U + i);
        (void)noxtls_mldsa_keygen_ex(g_mldsa_params[i],
                                     seed,
                                     g_mldsa_pk[i], g_mldsa_sk[i],
                                     g_mldsa_ws, (uint32_t)sizeof(g_mldsa_ws));
    }
#endif

    g_pqc_initialized = 1;
}

static void copy_or_zero_pad(uint8_t *dst, uint32_t dst_len, const uint8_t *src, size_t src_len)
{
    size_t n = (src_len < (size_t)dst_len) ? src_len : (size_t)dst_len;
    if (n > 0U) {
        memcpy(dst, src, n);
    }
    if (n < (size_t)dst_len) {
        memset(dst + n, 0, (size_t)dst_len - n);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t selector;
    const uint8_t *payload;
    size_t payload_len;

    if (size < 2U || size > FUZZ_MAX_PQC_INPUT) {
        return 0;
    }

    init_fixed_keypairs();

    selector = (uint8_t)(data[0] % 18U);
    payload = data + 1U;
    payload_len = size - 1U;

#if NOXTLS_FEATURE_HQC
    if (selector < 6U) {
        static uint8_t ct_buf[NOXTLS_HQC_MAX_CIPHERTEXT_LEN];
        uint8_t sk_buf[NOXTLS_HQC_SECRET_KEY_LEN];
        uint8_t ss[NOXTLS_HQC_SHARED_SECRET_LEN];
        uint32_t idx = (uint32_t)(selector % 3U);
        noxtls_hqc_param_t param = g_hqc_params[idx];
        uint32_t ct_len = noxtls_hqc_ciphertext_len(param);

        if (selector < 3U) {
            /* Fixed deterministic secret key + fuzzed ciphertext (exact length + raw length) */
            (void)noxtls_hqc_decaps(param, g_hqc_sk[idx], NOXTLS_HQC_SECRET_KEY_LEN,
                                    payload, (uint32_t)payload_len,
                                    ss, (uint32_t)sizeof(ss));
            copy_or_zero_pad(ct_buf, ct_len, payload, payload_len);
            (void)noxtls_hqc_decaps(param, g_hqc_sk[idx], NOXTLS_HQC_SECRET_KEY_LEN,
                                    ct_buf, ct_len, ss, (uint32_t)sizeof(ss));
        } else {
            /* Fuzzed secret key + fuzzed ciphertext */
            copy_or_zero_pad(sk_buf, NOXTLS_HQC_SECRET_KEY_LEN, payload, payload_len);
            if (payload_len > NOXTLS_HQC_SECRET_KEY_LEN) {
                copy_or_zero_pad(ct_buf, ct_len,
                                 payload + NOXTLS_HQC_SECRET_KEY_LEN,
                                 payload_len - NOXTLS_HQC_SECRET_KEY_LEN);
            } else {
                memset(ct_buf, 0, ct_len);
            }
            (void)noxtls_hqc_decaps(param, sk_buf, NOXTLS_HQC_SECRET_KEY_LEN,
                                    ct_buf, ct_len, ss, (uint32_t)sizeof(ss));
        }
        return 0;
    }
#endif

#if NOXTLS_FEATURE_ML_KEM
    if (selector >= 6U && selector < 12U) {
        static uint8_t pk_buf[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
        static uint8_t sk_buf[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
        static uint8_t ct_buf[NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN];
        uint8_t ss[NOXTLS_MLKEM_SHARED_SECRET_LEN];
        uint32_t idx = (uint32_t)((selector - 6U) % 3U);
        noxtls_mlkem_param_t param = g_mlkem_params[idx];
        uint32_t pk_len = noxtls_mlkem_public_key_len(param);
        uint32_t sk_len = noxtls_mlkem_secret_key_len(param);
        uint32_t ct_len = noxtls_mlkem_ciphertext_len(param);

        if (selector < 9U) {
            /* Fixed keypair + fuzzed ciphertext (both raw length-checked and exact length) */
            (void)noxtls_mlkem_decaps_ex(param, g_mlkem_pk[idx], g_mlkem_sk[idx],
                                         payload, (uint32_t)payload_len, ss);
            copy_or_zero_pad(ct_buf, ct_len, payload, payload_len);
            (void)noxtls_mlkem_decaps(param, g_mlkem_pk[idx], g_mlkem_sk[idx], ct_buf, ss);
        } else {
            /* Fuzzed public key, secret key, and ciphertext */
            copy_or_zero_pad(pk_buf, pk_len, payload, payload_len);
            (void)noxtls_mlkem_check_public_key(param, pk_buf);

            copy_or_zero_pad(sk_buf, sk_len, payload, payload_len);
            (void)noxtls_mlkem_check_secret_key(param, sk_buf);

            copy_or_zero_pad(ct_buf, ct_len, payload, payload_len);
            (void)noxtls_mlkem_decaps(param, pk_buf, sk_buf, ct_buf, ss);
        }
        return 0;
    }
#endif

#if NOXTLS_FEATURE_ML_DSA
    if (selector >= 12U) {
        static uint8_t pk_buf[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
        static uint8_t sig_buf[NOXTLS_MLDSA_MAX_SIGNATURE_LEN];
        uint32_t idx = (uint32_t)((selector - 12U) % 3U);
        noxtls_mldsa_param_t param = g_mldsa_params[idx];
        uint32_t pk_len = noxtls_mldsa_public_key_len(param);
        uint32_t sig_len = noxtls_mldsa_signature_len(param);
        uint32_t msg_len = (payload_len > 32U) ? 32U : (uint32_t)payload_len;
        const uint8_t *sig_src = (payload_len > msg_len) ? (payload + msg_len) : payload;
        size_t sig_src_len = (payload_len > msg_len) ? (payload_len - msg_len) : 0U;

        if (selector < 15U) {
            /* Fixed public key + fuzzed message and signature (raw length and exact length) */
            (void)noxtls_mldsa_verify(param, g_mldsa_pk[idx],
                                      payload, msg_len,
                                      sig_src, (uint32_t)sig_src_len);
            copy_or_zero_pad(sig_buf, sig_len, sig_src, sig_src_len);
            (void)noxtls_mldsa_verify_ex(param, g_mldsa_pk[idx],
                                         payload, msg_len,
                                         NULL, 0U,
                                         sig_buf, sig_len,
                                         g_mldsa_ws, (uint32_t)sizeof(g_mldsa_ws));
        } else {
            /* Fuzzed public key + fuzzed signature */
            copy_or_zero_pad(pk_buf, pk_len, payload, payload_len);
            copy_or_zero_pad(sig_buf, sig_len, sig_src, sig_src_len);
            (void)noxtls_mldsa_verify(param, pk_buf, payload, msg_len, sig_buf, sig_len);
        }
        return 0;
    }
#endif

    return 0;
}
