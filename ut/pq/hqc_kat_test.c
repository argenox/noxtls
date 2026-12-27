/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#include <stdio.h>
#include <string.h>

#include "mdigest/sha3/noxtls_sha3.h"
#include "pkc/hqc/noxtls_hqc.h"

typedef struct {
    noxtls_hqc_param_t param;
    uint32_t count;
    uint8_t seed[NOXTLS_HQC_KEY_SEED_LEN];
    uint8_t message[NOXTLS_HQC_SHARED_SECRET_LEN];
    uint8_t salt[NOXTLS_HQC_SALT_LEN];
    uint8_t pk_hash[32];
    uint8_t ct_hash[32];
    uint8_t shared_secret[NOXTLS_HQC_SHARED_SECRET_LEN];
} hqc_vector_t;

#include "hqc_kat_vectors.h"

static uint8_t g_pk[NOXTLS_HQC_MAX_PUBLIC_KEY_LEN];
static uint8_t g_ct[NOXTLS_HQC_MAX_CIPHERTEXT_LEN];

static int check_vector(const hqc_vector_t *v)
{
    uint8_t sk[NOXTLS_HQC_SECRET_KEY_LEN];
    uint8_t ss[NOXTLS_HQC_SHARED_SECRET_LEN];
    const uint32_t pk_len = noxtls_hqc_public_key_len(v->param);
    const uint32_t ct_len = noxtls_hqc_ciphertext_len(v->param);

    if((noxtls_hqc_keygen_derand(v->param, v->seed, sizeof(v->seed),
                                g_pk, sizeof(g_pk), sk, sizeof(sk)) != NOXTLS_RETURN_SUCCESS) ||
       (memcmp(sk, v->seed, sizeof(sk)) != 0) ||
       (noxtls_sha3_verify(g_pk, pk_len, v->pk_hash, NOXTLS_HASH_SHA3_256) != NOXTLS_RETURN_SUCCESS)) {
        (void)fprintf(stderr, "HQC-%u vector %u key generation failed\n", v->param, v->count);
        return 0;
    }
    if((noxtls_hqc_encaps_derand(v->param, g_pk, pk_len, v->message, noxtls_hqc_message_len(v->param),
                                v->salt, sizeof(v->salt), g_ct, sizeof(g_ct), ss, sizeof(ss)) !=
                                NOXTLS_RETURN_SUCCESS) ||
       (memcmp(ss, v->shared_secret, sizeof(ss)) != 0) ||
       (noxtls_sha3_verify(g_ct, ct_len, v->ct_hash, NOXTLS_HASH_SHA3_256) != NOXTLS_RETURN_SUCCESS)) {
        (void)fprintf(stderr, "HQC-%u vector %u encapsulation failed\n", v->param, v->count);
        return 0;
    }
    if((noxtls_hqc_decaps(v->param, sk, sizeof(sk), g_ct, ct_len, ss, sizeof(ss)) != NOXTLS_RETURN_SUCCESS) ||
       (memcmp(ss, v->shared_secret, sizeof(ss)) != 0)) {
        (void)fprintf(stderr, "HQC-%u vector %u decapsulation failed\n", v->param, v->count);
        return 0;
    }
    return 1;
}

static int check_randomized_and_rejection(noxtls_hqc_param_t param)
{
    uint8_t sk[NOXTLS_HQC_SECRET_KEY_LEN];
    uint8_t ss[NOXTLS_HQC_SHARED_SECRET_LEN];
    uint8_t recovered[NOXTLS_HQC_SHARED_SECRET_LEN];
    uint8_t fallback[NOXTLS_HQC_SHARED_SECRET_LEN];
    const uint32_t pk_len = noxtls_hqc_public_key_len(param);
    const uint32_t ct_len = noxtls_hqc_ciphertext_len(param);

    if((noxtls_hqc_keygen(param, g_pk, pk_len, sk, sizeof(sk)) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_hqc_encaps(param, g_pk, pk_len, g_ct, ct_len, ss, sizeof(ss)) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_hqc_decaps(param, sk, sizeof(sk), g_ct, ct_len, recovered, sizeof(recovered)) !=
                         NOXTLS_RETURN_SUCCESS) ||
       (memcmp(ss, recovered, sizeof(ss)) != 0)) {
        return 0;
    }
    g_ct[ct_len - 1U] ^= 1U;
    if((noxtls_hqc_decaps(param, sk, sizeof(sk), g_ct, ct_len, recovered, sizeof(recovered)) !=
                         NOXTLS_RETURN_SUCCESS) ||
       (memcmp(ss, recovered, sizeof(ss)) == 0) ||
       (noxtls_hqc_decaps(param, sk, sizeof(sk), g_ct, ct_len, fallback, sizeof(fallback)) !=
                         NOXTLS_RETURN_SUCCESS) ||
       (memcmp(fallback, recovered, sizeof(fallback)) != 0)) {
        return 0;
    }
    if((noxtls_hqc_decaps(param, sk, sizeof(sk), g_ct, ct_len - 1U, recovered, sizeof(recovered)) !=
                         NOXTLS_RETURN_BAD_DATA) ||
       (noxtls_hqc_encaps(param, g_pk, pk_len, g_ct, ct_len - 1U, ss, sizeof(ss)) !=
                         NOXTLS_RETURN_NOT_ENOUGH_MEMORY)) {
        return 0;
    }
    g_pk[pk_len - 1U] |= 0x80U;
    return noxtls_hqc_encaps(param, g_pk, pk_len, g_ct, ct_len, ss, sizeof(ss)) ==
           NOXTLS_RETURN_BAD_DATA;
}

int main(void)
{
    const noxtls_hqc_param_t params[] = {NOXTLS_HQC_128, NOXTLS_HQC_192, NOXTLS_HQC_256};
    for(size_t i = 0; i < sizeof(hqc_vectors) / sizeof(hqc_vectors[0]); ++i) {
        if(!check_vector(&hqc_vectors[i])) {
            return 1;
        }
    }
    for(size_t i = 0; i < sizeof(params) / sizeof(params[0]); ++i) {
        if(!check_randomized_and_rejection(params[i])) {
            (void)fprintf(stderr, "HQC-%u randomized or rejection test failed\n", params[i]);
            return 1;
        }
    }
    (void)printf("Passed %zu HQC v5.1.0 vectors and randomized/rejection checks for all parameter sets\n",
                 sizeof(hqc_vectors) / sizeof(hqc_vectors[0]));
    return 0;
}
