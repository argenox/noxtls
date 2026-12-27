/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#include "noxtls_hqc_internal.h"

#if NOXTLS_FEATURE_HQC
#include "common/noxtls_ct.h"
#include "pkc/noxtls_pkc_rng.h"

static const hqc_backend_t *hqc_backend(noxtls_hqc_param_t param)
{
    switch(param) {
        case NOXTLS_HQC_128:
            return &noxtls_hqc128_backend;
        case NOXTLS_HQC_192:
            return &noxtls_hqc192_backend;
        case NOXTLS_HQC_256:
            return &noxtls_hqc256_backend;
        default:
            return NULL;
    }
}

uint32_t noxtls_hqc_public_key_len(noxtls_hqc_param_t param)
{
    const hqc_backend_t *backend = hqc_backend(param);
    return (backend != NULL) ? backend->public_key_len : 0U;
}

uint32_t noxtls_hqc_ciphertext_len(noxtls_hqc_param_t param)
{
    const hqc_backend_t *backend = hqc_backend(param);
    return (backend != NULL) ? backend->ciphertext_len : 0U;
}

uint32_t noxtls_hqc_message_len(noxtls_hqc_param_t param)
{
    const hqc_backend_t *backend = hqc_backend(param);
    return (backend != NULL) ? backend->message_len : 0U;
}

static noxtls_return_t hqc_check_keygen(const hqc_backend_t *backend,
                                        const uint8_t *pk, uint32_t pk_capacity,
                                        const uint8_t *sk, uint32_t sk_capacity)
{
    if((pk == NULL) || (sk == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(backend == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((pk_capacity < backend->public_key_len) || (sk_capacity < NOXTLS_HQC_SECRET_KEY_LEN)) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t hqc_check_encaps(const hqc_backend_t *backend,
                                        const uint8_t *pk, uint32_t pk_len,
                                        const uint8_t *ct, uint32_t ct_capacity,
                                        const uint8_t *ss, uint32_t ss_capacity)
{
    if((pk == NULL) || (ct == NULL) || (ss == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(backend == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((pk_len != backend->public_key_len) ||
       ((pk[pk_len - 1U] & (uint8_t)~backend->last_key_byte_mask) != 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((ct_capacity < backend->ciphertext_len) || (ss_capacity < NOXTLS_HQC_SHARED_SECRET_LEN)) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_hqc_keygen(noxtls_hqc_param_t param,
                                  uint8_t *pk, uint32_t pk_capacity,
                                  uint8_t *sk, uint32_t sk_capacity)
{
    uint8_t seed[NOXTLS_HQC_KEY_SEED_LEN];
    const hqc_backend_t *backend = hqc_backend(param);
    noxtls_return_t rc = hqc_check_keygen(backend, pk, pk_capacity, sk, sk_capacity);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_HQC, seed, sizeof(seed) * 8U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = backend->keygen(seed, pk, sk);
        }
        noxtls_secure_zero(seed, sizeof(seed));
    }
    return rc;
}

noxtls_return_t noxtls_hqc_keygen_derand(noxtls_hqc_param_t param,
                                         const uint8_t *seed, uint32_t seed_len,
                                         uint8_t *pk, uint32_t pk_capacity,
                                         uint8_t *sk, uint32_t sk_capacity)
{
    const hqc_backend_t *backend = hqc_backend(param);
    noxtls_return_t rc = hqc_check_keygen(backend, pk, pk_capacity, sk, sk_capacity);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(seed == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(seed_len != NOXTLS_HQC_KEY_SEED_LEN) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return backend->keygen(seed, pk, sk);
}

noxtls_return_t noxtls_hqc_encaps(noxtls_hqc_param_t param,
                                  const uint8_t *pk, uint32_t pk_len,
                                  uint8_t *ct, uint32_t ct_capacity,
                                  uint8_t *ss, uint32_t ss_capacity)
{
    uint8_t randomness[NOXTLS_HQC_SHARED_SECRET_LEN + NOXTLS_HQC_SALT_LEN];
    const hqc_backend_t *backend = hqc_backend(param);
    noxtls_return_t rc = hqc_check_encaps(backend, pk, pk_len, ct, ct_capacity, ss, ss_capacity);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        const uint32_t random_bytes = backend->message_len + NOXTLS_HQC_SALT_LEN;
        rc = noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_HQC, randomness, random_bytes * 8U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = backend->encaps(pk, randomness, &randomness[backend->message_len], ct, ss);
        }
        noxtls_secure_zero(randomness, sizeof(randomness));
    }
    return rc;
}

noxtls_return_t noxtls_hqc_encaps_derand(noxtls_hqc_param_t param,
                                         const uint8_t *pk, uint32_t pk_len,
                                         const uint8_t *message, uint32_t message_len,
                                         const uint8_t *salt, uint32_t salt_len,
                                         uint8_t *ct, uint32_t ct_capacity,
                                         uint8_t *ss, uint32_t ss_capacity)
{
    const hqc_backend_t *backend = hqc_backend(param);
    noxtls_return_t rc = hqc_check_encaps(backend, pk, pk_len, ct, ct_capacity, ss, ss_capacity);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((message == NULL) || (salt == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((message_len != backend->message_len) || (salt_len != NOXTLS_HQC_SALT_LEN)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return backend->encaps(pk, message, salt, ct, ss);
}

noxtls_return_t noxtls_hqc_decaps(noxtls_hqc_param_t param,
                                  const uint8_t *sk, uint32_t sk_len,
                                  const uint8_t *ct, uint32_t ct_len,
                                  uint8_t *ss, uint32_t ss_capacity)
{
    const hqc_backend_t *backend = hqc_backend(param);
    if((sk == NULL) || (ct == NULL) || (ss == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(backend == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((sk_len != NOXTLS_HQC_SECRET_KEY_LEN) || (ct_len != backend->ciphertext_len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(ss_capacity < NOXTLS_HQC_SHARED_SECRET_LEN) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    return backend->decaps(sk, ct, ss);
}
#endif /* NOXTLS_FEATURE_HQC */
