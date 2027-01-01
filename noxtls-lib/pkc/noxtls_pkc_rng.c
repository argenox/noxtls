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
* File:    noxtls_pkc_rng.c
* Summary: Internal CTR-DRBG instance shared by the public-key modules
*
* ECC, ECDSA, RSA, X25519, X448, Ed25519 and Ed448 each used to keep a private
* static drbg_state_t. One state (NOXTLS_PKC_SHARED_DRBG=1) gives the same
* security (every module drew from an independent instance of the same
* CTR-DRBG seeded from the same entropy source) with one state in .bss.
*
*****************************************************************************/

#include <stdint.h>

#include "noxtls_common.h"
#include "common/noxtls_ct.h"
#include "drbg/noxtls_drbg.h"
#include "noxtls_pkc_rng.h"
#if NOXTLS_FEATURE_CRYPTO_HOOKS
#include "common/noxtls_crypto_provider.h"
#endif

#if NOXTLS_FEATURE_PKC

#if NOXTLS_FEATURE_AES_256
#define NOXTLS_PKC_RNG_DRBG_TYPE     DRBG_AES256
#else
/* Size-constrained targets without AES-256 (e.g. nRF52 AES-128 ECB backend):
 * 128-bit security strength. */
#define NOXTLS_PKC_RNG_DRBG_TYPE     DRBG_AES128
#endif

/* Mechanism behind the shared DRBG (NOXTLS_DRBG_DEFAULT_MECHANISM). Without
 * CTR_DRBG the drbg_*() interface already is the selected mechanism. */
#if NOXTLS_FEATURE_CTR_DRBG && (NOXTLS_DRBG_DEFAULT_MECHANISM == NOXTLS_DRBG_MECHANISM_HMAC)
typedef noxtls_hmac_drbg_state_t pkc_drbg_t;
#define PKC_DRBG_INSTANTIATE(s, pers, len) \
    noxtls_hmac_drbg_instantiate((s), NOXTLS_HASH_SHA_256, 0U, NULL, 0U, NULL, 0U, (pers), (len))
#define PKC_DRBG_RESEED      noxtls_hmac_drbg_reseed
#define PKC_DRBG_GENERATE    noxtls_hmac_drbg_generate
#define PKC_DRBG_WIPE        noxtls_hmac_drbg_uninstantiate
#elif NOXTLS_FEATURE_CTR_DRBG && (NOXTLS_DRBG_DEFAULT_MECHANISM == NOXTLS_DRBG_MECHANISM_HASH)
typedef noxtls_hash_drbg_state_t pkc_drbg_t;
#define PKC_DRBG_INSTANTIATE(s, pers, len) \
    noxtls_hash_drbg_instantiate((s), NOXTLS_HASH_SHA_256, 0U, NULL, 0U, NULL, 0U, (pers), (len))
#define PKC_DRBG_RESEED      noxtls_hash_drbg_reseed
#define PKC_DRBG_GENERATE    noxtls_hash_drbg_generate
#define PKC_DRBG_WIPE        noxtls_hash_drbg_uninstantiate
#else
typedef drbg_state_t pkc_drbg_t;
#define PKC_DRBG_INSTANTIATE(s, pers, len) \
    drbg_instantiate((s), NOXTLS_PKC_RNG_DRBG_TYPE, NULL, 0U, NULL, 0U, (pers), (len))
#define PKC_DRBG_RESEED      drbg_reseed
#define PKC_DRBG_GENERATE    drbg_generate
#define PKC_DRBG_WIPE        noxtls_drbg_uninstantiate
#endif

#if NOXTLS_PKC_SHARED_DRBG
#define NOXTLS_PKC_RNG_STATES 1U
#else
#define NOXTLS_PKC_RNG_STATES NOXTLS_PKC_RNG_SLOT_COUNT
#endif

static pkc_drbg_t s_pkc_rng_state[NOXTLS_PKC_RNG_STATES];
static uint8_t s_pkc_rng_ready[NOXTLS_PKC_RNG_STATES];
#if NOXTLS_FEATURE_KEYGEN_PCT
/* Failed requests; the pairwise consistency tests tell an outage from a mismatch. */
static uint32_t s_pkc_rng_failures;
#endif

/* Personalization string (SP 800-90A 8.7.1): separates this DRBG from every
 * other instance seeded from the same entropy source; the last byte is the slot. */
static const uint8_t k_pkc_rng_pers[] = "NoxTLS PKC DRBG";

/**
 * @internal
 * @brief Instantiate a fresh PKC DRBG state for @p idx and publish it.
 *
 * The new state is seeded in a local drbg_state_t and copied into the shared
 * slot only once seeding has succeeded, so the shared state is never zeroed
 * or half seeded while it is live. Called with the integrator lock held.
 *
 * @param idx State index
 * @return NOXTLS_RETURN_SUCCESS or the DRBG / entropy error
 */
static noxtls_return_t pkc_rng_instantiate(uint32_t idx)
{
    uint8_t pers[sizeof(k_pkc_rng_pers)];
    pkc_drbg_t fresh;
    noxtls_return_t rc;

    /* Entropy input and nonce (3/2 x security strength) come from
     * noxtls_drbg_get_entropy() inside the instantiate function. */
    noxtls_copy_u8(pers, sizeof(pers), k_pkc_rng_pers, sizeof(k_pkc_rng_pers));
    pers[sizeof(pers) - 1U] = (uint8_t)idx;
    rc = PKC_DRBG_INSTANTIATE(&fresh, pers, (uint32_t)sizeof(pers));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8((uint8_t *)(void *)&s_pkc_rng_state[idx], sizeof(s_pkc_rng_state[idx]),
                       (const uint8_t *)(const void *)&fresh, sizeof(fresh));
        s_pkc_rng_ready[idx] = 1U;
    } else {
        s_pkc_rng_ready[idx] = 0U;
    }
    noxtls_secure_zero(&fresh, sizeof(fresh));
    return rc;
}

#if NOXTLS_FEATURE_KEYGEN_PCT
/**
 * @brief Pkc RNG failures.
 * @return Computed result or status value.
 */
uint32_t noxtls_pkc_rng_failures(void)
{
    uint32_t failures;

    noxtls_drbg_shared_lock();
    failures = s_pkc_rng_failures;
    noxtls_drbg_shared_unlock();
    return failures;
}
#endif

/**
 * @brief Pkc RNG generate.
 * @param slot Slot parameter.
 * @param out Output buffer or value.
 * @param requested_bits Requested bits.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_pkc_rng_generate(noxtls_pkc_rng_slot_t slot, uint8_t *out, uint32_t requested_bits)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    uint32_t idx = 0U;

    if((out == NULL) || (slot >= NOXTLS_PKC_RNG_SLOT_COUNT)) {
        return NOXTLS_RETURN_NULL;
    }
#if !NOXTLS_PKC_SHARED_DRBG
    idx = (uint32_t)slot;
#endif
#if NOXTLS_FEATURE_CRYPTO_HOOKS
    {
        const noxtls_crypto_hooks_t *hooks = noxtls_crypto_get_hooks();

        if(hooks->random != NULL) {
            rc = hooks->random(hooks->ctx, out, (requested_bits + 7U) / 8U);
            if(rc != NOXTLS_RETURN_NOT_SUPPORTED) {
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    noxtls_secure_zero(out, (size_t)((requested_bits + 7U) / 8U));
#if NOXTLS_FEATURE_KEYGEN_PCT
                    noxtls_drbg_shared_lock();
                    s_pkc_rng_failures += 1U;
                    noxtls_drbg_shared_unlock();
#endif
                }
                return rc;
            }
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }
#endif

    /* Check, instantiate, reseed and generate form one critical section under
     * the integrator lock (noxtls_drbg_set_lock_callbacks()); without a lock the
     * caller must serialize, as documented above. */
    noxtls_drbg_shared_lock();
    if((s_pkc_rng_ready[idx] == 0U) || (s_pkc_rng_state[idx].instantiated == 0U)) {
        rc = pkc_rng_instantiate(idx);
    }
#if NOXTLS_PKC_RNG_RESEED_INTERVAL > 0
    else if(s_pkc_rng_state[idx].reseed_counter > (uint64_t)NOXTLS_PKC_RNG_RESEED_INTERVAL) {
        /* Long-lived instance: fresh entropy every NOXTLS_PKC_RNG_RESEED_INTERVAL
         * requests (well inside the SP 800-90A limit of 2^48). */
        rc = PKC_DRBG_RESEED(&s_pkc_rng_state[idx], NULL, 0U, NULL, 0U);
    } else {
        /* MISRA 15.7: instance ready, no reseed due */
    }
#endif

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = PKC_DRBG_GENERATE(&s_pkc_rng_state[idx], out, requested_bits, NULL, 0U);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        /* Fail closed for this call. A DRBG error that invalidated the state
         * (AES failure) makes the next call re-instantiate from fresh entropy;
         * an entropy-source failure leaves the state intact and the next call
         * retries the reseed. */
        if(s_pkc_rng_state[idx].instantiated == 0U) {
            (void)PKC_DRBG_WIPE(&s_pkc_rng_state[idx]);
            s_pkc_rng_ready[idx] = 0U;
        }
        noxtls_secure_zero(out, (size_t)((requested_bits + 7U) / 8U));
#if NOXTLS_FEATURE_KEYGEN_PCT
        s_pkc_rng_failures += 1U;
#endif
    }
    noxtls_drbg_shared_unlock();
    return rc;
}

#endif /* NOXTLS_FEATURE_PKC */
