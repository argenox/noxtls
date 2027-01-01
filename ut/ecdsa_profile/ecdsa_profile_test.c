/*
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * The ECDSA signing profile takes its timestamps from noxtls_time_mono_us(), not from
 * clock() (processor time). This program builds its own copy of noxtls_ecdsa.c with the
 * profile on and the clock name redirected to the fake below, which advances in steps
 * that clock() does not produce.
 */
#include <stdint.h>
#include <stdio.h>

#include "noxtls_common.h"
#include "noxtls_config.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"

#define FAKE_STEP_US 1000003U

uint64_t ut_fake_time_mono_us(void);

static uint64_t s_now_us = FAKE_STEP_US;

uint64_t ut_fake_time_mono_us(void)
{
    s_now_us += FAKE_STEP_US;
    return s_now_us;
}

int main(void)
{
    static const uint8_t digest[32] = { 1U, 2U, 3U, 4U };
    static ecc_key_t key;
    static ecdsa_signature_t signature;
    const noxtls_ecdsa_sign_timing_t *timing;

    /* noxtls_ecc_key_generate() initializes key internally; calling
     * noxtls_ecc_key_init() first would leak the initial 32-byte key.d buffer. */
    if((noxtls_ecc_key_generate(&key, NOXTLS_ECC_SECP256R1) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_ecdsa_signature_init(&signature, 32U) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_ecdsa_sign_digest(&key, digest, (uint32_t)sizeof(digest), &signature) !=
        NOXTLS_RETURN_SUCCESS)) {
        (void)noxtls_ecdsa_signature_free(&signature);
        (void)noxtls_ecc_key_free(&key);
        fprintf(stderr, "cannot sign\n");
        return 1;
    }
    timing = noxtls_ecdsa_last_sign_timing();
    printf("total %llu us\n", (unsigned long long)timing->total_us);
    (void)noxtls_ecdsa_signature_free(&signature);
    (void)noxtls_ecc_key_free(&key);
    if((timing->total_us == 0U) || ((timing->total_us % FAKE_STEP_US) != 0U)) {
        fprintf(stderr, "FAIL: the profile did not use noxtls_time_mono_us()\n");
        return 1;
    }
    printf("ecdsa profile clock: PASS\n");
    return 0;
}
