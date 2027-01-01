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
* File:    bn_mont_test.c
* Summary: Known-answer test of the Montgomery exponentiations, the modular
*          inversion and ChaCha20-Poly1305 on the build's own limb arithmetic
*          (UMAAL on Arm DSP cores, portable C elsewhere). Freestanding: also
*          runs on the bare-metal QEMU targets of ut/pq/arm.
*
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_common.h"
#include "pkc/rsa/noxtls_bignum.h"
#if NOXTLS_FEATURE_CHACHA20_POLY1305
#include "encryption/chacha20/noxtls_chacha20_poly1305.h"
#endif

#include "bn_mont_vectors.h"

#define BN_TEST_MAX_BYTES 512U
#define CCP_TEST_MAX_BYTES 1100U

static uint32_t unhex(uint8_t *out, uint32_t cap, const char *hex)
{
    uint32_t n = 0U;

    while ((hex[0] != '\0') && (hex[1] != '\0') && (n < cap)) {
        uint32_t v = 0U;
        uint32_t k;

        for (k = 0U; k < 2U; k++) {
            const char c = hex[k];

            v = (v << 4U) | (uint32_t)((c <= '9') ? (c - '0') : ((c - 'a') + 10));
        }
        out[n] = (uint8_t)v;
        n++;
        hex = &hex[2];
    }
    return n;
}

static int test_exp(void)
{
    static uint8_t m[BN_TEST_MAX_BYTES], a[BN_TEST_MAX_BYTES], e[BN_TEST_MAX_BYTES], r[BN_TEST_MAX_BYTES],
        out[BN_TEST_MAX_BYTES];
    uint32_t i;
    int fails = 0;

    for (i = 0U; i < (uint32_t)(sizeof(bn_exp_vectors) / sizeof(bn_exp_vectors[0])); i++) {
        const bn_exp_vector_t *v = &bn_exp_vectors[i];
        const uint32_t ml = unhex(m, sizeof(m), v->m);
        const uint32_t el = unhex(e, sizeof(e), v->e);
        noxtls_return_t rc;

        (void)unhex(a, sizeof(a), v->a);
        (void)unhex(r, sizeof(r), v->r);
        (void)memset(out, 0xA5, sizeof(out));
        rc = (v->is_public != 0) ? noxtls_bn_mod_exp_public(out, a, e, el, m, ml)
                                 : noxtls_bn_mod_exp(out, a, e, el, m, ml);
        if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(out, r, ml) != 0)) {
            (void)printf("FAIL: mod_exp%s vector %u (%u-byte modulus) rc=%d\n", (v->is_public != 0) ? "_public" : "",
                         (unsigned)i, (unsigned)ml, (int)rc);
            fails++;
        }
        /* The result may overwrite the base (the RSA code does this). */
        rc = (v->is_public != 0) ? noxtls_bn_mod_exp_public(a, a, e, el, m, ml) : noxtls_bn_mod_exp(a, a, e, el, m, ml);
        if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(a, r, ml) != 0)) {
            (void)printf("FAIL: mod_exp%s in place, vector %u\n", (v->is_public != 0) ? "_public" : "", (unsigned)i);
            fails++;
        }
    }
    return fails;
}

static int test_inv(void)
{
    static uint8_t m[BN_TEST_MAX_BYTES], a[BN_TEST_MAX_BYTES], r[BN_TEST_MAX_BYTES], out[BN_TEST_MAX_BYTES];
    uint32_t i;
    int fails = 0;

    for (i = 0U; i < (uint32_t)(sizeof(bn_inv_vectors) / sizeof(bn_inv_vectors[0])); i++) {
        const bn_inv_vector_t *v = &bn_inv_vectors[i];
        const uint32_t ml = unhex(m, sizeof(m), v->m);
        const uint32_t rl = unhex(r, sizeof(r), v->r);
        noxtls_return_t rc;

        (void)unhex(a, sizeof(a), v->a);
        rc = noxtls_bn_mod_inv(out, a, ml, m, ml);
        if (rl == 0U) {
            if (rc == NOXTLS_RETURN_SUCCESS) {
                (void)printf("FAIL: mod_inv vector %u: inverse reported for a non-invertible value\n", (unsigned)i);
                fails++;
            }
        } else if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(out, r, ml) != 0)) {
            (void)printf("FAIL: mod_inv vector %u (%u-byte modulus) rc=%d\n", (unsigned)i, (unsigned)ml, (int)rc);
            fails++;
        } else {
            /* nothing to report */
        }
    }
    return fails;
}

#if NOXTLS_FEATURE_CHACHA20_POLY1305
static int test_ccp(void)
{
    static uint8_t pt[CCP_TEST_MAX_BYTES], ct[CCP_TEST_MAX_BYTES], want[CCP_TEST_MAX_BYTES + 16U],
        back[CCP_TEST_MAX_BYTES];
    uint8_t key[32], nonce[12], aad[64], tag[16];
    uint32_t i;
    int fails = 0;

    for (i = 0U; i < (uint32_t)(sizeof(ccp_vectors) / sizeof(ccp_vectors[0])); i++) {
        const ccp_vector_t *v = &ccp_vectors[i];
        const uint32_t al = unhex(aad, sizeof(aad), v->aad);
        const uint32_t pl = unhex(pt, sizeof(pt), v->pt);
        noxtls_return_t rc;

        (void)unhex(key, sizeof(key), v->key);
        (void)unhex(nonce, sizeof(nonce), v->nonce);
        (void)unhex(want, sizeof(want), v->ct_tag);
        rc = noxtls_chacha20_poly1305_encrypt(key, nonce, (al != 0U) ? aad : NULL, al, pt, pl, ct, tag);
        if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(ct, want, pl) != 0) || (memcmp(tag, &want[pl], 16U) != 0)) {
            (void)printf("FAIL: chacha20-poly1305 encrypt vector %u (%u bytes)\n", (unsigned)i, (unsigned)pl);
            fails++;
        }
        rc = noxtls_chacha20_poly1305_decrypt(key, nonce, (al != 0U) ? aad : NULL, al, want, pl, &want[pl], back);
        if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(back, pt, pl) != 0)) {
            (void)printf("FAIL: chacha20-poly1305 decrypt vector %u\n", (unsigned)i);
            fails++;
        }
        want[pl] ^= 0x01U;
        if (noxtls_chacha20_poly1305_decrypt(key, nonce, (al != 0U) ? aad : NULL, al, want, pl, &want[pl], back) !=
            NOXTLS_RETURN_BAD_DATA) {
            (void)printf("FAIL: chacha20-poly1305 vector %u: wrong tag accepted\n", (unsigned)i);
            fails++;
        }
    }
    return fails;
}
#endif

int main(void)
{
    int fails = test_exp();

    fails += test_inv();
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    fails += test_ccp();
#endif
    if (fails != 0) {
        (void)printf("bn_mont_test: %d FAILED\n", fails);
        return 1;
    }
    (void)printf("bn_mont_test: PASS (%u exponentiation, %u inversion, %u ChaCha20-Poly1305 vectors)\n",
                 (unsigned)(sizeof(bn_exp_vectors) / sizeof(bn_exp_vectors[0])),
                 (unsigned)(sizeof(bn_inv_vectors) / sizeof(bn_inv_vectors[0])),
                 (unsigned)(sizeof(ccp_vectors) / sizeof(ccp_vectors[0])));
    return 0;
}
