/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    pkc_ecc_wb_test.c
* Summary: White-box & edge-case coverage for noxtls_ecc.c and noxtls_ecdsa.c:
*          ecc_mul_small_mod, ecc_mod_inv_prime, p256_ecc_point_muladd_low_ram,
*          point compression, restartable ECDH/ECDSA, and ECDSA error branches.
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_ecc.c"
#include "pkc/ecdh/noxtls_ecdh.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"

static int g_fails = 0;

#define CHK(cond, msg) do { \
    if (!(cond)) { \
        (void)fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        g_fails += 1; \
    } \
} while (0)

static void test_ecc_whitebox_helpers(void)
{
    const ecc_curve_params_t *p256 = noxtls_ecc_curve_get(NOXTLS_ECC_SECP256R1);
    uint8_t a[32], k[32], out[32], tmp[32], inv[32], prod[64], chk[32];

    CHK(p256 != NULL, "get P-256 curve");
    if (p256 == NULL) {
        return;
    }

    /* ecc_mul_small_mod: k[0] = 2, 3, 4, 8 (fast path) and 5 (general fallback) on a = p-1. */
    (void)memcpy(a, p256->p, 32U);
    a[31] -= 1U; /* p - 1 */
    (void)memset(k, 0, sizeof(k));
    k[0] = 2U;
    CHK(ecc_mul_small_mod(out, a, k, p256->p, 32U, tmp) == NOXTLS_RETURN_SUCCESS, "mul_small k=2");
    (void)memcpy(chk, p256->p, 32U);
    chk[31] -= 2U;
    CHK(memcmp(out, chk, 32U) == 0, "2*(p-1) mod p == p-2");

    k[0] = 3U;
    CHK(ecc_mul_small_mod(out, a, k, p256->p, 32U, tmp) == NOXTLS_RETURN_SUCCESS, "mul_small k=3");
    (void)memcpy(chk, p256->p, 32U);
    chk[31] -= 3U;
    CHK(memcmp(out, chk, 32U) == 0, "3*(p-1) mod p == p-3");

    k[0] = 4U;
    CHK(ecc_mul_small_mod(out, a, k, p256->p, 32U, tmp) == NOXTLS_RETURN_SUCCESS, "mul_small k=4");
    (void)memcpy(chk, p256->p, 32U);
    chk[31] -= 4U;
    CHK(memcmp(out, chk, 32U) == 0, "4*(p-1) mod p == p-4");

    k[0] = 8U;
    CHK(ecc_mul_small_mod(out, a, k, p256->p, 32U, tmp) == NOXTLS_RETURN_SUCCESS, "mul_small k=8");
    (void)memcpy(chk, p256->p, 32U);
    chk[31] -= 8U;
    CHK(memcmp(out, chk, 32U) == 0, "8*(p-1) mod p == p-8");

    /* Fallback path (kv not in {2,3,4,8}): k is 1-byte value 5, needs tmp[64]. */
    {
        uint8_t tmp64[64];
        k[0] = 5U;
        CHK(ecc_mul_small_mod(out, a, k, p256->p, 32U, tmp64) == NOXTLS_RETURN_SUCCESS, "mul_small k=5 fallback");
    }

    /* ecc_mod_inv_prime: arbitrary value, 1, p-1, and 0 (must fail). */
    (void)memset(a, 0x37, 32U);
    CHK(ecc_mod_inv_prime(inv, a, p256->p, 32U) == NOXTLS_RETURN_SUCCESS, "mod_inv_prime normal");
    CHK(noxtls_bn_mul(prod, a, 32U, inv, 32U) == NOXTLS_RETURN_SUCCESS, "mul check");
    CHK(noxtls_bn_mod(chk, prod, 64U, p256->p, 32U) == NOXTLS_RETURN_SUCCESS, "mod check");
    CHK(chk[31] == 1U, "a * inv == 1 mod p");

    (void)memset(a, 0, 32U);
    a[31] = 1U;
    CHK(ecc_mod_inv_prime(inv, a, p256->p, 32U) == NOXTLS_RETURN_SUCCESS, "mod_inv_prime(1)");
    CHK(inv[31] == 1U, "inv(1) == 1");

    (void)memset(a, 0, 32U);
    CHK(ecc_mod_inv_prime(inv, a, p256->p, 32U) != NOXTLS_RETURN_SUCCESS, "mod_inv_prime(0) fails");

    /* p256_ecc_point_muladd_low_ram: standard u1*G + u2*Q, u1=0, u2=0, u1*G + (-u1)*G == O. */
    {
        ecc_point_t G, Q, R1, R2;
        uint8_t s1[32], s2[32], s_neg[32], zero[32];
        (void)memset(zero, 0, sizeof(zero));
        (void)memcpy(&G, &p256->G, sizeof(G));

        (void)memset(s1, 0, 32U); s1[31] = 5U;
        (void)memset(s2, 0, 32U); s2[31] = 7U;
        CHK(noxtls_ecc_point_multiply(&Q, s2, &G, p256) == NOXTLS_RETURN_SUCCESS, "Q = 7*G");

        /* 5*G + 3*Q = 26*G */
        (void)memset(s2, 0, 32U); s2[31] = 3U;
#if ECC_P256_USE_LOW_RAM_VERIFY
        CHK(p256_ecc_point_muladd_low_ram(&R1, s1, s2, &Q, p256) == NOXTLS_RETURN_SUCCESS, "muladd_low_ram 5G+3Q");
#else
        CHK(noxtls_ecc_point_muladd(&R1, s1, &G, s2, &Q, p256) == NOXTLS_RETURN_SUCCESS, "muladd 5G+3Q");
#endif
        (void)memset(chk, 0, 32U); chk[31] = 26U;
        CHK(noxtls_ecc_point_multiply(&R2, chk, &G, p256) == NOXTLS_RETURN_SUCCESS, "26*G");
        CHK(memcmp(R1.x, R2.x, 32U) == 0 && memcmp(R1.y, R2.y, 32U) == 0, "muladd_low_ram == 26*G");

        /* u1 = 0, u2 = 3 -> 3*Q = 21*G */
#if ECC_P256_USE_LOW_RAM_VERIFY
        CHK(p256_ecc_point_muladd_low_ram(&R1, zero, s2, &Q, p256) == NOXTLS_RETURN_SUCCESS, "muladd u1=0");
#else
        CHK(noxtls_ecc_point_muladd(&R1, zero, &G, s2, &Q, p256) == NOXTLS_RETURN_SUCCESS, "muladd u1=0");
#endif
        (void)memset(chk, 0, 32U); chk[31] = 21U;
        CHK(noxtls_ecc_point_multiply(&R2, chk, &G, p256) == NOXTLS_RETURN_SUCCESS, "21*G");
        CHK(memcmp(R1.x, R2.x, 32U) == 0 && memcmp(R1.y, R2.y, 32U) == 0, "muladd u1=0 == 21*G");

        /* u1 = 5, u2 = 0 -> 5*G */
#if ECC_P256_USE_LOW_RAM_VERIFY
        CHK(p256_ecc_point_muladd_low_ram(&R1, s1, zero, &Q, p256) == NOXTLS_RETURN_SUCCESS, "muladd u2=0");
#else
        CHK(noxtls_ecc_point_muladd(&R1, s1, &G, zero, &Q, p256) == NOXTLS_RETURN_SUCCESS, "muladd u2=0");
#endif
        CHK(noxtls_ecc_point_multiply(&R2, s1, &G, p256) == NOXTLS_RETURN_SUCCESS, "5*G");
        CHK(memcmp(R1.x, R2.x, 32U) == 0 && memcmp(R1.y, R2.y, 32U) == 0, "muladd u2=0 == 5*G");

        /* u1 = 5, u2 = n - 5 with Q = G -> 5*G + (n-5)*G == O (point at infinity) */
        CHK(noxtls_bn_sub(s_neg, p256->n, s1, 32U) == NOXTLS_RETURN_SUCCESS, "n - 5");
#if ECC_P256_USE_LOW_RAM_VERIFY
        CHK(p256_ecc_point_muladd_low_ram(&R1, s1, s_neg, &G, p256) == NOXTLS_RETURN_SUCCESS, "muladd -> O");
#else
        CHK(noxtls_ecc_point_muladd(&R1, s1, &G, s_neg, &G, p256) == NOXTLS_RETURN_SUCCESS, "muladd -> O");
#endif
        CHK(ecc_point_is_infinity(&R1, 32U) != 0, "muladd result is infinity");
    }
}

static void test_compression_restartable_and_ecdsa(void)
{
    static const ecc_curve_t curves[] = {
        NOXTLS_ECC_SECP256R1,
#if NOXTLS_ECC_ENABLE_SECP384R1
        NOXTLS_ECC_SECP384R1,
#endif
#if NOXTLS_ECC_ENABLE_SECP521R1
        NOXTLS_ECC_SECP521R1,
#endif
    };
    uint32_t i;
    uint8_t msg[32];
    (void)memset(msg, 0x77, sizeof(msg));

    for (i = 0U; i < (uint32_t)(sizeof(curves) / sizeof(curves[0])); i += 1U) {
        ecc_key_t k1, k2, kpub;
        const ecc_curve_params_t *c = noxtls_ecc_curve_get(curves[i]);
        uint8_t enc[140];
        uint32_t enc_len = sizeof(enc);
        ecc_point_t dec;

        CHK(noxtls_ecc_key_generate(&k1, curves[i]) == NOXTLS_RETURN_SUCCESS, "ecc keygen 1");
        CHK(noxtls_ecc_key_generate(&k2, curves[i]) == NOXTLS_RETURN_SUCCESS, "ecc keygen 2");

        /* Uncompressed + compressed SEC1 encode/decode + import_public. */
        enc_len = sizeof(enc);
        CHK(noxtls_ecc_point_encode(&k1.Q, c, 0U, enc, &enc_len) == NOXTLS_RETURN_SUCCESS, "encode uncompressed");
        CHK(noxtls_ecc_point_decode(&dec, c, enc, enc_len) == NOXTLS_RETURN_SUCCESS, "decode uncompressed");
        CHK(memcmp(dec.x, k1.Q.x, c->size) == 0 && memcmp(dec.y, k1.Q.y, c->size) == 0, "uncompressed match");

#if NOXTLS_FEATURE_ECC_POINT_COMPRESSION
        enc_len = sizeof(enc);
        CHK(noxtls_ecc_point_encode(&k1.Q, c, 1U, enc, &enc_len) == NOXTLS_RETURN_SUCCESS, "encode compressed");
        CHK(enc_len == c->size + 1U && (enc[0] == 0x02U || enc[0] == 0x03U), "compressed header");
        CHK(noxtls_ecc_point_decode(&dec, c, enc, enc_len) == NOXTLS_RETURN_SUCCESS, "decode compressed");
        CHK(memcmp(dec.x, k1.Q.x, c->size) == 0 && memcmp(dec.y, k1.Q.y, c->size) == 0, "compressed match");
        /* Flip parity bit (0x02 <-> 0x03) gives negated y. */
        enc[0] ^= 0x01U;
        CHK(noxtls_ecc_point_decode(&dec, c, enc, enc_len) == NOXTLS_RETURN_SUCCESS, "decode flipped parity");
        CHK(memcmp(dec.y, k1.Q.y, c->size) != 0, "flipped parity gives -y");
        enc[0] ^= 0x01U;

        CHK(noxtls_ecc_key_import_public(&kpub, curves[i], enc, enc_len) == NOXTLS_RETURN_SUCCESS, "import compressed pub");
        (void)noxtls_ecc_key_free(&kpub);

        /* Bad prefix, bad len, x >= p rejected. */
        enc[0] = 0x05U;
        CHK(noxtls_ecc_point_decode(&dec, c, enc, enc_len) != NOXTLS_RETURN_SUCCESS, "decode bad prefix");
        enc[0] = 0x02U;
        (void)memcpy(&enc[1], c->p, c->size);
        CHK(noxtls_ecc_point_decode(&dec, c, enc, enc_len) != NOXTLS_RETURN_SUCCESS, "decode x==p");
#endif

#if NOXTLS_FEATURE_ECC_RESTARTABLE
        /* Restartable ECDH + ECDSA sign + ECDSA verify with small max_ops budget (forces multiple WANT_AGAIN/IN_PROGRESS). */
        {
            noxtls_ecc_restart_t rctx;
            uint8_t ss1[66], ss2[66];
            uint32_t ss1_len = sizeof(ss1), ss2_len = sizeof(ss2);
            ecdsa_signature_t sig;
            noxtls_return_t rc;
            uint32_t steps = 0U;

            noxtls_ecc_restart_init(&rctx, 16U);
            do {
                ss1_len = sizeof(ss1);
                rc = noxtls_ecdh_compute_shared_secret_restartable(&rctx, &k1, &k2.Q, ss1, &ss1_len);
                steps += 1U;
            } while ((rc == NOXTLS_RETURN_IN_PROGRESS) && (steps < 2000U));
            CHK(rc == NOXTLS_RETURN_SUCCESS && steps > 1U, "restartable ECDH");
            CHK(noxtls_ecdh_compute_shared_secret(&k2, &k1.Q, ss2, &ss2_len) == NOXTLS_RETURN_SUCCESS, "normal ECDH");
            CHK(ss1_len == ss2_len && memcmp(ss1, ss2, ss1_len) == 0, "restartable ECDH matches");

            /* Restartable ECDSA sign. */
            CHK(noxtls_ecdsa_signature_init(&sig, c->size) == NOXTLS_RETURN_SUCCESS, "sig init");
            steps = 0U;
            do {
                rc = noxtls_ecdsa_sign_restartable(&rctx, &k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256);
                steps += 1U;
            } while ((rc == NOXTLS_RETURN_IN_PROGRESS) && (steps < 2000U));
            CHK(rc == NOXTLS_RETURN_SUCCESS, "restartable ECDSA sign");

            /* Restartable ECDSA verify (takes precomputed digest, 5 args). */
            steps = 0U;
            do {
                rc = noxtls_ecdsa_verify_restartable(&rctx, &k1, msg, sizeof(msg), &sig);
                steps += 1U;
            } while ((rc == NOXTLS_RETURN_IN_PROGRESS) && (steps < 2000U));
            CHK(rc == NOXTLS_RETURN_SUCCESS, "restartable ECDSA verify");

            /* Abort mid-operation via restart_free. */
            rc = noxtls_ecdsa_verify_restartable(&rctx, &k1, msg, sizeof(msg), &sig);
            (void)rc;
            noxtls_ecc_restart_free(&rctx);
        }
#endif

        /* ECDSA error & edge branches: r=0, s=0, r=n, s=n, bad DER, deterministic/hedged nonce, NULLs. */
        {
            ecdsa_signature_t sig;
            static const uint8_t bad_der[] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01 };

            CHK(noxtls_ecdsa_signature_init(&sig, c->size) == NOXTLS_RETURN_SUCCESS, "ecdsa sig init");
            CHK(noxtls_ecdsa_sign(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS, "ecdsa sign");
            CHK(noxtls_ecdsa_verify(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS, "ecdsa verify");
            CHK(noxtls_ecdsa_sign_ex(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256,
                                     NOXTLS_ECDSA_NONCE_DETERMINISTIC) == NOXTLS_RETURN_SUCCESS, "ecdsa det sign");
            CHK(noxtls_ecdsa_verify(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS, "ecdsa det verify");
            CHK(noxtls_ecdsa_sign_ex(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256,
                                     NOXTLS_ECDSA_NONCE_HEDGED) == NOXTLS_RETURN_SUCCESS, "ecdsa hedged sign");
            CHK(noxtls_ecdsa_verify(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS, "ecdsa hedged verify");
            CHK(noxtls_ecdsa_sign_ex(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256,
                                     (noxtls_ecdsa_nonce_t)99U) != NOXTLS_RETURN_SUCCESS, "ecdsa bad nonce mode");
            CHK(noxtls_ecdsa_signature_parse_der(bad_der, sizeof(bad_der), &sig, c->size) != NOXTLS_RETURN_SUCCESS,
                "ecdsa parse_der trunc");
            CHK(noxtls_ecdsa_signature_parse_der(NULL, 8U, &sig, c->size) != NOXTLS_RETURN_SUCCESS, "ecdsa parse_der NULL");

            (void)memset(sig.r, 0, c->size);
            CHK(noxtls_ecdsa_verify(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, "r=0");
            (void)memcpy(sig.r, c->n, c->size);
            CHK(noxtls_ecdsa_verify(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, "r=n");
            sig.r[c->size - 1U] -= 1U;
            (void)memset(sig.s, 0, c->size);
            CHK(noxtls_ecdsa_verify(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, "s=0");
            (void)memcpy(sig.s, c->n, c->size);
            CHK(noxtls_ecdsa_verify(&k1, msg, sizeof(msg), &sig, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, "s=n");
            (void)noxtls_ecdsa_signature_free(&sig);
        }

        (void)noxtls_ecc_key_free(&k1);
        (void)noxtls_ecc_key_free(&k2);
    }

    /* ECDSA NULL checks. */
    CHK(noxtls_ecdsa_sign(NULL, msg, sizeof(msg), NULL, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_NULL, "ecdsa sign NULL");
    CHK(noxtls_ecdsa_verify(NULL, msg, sizeof(msg), NULL, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_NULL, "ecdsa verify NULL");
}

int main(void)
{
    test_ecc_whitebox_helpers();
    test_compression_restartable_and_ecdsa();
    if (g_fails != 0) {
        (void)printf("pkc_ecc_wb_test: %d FAILED\n", g_fails);
        return 1;
    }
    (void)printf("pkc_ecc_wb_test: PASS\n");
    return 0;
}
