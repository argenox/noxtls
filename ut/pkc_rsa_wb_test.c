/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    pkc_rsa_wb_test.c
* Summary: White-box unit test for noxtls_rsa.c: rsa_is_prime (small primes,
*          composites, Carmichael numbers, multi-byte primes/composites) and
*          RSA OAEP / PSS / PKCS#1 v1.5 / key validation error branches.
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_rsa.c"

static int g_fails = 0;

#define CHK(cond, msg) do { \
    if (!(cond)) { \
        (void)fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        g_fails += 1; \
    } \
} while (0)

static void test_rsa_is_prime(void)
{
    static const uint8_t p0[1] = { 0U };
    static const uint8_t p1[1] = { 1U };
    static const uint8_t p2[1] = { 2U };
    static const uint8_t p3[1] = { 3U };
    static const uint8_t p4[1] = { 4U };
    static const uint8_t p17[1] = { 17U };
    static const uint8_t p97[1] = { 97U };
    static const uint8_t p101[1] = { 101U };
    static const uint8_t c15[1] = { 15U };
    static const uint8_t c21[1] = { 21U };
    static const uint8_t c255[1] = { 255U };
    /* Carmichael numbers: 561 = 0x0231, 1105 = 0x0451, 1729 = 0x06C1. */
    static const uint8_t carm561[2] = { 0x02, 0x31 };
    static const uint8_t carm1105[2] = { 0x04, 0x51 };
    static const uint8_t carm1729[2] = { 0x06, 0xC1 };
    /* 16-byte Mersenne prime 2^127 - 1 and composite 2^127 - 3. */
    static const uint8_t m127[16] = {
        0x7F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
    };
    static const uint8_t comp127[16] = {
        0x7F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFD
    };

    CHK(rsa_is_prime(p0, 1U, 5) == 0, "0 not prime");
    CHK(rsa_is_prime(p1, 1U, 5) == 0, "1 not prime");
    CHK(rsa_is_prime(p2, 1U, 5) == 0, "2 even rejected by odd-only MR");
    (void)rsa_is_prime(p3, 1U, 5); /* exercises small odd boundary */
    CHK(rsa_is_prime(p4, 1U, 5) == 0, "4 not prime");
    CHK(rsa_is_prime(p17, 1U, 5) != 0, "17 prime");
    CHK(rsa_is_prime(p97, 1U, 5) != 0, "97 prime");
    CHK(rsa_is_prime(p101, 1U, 5) != 0, "101 prime");
    CHK(rsa_is_prime(c15, 1U, 5) == 0, "15 composite");
    CHK(rsa_is_prime(c21, 1U, 5) == 0, "21 composite");
    CHK(rsa_is_prime(c255, 1U, 5) == 0, "255 composite");
    CHK(rsa_is_prime(carm561, 2U, 10) == 0, "561 Carmichael composite");
    CHK(rsa_is_prime(carm1105, 2U, 10) == 0, "1105 Carmichael composite");
    CHK(rsa_is_prime(carm1729, 2U, 10) == 0, "1729 Carmichael composite");
    CHK(rsa_is_prime(m127, 16U, 8) != 0, "2^127-1 prime");
    CHK(rsa_is_prime(comp127, 16U, 8) == 0, "2^127-3 composite");
}

static void test_rsa_error_paths(void)
{
    rsa_key_t key;
    uint8_t msg[32], sig[512], ct[512], pt[512];
    uint32_t slen = sizeof(sig), clen = sizeof(ct), plen = sizeof(pt);

    (void)memset(msg, 0x42, sizeof(msg));
    CHK(noxtls_rsa_key_init(NULL, RSA_2048_BIT) == NOXTLS_RETURN_NULL, "rsa init NULL");
    CHK(noxtls_rsa_key_init(&key, (rsa_key_size_t)99) != NOXTLS_RETURN_SUCCESS, "rsa init bad size");
    CHK(noxtls_rsa_key_free(NULL) == NOXTLS_RETURN_NULL, "rsa free NULL");

    /* Generate a 2048-bit key and exercise OAEP, PSS, PKCS#1 v1.5 happy + error paths. */
    CHK(noxtls_rsa_key_generate(&key, RSA_2048_BIT) == NOXTLS_RETURN_SUCCESS, "rsa 2048 keygen");

    /* PKCS#1 v1.5 sign/verify + wrong msg + wrong sig len + NULLs. */
    slen = sizeof(sig);
    CHK(noxtls_rsa_sign(&key, msg, sizeof(msg), sig, &slen, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS, "rsa sign");
    CHK(noxtls_rsa_verify(&key, msg, sizeof(msg), sig, slen, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS, "rsa verify");
    CHK(noxtls_rsa_verify(&key, msg, sizeof(msg) - 1U, sig, slen, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, "rsa verify bad msg");
    CHK(noxtls_rsa_verify(&key, msg, sizeof(msg), sig, slen - 1U, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, "rsa verify bad slen");
    CHK(noxtls_rsa_sign(NULL, msg, sizeof(msg), sig, &slen, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_NULL, "rsa sign NULL");
    CHK(noxtls_rsa_verify(NULL, msg, sizeof(msg), sig, slen, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_NULL, "rsa verify NULL");

    /* PSS sign/verify across SHA-256 / SHA-384 / SHA-512 + tampered sig. */
    slen = sizeof(sig);
    CHK(noxtls_rsa_sign_pss(&key, msg, sizeof(msg), sig, &slen, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS, "pss256 sign");
    CHK(noxtls_rsa_verify_pss(&key, msg, sizeof(msg), sig, slen, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS, "pss256 verify");
    sig[0] ^= 0x01U;
    CHK(noxtls_rsa_verify_pss(&key, msg, sizeof(msg), sig, slen, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, "pss256 bad sig");
    CHK(noxtls_rsa_verify_pss(&key, msg, sizeof(msg), sig, 10U, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, "pss256 short sig");
    slen = sizeof(sig);
    CHK(noxtls_rsa_sign_pss(&key, msg, sizeof(msg), sig, &slen, NOXTLS_HASH_SHA_384) == NOXTLS_RETURN_SUCCESS, "pss384 sign");
    CHK(noxtls_rsa_verify_pss(&key, msg, sizeof(msg), sig, slen, NOXTLS_HASH_SHA_384) == NOXTLS_RETURN_SUCCESS, "pss384 verify");
    slen = sizeof(sig);
    CHK(noxtls_rsa_sign_pss(&key, msg, sizeof(msg), sig, &slen, NOXTLS_HASH_SHA_512) == NOXTLS_RETURN_SUCCESS, "pss512 sign");
    CHK(noxtls_rsa_verify_pss(&key, msg, sizeof(msg), sig, slen, NOXTLS_HASH_SHA_512) == NOXTLS_RETURN_SUCCESS, "pss512 verify");
    /* PSS_ex with MAX salt and AUTO verify */
    slen = sizeof(sig);
    CHK(noxtls_rsa_sign_pss_ex(&key, msg, sizeof(msg), sig, &slen, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256,
                               NOXTLS_RSA_PSS_SALTLEN_MAX) == NOXTLS_RETURN_SUCCESS, "pss_ex max");
    CHK(noxtls_rsa_verify_pss_ex(&key, msg, sizeof(msg), sig, slen, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256,
                                 NOXTLS_RSA_PSS_SALTLEN_AUTO) == NOXTLS_RETURN_SUCCESS, "pss_ex auto");

    /* PKCS#1 v1.5 encrypt/decrypt + bad ciphertext + oversized plaintext. */
    clen = sizeof(ct);
    CHK(noxtls_rsa_encrypt(&key, msg, sizeof(msg), ct, &clen) == NOXTLS_RETURN_SUCCESS, "rsa enc");
    plen = sizeof(pt);
    CHK(noxtls_rsa_decrypt(&key, ct, clen, pt, &plen) == NOXTLS_RETURN_SUCCESS, "rsa dec");
    CHK(plen == sizeof(msg) && memcmp(pt, msg, plen) == 0, "rsa dec match");
    ct[0] ^= 0x80U;
    plen = sizeof(pt);
    CHK(noxtls_rsa_decrypt(&key, ct, clen, pt, &plen) != NOXTLS_RETURN_SUCCESS, "rsa dec bad ct");
    CHK(noxtls_rsa_encrypt(&key, sig, 250U, ct, &clen) != NOXTLS_RETURN_SUCCESS, "rsa enc too large");

#if NOXTLS_FEATURE_RSA_OAEP
    /* OAEP encrypt/decrypt + wrong label + bad ciphertext + too long msg. */
    clen = sizeof(ct);
    CHK(noxtls_rsa_oaep_encrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256,
                                (const uint8_t *)"lbl", 3U, msg, sizeof(msg), ct, &clen) ==
        NOXTLS_RETURN_SUCCESS, "oaep enc");
    plen = sizeof(pt);
    CHK(noxtls_rsa_oaep_decrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256,
                                (const uint8_t *)"lbl", 3U, ct, clen, pt, &plen) ==
        NOXTLS_RETURN_SUCCESS, "oaep dec");
    CHK(plen == sizeof(msg) && memcmp(pt, msg, plen) == 0, "oaep match");
    plen = sizeof(pt);
    CHK(noxtls_rsa_oaep_decrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256,
                                (const uint8_t *)"bad", 3U, ct, clen, pt, &plen) !=
        NOXTLS_RETURN_SUCCESS, "oaep wrong label");
    ct[10] ^= 0x01U;
    plen = sizeof(pt);
    CHK(noxtls_rsa_oaep_decrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256,
                                (const uint8_t *)"lbl", 3U, ct, clen, pt, &plen) !=
        NOXTLS_RETURN_SUCCESS, "oaep bad ct");
    CHK(noxtls_rsa_oaep_encrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256,
                                NULL, 0U, sig, 220U, ct, &clen) !=
        NOXTLS_RETURN_SUCCESS, "oaep too long");
#endif

    (void)noxtls_rsa_key_free(&key);
}

int main(void)
{
    test_rsa_is_prime();
    test_rsa_error_paths();
    if (g_fails != 0) {
        (void)printf("pkc_rsa_wb_test: %d FAILED\n", g_fails);
        return 1;
    }
    (void)printf("pkc_rsa_wb_test: PASS\n");
    return 0;
}
