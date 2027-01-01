/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    x25519_ed25519_variant_test.c
* Summary: RFC 7748 X25519 and RFC 8032 Ed25519 tests compiled against both
*          FE51=1 (64-bit 5x51 limbs) and FE51=0 (32-bit 10x25.5 limbs),
*          covering low-order points, degenerate inputs, keypair cache,
*          Ed25519ctx, Ed25519ph, split & streaming verification, and errors.
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_common.h"
#if defined(TEST_X25519) && NOXTLS_FEATURE_X25519
#include "pkc/x25519/noxtls_x25519.h"
#endif
#if defined(TEST_ED25519) && NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif

static int g_fails = 0;

#define CHK(cond, msg) do { \
    if (!(cond)) { \
        (void)fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        g_fails += 1; \
    } \
} while (0)

#if defined(TEST_X25519) && NOXTLS_FEATURE_X25519
static void test_x25519_all(void)
{
    /* RFC 7748 §6.1 Alice/Bob DH vector. */
    static const uint8_t alice_sk[32] = {
        0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
        0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
    };
    static const uint8_t alice_pk_exp[32] = {
        0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,
        0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a
    };
    static const uint8_t bob_sk[32] = {
        0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6,
        0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb
    };
    static const uint8_t bob_pk_exp[32] = {
        0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,
        0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f
    };
    static const uint8_t shared_exp[32] = {
        0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25,
        0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42
    };
    /* RFC 7748 §5.2 scalar-mult vector 1 & 2. */
    static const uint8_t v1_k[32] = {
        0xa5,0x46,0xe3,0x6b,0xf0,0x52,0x7c,0x9d,0x3b,0x16,0x15,0x4b,0x82,0x46,0x5e,0xdd,
        0x62,0x14,0x4c,0x0a,0xc1,0xfc,0x5a,0x18,0x50,0x6a,0x22,0x44,0xba,0x44,0x9a,0xc4
    };
    static const uint8_t v1_u[32] = {
        0xe6,0xdb,0x68,0x67,0x58,0x30,0x30,0xdb,0x35,0x94,0xc1,0xa4,0x24,0xb1,0x5f,0x7c,
        0x72,0x66,0x24,0xec,0x26,0xb3,0x35,0x3b,0x10,0xa9,0x03,0xa6,0xd0,0xab,0x1c,0x4c
    };
    static const uint8_t v1_out[32] = {
        0xc3,0xda,0x55,0x37,0x9d,0xe9,0xc6,0x90,0x8e,0x94,0xea,0x4d,0xf2,0x8d,0x08,0x4f,
        0x32,0xec,0xcf,0x03,0x49,0x1c,0x71,0xf7,0x54,0xb4,0x07,0x55,0x77,0xa2,0x85,0x52
    };
    /* All 7 classic Curve25519 low-order points (must produce all-zero shared secret). */
    static const uint8_t low_order[7][32] = {
        { 0x00 },
        { 0x01 },
        { 0xe0,0xeb,0x7a,0x7c,0x3b,0x41,0xb8,0xae,0x16,0x56,0xe3,0xfa,0xf1,0x9f,0xc4,0x6a,
          0xda,0x09,0x8d,0xeb,0x9c,0x32,0xb1,0xfd,0x86,0x62,0x05,0x16,0x5f,0x49,0xb8,0x00 },
        { 0x5f,0x9c,0x95,0xbc,0xa3,0x50,0x8c,0x24,0xb1,0xd0,0xb1,0x55,0x9c,0x83,0xef,0x5b,
          0x04,0x44,0x5c,0xc4,0x58,0x1c,0x8e,0x86,0xd8,0x22,0x4e,0xdd,0xd0,0x9f,0x11,0x57 },
        { 0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
          0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f },
        { 0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
          0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f },
        { 0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
          0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f }
    };
    uint8_t pk[32], ss1[32], ss2[32], sk1[32], pk1[32], sk2[32], pk2[32], zero[32];
    uint32_t i;

    (void)memset(zero, 0, sizeof(zero));

    CHK(noxtls_x25519_public_key(alice_sk, pk) == NOXTLS_RETURN_SUCCESS, "x25519 alice pk");
    CHK(memcmp(pk, alice_pk_exp, 32U) == 0, "x25519 alice pk match");
    CHK(noxtls_x25519_public_key(bob_sk, pk) == NOXTLS_RETURN_SUCCESS, "x25519 bob pk");
    CHK(memcmp(pk, bob_pk_exp, 32U) == 0, "x25519 bob pk match");

    CHK(noxtls_x25519_shared_secret(alice_sk, bob_pk_exp, ss1) == NOXTLS_RETURN_SUCCESS, "x25519 ss ab");
    CHK(memcmp(ss1, shared_exp, 32U) == 0, "x25519 ss ab match");
    CHK(noxtls_x25519_shared_secret(bob_sk, alice_pk_exp, ss2) == NOXTLS_RETURN_SUCCESS, "x25519 ss ba");
    CHK(memcmp(ss2, shared_exp, 32U) == 0, "x25519 ss ba match");

    /* RFC 7748 §5.2 vector 1. */
    CHK(noxtls_x25519_shared_secret(v1_k, v1_u, ss1) == NOXTLS_RETURN_SUCCESS, "x25519 v1");
    CHK(memcmp(ss1, v1_out, 32U) == 0, "x25519 v1 match");

    /* High bit of u-coordinate must be masked (RFC 7748 §5). */
    (void)memcpy(pk, bob_pk_exp, 32U);
    pk[31] |= 0x80U;
    CHK(noxtls_x25519_shared_secret(alice_sk, pk, ss1) == NOXTLS_RETURN_SUCCESS, "x25519 high bit u");
    CHK(memcmp(ss1, shared_exp, 32U) == 0, "x25519 high bit ignored");

    /* Low-order points: shared_secret returns all-zero or rejects low-order. */
    for (i = 0U; i < 7U; i += 1U) {
        noxtls_return_t rc = noxtls_x25519_shared_secret(alice_sk, low_order[i], ss1);
        CHK((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(ss1, zero, 32U) == 0), "x25519 low-order zero or reject");
    }

    /* Keygen roundtrip + clamping + NULL checks. */
    CHK(noxtls_x25519_generate_key(sk1, pk1) == NOXTLS_RETURN_SUCCESS, "x25519 keygen 1");
    CHK(noxtls_x25519_generate_key(sk2, pk2) == NOXTLS_RETURN_SUCCESS, "x25519 keygen 2");
    CHK(noxtls_x25519_shared_secret(sk1, pk2, ss1) == NOXTLS_RETURN_SUCCESS, "x25519 gen ss1");
    CHK(noxtls_x25519_shared_secret(sk2, pk1, ss2) == NOXTLS_RETURN_SUCCESS, "x25519 gen ss2");
    CHK(memcmp(ss1, ss2, 32U) == 0, "x25519 gen ss eq");

    noxtls_x25519_clamp_scalar(NULL);
    CHK(noxtls_x25519_public_key(NULL, pk) != NOXTLS_RETURN_SUCCESS, "x25519 pk NULL sk");
    CHK(noxtls_x25519_public_key(alice_sk, NULL) != NOXTLS_RETURN_SUCCESS, "x25519 pk NULL pk");
    CHK(noxtls_x25519_shared_secret(NULL, bob_pk_exp, ss1) != NOXTLS_RETURN_SUCCESS, "x25519 ss NULL sk");
    CHK(noxtls_x25519_shared_secret(alice_sk, NULL, ss1) != NOXTLS_RETURN_SUCCESS, "x25519 ss NULL pk");
    CHK(noxtls_x25519_shared_secret(alice_sk, bob_pk_exp, NULL) != NOXTLS_RETURN_SUCCESS, "x25519 ss NULL out");
    CHK(noxtls_x25519_generate_key(NULL, pk1) != NOXTLS_RETURN_SUCCESS, "x25519 gen NULL sk");
    CHK(noxtls_x25519_generate_key(sk1, NULL) != NOXTLS_RETURN_SUCCESS, "x25519 gen NULL pk");
}
#endif

#if defined(TEST_ED25519) && NOXTLS_FEATURE_ED25519
static void test_ed25519_all(void)
{
    /* RFC 8032 §7.1 TEST 1 (empty message). */
    static const uint8_t sk1[32] = {
        0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
        0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60
    };
    static const uint8_t pk1_exp[32] = {
        0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
        0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a
    };
    static const uint8_t sig1_exp[64] = {
        0xe5,0x56,0x43,0x00,0xc3,0x60,0xac,0x72,0x90,0x86,0xe2,0xcc,0x80,0x6e,0x82,0x8a,
        0x84,0x87,0x7f,0x1e,0xb8,0xe5,0xd9,0x74,0xd8,0x73,0xe0,0x65,0x22,0x49,0x01,0x55,
        0x5f,0xb8,0x82,0x15,0x90,0xa3,0x3b,0xac,0xc6,0x1e,0x39,0x70,0x1c,0xf9,0xb4,0x6b,
        0xd2,0x5b,0xf5,0xf0,0x59,0x5b,0xbe,0x24,0x65,0x51,0x41,0x43,0x8e,0x7a,0x10,0x0b
    };
    /* RFC 8032 §7.2 Ed25519ctx TEST (ctx = "foo", msg = f726936d19c800494e3fdaff20b276a8). */
    static const uint8_t ctx_sk[32] = {
        0x03,0x05,0x33,0x4e,0x38,0x1a,0xf7,0x8f,0x14,0x1c,0xb6,0x66,0xf6,0x19,0x9f,0x57,
        0xbc,0x34,0x95,0x33,0x5a,0x25,0x6a,0x95,0xbd,0x2a,0x55,0xbf,0x54,0x66,0x63,0xf6
    };
    static const uint8_t ctx_pk_exp[32] = {
        0xdf,0xc9,0x42,0x5e,0x4f,0x96,0x8f,0x7f,0x0c,0x29,0xf0,0x25,0x9c,0xf5,0xf9,0xae,
        0xd6,0x85,0x1c,0x2b,0xb4,0xad,0x8b,0xfb,0x86,0x0c,0xfe,0xe0,0xab,0x24,0x82,0x92
    };
    static const uint8_t ctx_sig_exp[64] = {
        0x55,0xa4,0xcc,0x2f,0x70,0xa5,0x4e,0x04,0x28,0x8c,0x5f,0x4c,0xd1,0xe4,0x5a,0x7b,
        0xb5,0x20,0xb3,0x62,0x92,0x91,0x18,0x76,0xca,0xda,0x73,0x23,0x19,0x8d,0xd8,0x7a,
        0x8b,0x36,0x95,0x0b,0x95,0x13,0x00,0x22,0x90,0x7a,0x7f,0xb7,0xc4,0xe9,0xb2,0xd5,
        0xf6,0xcc,0xa6,0x85,0xa5,0x87,0xb4,0xb2,0x1f,0x4b,0x88,0x8e,0x4e,0x7e,0xdb,0x0d
    };
    static const uint8_t msg[] = "NoxTLS Ed25519 variant test payload!";
    uint8_t pk[32], sk[32], sig[64], bad_sig[64];
    noxtls_ed25519_keypair_t kp;
    noxtls_ed25519_verify_stream_ctx_t sctx;

    /* RFC 8032 TEST 1. */
    CHK(noxtls_ed25519_public_key(sk1, pk) == NOXTLS_RETURN_SUCCESS, "ed25519 pk1");
    CHK(memcmp(pk, pk1_exp, 32U) == 0, "ed25519 pk1 match");
    CHK(noxtls_ed25519_sign(sk1, NULL, 0U, sig) == NOXTLS_RETURN_SUCCESS, "ed25519 sign1");
    CHK(memcmp(sig, sig1_exp, 64U) == 0, "ed25519 sig1 match");
    CHK(noxtls_ed25519_verify(pk1_exp, NULL, 0U, sig1_exp) == NOXTLS_RETURN_SUCCESS, "ed25519 verify1");

    /* Keypair cache sign + split verify + streaming verify. */
    CHK(noxtls_ed25519_keypair_from_seed(&kp, sk1) == NOXTLS_RETURN_SUCCESS, "ed25519 keypair");
    CHK(memcmp(kp.public_key, pk1_exp, 32U) == 0, "ed25519 keypair pk");
    CHK(noxtls_ed25519_sign_keypair(&kp, msg, (uint32_t)sizeof(msg) - 1U, sig) == NOXTLS_RETURN_SUCCESS,
        "ed25519 sign_keypair");
    CHK(noxtls_ed25519_verify(pk1_exp, msg, (uint32_t)sizeof(msg) - 1U, sig) == NOXTLS_RETURN_SUCCESS,
        "ed25519 verify msg");
    CHK(noxtls_ed25519_verify_split(pk1_exp, msg, 12U, &msg[12], (uint32_t)sizeof(msg) - 13U, sig) ==
        NOXTLS_RETURN_SUCCESS, "ed25519 verify_split");

    CHK(noxtls_ed25519_verify_stream_init(&sctx, pk1_exp, sig) == NOXTLS_RETURN_SUCCESS, "ed25519 stream init");
    CHK(noxtls_ed25519_verify_stream_update(&sctx, msg, 7U) == NOXTLS_RETURN_SUCCESS, "ed25519 stream upd1");
    CHK(noxtls_ed25519_verify_stream_update(&sctx, &msg[7], (uint32_t)sizeof(msg) - 8U) == NOXTLS_RETURN_SUCCESS,
        "ed25519 stream upd2");
    CHK(noxtls_ed25519_verify_stream_final(&sctx) == NOXTLS_RETURN_SUCCESS, "ed25519 stream final");

    /* Tampered streaming verify fails. */
    (void)memcpy(bad_sig, sig, 64U);
    bad_sig[0] ^= 0x01U;
    CHK(noxtls_ed25519_verify_stream_init(&sctx, pk1_exp, bad_sig) == NOXTLS_RETURN_SUCCESS, "ed25519 bad stream init");
    CHK(noxtls_ed25519_verify_stream_update(&sctx, msg, (uint32_t)sizeof(msg) - 1U) == NOXTLS_RETURN_SUCCESS,
        "ed25519 bad stream upd");
    CHK(noxtls_ed25519_verify_stream_final(&sctx) != NOXTLS_RETURN_SUCCESS, "ed25519 bad stream final");

    /* RFC 8032 §7.2 Ed25519ctx TEST (ctx = "foo", msg = f726936d19c800494e3fdaff20b276a8). */
    static const uint8_t ctx_msg[16] = {
        0xf7,0x26,0x93,0x6d,0x19,0xc8,0x00,0x49,0x4e,0x3f,0xda,0xff,0x20,0xb2,0x76,0xa8
    };
    CHK(noxtls_ed25519_public_key(ctx_sk, pk) == NOXTLS_RETURN_SUCCESS, "ed25519ctx pk");
    CHK(memcmp(pk, ctx_pk_exp, 32U) == 0, "ed25519ctx pk match");
    CHK(noxtls_ed25519ctx_sign(ctx_sk, (const uint8_t *)"foo", 3U, ctx_msg, 16U, sig) ==
        NOXTLS_RETURN_SUCCESS, "ed25519ctx sign");
    CHK(memcmp(sig, ctx_sig_exp, 64U) == 0, "ed25519ctx sig match");
    CHK(noxtls_ed25519ctx_verify(ctx_pk_exp, (const uint8_t *)"foo", 3U, ctx_msg, 16U, sig) ==
        NOXTLS_RETURN_SUCCESS, "ed25519ctx verify");
    CHK(noxtls_ed25519ctx_verify(ctx_pk_exp, (const uint8_t *)"fop", 3U, ctx_msg, 16U, sig) !=
        NOXTLS_RETURN_SUCCESS, "ed25519ctx wrong ctx");

    /* Ed25519ph sign + verify + tampered msg. */
    CHK(noxtls_ed25519ph_sign(sk1, msg, (uint32_t)sizeof(msg) - 1U, sig) == NOXTLS_RETURN_SUCCESS, "ed25519ph sign");
    CHK(noxtls_ed25519ph_verify(pk1_exp, msg, (uint32_t)sizeof(msg) - 1U, sig) == NOXTLS_RETURN_SUCCESS,
        "ed25519ph verify");
    CHK(noxtls_ed25519ph_verify(pk1_exp, msg, 5U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519ph wrong msg");

    /* Keygen roundtrip. */
    CHK(noxtls_ed25519_generate_key(sk, pk) == NOXTLS_RETURN_SUCCESS, "ed25519 keygen");
    CHK(noxtls_ed25519_sign(sk, msg, (uint32_t)sizeof(msg) - 1U, sig) == NOXTLS_RETURN_SUCCESS, "ed25519 gen sign");
    CHK(noxtls_ed25519_verify(pk, msg, (uint32_t)sizeof(msg) - 1U, sig) == NOXTLS_RETURN_SUCCESS, "ed25519 gen verify");

    /* Degenerate & malformed inputs: S >= L, non-canonical Y >= p, invalid point (y=2), NULLs. */
    (void)memcpy(bad_sig, sig1_exp, 64U);
    (void)memset(&bad_sig[32], 0xFF, 32U);
    CHK(noxtls_ed25519_verify(pk1_exp, NULL, 0U, bad_sig) != NOXTLS_RETURN_SUCCESS, "ed25519 S >= L");

    (void)memset(pk, 0xFF, 32U);
    pk[31] = 0x7FU; /* y = 2^255 - 1 >= p */
    CHK(noxtls_ed25519_verify(pk, NULL, 0U, sig1_exp) != NOXTLS_RETURN_SUCCESS, "ed25519 non-canonical pk");

    (void)memset(pk, 0, 32U);
    pk[0] = 0x02U; /* x^2 not quadratic residue */
    CHK(noxtls_ed25519_verify(pk, NULL, 0U, sig1_exp) != NOXTLS_RETURN_SUCCESS, "ed25519 off-curve pk");

    /* Identity point (0, 1) with sign bit = 1 is non-canonical encoding of x=0. */
    (void)memset(pk, 0, 32U);
    pk[0] = 0x01U;
    pk[31] = 0x80U;
    CHK(noxtls_ed25519_verify(pk, NULL, 0U, sig1_exp) != NOXTLS_RETURN_SUCCESS, "ed25519 x=0 signbit=1");

    /* Small-order public key: identity point (0, 1) must be rejected ([8]A == O). */
    (void)memset(pk, 0, 32U);
    pk[0] = 0x01U;
    CHK(noxtls_ed25519_verify(pk, NULL, 0U, sig1_exp) != NOXTLS_RETURN_SUCCESS, "ed25519 small-order identity pk");

    /* NULL / invalid arg guards. */
    CHK(noxtls_ed25519_public_key(NULL, pk) != NOXTLS_RETURN_SUCCESS, "ed25519 pk NULL");
    CHK(noxtls_ed25519_sign(NULL, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519 sign NULL");
    CHK(noxtls_ed25519_verify(NULL, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519 verify NULL");
    CHK(noxtls_ed25519_keypair_from_seed(NULL, sk1) != NOXTLS_RETURN_SUCCESS, "ed25519 kp NULL");
    kp.ready = 0U;
    CHK(noxtls_ed25519_sign_keypair(&kp, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519 kp not ready");
    CHK(noxtls_ed25519ctx_sign(ctx_sk, NULL, 3U, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519ctx NULL ctx");
    CHK(noxtls_ed25519ctx_sign(ctx_sk, msg, 256U, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519ctx ctx > 255");
    CHK(noxtls_ed25519ctx_verify(ctx_pk_exp, NULL, 3U, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519ctx verify NULL ctx");
    CHK(noxtls_ed25519ph_sign(NULL, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519ph sign NULL");
    CHK(noxtls_ed25519ph_verify(NULL, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519ph verify NULL");
    CHK(noxtls_ed25519_verify_split(NULL, msg, 4U, msg, 4U, sig) != NOXTLS_RETURN_SUCCESS, "ed25519 split NULL");
    CHK(noxtls_ed25519_verify_stream_init(NULL, pk1_exp, sig) != NOXTLS_RETURN_SUCCESS, "ed25519 stream init NULL");
    (void)memset(&sctx, 0, sizeof(sctx));
    CHK(noxtls_ed25519_verify_stream_update(&sctx, msg, 4U) != NOXTLS_RETURN_SUCCESS, "ed25519 stream upd uninit");
    CHK(noxtls_ed25519_verify_stream_final(&sctx) != NOXTLS_RETURN_SUCCESS, "ed25519 stream final uninit");
}
#endif

int main(void)
{
#if defined(TEST_X25519) && NOXTLS_FEATURE_X25519
    test_x25519_all();
#endif
#if defined(TEST_ED25519) && NOXTLS_FEATURE_ED25519
    test_ed25519_all();
#endif
    if (g_fails != 0) {
        (void)printf("x25519_ed25519_variant_test: %d FAILED\n", g_fails);
        return 1;
    }
    (void)printf("x25519_ed25519_variant_test: PASS\n");
    return 0;
}
