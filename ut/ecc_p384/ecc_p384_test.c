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
* File:    ecc_p384_test.c
* Summary: secp384r1 known-answer and edge-case tests (NIST CAVP, Wycheproof)
*
*
*****************************************************************************/

/**
 * @file ecc_p384_test.c
 * @brief secp384r1 scalar multiplication, ECDH and ECDSA against NIST CAVP and
 *        Wycheproof vectors, the scalars and points where the windowed and comb
 *        additions degenerate, and a fingerprint of a pseudo-random operation
 *        sequence computed by an independent implementation
 *        (gen_ecc_p384_vectors.py).
 *
 * Freestanding (no files, no threads): also linked into the Cortex-M / RISC-V
 * semihosting images of ut/pq/arm, where it runs the assembly limb arithmetic.
 */

#include <stdio.h>
#include <string.h>

#include "noxtls_common.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdh/noxtls_ecdh.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "mdigest/sha512/noxtls_sha512.h"
#if defined(NOXTLS_PQ_TEST_ARM)
#include "drbg/noxtls_drbg.h"
#endif

#include "ecc_p384_vectors.h"

#define FE 48U

static unsigned s_failures = 0U;
static unsigned s_checks = 0U;
static const ecc_curve_params_t *s_curve;

#define CHECK(cond, ...) \
    do { \
        s_checks++; \
        if(!(cond)) { \
            s_failures++; \
            if(s_failures <= 20U) { \
                printf("FAIL: " __VA_ARGS__); \
                printf("\n"); \
            } \
        } \
    } while(0)

/* secp384r1 group order n, big-endian. */
static const uint8_t s_n[FE] = {
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xC7U, 0x63U, 0x4DU, 0x81U, 0xF4U, 0x37U, 0x2DU, 0xDFU, 0x58U, 0x1AU, 0x0DU, 0xB2U,
    0x48U, 0xB0U, 0xA7U, 0x7AU, 0xECU, 0xECU, 0x19U, 0x6AU, 0xCCU, 0xC5U, 0x29U, 0x73U
};

/* ---- big-endian helpers on 48-octet values ---- */

static int hex_nibble(char c)
{
    if((c >= '0') && (c <= '9')) { return c - '0'; }
    if((c >= 'a') && (c <= 'f')) { return (c - 'a') + 10; }
    if((c >= 'A') && (c <= 'F')) { return (c - 'A') + 10; }
    return -1;
}

/* Parse one hexadecimal field ("-" is empty); returns its length or -1, and the next field. */
static int hex_field(const char **p, uint8_t *out, size_t cap)
{
    const char *s = *p;
    size_t n = 0U;

    while(*s == ' ') { s++; }
    if(*s == '-') {
        s++;
    } else {
        while((hex_nibble(s[0]) >= 0) && (hex_nibble(s[1]) >= 0)) {
            if(n >= cap) { return -1; }
            out[n] = (uint8_t)((hex_nibble(s[0]) << 4) | hex_nibble(s[1]));
            n++;
            s += 2;
        }
    }
    *p = s;
    return (int)n;
}

static char char_field(const char **p)
{
    const char *s = *p;
    char c;

    while(*s == ' ') { s++; }
    c = *s;
    while((*s != ' ') && (*s != '\0')) { s++; }
    *p = s;
    return c;
}

/* a += v (small); returns the carry out. */
static uint32_t be_add_small(uint8_t *a, uint32_t v)
{
    uint32_t i;

    for(i = FE; (i > 0U) && (v != 0U); i--) {
        v += a[i - 1U];
        a[i - 1U] = (uint8_t)(v & 0xFFU);
        v >>= 8U;
    }
    return v;
}

/* a -= v (small); returns the borrow out. */
static uint32_t be_sub_small(uint8_t *a, uint32_t v)
{
    uint32_t i;
    uint32_t borrow = 0U;

    for(i = FE; i > 0U; i--) {
        const uint32_t sub = (v & 0xFFU) + borrow;
        const uint32_t cur = a[i - 1U];
        a[i - 1U] = (uint8_t)((cur - sub) & 0xFFU);
        borrow = (cur < sub) ? 1U : 0U;
        v >>= 8U;
    }
    return borrow;
}

/* r = a + b mod 2^384; returns the carry. */
static uint32_t be_add(uint8_t *r, const uint8_t *a, const uint8_t *b)
{
    uint32_t i;
    uint32_t carry = 0U;

    for(i = FE; i > 0U; i--) {
        carry += (uint32_t)a[i - 1U] + (uint32_t)b[i - 1U];
        r[i - 1U] = (uint8_t)(carry & 0xFFU);
        carry >>= 8U;
    }
    return carry;
}

/* r = a - b mod 2^384; returns the borrow. */
static uint32_t be_sub(uint8_t *r, const uint8_t *a, const uint8_t *b)
{
    uint32_t i;
    uint32_t borrow = 0U;

    for(i = FE; i > 0U; i--) {
        const uint32_t sub = (uint32_t)b[i - 1U] + borrow;
        const uint32_t cur = a[i - 1U];
        r[i - 1U] = (uint8_t)((cur - sub) & 0xFFU);
        borrow = (cur < sub) ? 1U : 0U;
    }
    return borrow;
}

static int be_is_zero(const uint8_t *a)
{
    uint32_t i;
    uint8_t acc = 0U;

    for(i = 0U; i < FE; i++) { acc |= a[i]; }
    return acc == 0U;
}

/* r = (a + b) mod n for a, b < n. */
static void scalar_add_mod_n(uint8_t *r, const uint8_t *a, const uint8_t *b)
{
    uint8_t t[FE];
    const uint32_t carry = be_add(r, a, b);
    const uint32_t borrow = be_sub(t, r, s_n);

    if((carry != 0U) || (borrow == 0U)) {
        memcpy(r, t, FE);
    }
}

static int point_is_identity(const ecc_point_t *p)
{
    return be_is_zero(p->x) && be_is_zero(p->y);
}

static int point_eq(const ecc_point_t *a, const ecc_point_t *b)
{
    return (memcmp(a->x, b->x, FE) == 0) && (memcmp(a->y, b->y, FE) == 0);
}

static void point_set(ecc_point_t *p, const uint8_t *x, const uint8_t *y)
{
    memset(p, 0, sizeof(*p));
    p->size = FE;
    memcpy(p->x, x, FE);
    memcpy(p->y, y, FE);
}

static int mul(ecc_point_t *r, const uint8_t *k, const ecc_point_t *p)
{
    (void)noxtls_ecc_point_init(r, FE);
    return noxtls_ecc_point_multiply(r, k, p, s_curve) == NOXTLS_RETURN_SUCCESS;
}

static int muladd(ecc_point_t *r, const uint8_t *k1, const ecc_point_t *p1, const uint8_t *k2, const ecc_point_t *p2)
{
    (void)noxtls_ecc_point_init(r, FE);
    return noxtls_ecc_point_muladd(r, k1, p1, k2, p2, s_curve) == NOXTLS_RETURN_SUCCESS;
}

static int verify_digest(const uint8_t *qx, const uint8_t *qy, const uint8_t *digest, uint32_t digest_len,
                         const uint8_t *r, const uint8_t *s)
{
    ecc_key_t key;
    ecdsa_signature_t sig;
    int ok;

    memset(&key, 0, sizeof(key));
    if(noxtls_ecc_key_init(&key, NOXTLS_ECC_SECP384R1) != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }
    point_set(&key.Q, qx, qy);
    (void)noxtls_ecdsa_signature_init(&sig, FE);
    memcpy(sig.r, r, FE);
    memcpy(sig.s, s, FE);
    ok = (noxtls_ecc_point_validate_public(&key.Q, s_curve) == NOXTLS_RETURN_SUCCESS) &&
         (noxtls_ecdsa_verify_digest(&key, digest, digest_len, &sig) == NOXTLS_RETURN_SUCCESS);
    (void)noxtls_ecc_key_free(&key);
    return ok ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* NIST CAVP and Wycheproof records                                           */
/* ------------------------------------------------------------------------- */

static void test_vectors(void)
{
    static uint8_t f[7][128];
    size_t i;
    unsigned counts[7] = { 0U, 0U, 0U, 0U, 0U, 0U, 0U };

    for(i = 0U; i < (sizeof(s_p384_vectors) / sizeof(s_p384_vectors[0])); i++) {
        const char *p = s_p384_vectors[i];
        char kind[8];
        size_t klen = 0U;

        while((*p != ' ') && (klen < (sizeof(kind) - 1U))) {
            kind[klen] = *p;
            klen++;
            p++;
        }
        kind[klen] = '\0';

        if(strcmp(kind, "SIGVER") == 0) {
            /* digest qx qy r s result */
            const int dl = hex_field(&p, f[0], sizeof(f[0]));
            int ok;
            (void)hex_field(&p, f[1], FE); (void)hex_field(&p, f[2], FE);
            (void)hex_field(&p, f[3], FE); (void)hex_field(&p, f[4], FE);
            ok = verify_digest(f[1], f[2], f[0], (uint32_t)dl, f[3], f[4]);
            CHECK(ok == ((char_field(&p) == 'P') ? 1 : 0), "CAVP SigVer record %u", (unsigned)i);
            counts[0]++;
        } else if(strcmp(kind, "SIGGEN") == 0) {
            /* digest d qx qy k r s */
            const int dl = hex_field(&p, f[0], sizeof(f[0]));
            ecc_key_t key;
            ecc_point_t kg;
            ecdsa_signature_t sig;
            uint8_t rx[FE];
            (void)hex_field(&p, f[1], FE); (void)hex_field(&p, f[2], FE); (void)hex_field(&p, f[3], FE);
            (void)hex_field(&p, f[4], FE); (void)hex_field(&p, f[5], FE); (void)hex_field(&p, f[6], FE);
            memset(&key, 0, sizeof(key));
            CHECK(noxtls_ecc_key_import_private(&key, NOXTLS_ECC_SECP384R1, f[1], FE) == NOXTLS_RETURN_SUCCESS,
                  "CAVP SigGen import");
            CHECK((memcmp(key.Q.x, f[2], FE) == 0) && (memcmp(key.Q.y, f[3], FE) == 0), "CAVP SigGen Q = d G");
            /* r = (k G).x mod n */
            CHECK(mul(&kg, f[4], &s_curve->G), "CAVP SigGen k G");
            if(be_sub(rx, kg.x, s_n) != 0U) {
                memcpy(rx, kg.x, FE);
            }
            CHECK(memcmp(rx, f[5], FE) == 0, "CAVP SigGen r record %u", (unsigned)i);
            CHECK(verify_digest(f[2], f[3], f[0], (uint32_t)dl, f[5], f[6]) == 1, "CAVP SigGen (R, S) verifies");
            (void)noxtls_ecdsa_signature_init(&sig, FE);
            CHECK(noxtls_ecdsa_sign_digest(&key, f[0], (uint32_t)dl, &sig) == NOXTLS_RETURN_SUCCESS, "sign");
            CHECK(verify_digest(f[2], f[3], f[0], (uint32_t)dl, sig.r, sig.s) == 1, "own signature verifies");
            sig.s[FE - 1U] ^= 1U;
            CHECK(verify_digest(f[2], f[3], f[0], (uint32_t)dl, sig.r, sig.s) == 0, "modified signature rejected");
            (void)noxtls_ecc_key_free(&key);
            counts[1]++;
        } else if(strcmp(kind, "KEYPAIR") == 0) {
            ecc_key_t key;
            (void)hex_field(&p, f[0], FE); (void)hex_field(&p, f[1], FE); (void)hex_field(&p, f[2], FE);
            memset(&key, 0, sizeof(key));
            CHECK(noxtls_ecc_key_import_private(&key, NOXTLS_ECC_SECP384R1, f[0], FE) == NOXTLS_RETURN_SUCCESS,
                  "CAVP KeyPair import");
            CHECK((memcmp(key.Q.x, f[1], FE) == 0) && (memcmp(key.Q.y, f[2], FE) == 0),
                  "CAVP KeyPair record %u", (unsigned)i);
            (void)noxtls_ecc_key_free(&key);
            counts[2]++;
        } else if(strcmp(kind, "PKV") == 0) {
            ecc_point_t q;
            int ok;
            (void)hex_field(&p, f[0], FE); (void)hex_field(&p, f[1], FE);
            point_set(&q, f[0], f[1]);
            ok = noxtls_ecc_point_validate_public(&q, s_curve) == NOXTLS_RETURN_SUCCESS;
            CHECK(ok == (char_field(&p) == 'P'), "CAVP PKV record %u", (unsigned)i);
            counts[3]++;
        } else if(strcmp(kind, "CDH") == 0) {
            /* qcavsx qcavsy diut qiutx qiuty ziut */
            ecc_key_t key;
            ecc_point_t peer;
            uint8_t z[FE];
            uint32_t zl = FE;
            (void)hex_field(&p, f[0], FE); (void)hex_field(&p, f[1], FE); (void)hex_field(&p, f[2], FE);
            (void)hex_field(&p, f[3], FE); (void)hex_field(&p, f[4], FE); (void)hex_field(&p, f[5], FE);
            memset(&key, 0, sizeof(key));
            CHECK(noxtls_ecc_key_import_private(&key, NOXTLS_ECC_SECP384R1, f[2], FE) == NOXTLS_RETURN_SUCCESS,
                  "CAVP CDH import");
            CHECK((memcmp(key.Q.x, f[3], FE) == 0) && (memcmp(key.Q.y, f[4], FE) == 0), "CAVP CDH QIUT");
            point_set(&peer, f[0], f[1]);
            CHECK((noxtls_ecdh_compute_shared_secret(&key, &peer, z, &zl) == NOXTLS_RETURN_SUCCESS) &&
                  (zl == FE) && (memcmp(z, f[5], FE) == 0), "CAVP CDH ZIUT record %u", (unsigned)i);
            (void)noxtls_ecc_key_free(&key);
            counts[4]++;
        } else if(strcmp(kind, "WECDSA") == 0) {
            /* tcId qx qy digest der result */
            uint8_t tc[4];
            static uint8_t der[128];
            ecdsa_signature_t sig;
            int sl;
            int ok = 0;
            char res;
            (void)hex_field(&p, tc, sizeof(tc)); (void)hex_field(&p, f[0], FE); (void)hex_field(&p, f[1], FE);
            (void)hex_field(&p, f[2], FE);
            sl = hex_field(&p, der, sizeof(der));
            res = char_field(&p);
            (void)noxtls_ecdsa_signature_init(&sig, FE);
            if((sl > 0) && (noxtls_ecdsa_signature_parse_der(der, (uint32_t)sl, &sig, FE) == NOXTLS_RETURN_SUCCESS)) {
                ok = verify_digest(f[0], f[1], f[2], FE, sig.r, sig.s);
            }
            if(res == 'v') {
                CHECK(ok == 1, "Wycheproof ECDSA record %u: valid signature rejected", (unsigned)i);
            } else if(res == 'i') {
                CHECK(ok == 0, "Wycheproof ECDSA record %u: invalid signature accepted", (unsigned)i);
            } else {
                s_checks++;
            }
            counts[5]++;
        } else if(strcmp(kind, "WECDH") == 0) {
            /* tcId qx||qy private shared result */
            uint8_t tc[4];
            ecc_key_t key;
            ecc_point_t peer;
            uint8_t z[FE];
            uint32_t zl = FE;
            int ok;
            char res;
            (void)hex_field(&p, tc, sizeof(tc)); (void)hex_field(&p, f[0], 2U * FE); (void)hex_field(&p, f[1], FE);
            (void)hex_field(&p, f[2], FE);
            res = char_field(&p);
            memset(&key, 0, sizeof(key));
            CHECK(noxtls_ecc_key_import_private(&key, NOXTLS_ECC_SECP384R1, f[1], FE) == NOXTLS_RETURN_SUCCESS,
                  "Wycheproof ECDH import");
            point_set(&peer, f[0], &f[0][FE]);
            ok = (noxtls_ecdh_compute_shared_secret(&key, &peer, z, &zl) == NOXTLS_RETURN_SUCCESS) && (zl == FE);
            if(res == 'v') {
                CHECK(ok && (memcmp(z, f[2], FE) == 0), "Wycheproof ECDH record %u", (unsigned)i);
            } else if(res == 'i') {
                CHECK(!ok, "Wycheproof ECDH record %u: invalid public key accepted", (unsigned)i);
            } else {
                CHECK(!ok || (memcmp(z, f[2], FE) == 0), "Wycheproof ECDH record %u", (unsigned)i);
            }
            (void)noxtls_ecc_key_free(&key);
            counts[6]++;
        } else {
            CHECK(0, "unknown record %u", (unsigned)i);
        }
    }
    printf("[p384] vectors: CAVP SigVer %u SigGen %u KeyPair %u PKV %u CDH %u, Wycheproof ECDSA %u ECDH %u\n",
           counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6]);
}

/* ------------------------------------------------------------------------- */
/* Scalars and points where the windowed / comb additions degenerate          */
/* ------------------------------------------------------------------------- */

static void scalar_small(uint8_t *k, uint32_t v)
{
    memset(k, 0, FE);
    (void)be_add_small(k, v);
}

static void test_edges(void)
{
    ecc_point_t r;
    ecc_point_t e;
    ecc_point_t acc;
    ecc_point_t two_g;
    ecc_point_t inf;
    uint8_t k[FE];
    uint8_t k2[FE];
    uint8_t one[FE];
    uint8_t zero[FE];
    uint32_t i;

    scalar_small(one, 1U);
    memset(zero, 0, FE);
    (void)noxtls_ecc_point_init(&inf, FE);

    /* k G for k = 0 .. 80 by repeated affine addition; fixed base and variable base agree. */
    (void)noxtls_ecc_point_init(&acc, FE);
    scalar_small(k, 2U);
    CHECK(mul(&two_g, k, &s_curve->G), "2 G");
    for(i = 0U; i <= 80U; i++) {
        scalar_small(k, i);
        CHECK(mul(&r, k, &s_curve->G), "k G rc");
        CHECK(point_eq(&r, &acc), "k G for k = %u", (unsigned)i);
        if((i % 2U) == 0U) {
            /* (k / 2) * (2 G) through the variable-base path */
            scalar_small(k2, i / 2U);
            CHECK(mul(&e, k2, &two_g) && point_eq(&e, &acc), "(k / 2) (2 G) for k = %u", (unsigned)i);
        }
        /* n - k: the negation */
        memcpy(k2, s_n, FE);
        (void)be_sub_small(k2, i);
        CHECK(mul(&e, k2, &s_curve->G), "(n - k) G rc");
        CHECK((memcmp(e.x, acc.x, FE) == 0) && ((i == 0U) ? point_is_identity(&e) : (memcmp(e.y, acc.y, FE) != 0)),
              "(n - k) G for k = %u", (unsigned)i);
        /* n + k: the same point (scalars above n are accepted) */
        memcpy(k2, s_n, FE);
        (void)be_add_small(k2, i);
        CHECK(mul(&e, k2, &s_curve->G) && point_eq(&e, &acc), "(n + k) G for k = %u", (unsigned)i);
        CHECK(mul(&e, k2, &two_g), "(n + k) (2 G) rc");
        scalar_small(k, 2U * i);
        CHECK(mul(&r, k, &s_curve->G) && point_eq(&e, &r), "(n + k) (2 G) for k = %u", (unsigned)i);
        /* muladd: 1 * G + (k - 1) * G, k * G + 0, G + (n - 1) G */
        if(i >= 1U) {
            scalar_small(k2, i - 1U);
            CHECK(muladd(&e, one, &s_curve->G, k2, &s_curve->G) && point_eq(&e, &acc), "G + (k - 1) G, k = %u", (unsigned)i);
            scalar_small(k, i);
            CHECK(muladd(&e, k, &s_curve->G, zero, &two_g) && point_eq(&e, &acc), "k G + 0, k = %u", (unsigned)i);
            CHECK(muladd(&e, zero, &two_g, k, &s_curve->G) && point_eq(&e, &acc), "0 + k G, k = %u", (unsigned)i);
        }
        /* acc += G (affine API) */
        if(i == 0U) {
            acc = s_curve->G;
        } else {
            ecc_point_t next;
            (void)noxtls_ecc_point_init(&next, FE);
            CHECK(noxtls_ecc_point_add(&next, &acc, &s_curve->G, s_curve) == NOXTLS_RETURN_SUCCESS, "affine add");
            acc = next;
        }
    }

    /* The top of the scalar range. */
    memset(k, 0xFF, FE);
    for(i = 0U; i < 8U; i++) {
        /* (2^384 - 1 - i) G = (2^384 - 1 - i - n) G */
        memset(k, 0xFF, FE);
        (void)be_sub_small(k, i);
        (void)be_sub(k2, k, s_n);
        CHECK(mul(&r, k, &s_curve->G) && mul(&e, k2, &s_curve->G) && point_eq(&r, &e), "(2^384 - 1 - %u) G", (unsigned)i);
        CHECK(mul(&r, k, &two_g) && mul(&e, k2, &two_g) && point_eq(&r, &e), "(2^384 - 1 - %u) (2 G)", (unsigned)i);
    }

    /* Comb columns: k = n + 2 e and n - 2 e for e a single comb bit position (multiples of 64 and 96). */
    for(i = 0U; i < 384U; i += 32U) {
        uint8_t ebit[FE];
        memset(ebit, 0, FE);
        ebit[FE - 1U - (i / 8U)] = 1U;                       /* e = 2^i */
        (void)be_add(k2, ebit, ebit);                        /* 2 e */
        if(be_add(k, s_n, k2) == 0U) {
            CHECK(mul(&r, k, &s_curve->G) && mul(&e, k2, &s_curve->G) && point_eq(&r, &e), "(n + 2^%u) G", (unsigned)(i + 1U));
            CHECK(mul(&r, k, &two_g) && mul(&e, k2, &two_g) && point_eq(&r, &e), "(n + 2^%u) (2 G)", (unsigned)(i + 1U));
        }
        (void)be_sub(k, s_n, k2);
        CHECK(mul(&r, k, &s_curve->G) && mul(&e, k2, &s_curve->G) &&
              (memcmp(r.x, e.x, FE) == 0) && (memcmp(r.y, e.y, FE) != 0), "(n - 2^%u) G", (unsigned)(i + 1U));
    }

    /* Identity handling. */
    memset(k, 0x5A, FE);
    CHECK(mul(&r, k, &inf) && point_is_identity(&r), "k O");
    CHECK(mul(&r, zero, &s_curve->G) && point_is_identity(&r), "0 G");
    CHECK(mul(&r, s_n, &s_curve->G) && point_is_identity(&r), "n G");
    CHECK(mul(&r, s_n, &two_g) && point_is_identity(&r), "n (2 G)");
    CHECK(muladd(&r, k, &inf, k, &inf) && point_is_identity(&r), "k O + k O");
    memcpy(k2, s_n, FE);
    (void)be_sub_small(k2, 1U);
    CHECK(muladd(&r, one, &s_curve->G, k2, &s_curve->G) && point_is_identity(&r), "G + (n - 1) G");
    CHECK(muladd(&r, one, &two_g, k2, &two_g) && point_is_identity(&r), "2G + (n - 1) 2G");
    CHECK(muladd(&r, one, &s_curve->G, one, &s_curve->G) && point_eq(&r, &two_g), "G + G");
    /* u1 G + u2 Q with Q = G and with Q = -G */
    {
        ecc_point_t neg_g;
        uint8_t three[FE];
        uint8_t five[FE];
        scalar_small(three, 3U);
        scalar_small(five, 5U);
        memcpy(k2, s_n, FE);
        (void)be_sub_small(k2, 1U);
        CHECK(mul(&neg_g, k2, &s_curve->G), "-G");
        CHECK(muladd(&r, five, &s_curve->G, three, &neg_g) && point_eq(&r, &two_g), "5 G + 3 (-G)");
        CHECK(muladd(&r, three, &s_curve->G, three, &neg_g) && point_is_identity(&r), "3 G + 3 (-G)");
        CHECK(muladd(&r, three, &neg_g, five, &s_curve->G) && point_eq(&r, &two_g), "3 (-G) + 5 G");
    }
}

/* ------------------------------------------------------------------------- */
/* Fingerprint of a pseudo-random sequence (reference: gen_ecc_p384_vectors.py) */
/* ------------------------------------------------------------------------- */

/* The fingerprint hashes with SHA-384, which some profiles leave out. */
#if NOXTLS_FEATURE_SHA384
static uint64_t s_fp_state = 0x5033383446415354ULL;

static uint64_t fp_next(void)
{
    uint64_t z;

    s_fp_state += 0x9E3779B97F4A7C15ULL;
    z = s_fp_state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void fp_scalar(uint8_t *k, uint32_t mode)
{
    uint8_t raw[FE];
    uint32_t i;
    uint32_t j;
    uint32_t small;

    for(i = 0U; i < 6U; i++) {
        const uint64_t v = fp_next();
        for(j = 0U; j < 8U; j++) {
            raw[(8U * i) + j] = (uint8_t)(v >> (56U - (8U * j)));
        }
    }
    small = (uint32_t)raw[47] | ((uint32_t)raw[46] << 8U);
    switch(mode) {
    case 1U:
        scalar_small(k, small);
        break;
    case 2U:
        memcpy(k, s_n, FE);
        (void)be_sub_small(k, small);
        break;
    case 3U:
        memset(k, 0xFF, FE);
        (void)be_sub_small(k, small);
        break;
    case 4U:
        memcpy(k, s_n, FE);
        (void)be_add_small(k, small);
        break;
    case 5U:
        memset(k, 0, FE);
        memcpy(&k[25], raw, 23U);       /* raw >> 200 */
        break;
    default:
        memcpy(k, raw, FE);
        break;
    }
}

static void test_fingerprint(void)
{
    noxtls_sha512_ctx_t sha;
    ecc_point_t pt = s_curve->G;
    ecc_point_t r1;
    ecc_point_t r2;
    ecc_point_t r3;
    uint8_t k[FE];
    uint8_t k2[FE];
    uint8_t digest[64];
    uint8_t expect[FE];
    const char *hex = ECC_P384_FP_SHA384;
    uint32_t i;

    (void)noxtls_sha512_init(&sha, NOXTLS_HASH_SHA_384);
    for(i = 0U; i < ECC_P384_FP_STEPS; i++) {
        fp_scalar(k, i % 8U);
        fp_scalar(k2, (i / 8U) % 8U);
        CHECK(mul(&r1, k, &pt), "fingerprint k P");
        CHECK(mul(&r2, k, &s_curve->G), "fingerprint k G");
        CHECK(muladd(&r3, k2, &s_curve->G, k, &pt), "fingerprint k2 G + k P");
        (void)noxtls_sha512_update(&sha, r1.x, FE);
        (void)noxtls_sha512_update(&sha, r1.y, FE);
        (void)noxtls_sha512_update(&sha, r2.x, FE);
        (void)noxtls_sha512_update(&sha, r2.y, FE);
        (void)noxtls_sha512_update(&sha, r3.x, FE);
        (void)noxtls_sha512_update(&sha, r3.y, FE);
        if(!point_is_identity(&r1)) {
            pt = r1;
        } else {
            pt = s_curve->G;
        }
    }
    (void)noxtls_sha512_finish(&sha, digest);
    CHECK(hex_field(&hex, expect, FE) == (int)FE, "fingerprint constant");
    CHECK(memcmp(digest, expect, FE) == 0, "fingerprint of %u steps differs from the reference", (unsigned)ECC_P384_FP_STEPS);
}
#endif /* NOXTLS_FEATURE_SHA384 */

/* ------------------------------------------------------------------------- */
/* Key generation, ECDH and ECDSA round trips                                 */
/* ------------------------------------------------------------------------- */

static void test_round_trips(void)
{
    uint32_t i;

    for(i = 0U; i < 4U; i++) {
        ecc_key_t a;
        ecc_key_t b;
        ecc_point_t q;
        uint8_t za[FE];
        uint8_t zb[FE];
        uint8_t digest[FE];
        uint8_t sum[FE];
        uint32_t la = FE;
        uint32_t lb = FE;
        ecdsa_signature_t sig;

        memset(&a, 0, sizeof(a));
        memset(&b, 0, sizeof(b));
        CHECK(noxtls_ecc_key_generate(&a, NOXTLS_ECC_SECP384R1) == NOXTLS_RETURN_SUCCESS, "keygen a");
        CHECK(noxtls_ecc_key_generate(&b, NOXTLS_ECC_SECP384R1) == NOXTLS_RETURN_SUCCESS, "keygen b");
        CHECK(noxtls_ecc_point_validate_public(&a.Q, s_curve) == NOXTLS_RETURN_SUCCESS, "generated key on curve");
        CHECK(noxtls_ecdh_compute_shared_secret(&a, &b.Q, za, &la) == NOXTLS_RETURN_SUCCESS, "ecdh a");
        CHECK(noxtls_ecdh_compute_shared_secret(&b, &a.Q, zb, &lb) == NOXTLS_RETURN_SUCCESS, "ecdh b");
        CHECK((la == FE) && (lb == FE) && (memcmp(za, zb, FE) == 0), "ecdh agreement");
        /* (da + db) G = Qa + Qb through muladd(1, Qa, 1, Qb) */
        scalar_add_mod_n(sum, a.d, b.d);
        {
            uint8_t one[FE];
            ecc_point_t s;
            scalar_small(one, 1U);
            CHECK(mul(&q, sum, &s_curve->G), "(da + db) G");
            CHECK(muladd(&s, one, &a.Q, one, &b.Q) && point_eq(&s, &q), "Qa + Qb");
        }
        memset(digest, (int)(0x40U + i), sizeof(digest));
        (void)noxtls_ecdsa_signature_init(&sig, FE);
        CHECK(noxtls_ecdsa_sign_digest(&a, digest, sizeof(digest), &sig) == NOXTLS_RETURN_SUCCESS, "sign");
        CHECK(noxtls_ecdsa_verify_digest(&a, digest, sizeof(digest), &sig) == NOXTLS_RETURN_SUCCESS, "verify");
        CHECK(noxtls_ecdsa_verify_digest(&b, digest, sizeof(digest), &sig) != NOXTLS_RETURN_SUCCESS, "verify, wrong key");
        digest[5] ^= 0x10U;
        CHECK(noxtls_ecdsa_verify_digest(&a, digest, sizeof(digest), &sig) != NOXTLS_RETURN_SUCCESS, "verify, wrong digest");
        (void)noxtls_ecc_key_free(&a);
        (void)noxtls_ecc_key_free(&b);
    }
}

#if defined(NOXTLS_PQ_TEST_ARM)
/* Bare-metal image: deterministic test entropy, and stack / heap probes of target_rt.c. */
uint32_t pq_arm_probe_begin(void);
void pq_arm_probe_end(uint32_t mark, uint32_t *stack_bytes, uint32_t *heap_bytes);

static noxtls_return_t test_entropy_cb(uint8_t *out, uint32_t len)
{
    static uint64_t state = 0x6A09E667F3BCC908ULL;
    uint32_t i;

    for(i = 0U; i < len; i++) {
        state = (state * 6364136223846793005ULL) + 1442695040888963407ULL;
        out[i] = (uint8_t)(state >> 56U);
    }
    return NOXTLS_RETURN_SUCCESS;
}

static void probe_end(uint32_t mark, const char *label)
{
    uint32_t stack_bytes = 0U;
    uint32_t heap_bytes = 0U;

    pq_arm_probe_end(mark, &stack_bytes, &heap_bytes);
    printf("[probe] p384 %s stack=%lu heap=%lu\n", label, (unsigned long)stack_bytes, (unsigned long)heap_bytes);
}

static void test_probes(void)
{
    ecc_key_t a;
    ecc_key_t b;
    uint8_t z[FE];
    uint8_t digest[FE];
    uint32_t zl = FE;
    ecdsa_signature_t sig;
    uint32_t mark;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    memset(digest, 0x33, sizeof(digest));
    mark = pq_arm_probe_begin();
    CHECK(noxtls_ecc_key_generate(&a, NOXTLS_ECC_SECP384R1) == NOXTLS_RETURN_SUCCESS, "probe keygen");
    probe_end(mark, "keygen");
    CHECK(noxtls_ecc_key_generate(&b, NOXTLS_ECC_SECP384R1) == NOXTLS_RETURN_SUCCESS, "probe keygen");
    mark = pq_arm_probe_begin();
    CHECK(noxtls_ecdh_compute_shared_secret(&a, &b.Q, z, &zl) == NOXTLS_RETURN_SUCCESS, "probe ecdh");
    probe_end(mark, "ecdh");
    (void)noxtls_ecdsa_signature_init(&sig, FE);
    mark = pq_arm_probe_begin();
    CHECK(noxtls_ecdsa_sign_digest(&a, digest, sizeof(digest), &sig) == NOXTLS_RETURN_SUCCESS, "probe sign");
    probe_end(mark, "sign");
    mark = pq_arm_probe_begin();
    CHECK(noxtls_ecdsa_verify_digest(&a, digest, sizeof(digest), &sig) == NOXTLS_RETURN_SUCCESS, "probe verify");
    probe_end(mark, "verify");
    (void)noxtls_ecc_key_free(&a);
    (void)noxtls_ecc_key_free(&b);
}
#endif /* NOXTLS_PQ_TEST_ARM */

int main(void)
{
#if defined(NOXTLS_PQ_TEST_ARM)
    noxtls_drbg_set_entropy_callback(test_entropy_cb);
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM);
#endif
    s_curve = noxtls_ecc_curve_get(NOXTLS_ECC_SECP384R1);
    if(s_curve == NULL) {
        printf("ecc_p384_test: SKIP (secp384r1 disabled)\n");
        return 0;
    }
    test_vectors();
    test_edges();
#if NOXTLS_FEATURE_SHA384
    test_fingerprint();
#endif
    test_round_trips();
#if defined(NOXTLS_PQ_TEST_ARM)
    test_probes();
#endif
    printf("ecc_p384_test: %u checks, %u failures\n", s_checks, s_failures);
    if(s_failures == 0U) {
        printf("ecc_p384_test: PASS\n");
        return 0;
    }
    printf("ecc_p384_test: FAIL\n");
    return 1;
}
