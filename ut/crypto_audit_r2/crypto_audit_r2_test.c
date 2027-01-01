/*
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Round 2 security audit regression suite covering PQC, core asymmetric/symmetric
 * cryptography, and firmware boot policy fixes (NX-B24..B27, NX-B44, NX-B50,
 * NX-B55, NX-B56, NX-B58).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noxtls_config.h"
#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "encryption/aes/noxtls_aes.h"
#include "encryption/aes/noxtls_aes_gcm.h"
#include "encryption/aes/noxtls_aes_ccm.h"
#include "encryption/chacha20/noxtls_chacha20.h"
#include "pkc/rsa/noxtls_rsa.h"
#include "pkc/dsa/noxtls_dsa.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdh/noxtls_ecdh.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "pkc/ed25519/noxtls_ed25519.h"
#include "pkc/ed448/noxtls_ed448.h"
#include "pkc/x25519/noxtls_x25519.h"
#include "pkc/x448/noxtls_x448.h"
#include "pkc/rsa/noxtls_bignum.h"
#if NOXTLS_FEATURE_XMSS
#include "pkc/xmss/noxtls_xmss.h"
#endif
#if NOXTLS_FEATURE_ML_KEM
#include "pkc/mlkem/noxtls_mlkem.h"
#endif
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif
#if NOXTLS_FEATURE_HQC
#include "pkc/hqc/noxtls_hqc.h"
#endif
#if NOXTLS_FEATURE_FALCON
#include "pkc/falcon/noxtls_falcon.h"
#endif
#if NOXTLS_FEATURE_FIRMWARE_VERIFY
#include "pkc/firmware/noxtls_firmware.h"
#endif

static int g_failures = 0;

static void check(int cond, const char *name)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", name);
        g_failures += 1;
    }
}

static int is_all_byte(const uint8_t *buf, size_t len, uint8_t v)
{
    size_t i;
    for (i = 0U; i < len; i += 1U) {
        if (buf[i] != v) {
            return 0;
        }
    }
    return 1;
}

/* =========================================================================
 * NX-B25: XMSS BDS state tampered k must not read/write out of bounds
 * ========================================================================= */
#if NOXTLS_FEATURE_XMSS && NOXTLS_XMSS_ENABLE_SIGN
static noxtls_return_t xmss_dummy_persist(void *user, const uint8_t *sk, uint32_t sk_len)
{
    (void)user;
    (void)sk;
    (void)sk_len;
    return NOXTLS_RETURN_SUCCESS;
}

static void test_xmss_bds_tampered_k(void)
{
    const noxtls_xmss_param_t param = NOXTLS_XMSS_SHA2_10_256;
    uint8_t seed[96];
    uint8_t pk[NOXTLS_XMSS_MAX_PUBLIC_KEY_LEN];
    uint8_t sk[NOXTLS_XMSS_MAX_SECRET_KEY_LEN];
    uint8_t sig[NOXTLS_XMSS_MAX_SIGNATURE_LEN];
    uint32_t pk_len = noxtls_xmss_public_key_len(param);
    uint32_t sk_len = noxtls_xmss_secret_key_len(param);
    uint32_t sig_len = noxtls_xmss_signature_len(param);
    uint32_t bds_len = noxtls_xmss_traversal_state_len(param, 0U);
    uint8_t *guarded = NULL;
    noxtls_xmss_signer_t signer;
    const uint8_t msg[] = "xmss-bds-tamper-k-test";
    uint32_t out_len = sig_len;
    uint32_t i;

    check((pk_len > 0U) && (sk_len > 0U) && (sig_len > 0U) && (bds_len > 16U),
          "xmss: param lengths valid");
    for (i = 0U; i < sizeof(seed); i += 1U) {
        seed[i] = (uint8_t)(i + 1U);
    }
    check(noxtls_xmss_keygen_from_seed(param, seed, sizeof(seed), pk, pk_len, sk, sk_len) == NOXTLS_RETURN_SUCCESS,
          "xmss: keygen_from_seed");
    check(noxtls_xmss_signer_init(&signer, param, sk, sk_len, xmss_dummy_persist, NULL, 1U) == NOXTLS_RETURN_SUCCESS,
          "xmss: signer_init");

    /* Allocate BDS buffer + 64-byte canary immediately following it. */
    guarded = (uint8_t *)malloc((size_t)bds_len + 64U);
    check(guarded != NULL, "xmss: alloc guarded BDS");
    if (guarded != NULL) {
        memset(guarded, 0, (size_t)bds_len);
        memset(&guarded[bds_len], 0xA5, 64U);
        check(noxtls_xmss_signer_attach_traversal(&signer, guarded, bds_len, 0U) == NOXTLS_RETURN_SUCCESS,
              "xmss: attach_traversal(k=0)");

        /* Corrupt stored k at header offset 8 from 0 to 8 (would require a much larger buffer). */
        guarded[8] = 8U;
        out_len = sig_len;
        check(noxtls_xmss_sign_stateful(&signer, msg, (uint32_t)(sizeof(msg) - 1U), sig, &out_len) == NOXTLS_RETURN_SUCCESS,
              "xmss: sign succeeds safely after BDS k tamper");
        check(is_all_byte(&guarded[bds_len], 64U, 0xA5U),
              "xmss: BDS canary intact (no OOB write on tampered k)");
        check(noxtls_xmss_verify(param, pk, msg, (uint32_t)(sizeof(msg) - 1U), sig, out_len) == NOXTLS_RETURN_SUCCESS,
              "xmss: signature verifies after BDS fallback");

        noxtls_xmss_signer_free(&signer);
        free(guarded);
    }
}
#endif

/* =========================================================================
 * NX-B50: X25519 & X448 all-zero shared secret rejection
 * ========================================================================= */
static void test_x25519_x448_all_zero_reject(void)
{
#if NOXTLS_FEATURE_X25519
    {
        uint8_t priv[NOXTLS_X25519_KEY_SIZE];
        uint8_t pub[NOXTLS_X25519_KEY_SIZE];
        uint8_t ss[NOXTLS_X25519_KEY_SIZE];
        uint8_t zero_peer[NOXTLS_X25519_KEY_SIZE];
        uint8_t low_order_peer[NOXTLS_X25519_KEY_SIZE] = {
            0xE0U, 0xEBU, 0x7AU, 0x7CU, 0x3BU, 0x41U, 0xB8U, 0xAEU,
            0x16U, 0x56U, 0xE3U, 0xFAU, 0xF1U, 0x9FU, 0xC4U, 0x6AU,
            0xDAU, 0x09U, 0x8DU, 0xEBU, 0x9CU, 0x32U, 0xB1U, 0xFDU,
            0x86U, 0x62U, 0x05U, 0x16U, 0x5FU, 0x49U, 0xB8U, 0x00U
        };

        memset(zero_peer, 0, sizeof(zero_peer));
        check(noxtls_x25519_generate_key(priv, pub) == NOXTLS_RETURN_SUCCESS, "x25519: keygen");
        check(noxtls_x25519_shared_secret(priv, pub, ss) == NOXTLS_RETURN_SUCCESS, "x25519: valid shared secret");

        memset(ss, 0xCC, sizeof(ss));
        check(noxtls_x25519_shared_secret(priv, zero_peer, ss) == NOXTLS_RETURN_BAD_DATA,
              "x25519: all-zero peer rejected");
        check(is_all_byte(ss, sizeof(ss), 0U), "x25519: shared secret wiped on all-zero peer");

        memset(ss, 0xCC, sizeof(ss));
        check(noxtls_x25519_shared_secret(priv, low_order_peer, ss) == NOXTLS_RETURN_BAD_DATA,
              "x25519: small-order peer rejected");
        check(is_all_byte(ss, sizeof(ss), 0U), "x25519: shared secret wiped on small-order peer");
    }
#endif
#if NOXTLS_FEATURE_X448
    {
        uint8_t priv[NOXTLS_X448_KEY_SIZE];
        uint8_t pub[NOXTLS_X448_KEY_SIZE];
        uint8_t ss[NOXTLS_X448_KEY_SIZE];
        uint8_t zero_peer[NOXTLS_X448_KEY_SIZE];
        uint8_t one_peer[NOXTLS_X448_KEY_SIZE];

        memset(zero_peer, 0, sizeof(zero_peer));
        memset(one_peer, 0, sizeof(one_peer));
        one_peer[0] = 1U;
        check(noxtls_x448_generate_key(priv, pub) == NOXTLS_RETURN_SUCCESS, "x448: keygen");
        check(noxtls_x448_shared_secret(priv, pub, ss) == NOXTLS_RETURN_SUCCESS, "x448: valid shared secret");

        memset(ss, 0xCC, sizeof(ss));
        check(noxtls_x448_shared_secret(priv, zero_peer, ss) == NOXTLS_RETURN_BAD_DATA,
              "x448: all-zero peer rejected");
        check(is_all_byte(ss, sizeof(ss), 0U), "x448: shared secret wiped on all-zero peer");

        memset(ss, 0xCC, sizeof(ss));
        check(noxtls_x448_shared_secret(priv, one_peer, ss) == NOXTLS_RETURN_BAD_DATA,
              "x448: order-2 peer (u=1) rejected");
        check(is_all_byte(ss, sizeof(ss), 0U), "x448: shared secret wiped on order-2 peer");
    }
#endif
}

/* =========================================================================
 * NX-B27 & NX-B50: AES-GCM CT default & NULL AAD with aad_len > 0 rejection
 * ========================================================================= */
static void test_aes_gcm_hardening(void)
{
#if NOXTLS_FEATURE_AES_GCM
    uint8_t key[16] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U };
    uint8_t iv[12] = { 0xA0U, 0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U, 0xA6U, 0xA7U, 0xA8U, 0xA9U, 0xAAU, 0xABU };
    uint8_t pt[16] = "hello gcm audit!";
    uint8_t ct[16];
    uint8_t dec[16];
    uint8_t tag[16];

    /* GHASH uses the 4-bit table by default; the table-free multiply is an explicit option. */
    check((NOXTLS_GCM_TABLE_BITS == 4) || (NOXTLS_GCM_TABLE_BITS == 0), "aes_gcm: NOXTLS_GCM_TABLE_BITS is 4 (default) or 0");
    check(noxtls_aes_gcm_encrypt(key, NOXTLS_AES_128_BIT, iv, NULL, 8U, pt, sizeof(pt), ct, tag) != NOXTLS_RETURN_SUCCESS,
          "aes_gcm: encrypt rejects NULL aad with aad_len > 0");
    check(noxtls_aes_gcm_encrypt(key, NOXTLS_AES_128_BIT, iv, NULL, 0U, pt, sizeof(pt), ct, tag) == NOXTLS_RETURN_SUCCESS,
          "aes_gcm: encrypt allows NULL aad with aad_len == 0");
    check(noxtls_aes_gcm_decrypt(key, NOXTLS_AES_128_BIT, iv, NULL, 8U, ct, sizeof(ct), tag, dec) != NOXTLS_RETURN_SUCCESS,
          "aes_gcm: decrypt rejects NULL aad with aad_len > 0");
    check(noxtls_aes_gcm_decrypt(key, NOXTLS_AES_128_BIT, iv, NULL, 0U, ct, sizeof(ct), tag, dec) == NOXTLS_RETURN_SUCCESS,
          "aes_gcm: decrypt succeeds with NULL aad and aad_len == 0");
    check(memcmp(pt, dec, sizeof(pt)) == 0, "aes_gcm: round-trip matches");
#endif
}

/* =========================================================================
 * NX-B50: ChaCha20 32-bit counter range & wrap-around rejection
 * ========================================================================= */
static void test_chacha20_counter_overflow(void)
{
#if NOXTLS_FEATURE_CHACHA20
    uint8_t key[NOXTLS_CHACHA20_KEY_SIZE];
    uint8_t nonce[NOXTLS_CHACHA20_NONCE_SIZE];
    uint8_t in[80];
    uint8_t out[80];
    noxtls_chacha20_context_t ctx;

    memset(key, 0x11, sizeof(key));
    memset(nonce, 0x22, sizeof(nonce));
    memset(in, 0x33, sizeof(in));

    check(noxtls_chacha20_init(&ctx, key, nonce, (uint64_t)UINT32_MAX + 1ULL) == NOXTLS_RETURN_INVALID_PARAM,
          "chacha20: init rejects counter > UINT32_MAX");
    check(noxtls_chacha20_encrypt(key, nonce, (uint64_t)UINT32_MAX + 1ULL, in, 16U, out) == NOXTLS_RETURN_INVALID_PARAM,
          "chacha20: encrypt rejects counter > UINT32_MAX");

    /* Block 0xFFFFFFFF: 64 bytes succeed, byte 65 must fail closed and wipe output. */
    check(noxtls_chacha20_init(&ctx, key, nonce, (uint64_t)UINT32_MAX) == NOXTLS_RETURN_SUCCESS,
          "chacha20: init accepts counter == UINT32_MAX");
    check(noxtls_chacha20_process(&ctx, in, out, 64U) == NOXTLS_RETURN_SUCCESS,
          "chacha20: final 64-byte block at counter == UINT32_MAX succeeds");
    out[0] = 0xEEU;
    check(noxtls_chacha20_process(&ctx, in, out, 1U) == NOXTLS_RETURN_INVALID_PARAM,
          "chacha20: streaming process past UINT32_MAX fails closed");
    check(out[0] == 0U, "chacha20: output wiped on counter exhaustion");

    memset(out, 0xEE, sizeof(out));
    check(noxtls_chacha20_encrypt(key, nonce, (uint64_t)UINT32_MAX, in, 65U, out) == NOXTLS_RETURN_INVALID_PARAM,
          "chacha20: one-shot encrypt crossing UINT32_MAX fails closed");
    check(is_all_byte(out, 65U, 0U), "chacha20: one-shot output wiped on counter wrap");
#endif
}

/* =========================================================================
 * NX-B27 & NX-B50: RSA key validation, Miller-Rabin, and FIPS 186-5 checks
 * ========================================================================= */
static void test_rsa_hardening(void)
{
#if NOXTLS_FEATURE_RSA
    rsa_key_t k;
    uint8_t tiny_n[1] = { 0x03U };
    uint8_t padded_tiny_n[256];
    uint8_t e65537[3] = { 0x01U, 0x00U, 0x01U };
    uint8_t pt[16] = "rsa-r2-test-msg!";
    uint8_t ct[256];
    uint8_t dec[256];
    uint32_t ct_len = sizeof(ct);
    uint32_t dec_len = sizeof(dec);

    check(NOXTLS_RSA_MILLER_RABIN_ITERATIONS_SMALL >= 40U, "rsa: M-R small iterations >= 40");
    check(NOXTLS_RSA_MILLER_RABIN_ITERATIONS_LARGE >= 40U, "rsa: M-R large iterations >= 40");

    /* Non-multiple of 16 bits rejected by noxtls_rsa_key_init. */
    check(noxtls_rsa_key_init(&k, (rsa_key_size_t)1032U) == NOXTLS_RETURN_FAILED,
          "rsa: init rejects non-multiple-of-16 bit size (1032)");

    /* Tiny modulus rejected by noxtls_rsa_key_init_public (bare and zero-padded). */
    check(noxtls_rsa_key_init_public(&k, RSA_2048_BIT, tiny_n, sizeof(tiny_n), e65537, 3U) == NOXTLS_RETURN_INVALID_PARAM,
          "rsa: init_public rejects tiny modulus n=3");
    memset(padded_tiny_n, 0, sizeof(padded_tiny_n));
    padded_tiny_n[255] = 0x03U;
    check(noxtls_rsa_key_init_public(&k, RSA_2048_BIT, padded_tiny_n, sizeof(padded_tiny_n), e65537, 3U) == NOXTLS_RETURN_INVALID_PARAM,
          "rsa: init_public rejects zero-padded tiny modulus");

    /* Hand-built key with sub-1024-bit modulus rejected by noxtls_rsa_encrypt. */
    memset(&k, 0, sizeof(k));
    k.key_size = 256U;
    k.key_bytes = 32U;
    k.n = padded_tiny_n;
    k.e = e65537;
    k.e_len = 3U;
    padded_tiny_n[0] = 0x80U;
    padded_tiny_n[31] = 0x01U;
    check(noxtls_rsa_encrypt(&k, pt, sizeof(pt), ct, &ct_len) == NOXTLS_RETURN_INVALID_PARAM,
          "rsa: encrypt rejects hand-built <1024-bit modulus");

    /* Generate a 1024-bit RSA key with 40-round random M-R and verify FIPS 186-5 bounds + round-trip. */
    check(noxtls_rsa_key_generate(&k, RSA_1024_BIT) == NOXTLS_RETURN_SUCCESS,
          "rsa: key_generate(1024) succeeds with hardened M-R and FIPS 186-5 checks");
    if (k.n != NULL) {
        uint8_t diff[64];
        uint32_t top_hi = 0U;
        uint32_t d_hi = 0U;
        uint32_t i;
        int cmp_pq = noxtls_bn_cmp(k.p, k.q, 64U);
        check(cmp_pq != 0, "rsa: p != q");
        if (cmp_pq > 0) {
            (void)noxtls_bn_sub(diff, k.p, k.q, 64U);
        } else {
            (void)noxtls_bn_sub(diff, k.q, k.p, 64U);
        }
        for (i = 0U; i < 12U; i += 1U) {
            top_hi |= (uint32_t)diff[i];
        }
        top_hi |= (uint32_t)(diff[12] & 0xF0U);
        check(top_hi != 0U, "rsa: |p - q| > 2^(512 - 100)");
        for (i = 0U; i < 64U; i += 1U) {
            d_hi |= (uint32_t)k.d[i];
        }
        check(d_hi != 0U, "rsa: d > 2^512");

        ct_len = sizeof(ct);
        dec_len = sizeof(dec);
        check(noxtls_rsa_encrypt(&k, pt, sizeof(pt), ct, &ct_len) == NOXTLS_RETURN_SUCCESS,
              "rsa: encrypt with generated key");
        check(noxtls_rsa_decrypt(&k, ct, ct_len, dec, &dec_len) == NOXTLS_RETURN_SUCCESS,
              "rsa: decrypt with generated key");
        check((dec_len == sizeof(pt)) && (memcmp(pt, dec, sizeof(pt)) == 0),
              "rsa: encrypt/decrypt round-trip matches");
        (void)noxtls_rsa_key_free(&k);
    }
#endif
}

/* =========================================================================
 * NX-B50: AES-XTS identical Key1 == Key2 rejection
 * ========================================================================= */
static void test_aes_xts_identical_keys(void)
{
#if NOXTLS_FEATURE_AES_XTS
    uint8_t k1[16] = { 0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U,
                       0x18U, 0x19U, 0x1AU, 0x1BU, 0x1CU, 0x1DU, 0x1EU, 0x1FU };
    uint8_t k2[16] = { 0x20U, 0x21U, 0x22U, 0x23U, 0x24U, 0x25U, 0x26U, 0x27U,
                       0x28U, 0x29U, 0x2AU, 0x2BU, 0x2CU, 0x2DU, 0x2EU, 0x2FU };
    uint8_t tweak[16] = { 1U };
    uint8_t pt[32] = "0123456789abcdef0123456789abcdef";
    uint8_t ct[32];
    uint8_t dec[32];

    check(noxtls_aes_xts_encrypt(k1, k1, pt, sizeof(pt), tweak, ct, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_INVALID_PARAM,
          "aes_xts: encrypt rejects Key1 == Key2");
    check(noxtls_aes_xts_decrypt(k1, k1, pt, sizeof(pt), tweak, dec, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_INVALID_PARAM,
          "aes_xts: decrypt rejects Key1 == Key2");
    check(noxtls_aes_xts_encrypt(k1, k2, pt, sizeof(pt), tweak, ct, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_SUCCESS,
          "aes_xts: encrypt succeeds with distinct keys");
    check(noxtls_aes_xts_decrypt(k1, k2, ct, sizeof(ct), tweak, dec, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_SUCCESS,
          "aes_xts: decrypt succeeds with distinct keys");
    check(memcmp(pt, dec, sizeof(pt)) == 0, "aes_xts: round-trip matches");
#endif
}

/* =========================================================================
 * NX-B50: DSA verify parameter & weak public key validation
 * ========================================================================= */
static void test_dsa_verify_validation(void)
{
#if NOXTLS_FEATURE_DSA
    dsa_key_t key;
    dsa_signature_t sig;
    uint8_t p[128];
    uint8_t q[20];
    uint8_t g[128];
    uint8_t y[128];
    const uint8_t msg[] = "dsa-verify-validation";

    memset(p, 0, sizeof(p));
    memset(q, 0, sizeof(q));
    memset(g, 0, sizeof(g));
    memset(y, 0, sizeof(y));
    p[0] = 0x80U; p[127] = 0x01U;
    q[0] = 0x80U; q[19] = 0x01U;
    g[127] = 0x02U;
    y[127] = 0x01U; /* weak y = 1 */

    (void)noxtls_dsa_signature_init(&sig, sizeof(q));
    sig.r[19] = 1U;
    sig.s[19] = 1U;

    /* NULL p/q/g must return NOXTLS_RETURN_NULL without crashing. */
    memset(&key, 0, sizeof(key));
    key.p_len = sizeof(p);
    key.q_len = sizeof(q);
    key.y = y;
    check(noxtls_dsa_verify(&key, msg, (uint32_t)(sizeof(msg) - 1U), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_NULL,
          "dsa: verify rejects NULL p/q/g");

    /* Weak y = 1, y = 0, y = p, g = 1, even p must return NOXTLS_RETURN_FAILED. */
    key.p = p;
    key.q = q;
    key.g = g;
    key.y = y;
    check(noxtls_dsa_verify(&key, msg, (uint32_t)(sizeof(msg) - 1U), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_FAILED,
          "dsa: verify rejects y = 1");
    y[127] = 0x00U;
    check(noxtls_dsa_verify(&key, msg, (uint32_t)(sizeof(msg) - 1U), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_FAILED,
          "dsa: verify rejects y = 0");
    memcpy(y, p, sizeof(p));
    check(noxtls_dsa_verify(&key, msg, (uint32_t)(sizeof(msg) - 1U), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_FAILED,
          "dsa: verify rejects y = p");
    y[127] = 0x02U;
    g[127] = 0x01U;
    check(noxtls_dsa_verify(&key, msg, (uint32_t)(sizeof(msg) - 1U), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_FAILED,
          "dsa: verify rejects g = 1");
#endif
}

/* =========================================================================
 * NX-B55 & NX-B26: Ed25519 & Ed448 small-order public key rejection + sign/verify
 * ========================================================================= */
static void test_ed25519_ed448_small_order(void)
{
    const uint8_t msg[] = "eddsa-small-order-test";

#if NOXTLS_FEATURE_ED25519
    {
        /* Canonical identity (order 1), order-4 (y=0), order-2 (y=p-1). */
        uint8_t pk_id[NOXTLS_ED25519_PUBLIC_KEY_SIZE] = { 0x01U };
        uint8_t pk_o4[NOXTLS_ED25519_PUBLIC_KEY_SIZE] = { 0x00U };
        uint8_t pk_o2[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
        uint8_t forged_sig[NOXTLS_ED25519_SIGNATURE_SIZE];
        uint8_t priv[NOXTLS_ED25519_PRIVATE_KEY_SIZE];
        uint8_t pub[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
        uint8_t sig[NOXTLS_ED25519_SIGNATURE_SIZE];

        memset(pk_o2, 0xFF, sizeof(pk_o2));
        pk_o2[0] = 0xECU;
        pk_o2[31] = 0x7FU;

        /* Forged signature R = identity (0x01, 0...), S = 0 satisfies [S]B - [k]O == R when A = O. */
        memset(forged_sig, 0, sizeof(forged_sig));
        forged_sig[0] = 0x01U;

        check(noxtls_ed25519_verify(pk_id, msg, (uint32_t)(sizeof(msg) - 1U), forged_sig) == NOXTLS_RETURN_FAILED,
              "ed25519: identity public key rejected");
        check(noxtls_ed25519_verify(pk_o4, msg, (uint32_t)(sizeof(msg) - 1U), forged_sig) == NOXTLS_RETURN_FAILED,
              "ed25519: order-4 small-order public key rejected");
        check(noxtls_ed25519_verify(pk_o2, msg, (uint32_t)(sizeof(msg) - 1U), forged_sig) == NOXTLS_RETURN_FAILED,
              "ed25519: order-2 small-order public key rejected");

        memset(priv, 0x42, sizeof(priv));
        check(noxtls_ed25519_public_key(priv, pub) == NOXTLS_RETURN_SUCCESS, "ed25519: public_key");
        check(noxtls_ed25519_sign(priv, msg, (uint32_t)(sizeof(msg) - 1U), sig) == NOXTLS_RETURN_SUCCESS, "ed25519: sign");
        check(noxtls_ed25519_verify(pub, msg, (uint32_t)(sizeof(msg) - 1U), sig) == NOXTLS_RETURN_SUCCESS, "ed25519: verify");
    }
#endif

#if NOXTLS_FEATURE_ED448
    {
        uint8_t pk_id[NOXTLS_ED448_PUBLIC_KEY_SIZE];
        uint8_t pk_o4[NOXTLS_ED448_PUBLIC_KEY_SIZE];
        uint8_t pk_o2[NOXTLS_ED448_PUBLIC_KEY_SIZE];
        uint8_t forged_sig[NOXTLS_ED448_SIGNATURE_SIZE];
        uint8_t priv[NOXTLS_ED448_PRIVATE_KEY_SIZE];
        uint8_t pub[NOXTLS_ED448_PUBLIC_KEY_SIZE];
        uint8_t sig[NOXTLS_ED448_SIGNATURE_SIZE];

        memset(pk_id, 0, sizeof(pk_id));
        pk_id[0] = 0x01U;
        memset(pk_o4, 0, sizeof(pk_o4));
        /* p - 1 for p = 2^448 - 2^224 - 1 (little-endian, 56 bytes + 0x00 sign byte). */
        memset(pk_o2, 0xFF, 56U);
        pk_o2[0] = 0xFDU;
        pk_o2[28] = 0xFEU;
        pk_o2[56] = 0x00U;

        memset(forged_sig, 0, sizeof(forged_sig));
        forged_sig[0] = 0x01U;

        check(noxtls_ed448_verify(pk_id, msg, (uint32_t)(sizeof(msg) - 1U), forged_sig) == NOXTLS_RETURN_FAILED,
              "ed448: identity public key rejected");
        check(noxtls_ed448_verify(pk_o4, msg, (uint32_t)(sizeof(msg) - 1U), forged_sig) == NOXTLS_RETURN_FAILED,
              "ed448: order-4 small-order public key rejected");
        check(noxtls_ed448_verify(pk_o2, msg, (uint32_t)(sizeof(msg) - 1U), forged_sig) == NOXTLS_RETURN_FAILED,
              "ed448: order-2 small-order public key rejected");

        memset(priv, 0x55, sizeof(priv));
        check(noxtls_ed448_public_key(priv, pub) == NOXTLS_RETURN_SUCCESS, "ed448: public_key");
        check(noxtls_ed448_sign(priv, msg, (uint32_t)(sizeof(msg) - 1U), sig) == NOXTLS_RETURN_SUCCESS, "ed448: sign");
        check(noxtls_ed448_verify(pub, msg, (uint32_t)(sizeof(msg) - 1U), sig) == NOXTLS_RETURN_SUCCESS, "ed448: verify");
    }
#endif
}

/* =========================================================================
 * NX-B56: AES-CCM tamper wipe & legacy cipher CT default
 * ========================================================================= */
static void test_aes_ccm_and_legacy_ct(void)
{
#if !defined(NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE) || (NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE == 0)
    check(NOXTLS_LEGACY_CIPHER_CONSTANT_TIME == 1, "legacy_ciphers: CT enabled by default");
#endif
#if NOXTLS_FEATURE_AES_CCM
    uint8_t key[16] = { 0x30U, 0x31U, 0x32U, 0x33U, 0x34U, 0x35U, 0x36U, 0x37U,
                        0x38U, 0x39U, 0x3AU, 0x3BU, 0x3CU, 0x3DU, 0x3EU, 0x3FU };
    uint8_t nonce[12] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U };
    uint8_t aad[8] = { 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU, 0x11U, 0x22U };
    uint8_t pt[24] = "secret ccm plaintext msg";
    uint8_t ct[24];
    uint8_t dec[24];
    uint8_t tag[16];

    check(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, sizeof(nonce),
                                 aad, sizeof(aad), pt, sizeof(pt), ct, tag, sizeof(tag)) == NOXTLS_RETURN_SUCCESS,
          "aes_ccm: encrypt");
    check(noxtls_aes_ccm_decrypt(key, NOXTLS_AES_128_BIT, nonce, sizeof(nonce),
                                 aad, sizeof(aad), ct, sizeof(ct), tag, sizeof(tag), dec) == NOXTLS_RETURN_SUCCESS,
          "aes_ccm: decrypt valid");
    check(memcmp(pt, dec, sizeof(pt)) == 0, "aes_ccm: round-trip matches");

    tag[0] ^= 0x01U;
    memset(dec, 0x77, sizeof(dec));
    check(noxtls_aes_ccm_decrypt(key, NOXTLS_AES_128_BIT, nonce, sizeof(nonce),
                                 aad, sizeof(aad), ct, sizeof(ct), tag, sizeof(tag), dec) == NOXTLS_RETURN_BAD_DATA,
          "aes_ccm: tampered tag rejected");
    check(is_all_byte(dec, sizeof(dec), 0U), "aes_ccm: plaintext wiped on tag mismatch");
#endif
}

/* =========================================================================
 * NX-B58: Firmware XMSS OID check & fail-closed SVN authorization state
 * ========================================================================= */
#if NOXTLS_FEATURE_FIRMWARE_VERIFY
static noxtls_return_t fw_read_fail(void *user, uint64_t *floor_out)
{
    (void)user;
    (void)floor_out;
    return NOXTLS_RETURN_FAILED;
}

static noxtls_return_t fw_read_ok(void *user, uint64_t *floor_out)
{
    (void)user;
    *floor_out = 5U;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t fw_advance_fail(void *user, uint64_t expected_floor, uint64_t desired_floor)
{
    (void)user;
    (void)expected_floor;
    (void)desired_floor;
    return NOXTLS_RETURN_FAILED;
}

static noxtls_return_t fw_advance_ok(void *user, uint64_t expected_floor, uint64_t desired_floor)
{
    (void)user;
    (void)expected_floor;
    (void)desired_floor;
    return NOXTLS_RETURN_SUCCESS;
}

static void test_firmware_hardening(void)
{
    noxtls_firmware_verify_ctx_t ctx;

    /* read_floor failure must transition ctx.state to NOXTLS_FW_STATE_FAILED. */
    memset(&ctx, 0, sizeof(ctx));
    ctx.state = NOXTLS_FW_STATE_IMAGE_VERIFIED;
    ctx.manifest.security_version = 10U;
    check(noxtls_firmware_authorize_boot(&ctx, fw_read_fail, fw_advance_ok, NULL) == NOXTLS_RETURN_FAILED,
          "firmware: authorize_boot fails on read_floor error");
    check(ctx.state == NOXTLS_FW_STATE_FAILED,
          "firmware: state poisoned to FAILED on read_floor error");
    check(noxtls_firmware_authorize_boot(&ctx, fw_read_ok, fw_advance_ok, NULL) == NOXTLS_RETURN_FAILED,
          "firmware: poisoned ctx cannot be retried");

    /* compare_advance failure must transition ctx.state to NOXTLS_FW_STATE_FAILED. */
    memset(&ctx, 0, sizeof(ctx));
    ctx.state = NOXTLS_FW_STATE_IMAGE_VERIFIED;
    ctx.manifest.security_version = 10U;
    check(noxtls_firmware_authorize_boot(&ctx, fw_read_ok, fw_advance_fail, NULL) == NOXTLS_RETURN_FAILED,
          "firmware: authorize_boot fails on compare_advance error");
    check(ctx.state == NOXTLS_FW_STATE_FAILED,
          "firmware: state poisoned to FAILED on compare_advance error");
    check(noxtls_firmware_authorize_boot(&ctx, fw_read_ok, fw_advance_ok, NULL) == NOXTLS_RETURN_FAILED,
          "firmware: poisoned ctx cannot be retried after advance failure");
}
#endif

/* =========================================================================
 * NX-B26: ECC P-256 / P-384 / P-521 constant-time edge cases & ECDH/ECDSA
 * ========================================================================= */
static void test_ecc_edge_cases(void)
{
#if NOXTLS_FEATURE_ECC
    static const ecc_curve_t curves[3] = { NOXTLS_ECC_SECP256R1, NOXTLS_ECC_SECP384R1, NOXTLS_ECC_SECP521R1 };
    const uint8_t msg[] = "ecc-r2-ecdsa-message";
    uint32_t ci;

    for (ci = 0U; ci < 3U; ci += 1U) {
        ecc_key_t a;
        ecc_key_t b;
        uint8_t ss_a[66];
        uint8_t ss_b[66];
        uint32_t ss_a_len = sizeof(ss_a);
        uint32_t ss_b_len = sizeof(ss_b);
        ecdsa_signature_t sig;
        const ecc_curve_params_t *cp = noxtls_ecc_curve_get(curves[ci]);
        ecc_point_t R1;
        ecc_point_t R2;
        uint8_t scalar[66];
        uint32_t clen = (cp != NULL) ? cp->size : 0U;

        if (cp == NULL) {
            /* The profile leaves this curve out (key_init rejects it). */
            check(noxtls_ecc_key_generate(&a, curves[ci]) != NOXTLS_RETURN_SUCCESS, "ecc: disabled curve rejected");
            continue;
        }
        check(noxtls_ecc_key_generate(&a, curves[ci]) == NOXTLS_RETURN_SUCCESS, "ecc: keygen A");
        check(noxtls_ecc_key_generate(&b, curves[ci]) == NOXTLS_RETURN_SUCCESS, "ecc: keygen B");
        check(noxtls_ecdh_compute_shared_secret(&a, &b.Q, ss_a, &ss_a_len) == NOXTLS_RETURN_SUCCESS, "ecc: ECDH A");
        check(noxtls_ecdh_compute_shared_secret(&b, &a.Q, ss_b, &ss_b_len) == NOXTLS_RETURN_SUCCESS, "ecc: ECDH B");
        check((ss_a_len == ss_b_len) && (memcmp(ss_a, ss_b, ss_a_len) == 0), "ecc: ECDH shared secret matches");

        check(noxtls_ecdsa_sign(&a, msg, (uint32_t)(sizeof(msg) - 1U), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS,
              "ecc: ECDSA sign");
        check(noxtls_ecdsa_verify(&a, msg, (uint32_t)(sizeof(msg) - 1U), &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS,
              "ecc: ECDSA verify");

        /* Edge scalars: scalar = 1 -> 1*G == G; scalar = 2 -> 2*G == G + G. */
        if (cp != NULL) {
            memset(&R1, 0, sizeof(R1));
            memset(&R2, 0, sizeof(R2));
            memset(scalar, 0, sizeof(scalar));
            scalar[clen - 1U] = 1U;
            check(noxtls_ecc_point_multiply(&R1, scalar, &cp->G, cp) == NOXTLS_RETURN_SUCCESS, "ecc: 1*G");
            check((memcmp(R1.x, cp->G.x, clen) == 0) && (memcmp(R1.y, cp->G.y, clen) == 0), "ecc: 1*G == G");
            scalar[clen - 1U] = 2U;
            check(noxtls_ecc_point_multiply(&R1, scalar, &cp->G, cp) == NOXTLS_RETURN_SUCCESS, "ecc: 2*G");
            check(noxtls_ecc_point_add(&R2, &cp->G, &cp->G, cp) == NOXTLS_RETURN_SUCCESS, "ecc: G + G");
            check((memcmp(R1.x, R2.x, clen) == 0) && (memcmp(R1.y, R2.y, clen) == 0), "ecc: 2*G == G + G");
        }

        (void)noxtls_ecc_key_free(&a);
        (void)noxtls_ecc_key_free(&b);
    }
#endif
}

/* =========================================================================
 * NX-B24 & NX-B44: PQC round-trips & ML-KEM test hook neutered
 * ========================================================================= */
static void test_pqc_sanity(void)
{
#if NOXTLS_FEATURE_ML_KEM && (!defined(NOXTLS_ENABLE_TEST_HOOKS) || (NOXTLS_ENABLE_TEST_HOOKS == 0))
    {
        uint8_t fixed[64];
        uint8_t pk1[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
        uint8_t sk1[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
        uint8_t pk2[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
        uint8_t sk2[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
        uint32_t pk_len = noxtls_mlkem_public_key_len(NOXTLS_MLKEM_512);

        memset(fixed, 0x5A, sizeof(fixed));
        noxtls_mlkem_set_test_random_sequence(fixed, sizeof(fixed));
        check(noxtls_mlkem_keygen(NOXTLS_MLKEM_512, pk1, sk1) == NOXTLS_RETURN_SUCCESS, "mlkem: keygen 1");
        noxtls_mlkem_set_test_random_sequence(fixed, sizeof(fixed));
        check(noxtls_mlkem_keygen(NOXTLS_MLKEM_512, pk2, sk2) == NOXTLS_RETURN_SUCCESS, "mlkem: keygen 2");
        check(memcmp(pk1, pk2, pk_len) != 0, "mlkem: test random hook neutered in production");
        noxtls_mlkem_set_test_random_sequence(NULL, 0U);
    }
#endif
#if NOXTLS_FEATURE_HQC
    {
        uint8_t pk[NOXTLS_HQC_MAX_PUBLIC_KEY_LEN];
        uint8_t sk[NOXTLS_HQC_SECRET_KEY_LEN];
        uint8_t ct[NOXTLS_HQC_MAX_CIPHERTEXT_LEN];
        uint8_t ss1[NOXTLS_HQC_SHARED_SECRET_LEN];
        uint8_t ss2[NOXTLS_HQC_SHARED_SECRET_LEN];
        uint32_t pk_len = noxtls_hqc_public_key_len(NOXTLS_HQC_128);
        uint32_t ct_len = noxtls_hqc_ciphertext_len(NOXTLS_HQC_128);

        check(noxtls_hqc_keygen(NOXTLS_HQC_128, pk, pk_len, sk, sizeof(sk)) == NOXTLS_RETURN_SUCCESS, "hqc: keygen");
        check(noxtls_hqc_encaps(NOXTLS_HQC_128, pk, pk_len, ct, ct_len, ss1, sizeof(ss1)) == NOXTLS_RETURN_SUCCESS, "hqc: encaps");
        check(noxtls_hqc_decaps(NOXTLS_HQC_128, sk, sizeof(sk), ct, ct_len, ss2, sizeof(ss2)) == NOXTLS_RETURN_SUCCESS, "hqc: decaps");
        check(memcmp(ss1, ss2, sizeof(ss1)) == 0, "hqc: shared secret matches");
    }
#endif
#if NOXTLS_FEATURE_ML_DSA
    {
        uint8_t pk[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
        uint8_t sk[NOXTLS_MLDSA_MAX_SECRET_KEY_LEN];
        uint8_t sig[NOXTLS_MLDSA_MAX_SIGNATURE_LEN];
        uint32_t sig_len = sizeof(sig);
        const uint8_t msg[] = "mldsa-r2-ct-sign-test";

        check(noxtls_mldsa_keygen(NOXTLS_MLDSA_44, pk, sk) == NOXTLS_RETURN_SUCCESS, "mldsa: keygen");
        check(noxtls_mldsa_sign(NOXTLS_MLDSA_44, sk, msg, (uint32_t)(sizeof(msg) - 1U), sig, &sig_len) == NOXTLS_RETURN_SUCCESS,
              "mldsa: sign");
        check(noxtls_mldsa_verify(NOXTLS_MLDSA_44, pk, msg, (uint32_t)(sizeof(msg) - 1U), sig, sig_len) == NOXTLS_RETURN_SUCCESS,
              "mldsa: verify");
    }
#endif
#if NOXTLS_FEATURE_FALCON
    {
        uint8_t pk[NOXTLS_FALCON_MAX_PUBLIC_KEY_LEN];
        uint8_t sk[NOXTLS_FALCON_MAX_SECRET_KEY_LEN];
        uint8_t sig[NOXTLS_FALCON_MAX_SIGNATURE_LEN];
        uint32_t pk_len = noxtls_falcon_public_key_len(NOXTLS_FALCON_512);
        uint32_t sk_len = noxtls_falcon_secret_key_len(NOXTLS_FALCON_512);
        uint32_t sig_len = sizeof(sig);
        const uint8_t msg[] = "falcon-r2-softfloat-sign-test";

        check(noxtls_falcon_keygen(NOXTLS_FALCON_512, pk, pk_len, sk, sk_len) == NOXTLS_RETURN_SUCCESS, "falcon: keygen");
        check(noxtls_falcon_sign(NOXTLS_FALCON_512, sk, msg, (uint32_t)(sizeof(msg) - 1U), sig, &sig_len) == NOXTLS_RETURN_SUCCESS,
              "falcon: sign");
        check(noxtls_falcon_verify(NOXTLS_FALCON_512, pk, msg, (uint32_t)(sizeof(msg) - 1U), sig, sig_len) == NOXTLS_RETURN_SUCCESS,
              "falcon: verify");
    }
#endif
}

int main(void)
{
#if NOXTLS_FEATURE_XMSS && NOXTLS_XMSS_ENABLE_SIGN
    test_xmss_bds_tampered_k();
#endif
    test_x25519_x448_all_zero_reject();
    test_aes_gcm_hardening();
    test_chacha20_counter_overflow();
    test_rsa_hardening();
    test_aes_xts_identical_keys();
    test_dsa_verify_validation();
    test_ed25519_ed448_small_order();
    test_aes_ccm_and_legacy_ct();
#if NOXTLS_FEATURE_FIRMWARE_VERIFY
    test_firmware_hardening();
#endif
    test_ecc_edge_cases();
    test_pqc_sanity();

    if (g_failures == 0) {
        printf("crypto_audit_r2_test: ALL PASS\n");
    } else {
        fprintf(stderr, "crypto_audit_r2_test: %d FAILURE(S)\n", g_failures);
    }
    return (g_failures == 0) ? 0 : 1;
}
