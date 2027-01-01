/*
 * NoxTLS Constant-Time TIMECOP / ctgrind Verification Suite
 *
 * Uses Valgrind memcheck taint tracking (VALGRIND_MAKE_MEM_UNDEFINED /
 * VALGRIND_MAKE_MEM_DEFINED) to detect secret-dependent branches, conditional
 * moves, or secret-indexed memory accesses across NoxTLS cryptographic
 * primitives.
 *
 * Usage:
 *   noxtls_ct_timecop [all | list | <case_name>...]
 *
 * Under Linux Valgrind CI:
 *   valgrind --error-exitcode=1 --leak-check=no --track-origins=yes \
 *       ./noxtls_ct_timecop <case_name>
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ct_taint.h"

#include "noxtls_config.h"
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "noxtls_aes.h"
#include "noxtls_aes_gcm.h"
#include "noxtls_chacha20_poly1305.h"
#include "noxtls_hash.h"
#include "noxtls_x25519.h"
#include "noxtls_x448.h"
#include "noxtls_ed25519.h"
#include "noxtls_ed448.h"
#include "noxtls_ecc.h"
#include "noxtls_ecdh.h"
#include "noxtls_ecdsa.h"
#include "noxtls_rsa.h"

#if defined(NOXTLS_FEATURE_ML_KEM) && NOXTLS_FEATURE_ML_KEM
#include "noxtls_mlkem.h"
#endif

#if defined(NOXTLS_FEATURE_ML_DSA) && NOXTLS_FEATURE_ML_DSA
#include "noxtls_mldsa.h"
#endif

#if defined(NOXTLS_FEATURE_HQC) && NOXTLS_FEATURE_HQC
#include "noxtls_hqc.h"
#endif

#if defined(NOXTLS_FEATURE_FALCON) && NOXTLS_FEATURE_FALCON
#include "noxtls_falcon.h"
#endif

typedef int (*ct_case_fn_t)(void);

typedef struct {
    const char *name;
    ct_case_fn_t fn;
    int is_rejection_sampling;
    const char *description;
} ct_case_t;

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed)
{
    size_t i;
    for (i = 0U; i < len; i += 1U) {
        buf[i] = (uint8_t)((seed + (uint8_t)(i * 37U)) ^ (uint8_t)(i >> 1U));
    }
}

/* -------------------------------------------------------------------------
 * 1. ct_primitives: noxtls_ct_memcmp & noxtls_secret_memcmp
 * ------------------------------------------------------------------------- */
static int case_ct_primitives(void)
{
    uint8_t a[32];
    uint8_t b[32];
    int cmp_eq;
    int cmp_first;
    int cmp_mid;
    int cmp_last;
    int sec_eq;
    int sec_neq;

    fill_pattern(a, sizeof(a), 0x11U);
    memcpy(b, a, sizeof(b));

    /* Equal buffers */
    CT_POISON(a, sizeof(a));
    CT_POISON(b, sizeof(b));
    cmp_eq = noxtls_ct_memcmp(a, b, sizeof(a));
    sec_eq = noxtls_secret_memcmp(a, b, sizeof(a));
    CT_UNPOISON(a, sizeof(a));
    CT_UNPOISON(b, sizeof(b));
    CT_UNPOISON_VAL(cmp_eq);
    CT_UNPOISON_VAL(sec_eq);
    if (cmp_eq != 0 || sec_eq != 0) {
        fprintf(stderr, "  [ct_primitives] expected equal compare == 0\n");
        return 1;
    }

    /* Differ at first byte */
    b[0] ^= 0x80U;
    CT_POISON(a, sizeof(a));
    CT_POISON(b, sizeof(b));
    cmp_first = noxtls_ct_memcmp(a, b, sizeof(a));
    sec_neq = noxtls_secret_memcmp(a, b, sizeof(a));
    CT_UNPOISON(a, sizeof(a));
    CT_UNPOISON(b, sizeof(b));
    CT_UNPOISON_VAL(cmp_first);
    CT_UNPOISON_VAL(sec_neq);
    if (cmp_first == 0 || sec_neq == 0) {
        fprintf(stderr, "  [ct_primitives] expected first-byte diff != 0\n");
        return 1;
    }

    /* Differ at middle byte */
    memcpy(b, a, sizeof(b));
    b[16] ^= 0x01U;
    CT_POISON(a, sizeof(a));
    CT_POISON(b, sizeof(b));
    cmp_mid = noxtls_ct_memcmp(a, b, sizeof(a));
    CT_UNPOISON(a, sizeof(a));
    CT_UNPOISON(b, sizeof(b));
    CT_UNPOISON_VAL(cmp_mid);
    if (cmp_mid == 0) {
        fprintf(stderr, "  [ct_primitives] expected mid-byte diff != 0\n");
        return 1;
    }

    /* Differ at last byte */
    memcpy(b, a, sizeof(b));
    b[31] ^= 0x01U;
    CT_POISON(a, sizeof(a));
    CT_POISON(b, sizeof(b));
    cmp_last = noxtls_ct_memcmp(a, b, sizeof(a));
    CT_UNPOISON(a, sizeof(a));
    CT_UNPOISON(b, sizeof(b));
    CT_UNPOISON_VAL(cmp_last);
    if (cmp_last == 0) {
        fprintf(stderr, "  [ct_primitives] expected last-byte diff != 0\n");
        return 1;
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * 2. aes_gcm: AES-128-GCM and AES-256-GCM (encrypt + valid + tampered tag)
 * ------------------------------------------------------------------------- */
static int run_aes_gcm_one(noxtls_aes_type_t aes_type, size_t key_len, const char *label)
{
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[24];
    uint8_t pt[64];
    uint8_t ct[64];
    uint8_t tag[16];
    uint8_t bad_tag[16];
    uint8_t dec[64];
    noxtls_return_t rc;

    fill_pattern(key, key_len, (uint8_t)(0x20U + key_len));
    fill_pattern(nonce, sizeof(nonce), 0x33U);
    fill_pattern(aad, sizeof(aad), 0x44U);
    fill_pattern(pt, sizeof(pt), 0x55U);

    /* Encrypt with secret key & plaintext poisoned */
    CT_POISON(key, key_len);
    CT_POISON(pt, sizeof(pt));
    rc = noxtls_aes_gcm_encrypt(key, aes_type, nonce, aad, (uint32_t)sizeof(aad),
                                pt, (uint32_t)sizeof(pt), ct, tag);
    CT_UNPOISON(key, key_len);
    CT_UNPOISON(pt, sizeof(pt));
    CT_UNPOISON(ct, sizeof(ct));
    CT_UNPOISON(tag, sizeof(tag));
    CT_UNPOISON_VAL(rc);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [aes_gcm/%s] encrypt failed: %d\n", label, (int)rc);
        return 1;
    }

    /* Decrypt valid ciphertext/tag with secret key poisoned */
    memset(dec, 0, sizeof(dec));
    CT_POISON(key, key_len);
    rc = noxtls_aes_gcm_decrypt(key, aes_type, nonce, aad, (uint32_t)sizeof(aad),
                                ct, (uint32_t)sizeof(ct), tag, dec);
    CT_UNPOISON(key, key_len);
    CT_UNPOISON(dec, sizeof(dec));
    CT_UNPOISON_VAL(rc);
    if (rc != NOXTLS_RETURN_SUCCESS || memcmp(dec, pt, sizeof(pt)) != 0) {
        fprintf(stderr, "  [aes_gcm/%s] valid decrypt mismatch (rc=%d)\n", label, (int)rc);
        return 1;
    }

    /* Decrypt tampered tag (first byte & last byte) with secret key poisoned */
    memcpy(bad_tag, tag, sizeof(bad_tag));
    bad_tag[0] ^= 0x01U;
    memset(dec, 0xAA, sizeof(dec));
    CT_POISON(key, key_len);
    CT_POISON(bad_tag, sizeof(bad_tag));
    rc = noxtls_aes_gcm_decrypt(key, aes_type, nonce, aad, (uint32_t)sizeof(aad),
                                ct, (uint32_t)sizeof(ct), bad_tag, dec);
    CT_UNPOISON(key, key_len);
    CT_UNPOISON(bad_tag, sizeof(bad_tag));
    CT_UNPOISON(dec, sizeof(dec));
    CT_UNPOISON_VAL(rc);
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        fprintf(stderr, "  [aes_gcm/%s] tampered-tag(0) expected BAD_DATA, got %d\n", label, (int)rc);
        return 1;
    }

    memcpy(bad_tag, tag, sizeof(bad_tag));
    bad_tag[15] ^= 0x80U;
    memset(dec, 0xAA, sizeof(dec));
    CT_POISON(key, key_len);
    CT_POISON(bad_tag, sizeof(bad_tag));
    rc = noxtls_aes_gcm_decrypt(key, aes_type, nonce, aad, (uint32_t)sizeof(aad),
                                ct, (uint32_t)sizeof(ct), bad_tag, dec);
    CT_UNPOISON(key, key_len);
    CT_UNPOISON(bad_tag, sizeof(bad_tag));
    CT_UNPOISON(dec, sizeof(dec));
    CT_UNPOISON_VAL(rc);
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        fprintf(stderr, "  [aes_gcm/%s] tampered-tag(15) expected BAD_DATA, got %d\n", label, (int)rc);
        return 1;
    }

    return 0;
}

static int case_aes_gcm(void)
{
    if (run_aes_gcm_one(NOXTLS_AES_128_BIT, 16U, "AES-128-GCM") != 0) {
        return 1;
    }
    if (run_aes_gcm_one(NOXTLS_AES_256_BIT, 32U, "AES-256-GCM") != 0) {
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * 3. chacha20_poly1305: encrypt + valid decrypt + tampered-tag decrypt
 * ------------------------------------------------------------------------- */
static int case_chacha20_poly1305(void)
{
    uint8_t key[NOXTLS_CHACHA20_POLY1305_KEY_SIZE];
    uint8_t nonce[NOXTLS_CHACHA20_POLY1305_NONCE_SIZE];
    uint8_t aad[20];
    uint8_t pt[96];
    uint8_t ct[96];
    uint8_t tag[NOXTLS_CHACHA20_POLY1305_TAG_SIZE];
    uint8_t bad_tag[NOXTLS_CHACHA20_POLY1305_TAG_SIZE];
    uint8_t dec[96];
    noxtls_return_t rc;

    fill_pattern(key, sizeof(key), 0x61U);
    fill_pattern(nonce, sizeof(nonce), 0x72U);
    fill_pattern(aad, sizeof(aad), 0x83U);
    fill_pattern(pt, sizeof(pt), 0x94U);

    CT_POISON(key, sizeof(key));
    CT_POISON(pt, sizeof(pt));
    rc = noxtls_chacha20_poly1305_encrypt(key, nonce, aad, (uint32_t)sizeof(aad),
                                          pt, (uint32_t)sizeof(pt), ct, tag);
    CT_UNPOISON(key, sizeof(key));
    CT_UNPOISON(pt, sizeof(pt));
    CT_UNPOISON(ct, sizeof(ct));
    CT_UNPOISON(tag, sizeof(tag));
    CT_UNPOISON_VAL(rc);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [chacha20_poly1305] encrypt failed: %d\n", (int)rc);
        return 1;
    }

    /* Valid decrypt */
    memset(dec, 0, sizeof(dec));
    CT_POISON(key, sizeof(key));
    rc = noxtls_chacha20_poly1305_decrypt(key, nonce, aad, (uint32_t)sizeof(aad),
                                          ct, (uint32_t)sizeof(ct), tag, dec);
    CT_UNPOISON(key, sizeof(key));
    CT_UNPOISON(dec, sizeof(dec));
    CT_UNPOISON_VAL(rc);
    if (rc != NOXTLS_RETURN_SUCCESS || memcmp(dec, pt, sizeof(pt)) != 0) {
        fprintf(stderr, "  [chacha20_poly1305] valid decrypt mismatch (rc=%d)\n", (int)rc);
        return 1;
    }

    /* Tampered tag (byte 0 and byte 15) */
    memcpy(bad_tag, tag, sizeof(bad_tag));
    bad_tag[0] ^= 0x01U;
    CT_POISON(key, sizeof(key));
    CT_POISON(bad_tag, sizeof(bad_tag));
    rc = noxtls_chacha20_poly1305_decrypt(key, nonce, aad, (uint32_t)sizeof(aad),
                                          ct, (uint32_t)sizeof(ct), bad_tag, dec);
    CT_UNPOISON(key, sizeof(key));
    CT_UNPOISON(bad_tag, sizeof(bad_tag));
    CT_UNPOISON(dec, sizeof(dec));
    CT_UNPOISON_VAL(rc);
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        fprintf(stderr, "  [chacha20_poly1305] tampered-tag(0) expected BAD_DATA, got %d\n", (int)rc);
        return 1;
    }

    memcpy(bad_tag, tag, sizeof(bad_tag));
    bad_tag[15] ^= 0x40U;
    CT_POISON(key, sizeof(key));
    CT_POISON(bad_tag, sizeof(bad_tag));
    rc = noxtls_chacha20_poly1305_decrypt(key, nonce, aad, (uint32_t)sizeof(aad),
                                          ct, (uint32_t)sizeof(ct), bad_tag, dec);
    CT_UNPOISON(key, sizeof(key));
    CT_UNPOISON(bad_tag, sizeof(bad_tag));
    CT_UNPOISON(dec, sizeof(dec));
    CT_UNPOISON_VAL(rc);
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        fprintf(stderr, "  [chacha20_poly1305] tampered-tag(15) expected BAD_DATA, got %d\n", (int)rc);
        return 1;
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * 4. x25519: noxtls_x25519_shared_secret
 * ------------------------------------------------------------------------- */
static int case_x25519(void)
{
    uint8_t priv_a[NOXTLS_X25519_KEY_SIZE];
    uint8_t pub_a[NOXTLS_X25519_KEY_SIZE];
    uint8_t priv_b[NOXTLS_X25519_KEY_SIZE];
    uint8_t pub_b[NOXTLS_X25519_KEY_SIZE];
    uint8_t ss_a[NOXTLS_X25519_KEY_SIZE];
    uint8_t ss_b[NOXTLS_X25519_KEY_SIZE];
    noxtls_return_t rc;

    if (noxtls_x25519_generate_key(priv_a, pub_a) != NOXTLS_RETURN_SUCCESS ||
        noxtls_x25519_generate_key(priv_b, pub_b) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [x25519] key generation failed\n");
        return 1;
    }

    /* Reference shared secret from peer side (unpoisoned) */
    if (noxtls_x25519_shared_secret(priv_b, pub_a, ss_b) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [x25519] reference shared secret failed\n");
        return 1;
    }

    /* Constant-time check: poison private key A */
    CT_POISON(priv_a, sizeof(priv_a));
    rc = noxtls_x25519_shared_secret(priv_a, pub_b, ss_a);
    CT_UNPOISON(priv_a, sizeof(priv_a));
    CT_UNPOISON(ss_a, sizeof(ss_a));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS || memcmp(ss_a, ss_b, sizeof(ss_a)) != 0) {
        fprintf(stderr, "  [x25519] shared secret mismatch (rc=%d)\n", (int)rc);
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * 5. x448: noxtls_x448_shared_secret
 * ------------------------------------------------------------------------- */
static int case_x448(void)
{
    uint8_t priv_a[NOXTLS_X448_KEY_SIZE];
    uint8_t pub_a[NOXTLS_X448_KEY_SIZE];
    uint8_t priv_b[NOXTLS_X448_KEY_SIZE];
    uint8_t pub_b[NOXTLS_X448_KEY_SIZE];
    uint8_t ss_a[NOXTLS_X448_KEY_SIZE];
    uint8_t ss_b[NOXTLS_X448_KEY_SIZE];
    noxtls_return_t rc;

    if (noxtls_x448_generate_key(priv_a, pub_a) != NOXTLS_RETURN_SUCCESS ||
        noxtls_x448_generate_key(priv_b, pub_b) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [x448] key generation failed\n");
        return 1;
    }

    if (noxtls_x448_shared_secret(priv_b, pub_a, ss_b) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [x448] reference shared secret failed\n");
        return 1;
    }

    CT_POISON(priv_a, sizeof(priv_a));
    rc = noxtls_x448_shared_secret(priv_a, pub_b, ss_a);
    CT_UNPOISON(priv_a, sizeof(priv_a));
    CT_UNPOISON(ss_a, sizeof(ss_a));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS || memcmp(ss_a, ss_b, sizeof(ss_a)) != 0) {
        fprintf(stderr, "  [x448] shared secret mismatch (rc=%d)\n", (int)rc);
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * 6. ed25519: noxtls_ed25519_sign
 * ------------------------------------------------------------------------- */
static int case_ed25519(void)
{
    uint8_t priv[NOXTLS_ED25519_PRIVATE_KEY_SIZE];
    uint8_t pub[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
    uint8_t sig[NOXTLS_ED25519_SIGNATURE_SIZE];
    uint8_t msg[64];
    noxtls_return_t rc;

    fill_pattern(msg, sizeof(msg), 0xA1U);
    if (noxtls_ed25519_generate_key(priv, pub) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ed25519] key generation failed\n");
        return 1;
    }

    CT_POISON(priv, sizeof(priv));
    rc = noxtls_ed25519_sign(priv, msg, (uint32_t)sizeof(msg), sig);
    CT_UNPOISON(priv, sizeof(priv));
    CT_UNPOISON(sig, sizeof(sig));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ed25519] sign failed: %d\n", (int)rc);
        return 1;
    }
    if (noxtls_ed25519_verify(pub, msg, (uint32_t)sizeof(msg), sig) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ed25519] signature verification failed\n");
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * 7. ed448: noxtls_ed448_sign
 * ------------------------------------------------------------------------- */
static int case_ed448(void)
{
#if defined(NOXTLS_FEATURE_ED448) && NOXTLS_FEATURE_ED448
    uint8_t priv[NOXTLS_ED448_PRIVATE_KEY_SIZE];
    uint8_t pub[NOXTLS_ED448_PUBLIC_KEY_SIZE];
    uint8_t sig[NOXTLS_ED448_SIGNATURE_SIZE];
    uint8_t msg[64];
    noxtls_return_t rc;

    fill_pattern(msg, sizeof(msg), 0xB2U);
    if (noxtls_ed448_generate_key(priv, pub) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ed448] key generation failed\n");
        return 1;
    }

    CT_POISON(priv, sizeof(priv));
    rc = noxtls_ed448_sign(priv, msg, (uint32_t)sizeof(msg), sig);
    CT_UNPOISON(priv, sizeof(priv));
    CT_UNPOISON(sig, sizeof(sig));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ed448] sign failed: %d\n", (int)rc);
        return 1;
    }
    if (noxtls_ed448_verify(pub, msg, (uint32_t)sizeof(msg), sig) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ed448] signature verification failed\n");
        return 1;
    }
    return 0;
#else
    printf("  [ed448] skipped (NOXTLS_FEATURE_ED448=0)\n");
    return 0;
#endif
}

/* -------------------------------------------------------------------------
 * 8. ecc_ecdh: P-256, P-384, P-521 noxtls_ecdh_compute_shared_secret
 * ------------------------------------------------------------------------- */
static int run_ecc_ecdh_curve(ecc_curve_t curve, const char *label)
{
    ecc_key_t key_a;
    ecc_key_t key_b;
    uint8_t ss_a[ECC_MAX_KEY_SIZE];
    uint8_t ss_b[ECC_MAX_KEY_SIZE];
    uint32_t ss_a_len = (uint32_t)sizeof(ss_a);
    uint32_t ss_b_len = (uint32_t)sizeof(ss_b);
    noxtls_return_t rc;
    int ret = 0;

    memset(&key_a, 0, sizeof(key_a));
    memset(&key_b, 0, sizeof(key_b));

    if (noxtls_ecc_key_generate(&key_a, curve) != NOXTLS_RETURN_SUCCESS ||
        noxtls_ecc_key_generate(&key_b, curve) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ecc_ecdh/%s] key generation failed\n", label);
        noxtls_ecc_key_free(&key_a);
        noxtls_ecc_key_free(&key_b);
        return 1;
    }

    if (noxtls_ecdh_compute_shared_secret(&key_b, &key_a.Q, ss_b, &ss_b_len) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ecc_ecdh/%s] reference shared secret failed\n", label);
        noxtls_ecc_key_free(&key_a);
        noxtls_ecc_key_free(&key_b);
        return 1;
    }

    /* Poison private scalar d of key_a */
    CT_POISON(key_a.d, key_a.d_size);
    rc = noxtls_ecdh_compute_shared_secret(&key_a, &key_b.Q, ss_a, &ss_a_len);
    CT_UNPOISON(key_a.d, key_a.d_size);
    CT_UNPOISON(ss_a, sizeof(ss_a));
    CT_UNPOISON_VAL(ss_a_len);
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS || ss_a_len != ss_b_len ||
        memcmp(ss_a, ss_b, ss_b_len) != 0) {
        fprintf(stderr, "  [ecc_ecdh/%s] shared secret mismatch (rc=%d)\n", label, (int)rc);
        ret = 1;
    }

    noxtls_ecc_key_free(&key_a);
    noxtls_ecc_key_free(&key_b);
    return ret;
}

static int case_ecc_ecdh(void)
{
    if (run_ecc_ecdh_curve(NOXTLS_ECC_SECP256R1, "P-256") != 0) {
        return 1;
    }
    if (run_ecc_ecdh_curve(NOXTLS_ECC_SECP384R1, "P-384") != 0) {
        return 1;
    }
    if (run_ecc_ecdh_curve(NOXTLS_ECC_SECP521R1, "P-521") != 0) {
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * 9. ecc_ecdsa: P-256, P-384, P-521 noxtls_ecdsa_sign
 * ------------------------------------------------------------------------- */
static int run_ecc_ecdsa_curve(ecc_curve_t curve, noxtls_hash_algos_t hash_algo, const char *label)
{
    ecc_key_t key;
    ecdsa_signature_t sig;
    uint8_t msg[64];
    noxtls_return_t rc;
    int ret = 0;

    memset(&key, 0, sizeof(key));
    memset(&sig, 0, sizeof(sig));
    fill_pattern(msg, sizeof(msg), 0xC3U);

    if (noxtls_ecc_key_generate(&key, curve) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ecc_ecdsa/%s] key generation failed\n", label);
        return 1;
    }

    CT_POISON(key.d, key.d_size);
    rc = noxtls_ecdsa_sign(&key, msg, (uint32_t)sizeof(msg), &sig, hash_algo);
    CT_UNPOISON(key.d, key.d_size);
    CT_UNPOISON(&sig, sizeof(sig));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ecc_ecdsa/%s] sign failed: %d\n", label, (int)rc);
        ret = 1;
    } else if (noxtls_ecdsa_verify(&key, msg, (uint32_t)sizeof(msg), &sig, hash_algo) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [ecc_ecdsa/%s] verify failed\n", label);
        ret = 1;
    }

    noxtls_ecc_key_free(&key);
    return ret;
}

static int case_ecc_ecdsa(void)
{
    if (run_ecc_ecdsa_curve(NOXTLS_ECC_SECP256R1, NOXTLS_HASH_SHA_256, "P-256") != 0) {
        return 1;
    }
    if (run_ecc_ecdsa_curve(NOXTLS_ECC_SECP384R1, NOXTLS_HASH_SHA_384, "P-384") != 0) {
        return 1;
    }
    if (run_ecc_ecdsa_curve(NOXTLS_ECC_SECP521R1, NOXTLS_HASH_SHA_512, "P-521") != 0) {
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * 10. rsa_pkcs1_oaep: RSA-2048 PKCS#1 v1.5 decrypt (valid + malformed padding)
 *     and RSA-PSS signing. (NoxTLS exposes PKCS#1 v1.5 decrypt & RSA-PSS.)
 * ------------------------------------------------------------------------- */
static void rsa_poison_secret_components(rsa_key_t *key)
{
    uint32_t half = key->key_bytes / 2U;
    if (key->d != NULL)  { CT_POISON(key->d, key->key_bytes); }
    if (key->p != NULL)  { CT_POISON(key->p, half); }
    if (key->q != NULL)  { CT_POISON(key->q, half); }
    if (key->dp != NULL) { CT_POISON(key->dp, half); }
    if (key->dq != NULL) { CT_POISON(key->dq, half); }
    if (key->qi != NULL) { CT_POISON(key->qi, half); }
}

static void rsa_unpoison_secret_components(rsa_key_t *key)
{
    uint32_t half = key->key_bytes / 2U;
    if (key->d != NULL)  { CT_UNPOISON(key->d, key->key_bytes); }
    if (key->p != NULL)  { CT_UNPOISON(key->p, half); }
    if (key->q != NULL)  { CT_UNPOISON(key->q, half); }
    if (key->dp != NULL) { CT_UNPOISON(key->dp, half); }
    if (key->dq != NULL) { CT_UNPOISON(key->dq, half); }
    if (key->qi != NULL) { CT_UNPOISON(key->qi, half); }
}

static int case_rsa_pkcs1_oaep(void)
{
    rsa_key_t key;
    uint8_t pt[48];
    uint8_t ct[256];
    uint8_t bad_ct[256];
    uint8_t dec[256];
    uint8_t sig[256];
    uint32_t ct_len = (uint32_t)sizeof(ct);
    uint32_t dec_len = (uint32_t)sizeof(dec);
    uint32_t sig_len = (uint32_t)sizeof(sig);
    noxtls_return_t rc;
    int ret = 0;

    memset(&key, 0, sizeof(key));
    fill_pattern(pt, sizeof(pt), 0xD4U);

    if (noxtls_rsa_key_generate(&key, RSA_2048_BIT) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [rsa_pkcs1_oaep] RSA-2048 keygen failed\n");
        return 1;
    }

    if (noxtls_rsa_encrypt(&key, pt, (uint32_t)sizeof(pt), ct, &ct_len) != NOXTLS_RETURN_SUCCESS ||
        ct_len != key.key_bytes) {
        fprintf(stderr, "  [rsa_pkcs1_oaep] RSA-2048 encrypt failed\n");
        noxtls_rsa_key_free(&key);
        return 1;
    }

    /* Build a malformed-padding ciphertext guaranteed < n so RSADP runs in full. */
    memcpy(bad_ct, ct, key.key_bytes);
    bad_ct[0] = 0x00U;
    bad_ct[1] ^= 0x5AU;
    bad_ct[key.key_bytes - 1U] ^= 0xFFU;

    /* Valid PKCS#1 v1.5 decrypt (blinded CRT + constant-time unpad) */
    memset(dec, 0, sizeof(dec));
    dec_len = (uint32_t)sizeof(dec);
    rsa_poison_secret_components(&key);
    rc = noxtls_rsa_decrypt(&key, ct, ct_len, dec, &dec_len);
    rsa_unpoison_secret_components(&key);
    CT_UNPOISON(dec, sizeof(dec));
    CT_UNPOISON_VAL(dec_len);
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS || dec_len != sizeof(pt) ||
        memcmp(dec, pt, sizeof(pt)) != 0) {
        fprintf(stderr, "  [rsa_pkcs1_oaep] valid decrypt mismatch (rc=%d, len=%u)\n",
                (int)rc, (unsigned)dec_len);
        ret = 1;
        goto cleanup;
    }

    /* Malformed PKCS#1 v1.5 padding decrypt */
    memset(dec, 0xCC, sizeof(dec));
    dec_len = (uint32_t)sizeof(dec);
    rsa_poison_secret_components(&key);
    rc = noxtls_rsa_decrypt(&key, bad_ct, key.key_bytes, dec, &dec_len);
    rsa_unpoison_secret_components(&key);
    CT_UNPOISON(dec, sizeof(dec));
    CT_UNPOISON_VAL(dec_len);
    CT_UNPOISON_VAL(rc);

    if (rc == NOXTLS_RETURN_SUCCESS || dec_len != 0U) {
        fprintf(stderr, "  [rsa_pkcs1_oaep] malformed ciphertext unexpectedly succeeded (rc=%d, len=%u)\n",
                (int)rc, (unsigned)dec_len);
        ret = 1;
        goto cleanup;
    }

    /* RSA-PSS signature under poisoned private components */
    sig_len = (uint32_t)sizeof(sig);
    rsa_poison_secret_components(&key);
    rc = noxtls_rsa_sign_pss(&key, pt, (uint32_t)sizeof(pt), sig, &sig_len, NOXTLS_HASH_SHA_256);
    rsa_unpoison_secret_components(&key);
    CT_UNPOISON(sig, sizeof(sig));
    CT_UNPOISON_VAL(sig_len);
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS ||
        noxtls_rsa_verify_pss(&key, pt, (uint32_t)sizeof(pt), sig, sig_len, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [rsa_pkcs1_oaep] RSA-PSS sign/verify failed (rc=%d)\n", (int)rc);
        ret = 1;
    }

cleanup:
    noxtls_rsa_key_free(&key);
    return ret;
}

/* -------------------------------------------------------------------------
 * 11. mlkem_decaps: ML-KEM-512, ML-KEM-768, ML-KEM-1024 (valid + implicit reject)
 * ------------------------------------------------------------------------- */
#if defined(NOXTLS_FEATURE_ML_KEM) && NOXTLS_FEATURE_ML_KEM
static int run_mlkem_one(noxtls_mlkem_param_t param, const char *label)
{
    uint8_t pk[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
    uint8_t sk[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
    uint8_t ct[NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN];
    uint8_t bad_ct[NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN];
    uint8_t ss_enc[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    uint8_t ss_dec[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    uint8_t ss_bad[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    uint32_t pk_len = noxtls_mlkem_public_key_len(param);
    uint32_t sk_len = noxtls_mlkem_secret_key_len(param);
    uint32_t ct_len = noxtls_mlkem_ciphertext_len(param);
    uint32_t s_hat_len;
    noxtls_return_t rc;

    if (pk_len == 0U || sk_len <= pk_len + 64U || ct_len == 0U) {
        fprintf(stderr, "  [mlkem_decaps/%s] invalid parameter lengths\n", label);
        return 1;
    }

    if (noxtls_mlkem_keygen(param, pk, sk) != NOXTLS_RETURN_SUCCESS ||
        noxtls_mlkem_encaps(param, pk, ct, ss_enc) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [mlkem_decaps/%s] keygen/encaps failed\n", label);
        return 1;
    }

    /*
     * FIPS 203 dk layout: dk = s_hat || ek (pk) || H(ek) (32 B) || z (32 B).
     * Poison ONLY the secret portions (s_hat and implicit-rejection seed z),
     * leaving public ek and H(ek) unpoisoned for FIPS 203 §7.3 key checks.
     */
    s_hat_len = sk_len - pk_len - 64U;

    /* Valid ciphertext decapsulation */
    CT_POISON(sk, s_hat_len);
    CT_POISON(sk + (sk_len - 32U), 32U);
    rc = noxtls_mlkem_decaps(param, pk, sk, ct, ss_dec);
    CT_UNPOISON(sk, sk_len);
    CT_UNPOISON(ss_dec, sizeof(ss_dec));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS ||
        memcmp(ss_dec, ss_enc, NOXTLS_MLKEM_SHARED_SECRET_LEN) != 0) {
        fprintf(stderr, "  [mlkem_decaps/%s] valid decaps mismatch (rc=%d)\n", label, (int)rc);
        return 1;
    }

    /* Corrupted ciphertext: exercises FO transform implicit rejection path */
    memcpy(bad_ct, ct, ct_len);
    bad_ct[0] ^= 0xFFU;
    bad_ct[ct_len / 2U] ^= 0x55U;

    CT_POISON(sk, s_hat_len);
    CT_POISON(sk + (sk_len - 32U), 32U);
    rc = noxtls_mlkem_decaps(param, pk, sk, bad_ct, ss_bad);
    CT_UNPOISON(sk, sk_len);
    CT_UNPOISON(ss_bad, sizeof(ss_bad));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS ||
        memcmp(ss_bad, ss_enc, NOXTLS_MLKEM_SHARED_SECRET_LEN) == 0) {
        fprintf(stderr, "  [mlkem_decaps/%s] implicit rejection failed (rc=%d)\n", label, (int)rc);
        return 1;
    }

    return 0;
}
#endif

static int case_mlkem_decaps(void)
{
#if defined(NOXTLS_FEATURE_ML_KEM) && NOXTLS_FEATURE_ML_KEM
    if (run_mlkem_one(NOXTLS_MLKEM_512, "ML-KEM-512") != 0) {
        return 1;
    }
    if (run_mlkem_one(NOXTLS_MLKEM_768, "ML-KEM-768") != 0) {
        return 1;
    }
    if (run_mlkem_one(NOXTLS_MLKEM_1024, "ML-KEM-1024") != 0) {
        return 1;
    }
    return 0;
#else
    printf("  [mlkem_decaps] skipped (NOXTLS_FEATURE_ML_KEM=0)\n");
    return 0;
#endif
}

/* -------------------------------------------------------------------------
 * 12. mldsa_sign: ML-DSA-44, ML-DSA-65, ML-DSA-87
 *     Note: FIPS 204 signing uses Fiat-Shamir with aborts (rejection sampling),
 *     which intentionally branches on public commitment norm bounds.
 * ------------------------------------------------------------------------- */
#if defined(NOXTLS_FEATURE_ML_DSA) && NOXTLS_FEATURE_ML_DSA
static int run_mldsa_one(noxtls_mldsa_param_t param, const char *label)
{
    uint8_t *pk = NULL;
    uint8_t *sk = NULL;
    uint8_t *sig = NULL;
    uint32_t pk_len = noxtls_mldsa_public_key_len(param);
    uint32_t sk_len = noxtls_mldsa_secret_key_len(param);
    uint32_t sig_cap = noxtls_mldsa_signature_len(param);
    uint32_t sig_len = sig_cap;
    uint8_t msg[64];
    noxtls_return_t rc;
    int ret = 0;

    if (pk_len == 0U || sk_len <= 128U || sig_cap == 0U) {
        fprintf(stderr, "  [mldsa_sign/%s] invalid parameter lengths\n", label);
        return 1;
    }

    pk = (uint8_t *)malloc(pk_len);
    sk = (uint8_t *)malloc(sk_len);
    sig = (uint8_t *)malloc(sig_cap);
    if (pk == NULL || sk == NULL || sig == NULL) {
        fprintf(stderr, "  [mldsa_sign/%s] allocation failed\n", label);
        ret = 1;
        goto cleanup;
    }

    fill_pattern(msg, sizeof(msg), 0xE5U);
    if (noxtls_mldsa_keygen(param, pk, sk) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [mldsa_sign/%s] keygen failed\n", label);
        ret = 1;
        goto cleanup;
    }

    /*
     * FIPS 204 sk layout: rho (32 B, public) || K (32 B, secret) ||
     * tr (64 B, public) || s1 || s2 || t0 (secret).
     * Poison K and (s1, s2, t0). Rejection sampling loops intentionally
     * branch on norm checks of candidate (z, r0, ct0, h); run as advisory
     * under Valgrind until internal declassification annotations exist.
     */
    CT_POISON(sk + 32U, 32U);
    CT_POISON(sk + 128U, sk_len - 128U);
    rc = noxtls_mldsa_sign(param, sk, msg, (uint32_t)sizeof(msg), sig, &sig_len);
    CT_UNPOISON(sk, sk_len);
    CT_UNPOISON(sig, sig_cap);
    CT_UNPOISON_VAL(sig_len);
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [mldsa_sign/%s] sign failed: %d\n", label, (int)rc);
        ret = 1;
        goto cleanup;
    }
    if (noxtls_mldsa_verify(param, pk, msg, (uint32_t)sizeof(msg), sig, sig_len) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [mldsa_sign/%s] verify failed\n", label);
        ret = 1;
    }

cleanup:
    free(pk);
    free(sk);
    free(sig);
    return ret;
}
#endif

static int case_mldsa_sign(void)
{
#if defined(NOXTLS_FEATURE_ML_DSA) && NOXTLS_FEATURE_ML_DSA
    if (run_mldsa_one(NOXTLS_MLDSA_44, "ML-DSA-44") != 0) {
        return 1;
    }
    if (run_mldsa_one(NOXTLS_MLDSA_65, "ML-DSA-65") != 0) {
        return 1;
    }
    if (run_mldsa_one(NOXTLS_MLDSA_87, "ML-DSA-87") != 0) {
        return 1;
    }
    return 0;
#else
    printf("  [mldsa_sign] skipped (NOXTLS_FEATURE_ML_DSA=0)\n");
    return 0;
#endif
}

/* -------------------------------------------------------------------------
 * 13. hqc_decaps: HQC-128 (valid + corrupted ciphertext implicit rejection)
 * ------------------------------------------------------------------------- */
static int case_hqc_decaps(void)
{
#if defined(NOXTLS_FEATURE_HQC) && NOXTLS_FEATURE_HQC
    uint32_t pk_len = noxtls_hqc_public_key_len(NOXTLS_HQC_128);
    uint32_t ct_len = noxtls_hqc_ciphertext_len(NOXTLS_HQC_128);
    uint8_t *pk = NULL;
    uint8_t *ct = NULL;
    uint8_t *bad_ct = NULL;
    uint8_t sk[NOXTLS_HQC_SECRET_KEY_LEN];
    uint8_t ss_enc[NOXTLS_HQC_SHARED_SECRET_LEN];
    uint8_t ss_dec[NOXTLS_HQC_SHARED_SECRET_LEN];
    uint8_t ss_bad[NOXTLS_HQC_SHARED_SECRET_LEN];
    noxtls_return_t rc;
    int ret = 0;

    if (pk_len == 0U || ct_len == 0U) {
        fprintf(stderr, "  [hqc_decaps] invalid HQC-128 lengths\n");
        return 1;
    }

    pk = (uint8_t *)malloc(pk_len);
    ct = (uint8_t *)malloc(ct_len);
    bad_ct = (uint8_t *)malloc(ct_len);
    if (pk == NULL || ct == NULL || bad_ct == NULL) {
        fprintf(stderr, "  [hqc_decaps] allocation failed\n");
        ret = 1;
        goto cleanup;
    }

    if (noxtls_hqc_keygen(NOXTLS_HQC_128, pk, pk_len, sk, (uint32_t)sizeof(sk)) != NOXTLS_RETURN_SUCCESS ||
        noxtls_hqc_encaps(NOXTLS_HQC_128, pk, pk_len, ct, ct_len, ss_enc, (uint32_t)sizeof(ss_enc)) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [hqc_decaps] keygen/encaps failed\n");
        ret = 1;
        goto cleanup;
    }

    /* Valid decapsulation with poisoned secret key */
    CT_POISON(sk, sizeof(sk));
    rc = noxtls_hqc_decaps(NOXTLS_HQC_128, sk, (uint32_t)sizeof(sk),
                           ct, ct_len, ss_dec, (uint32_t)sizeof(ss_dec));
    CT_UNPOISON(sk, sizeof(sk));
    CT_UNPOISON(ss_dec, sizeof(ss_dec));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS ||
        memcmp(ss_dec, ss_enc, NOXTLS_HQC_SHARED_SECRET_LEN) != 0) {
        fprintf(stderr, "  [hqc_decaps] valid decaps mismatch (rc=%d)\n", (int)rc);
        ret = 1;
        goto cleanup;
    }

    /* Corrupted ciphertext: exercises implicit rejection */
    memcpy(bad_ct, ct, ct_len);
    bad_ct[0] ^= 0xFFU;
    bad_ct[ct_len / 2U] ^= 0x3CU;

    CT_POISON(sk, sizeof(sk));
    rc = noxtls_hqc_decaps(NOXTLS_HQC_128, sk, (uint32_t)sizeof(sk),
                           bad_ct, ct_len, ss_bad, (uint32_t)sizeof(ss_bad));
    CT_UNPOISON(sk, sizeof(sk));
    CT_UNPOISON(ss_bad, sizeof(ss_bad));
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS ||
        memcmp(ss_bad, ss_enc, NOXTLS_HQC_SHARED_SECRET_LEN) == 0) {
        fprintf(stderr, "  [hqc_decaps] implicit rejection failed (rc=%d)\n", (int)rc);
        ret = 1;
    }

cleanup:
    free(pk);
    free(ct);
    free(bad_ct);
    return ret;
#else
    printf("  [hqc_decaps] skipped (NOXTLS_FEATURE_HQC=0)\n");
    return 0;
#endif
}

/* -------------------------------------------------------------------------
 * 14. falcon_sign: Falcon-512 signing
 *     Note: Falcon uses Gaussian sampling + norm/encoding rejection retries,
 *     which intentionally branch on public signature acceptance criteria.
 * ------------------------------------------------------------------------- */
static int case_falcon_sign(void)
{
#if defined(NOXTLS_FEATURE_FALCON) && NOXTLS_FEATURE_FALCON
    uint32_t pk_len = noxtls_falcon_public_key_len(NOXTLS_FALCON_512);
    uint32_t sk_len = noxtls_falcon_secret_key_len(NOXTLS_FALCON_512);
    uint32_t sig_cap = noxtls_falcon_signature_len(NOXTLS_FALCON_512);
    uint32_t sig_len = sig_cap;
    uint8_t *pk = NULL;
    uint8_t *sk = NULL;
    uint8_t *sig = NULL;
    uint8_t msg[64];
    noxtls_return_t rc;
    int ret = 0;

    if (pk_len == 0U || sk_len <= 1U || sig_cap == 0U) {
        fprintf(stderr, "  [falcon_sign] invalid Falcon-512 lengths\n");
        return 1;
    }

    pk = (uint8_t *)malloc(pk_len);
    sk = (uint8_t *)malloc(sk_len);
    sig = (uint8_t *)malloc(sig_cap);
    if (pk == NULL || sk == NULL || sig == NULL) {
        fprintf(stderr, "  [falcon_sign] allocation failed\n");
        ret = 1;
        goto cleanup;
    }

    fill_pattern(msg, sizeof(msg), 0xF6U);
    if (noxtls_falcon_keygen(NOXTLS_FALCON_512, pk, pk_len, sk, sk_len) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [falcon_sign] keygen failed\n");
        ret = 1;
        goto cleanup;
    }

    /*
     * Byte 0 of serialized Falcon sk is the public format/degree header
     * (0x50 | logn); bytes 1..sk_len-1 hold secret polynomials (f, g, F).
     */
    CT_POISON(sk + 1U, sk_len - 1U);
    rc = noxtls_falcon_sign(NOXTLS_FALCON_512, sk, msg, (uint32_t)sizeof(msg), sig, &sig_len);
    CT_UNPOISON(sk, sk_len);
    CT_UNPOISON(sig, sig_cap);
    CT_UNPOISON_VAL(sig_len);
    CT_UNPOISON_VAL(rc);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [falcon_sign] sign failed: %d\n", (int)rc);
        ret = 1;
        goto cleanup;
    }
    if (noxtls_falcon_verify(NOXTLS_FALCON_512, pk, msg, (uint32_t)sizeof(msg), sig, sig_len) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "  [falcon_sign] verify failed\n");
        ret = 1;
    }

cleanup:
    free(pk);
    free(sk);
    free(sig);
    return ret;
#else
    printf("  [falcon_sign] skipped (NOXTLS_FEATURE_FALCON=0)\n");
    return 0;
#endif
}

static const ct_case_t g_cases[] = {
    { "ct_primitives",    case_ct_primitives,    0, "noxtls_ct_memcmp / noxtls_secret_memcmp (equal & unequal)" },
    { "aes_gcm",          case_aes_gcm,          0, "AES-128/256-GCM encrypt + valid decrypt + tampered-tag decrypt" },
    { "chacha20_poly1305",case_chacha20_poly1305,0, "ChaCha20-Poly1305 encrypt + valid + tampered-tag decrypt" },
    { "x25519",           case_x25519,           0, "X25519 shared secret with poisoned private scalar" },
    { "x448",             case_x448,             0, "X448 shared secret with poisoned private scalar" },
    { "ed25519",          case_ed25519,          0, "Ed25519 sign with poisoned private seed" },
    { "ed448",            case_ed448,            0, "Ed448 sign with poisoned private seed" },
    { "ecc_ecdh",         case_ecc_ecdh,         0, "NIST P-256/P-384/P-521 ECDH with poisoned private scalar d" },
    { "ecc_ecdsa",        case_ecc_ecdsa,        0, "NIST P-256/P-384/P-521 ECDSA sign with poisoned private scalar d" },
    { "rsa_pkcs1_oaep",   case_rsa_pkcs1_oaep,   0, "RSA-2048 PKCS#1 v1.5 valid & malformed decrypt + PSS sign" },
    { "mlkem_decaps",     case_mlkem_decaps,     0, "ML-KEM-512/768/1024 decaps (valid + implicit rejection)" },
    { "mldsa_sign",       case_mldsa_sign,       1, "ML-DSA-44/65/87 sign (rejection sampling; advisory under Valgrind)" },
    { "hqc_decaps",       case_hqc_decaps,       0, "HQC-128 decaps (valid + implicit rejection)" },
    { "falcon_sign",      case_falcon_sign,      1, "Falcon-512 sign (rejection sampling; advisory under Valgrind)" },
};

static const size_t g_case_count = sizeof(g_cases) / sizeof(g_cases[0]);

static void print_case_list(void)
{
    size_t i;
    for (i = 0U; i < g_case_count; i += 1U) {
        printf("%-18s [%s] %s\n",
               g_cases[i].name,
               g_cases[i].is_rejection_sampling ? "rejection-sampling" : "deterministic-ct  ",
               g_cases[i].description);
    }
}

static int run_one_case(const ct_case_t *c)
{
    int rc;
    printf("[RUN ] %-18s (%s)\n", c->name, c->description);
    fflush(stdout);
    rc = c->fn();
    if (rc == 0) {
        printf("[PASS] %-18s\n", c->name);
    } else {
        printf("[FAIL] %-18s\n", c->name);
    }
    fflush(stdout);
    return rc;
}

int main(int argc, char **argv)
{
    int failures = 0;
    int executed = 0;
    size_t i;

    printf("NoxTLS TIMECOP / ctgrind Constant-Time Suite (valgrind_headers=%d, running_on_valgrind=%d)\n",
           (int)NOXTLS_CT_HAS_VALGRIND,
           CT_RUNNING_ON_VALGRIND());

    if (argc == 2 && strcmp(argv[1], "list") == 0) {
        print_case_list();
        return 0;
    }

    if (argc == 1 || (argc == 2 && strcmp(argv[1], "all") == 0)) {
        for (i = 0U; i < g_case_count; i += 1U) {
            executed += 1;
            if (run_one_case(&g_cases[i]) != 0) {
                failures += 1;
            }
        }
    } else {
        int argi;
        for (argi = 1; argi < argc; argi += 1) {
            int found = 0;
            if (strcmp(argv[argi], "all") == 0) {
                for (i = 0U; i < g_case_count; i += 1U) {
                    executed += 1;
                    if (run_one_case(&g_cases[i]) != 0) {
                        failures += 1;
                    }
                }
                found = 1;
            } else {
                for (i = 0U; i < g_case_count; i += 1U) {
                    if (strcmp(argv[argi], g_cases[i].name) == 0) {
                        executed += 1;
                        if (run_one_case(&g_cases[i]) != 0) {
                            failures += 1;
                        }
                        found = 1;
                        break;
                    }
                }
            }
            if (!found) {
                fprintf(stderr, "Unknown case '%s'. Use 'list' to inspect available cases.\n", argv[argi]);
                return 2;
            }
        }
    }

    printf("TIMECOP summary: %d/%d passed\n", executed - failures, executed);
    return (failures == 0) ? 0 : 1;
}
