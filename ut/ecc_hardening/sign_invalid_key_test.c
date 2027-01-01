/*
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Signing keys without a usable private part must never produce a signature (issue 232).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_common.h"
#include "pkc/ecc/noxtls_ecc.h"
#if NOXTLS_FEATURE_ECDSA
#include "pkc/ecdsa/noxtls_ecdsa.h"
#endif
#if NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif
#if defined(SIGN_KEY_TEST_HAVE_SIGNER)
#include "certs/noxtls_x509_signer.h"
#endif

static int s_failures;

#define CHECK(cond, what) do { if(!(cond)) { \
    fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, __LINE__, (what)); s_failures += 1; } } while(0)

#if NOXTLS_FEATURE_ECDSA
static const uint8_t k_digest[32] = { 0x11U };

/* Every sign entry point must fail for the key. */
static void expect_sign_rejected(const ecc_key_t *key, const char *what)
{
    ecdsa_signature_t sig;

    memset(&sig, 0, sizeof(sig));
    (void)noxtls_ecdsa_signature_init(&sig, key->curve->size);
    CHECK(noxtls_ecdsa_sign(key, k_digest, sizeof(k_digest), &sig, NOXTLS_HASH_SHA_256) !=
          NOXTLS_RETURN_SUCCESS, what);
    CHECK(noxtls_ecdsa_sign_ex(key, k_digest, sizeof(k_digest), &sig, NOXTLS_HASH_SHA_256,
                               NOXTLS_ECDSA_NONCE_RANDOM) != NOXTLS_RETURN_SUCCESS, what);
    CHECK(noxtls_ecdsa_sign_digest(key, k_digest, sizeof(k_digest), &sig) != NOXTLS_RETURN_SUCCESS, what);
    CHECK(noxtls_ecdsa_sign_digest_ex(key, k_digest, sizeof(k_digest), &sig, NOXTLS_HASH_SHA_256,
                                      NOXTLS_ECDSA_NONCE_RANDOM) != NOXTLS_RETURN_SUCCESS, what);
#if NOXTLS_FEATURE_HMAC_DRBG
    CHECK(noxtls_ecdsa_sign_digest_noise(key, k_digest, sizeof(k_digest), &sig, NOXTLS_HASH_SHA_256,
                                         k_digest, sizeof(k_digest)) != NOXTLS_RETURN_SUCCESS, what);
#endif
#if NOXTLS_FEATURE_ECC_RESTARTABLE
    {
        noxtls_ecc_restart_t ctx;

        noxtls_ecc_restart_init(&ctx, 0U);
        CHECK(noxtls_ecdsa_sign_restartable(&ctx, key, k_digest, sizeof(k_digest), &sig,
                                            NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS, what);
        noxtls_ecc_restart_free(&ctx);
    }
#endif
#if defined(SIGN_KEY_TEST_HAVE_SIGNER)
    {
        noxtls_x509_signer_t signer;
        uint8_t der[160];
        uint32_t der_len = 0U;

        if(noxtls_x509_signer_init_ecc(&signer, key, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS) {
            CHECK(noxtls_x509_signer_sign(&signer, k_digest, sizeof(k_digest), der, sizeof(der), &der_len) !=
                  NOXTLS_RETURN_SUCCESS, what);
        }
    }
#endif
}

static void test_ecdsa_invalid_private_key(void)
{
    ecc_key_t key;
    uint32_t i;

    CHECK(noxtls_ecc_key_init(&key, NOXTLS_ECC_SECP256R1) == NOXTLS_RETURN_SUCCESS, "key init");
    expect_sign_rejected(&key, "d = 0 (initialised, empty key)");
    memcpy(key.d, key.curve->n, 32U);
    expect_sign_rejected(&key, "d = n");
    for(i = 32U; i > 0U; i--) {
        key.d[i - 1U] = (uint8_t)(key.d[i - 1U] + 1U);
        if(key.d[i - 1U] != 0U) {
            break;
        }
    }
    expect_sign_rejected(&key, "d = n + 1");
    memset(key.d, 0xFF, 32U);
    expect_sign_rejected(&key, "d = 2^256 - 1");

    /* n - 1 is the largest valid scalar and must still sign. */
    memcpy(key.d, key.curve->n, 32U);
    key.d[31] = (uint8_t)(key.d[31] - 1U);
    {
        ecdsa_signature_t sig;

        memset(&sig, 0, sizeof(sig));
        (void)noxtls_ecdsa_signature_init(&sig, 32U);
        CHECK(noxtls_ecdsa_sign_digest(&key, k_digest, sizeof(k_digest), &sig) == NOXTLS_RETURN_SUCCESS,
              "d = n - 1 signs");
    }
    (void)noxtls_ecc_key_free(&key);
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_ECDSA
    test_ecdsa_invalid_private_key();
#endif
#if NOXTLS_FEATURE_ED25519
    {
        /* A keypair that was never expanded from a seed has no signing scalar. */
        noxtls_ed25519_keypair_t keypair;
        uint8_t sig[NOXTLS_ED25519_SIGNATURE_SIZE];

        memset(&keypair, 0, sizeof(keypair));
        keypair.ready = 1U;
        CHECK(noxtls_ed25519_sign_keypair(&keypair, (const uint8_t *)"a", 1U, sig) != NOXTLS_RETURN_SUCCESS,
              "Ed25519 signed with a zero scalar");
    }
#endif
    printf("sign_invalid_key_test: %d failure(s)\n", s_failures);
    return (s_failures == 0) ? 0 : 1;
}
