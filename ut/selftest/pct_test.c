/*
 * Pairwise consistency tests: key generation succeeds with the tests enabled,
 * a mismatched pair is rejected and enters the sticky error state, and key
 * generation then fails.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "selftest/noxtls_pct.h"
#include "selftest/noxtls_selftest_state.h"
#if NOXTLS_FEATURE_CRYPTO_HOOKS
#include "common/noxtls_crypto_provider.h"
#endif
#if NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif
#if NOXTLS_FEATURE_ED448
#include "pkc/ed448/noxtls_ed448.h"
#endif

static int g_failures = 0;

#define CHECK(cond, what) \
    do { \
        if(!(cond)) { \
            (void)printf("FAIL: %s (line %d)\n", (what), __LINE__); \
            g_failures += 1; \
        } \
    } while(0)

static void test_keygen(void)
{
#if NOXTLS_FEATURE_RSA
    {
        rsa_key_t key;
        CHECK(noxtls_rsa_key_generate(&key, RSA_1024_BIT) == NOXTLS_RETURN_SUCCESS, "RSA keygen with PCT");
        CHECK(noxtls_pct_rsa(&key) == NOXTLS_RETURN_SUCCESS, "RSA PCT");
        (void)noxtls_rsa_key_free(&key);
    }
#endif
#if NOXTLS_FEATURE_ECC
    {
        ecc_key_t key;
        CHECK(noxtls_ecc_key_generate(&key, NOXTLS_ECC_SECP256R1) == NOXTLS_RETURN_SUCCESS, "EC keygen with PCT");
        CHECK(noxtls_pct_ecc(&key) == NOXTLS_RETURN_SUCCESS, "EC PCT");
        (void)noxtls_ecc_key_free(&key);
    }
#endif
#if NOXTLS_FEATURE_ED25519
    {
        uint8_t sk[NOXTLS_ED25519_PRIVATE_KEY_SIZE];
        uint8_t pk[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
        CHECK(noxtls_ed25519_generate_key(sk, pk) == NOXTLS_RETURN_SUCCESS, "Ed25519 keygen with PCT");
    }
#endif
#if NOXTLS_FEATURE_ED448
    {
        uint8_t sk[NOXTLS_ED448_PRIVATE_KEY_SIZE];
        uint8_t pk[NOXTLS_ED448_PUBLIC_KEY_SIZE];
        CHECK(noxtls_ed448_generate_key(sk, pk) == NOXTLS_RETURN_SUCCESS, "Ed448 keygen with PCT");
    }
#endif
#if NOXTLS_FEATURE_ML_KEM
    {
        static uint8_t pk[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
        static uint8_t sk[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
        CHECK(noxtls_mlkem_keygen(NOXTLS_MLKEM_768, pk, sk) == NOXTLS_RETURN_SUCCESS, "ML-KEM keygen with PCT");
        CHECK(noxtls_pct_mlkem(NOXTLS_MLKEM_768, pk, sk) == NOXTLS_RETURN_SUCCESS, "ML-KEM PCT");
    }
#endif
#if NOXTLS_FEATURE_ML_DSA
    {
        static uint8_t pk[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
        static uint8_t sk[NOXTLS_MLDSA_MAX_SECRET_KEY_LEN];
        CHECK(noxtls_mldsa_keygen(NOXTLS_MLDSA_44, pk, sk) == NOXTLS_RETURN_SUCCESS, "ML-DSA keygen with PCT");
    }
#endif
    CHECK(noxtls_selftest_is_operational() == 1, "no error after good pairs");
}

#if NOXTLS_FEATURE_CRYPTO_HOOKS && NOXTLS_FEATURE_ECC
static uint32_t g_rng_budget;
static uint32_t g_rng_seed = 1U;

/* Serves g_rng_budget requests, then fails like a dead entropy source. */
static noxtls_return_t limited_random(noxtls_crypto_provider_ctx_t ctx, uint8_t *out, uint32_t len)
{
    uint32_t i;

    (void)ctx;
    if(g_rng_budget == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    g_rng_budget -= 1U;
    for(i = 0U; i < len; i++) {
        g_rng_seed = (g_rng_seed * 1103515245U) + 12345U;
        out[i] = (uint8_t)(g_rng_seed >> 16);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* An RNG outage during the pairwise test fails the key generation but does not
 * enter the sticky error state (issue 231). */
static void test_rng_outage(void)
{
    noxtls_crypto_hooks_t hooks;
    ecc_key_t key;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t budget;

    memset(&hooks, 0, sizeof(hooks));
    hooks.random = limited_random;
    for(budget = 0U; (budget < 32U) && (rc != NOXTLS_RETURN_SUCCESS); budget++) {
        g_rng_budget = budget;
        CHECK(noxtls_crypto_set_hooks(&hooks) == NOXTLS_RETURN_SUCCESS, "install hooks");
        rc = noxtls_ecc_key_generate(&key, NOXTLS_ECC_SECP256R1);
        (void)noxtls_crypto_set_hooks(NULL);
        (void)noxtls_ecc_key_free(&key);
        CHECK(noxtls_selftest_is_operational() == 1, "RNG outage latched the error state");
    }
    CHECK(rc == NOXTLS_RETURN_SUCCESS, "keygen with enough random draws");
#if NOXTLS_FEATURE_ML_KEM
    {
        static uint8_t pk[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
        static uint8_t sk[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];

        rc = NOXTLS_RETURN_FAILED;
        for(budget = 0U; (budget < 32U) && (rc != NOXTLS_RETURN_SUCCESS); budget++) {
            g_rng_budget = budget;
            CHECK(noxtls_crypto_set_hooks(&hooks) == NOXTLS_RETURN_SUCCESS, "install hooks");
            rc = noxtls_mlkem_keygen(NOXTLS_MLKEM_768, pk, sk);
            (void)noxtls_crypto_set_hooks(NULL);
            CHECK(noxtls_selftest_is_operational() == 1, "RNG outage latched the error state (ML-KEM)");
        }
        CHECK(rc == NOXTLS_RETURN_SUCCESS, "ML-KEM keygen with enough random draws");
    }
#endif
}
#endif

/*
 * Errors that are not a proven mismatch are returned as they are and leave the
 * module operational (issue 262).
 */
static void test_errors_do_not_latch(void)
{
#if NOXTLS_FEATURE_RSA
    {
        rsa_key_t key;
        uint8_t *d;

        CHECK(noxtls_rsa_key_generate(&key, RSA_1024_BIT) == NOXTLS_RETURN_SUCCESS, "RSA keygen");
        d = key.d;
        key.d = NULL; /* public-only key */
        CHECK(noxtls_pct_rsa(&key) == NOXTLS_RETURN_INVALID_PARAM, "RSA public-only key: argument error");
        key.d = d;
        CHECK(noxtls_selftest_is_operational() == 1, "RSA argument error latched");
        (void)noxtls_rsa_key_free(&key);
    }
#endif
#if NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDSA
    {
        ecc_key_t key;

        CHECK(noxtls_ecc_key_generate(&key, NOXTLS_ECC_SECP256R1) == NOXTLS_RETURN_SUCCESS, "EC keygen");
        (void)memset(key.d, 0, key.curve->size); /* invalid private key */
        CHECK(noxtls_pct_ecc(&key) == NOXTLS_RETURN_INVALID_PARAM, "EC zero private key: argument error");
        CHECK(noxtls_selftest_is_operational() == 1, "EC argument error latched");
        (void)noxtls_ecc_key_free(&key);
    }
#endif
}

/* One proven mismatch per process: the error state cannot be left again. */
static int test_latching_mismatch(const char *which)
{
#if NOXTLS_FEATURE_RSA
    if(strcmp(which, "rsa") == 0) {
        rsa_key_t key;

        CHECK(noxtls_rsa_key_generate(&key, RSA_1024_BIT) == NOXTLS_RETURN_SUCCESS, "RSA keygen");
        /* A wrong private exponent is caught by the fault check inside signing. */
        if(key.dp != NULL) {
            key.dp[(key.key_bytes / 2U) - 2U] ^= 0x04U;
        } else {
            key.d[key.key_bytes - 2U] ^= 0x04U;
        }
        CHECK(noxtls_pct_rsa(&key) == NOXTLS_RETURN_FAILED, "wrong RSA exponent rejected");
        CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_FAILED, "RSA mismatch latched");
        (void)noxtls_rsa_key_free(&key);
        return 0;
    }
#endif
#if NOXTLS_FEATURE_ECC
    if(strcmp(which, "ecc") == 0) {
        ecc_key_t a;
        ecc_key_t b;

        CHECK(noxtls_ecc_key_generate(&a, NOXTLS_ECC_SECP256R1) == NOXTLS_RETURN_SUCCESS, "EC keygen a");
        CHECK(noxtls_ecc_key_generate(&b, NOXTLS_ECC_SECP256R1) == NOXTLS_RETURN_SUCCESS, "EC keygen b");
        (void)memcpy(a.Q.x, b.Q.x, a.curve->size);
        (void)memcpy(a.Q.y, b.Q.y, a.curve->size);
        CHECK(noxtls_pct_ecc(&a) == NOXTLS_RETURN_FAILED, "foreign EC public key rejected");
        CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_FAILED, "EC mismatch latched");
        (void)noxtls_ecc_key_free(&a);
        (void)noxtls_ecc_key_free(&b);
        return 0;
    }
#endif
#if NOXTLS_FEATURE_ML_KEM
    if(strcmp(which, "mlkem") == 0) {
        static uint8_t pk[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
        static uint8_t sk[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
        uint32_t i;

        CHECK(noxtls_mlkem_keygen(NOXTLS_MLKEM_768, pk, sk) == NOXTLS_RETURN_SUCCESS, "ML-KEM keygen");
        /* Damage the secret vector only: the key checks pass, the shared secrets differ. */
        for(i = 0U; i < 384U; i++) {
            sk[i] = 0U;
        }
        CHECK(noxtls_pct_mlkem(NOXTLS_MLKEM_768, pk, sk) == NOXTLS_RETURN_FAILED, "secrets differ");
        CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_FAILED, "ML-KEM mismatch latched");
        return 0;
    }
#endif
#if NOXTLS_FEATURE_ML_KEM
    /* Key check failures on the pair (issue 316): each is a consistency failure. */
    if((strcmp(which, "mlkem_foreign") == 0) || (strcmp(which, "mlkem_dk_hash") == 0) ||
       (strcmp(which, "mlkem_public") == 0)) {
        static uint8_t pk_a[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
        static uint8_t sk_a[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
        static uint8_t pk_b[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
        static uint8_t sk_b[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
        const uint8_t *pk = pk_a;

        CHECK(noxtls_mlkem_keygen(NOXTLS_MLKEM_768, pk_a, sk_a) == NOXTLS_RETURN_SUCCESS, "ML-KEM keygen a");
        CHECK(noxtls_mlkem_keygen(NOXTLS_MLKEM_768, pk_b, sk_b) == NOXTLS_RETURN_SUCCESS, "ML-KEM keygen b");
        if(strcmp(which, "mlkem_foreign") == 0) {
            pk = pk_b; /* the decapsulation key names another public key */
        } else if(strcmp(which, "mlkem_dk_hash") == 0) {
            sk_a[noxtls_mlkem_secret_key_len(NOXTLS_MLKEM_768) - 64U] ^= 1U; /* H(ek) */
        } else {
            pk_a[0] = 0xFFU; /* a coefficient of q or more: fails the modulus check */
            pk_a[1] |= 0x0FU;
        }
        CHECK(noxtls_pct_mlkem(NOXTLS_MLKEM_768, pk, sk_a) == NOXTLS_RETURN_FAILED, "bad key pair rejected");
        CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_FAILED, "ML-KEM key check latched");
        return 0;
    }
#endif
    (void)printf("unknown or disabled mismatch case: %s\n", which);
    return 1;
}

/* Runs last: the error state cannot be left again. */
static void test_mismatch(void)
{
#if NOXTLS_FEATURE_ED25519
    uint8_t sk_a[NOXTLS_ED25519_PRIVATE_KEY_SIZE];
    uint8_t pk_a[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
    uint8_t sk_b[NOXTLS_ED25519_PRIVATE_KEY_SIZE];
    uint8_t pk_b[NOXTLS_ED25519_PUBLIC_KEY_SIZE];

    CHECK(noxtls_ed25519_generate_key(sk_a, pk_a) == NOXTLS_RETURN_SUCCESS, "keygen a");
    CHECK(noxtls_ed25519_generate_key(sk_b, pk_b) == NOXTLS_RETURN_SUCCESS, "keygen b");
    CHECK(noxtls_pct_ed25519(sk_a, pk_b) == NOXTLS_RETURN_FAILED, "mismatched pair rejected");
    CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_FAILED, "sticky error state");
    CHECK(noxtls_pct_ed25519(sk_a, pk_a) == NOXTLS_RETURN_FAILED, "good pair rejected in error state");
    CHECK(noxtls_ed25519_generate_key(sk_b, pk_b) == NOXTLS_RETURN_FAILED, "keygen fails in error state");
#endif
}

int main(int argc, char **argv)
{
    if(argc > 1) {
        if(test_latching_mismatch(argv[1]) != 0) {
            return 1;
        }
        return (g_failures != 0) ? 1 : 0;
    }
    test_keygen();
    test_errors_do_not_latch();
#if NOXTLS_FEATURE_CRYPTO_HOOKS && NOXTLS_FEATURE_ECC
    test_rng_outage();
#endif
    test_mismatch();
    if(g_failures != 0) {
        (void)printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    (void)printf("pairwise consistency tests passed\n");
    return 0;
}
