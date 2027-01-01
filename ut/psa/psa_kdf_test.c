/*
 * PSA key derivation: HKDF (RFC 5869 and the native API), TLS 1.2 PRF (published
 * SHA-256 vector), PBKDF2-HMAC, agreement-based derivation, output and
 * verification of keys, policy and capacity.
 */
#include "psa_test_common.h"

#if NOXTLS_FEATURE_HKDF
#include "kdf/noxtls_hkdf.h"
#endif
#if NOXTLS_FEATURE_PBKDF2
#include "kdf/noxtls_pbkdf.h"
#endif

static void hex(const char *s, uint8_t *out, size_t *len)
{
    size_t n = 0U;

    while((s[0] != '\0') && (s[1] != '\0')) {
        unsigned v = 0U;
        (void)sscanf(s, "%2x", &v);
        out[n] = (uint8_t)v;
        n += 1U;
        s += 2;
    }
    *len = n;
}

static void test_hkdf(void)
{
    /* RFC 5869 test case 1 */
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    uint8_t want[64];
    uint8_t got[64];
    size_t want_len = 0U;
    size_t cap = 0U;
    size_t i;
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    const psa_algorithm_t alg = PSA_ALG_HKDF(PSA_ALG_SHA_256);

    memset(ikm, 0x0b, sizeof(ikm));
    for(i = 0U; i < sizeof(salt); i += 1U) { salt[i] = (uint8_t)i; }
    for(i = 0U; i < sizeof(info); i += 1U) { info[i] = (uint8_t)(0xF0U + i); }
    hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", want, &want_len);

    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_get_capacity(&op, &cap));
    CHECK(cap == (255U * 32U));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, sizeof(salt)));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm, sizeof(ikm)));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, info, sizeof(info)));
    CHECK_OK(psa_key_derivation_output_bytes(&op, got, 5U));
    CHECK_OK(psa_key_derivation_output_bytes(&op, &got[5], want_len - 5U));
    CHECK(memcmp(got, want, want_len) == 0);
    CHECK_OK(psa_key_derivation_get_capacity(&op, &cap));
    CHECK(cap == ((255U * 32U) - want_len));
    CHECK_OK(psa_key_derivation_set_capacity(&op, 4U));
    CHECK_STATUS(psa_key_derivation_set_capacity(&op, 5U), PSA_ERROR_INVALID_ARGUMENT);
    CHECK_STATUS(psa_key_derivation_output_bytes(&op, got, 5U), PSA_ERROR_INSUFFICIENT_DATA);
    CHECK_STATUS(psa_key_derivation_output_bytes(&op, got, 1U), PSA_ERROR_INSUFFICIENT_DATA);
    CHECK_OK(psa_key_derivation_abort(&op));

#if NOXTLS_FEATURE_HKDF
    {
        /* No salt, compared with the native implementation. */
        uint8_t prk[64];
        uint32_t prk_len = sizeof(prk);

        CHECK(noxtls_hkdf_extract(NOXTLS_HASH_SHA_256, NULL, 0U, ikm, sizeof(ikm), prk, &prk_len)
              == NOXTLS_RETURN_SUCCESS);
        CHECK(noxtls_hkdf_expand(NOXTLS_HASH_SHA_256, prk, prk_len, info, sizeof(info), want, 64U)
              == NOXTLS_RETURN_SUCCESS);
        CHECK_OK(psa_key_derivation_setup(&op, alg));
        CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm, sizeof(ikm)));
        CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, info, sizeof(info)));
        CHECK_OK(psa_key_derivation_output_bytes(&op, got, 64U));
        CHECK(memcmp(got, want, 64U) == 0);
        CHECK_OK(psa_key_derivation_abort(&op));
    }
#endif

    /* Step order and state errors. */
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_STATUS(psa_key_derivation_output_bytes(&op, got, 1U), PSA_ERROR_BAD_STATE);
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm, sizeof(ikm)));
    CHECK_STATUS(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, sizeof(salt)),
                 PSA_ERROR_BAD_STATE);
    CHECK_STATUS(psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_224)), PSA_ERROR_NOT_SUPPORTED);
    CHECK_STATUS(psa_key_derivation_setup(&op, PSA_ALG_ECDH), PSA_ERROR_INVALID_ARGUMENT);
}

static void test_derive_keys(void)
{
    uint8_t secret[32];
    uint8_t a[32];
    uint8_t b[32];
    size_t n = 0U;
    const psa_algorithm_t alg = PSA_ALG_HKDF(PSA_ALG_SHA_256);
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_EXPORT, PSA_ALG_GCM);
    psa_key_id_t ikm;
    psa_key_id_t out;
    psa_key_id_t other;

    fill(secret, sizeof(secret), 3U);
    psa_set_key_bits(&attr, 256U);
    ikm = import_key(PSA_KEY_TYPE_DERIVE, PSA_KEY_USAGE_DERIVE, alg, secret, sizeof(secret));

    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, secret, 4U));
    CHECK_OK(psa_key_derivation_output_key(&attr, &op, &out));
    CHECK_OK(psa_export_key(out, a, sizeof(a), &n));
    CHECK_OK(psa_key_derivation_abort(&op));
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, secret, 4U));
    CHECK_OK(psa_key_derivation_output_bytes(&op, b, sizeof(b)));
    CHECK((n == 32U) && (memcmp(a, b, 32U) == 0));
    CHECK_OK(psa_key_derivation_abort(&op));
    CHECK_OK(psa_destroy_key(out));

    /* A secret given as bytes cannot produce keys. */
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, secret, sizeof(secret)));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, secret, 4U));
    CHECK_STATUS(psa_key_derivation_output_key(&attr, &op, &out), PSA_ERROR_NOT_PERMITTED);
    CHECK_OK(psa_key_derivation_abort(&op));

    /* Policy of the input key: algorithm, usage and type. */
    CHECK_OK(psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_384)));
    CHECK_STATUS(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm), PSA_ERROR_NOT_PERMITTED);
    other = import_key(PSA_KEY_TYPE_DERIVE, PSA_KEY_USAGE_EXPORT, alg, secret, sizeof(secret));
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_STATUS(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET, other), PSA_ERROR_NOT_PERMITTED);
    CHECK_OK(psa_destroy_key(other));
    other = import_key(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_DERIVE, alg, secret, sizeof(secret));
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_STATUS(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET, other),
                 PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(psa_destroy_key(other));

    /* Verification-only key: compare, never output. */
    other = import_key(PSA_KEY_TYPE_DERIVE, PSA_KEY_USAGE_VERIFY_DERIVATION, alg, secret, sizeof(secret));
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET, other));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, secret, 4U));
    CHECK_OK(psa_key_derivation_verify_bytes(&op, a, sizeof(a)));
    CHECK_STATUS(psa_key_derivation_output_bytes(&op, b, 1U), PSA_ERROR_NOT_PERMITTED);
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET, other));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, secret, 4U));
    a[31] ^= 1U;
    CHECK_STATUS(psa_key_derivation_verify_bytes(&op, a, sizeof(a)), PSA_ERROR_INVALID_SIGNATURE);
    CHECK_OK(psa_key_derivation_abort(&op));
    CHECK_OK(psa_destroy_key(other));
    CHECK_OK(psa_destroy_key(ikm));
}

static void test_tls12_prf(void)
{
    /* TLS 1.2 PRF-SHA256 test vector published on the IETF TLS list. */
    uint8_t secret[16];
    uint8_t seed[16];
    uint8_t want[100];
    uint8_t got[100];
    size_t secret_len = 0U;
    size_t seed_len = 0U;
    size_t want_len = 0U;
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;

    hex("9bbe436ba940f017b17652849a71db35", secret, &secret_len);
    hex("a0ba9f936cda311827a6f796ffd5198c", seed, &seed_len);
    hex("e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af"
        "0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701"
        "87347b66", want, &want_len);

    CHECK_OK(psa_key_derivation_setup(&op, PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256)));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SEED, seed, seed_len));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, secret, secret_len));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_LABEL,
                                            (const uint8_t *)"test label", 10U));
    CHECK_OK(psa_key_derivation_output_bytes(&op, got, 33U));
    CHECK_OK(psa_key_derivation_output_bytes(&op, &got[33], 67U));
    CHECK((want_len == 100U) && (memcmp(got, want, 100U) == 0));
    CHECK_OK(psa_key_derivation_abort(&op));

    CHECK_OK(psa_key_derivation_setup(&op, PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256)));
    CHECK_STATUS(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, secret, secret_len),
                 PSA_ERROR_BAD_STATE);
}

static void test_pbkdf2(void)
{
#if NOXTLS_FEATURE_PBKDF2
    static const uint8_t password[] = "password";
    static const uint8_t salt[] = "salt";
    uint8_t want[50];
    uint8_t got[50];
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    const psa_algorithm_t alg = PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256);
    psa_key_id_t key;
    psa_key_id_t stored;

    CHECK(noxtls_pbkdf2_hmac(NOXTLS_HASH_SHA_256, password, 8U, salt, 4U, 100U, want, sizeof(want))
          == NOXTLS_RETURN_SUCCESS);
    key = import_key(PSA_KEY_TYPE_PASSWORD, PSA_KEY_USAGE_DERIVE, alg, password, 8U);
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_input_integer(&op, PSA_KEY_DERIVATION_INPUT_COST, 100U));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, 2U));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, &salt[2], 2U));
    CHECK_OK(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_PASSWORD, key));
    CHECK_OK(psa_key_derivation_output_bytes(&op, got, 40U));
    CHECK_OK(psa_key_derivation_output_bytes(&op, &got[40], 10U));
    CHECK(memcmp(got, want, sizeof(want)) == 0);
    CHECK_OK(psa_key_derivation_abort(&op));

    /* Password verification against a stored hash. */
    stored = import_key(PSA_KEY_TYPE_PASSWORD_HASH, PSA_KEY_USAGE_VERIFY_DERIVATION, alg, want, 32U);
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_input_integer(&op, PSA_KEY_DERIVATION_INPUT_COST, 100U));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, 4U));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_PASSWORD, password, 8U));
    CHECK_OK(psa_key_derivation_verify_key(&op, stored));
    CHECK_OK(psa_key_derivation_abort(&op));
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_STATUS(psa_key_derivation_input_integer(&op, PSA_KEY_DERIVATION_INPUT_COST, 0U),
                 PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(psa_destroy_key(stored));
    CHECK_OK(psa_destroy_key(key));
#endif
}

static void test_agreement_derivation(void)
{
#if NOXTLS_FEATURE_X25519
    const psa_algorithm_t alg = PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY),
                                          PSA_KEY_USAGE_DERIVE, alg);
    psa_key_id_t a;
    psa_key_id_t b;
    uint8_t pa[32];
    uint8_t pb[32];
    uint8_t za[42];
    uint8_t zb[42];
    size_t n = 0U;
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;

    psa_set_key_bits(&attr, 255U);
    CHECK_OK(psa_generate_key(&attr, &a));
    CHECK_OK(psa_generate_key(&attr, &b));
    CHECK_OK(psa_export_public_key(a, pa, sizeof(pa), &n));
    CHECK_OK(psa_export_public_key(b, pb, sizeof(pb), &n));

    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_key_agreement(&op, PSA_KEY_DERIVATION_INPUT_SECRET, a, pb, sizeof(pb)));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, pa, 8U));
    CHECK_OK(psa_key_derivation_output_bytes(&op, za, sizeof(za)));
    CHECK_OK(psa_key_derivation_abort(&op));
    CHECK_OK(psa_key_derivation_setup(&op, alg));
    CHECK_OK(psa_key_derivation_key_agreement(&op, PSA_KEY_DERIVATION_INPUT_SECRET, b, pa, sizeof(pa)));
    CHECK_OK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, pa, 8U));
    CHECK_OK(psa_key_derivation_output_bytes(&op, zb, sizeof(zb)));
    CHECK(memcmp(za, zb, sizeof(za)) == 0);
    CHECK_OK(psa_key_derivation_abort(&op));
    /* A key bound to ECDH+HKDF does not permit the raw agreement. */
    CHECK_STATUS(psa_raw_key_agreement(PSA_ALG_ECDH, a, pb, sizeof(pb), za, sizeof(za), &n),
                 PSA_ERROR_NOT_PERMITTED);
    CHECK_OK(psa_destroy_key(a));
    CHECK_OK(psa_destroy_key(b));
#endif
}

int main(void)
{
    CHECK_OK(psa_crypto_init());
    test_hkdf();
    test_derive_keys();
    test_tls12_prf();
    test_pbkdf2();
    test_agreement_derivation();
    return test_result("psa_kdf_test");
}
