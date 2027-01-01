/* PSA signatures, RSA encryption and raw key agreement, cross-checked against the native APIs. */
#include "psa_test_common.h"

#if NOXTLS_FEATURE_ECDSA
#include "pkc/ecdsa/noxtls_ecdsa.h"
#endif
#if NOXTLS_FEATURE_RSA
#include "pkc/rsa/noxtls_rsa.h"
#endif
#if NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif

static uint8_t g_msg[100];

/* Sign, verify with the exported public key, and check the negative cases. */
static void check_sign(psa_key_type_t type, size_t bits, psa_algorithm_t alg, psa_algorithm_t policy)
{
    psa_key_attributes_t attr = make_attr(type, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH, policy);
    psa_key_id_t pair = PSA_KEY_ID_NULL;
    psa_key_id_t pub = PSA_KEY_ID_NULL;
    uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    uint8_t sig[PSA_SIGNATURE_MAX_SIZE];
    uint8_t hash[64];
    size_t pub_len = 0U;
    size_t sig_len = 0U;
    size_t hash_len = 0U;

    psa_set_key_bits(&attr, bits);
    CHECK_OK(psa_generate_key(&attr, &pair));
    CHECK_OK(psa_export_public_key(pair, public_key, sizeof(public_key), &pub_len));
    pub = import_key(PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(type), PSA_KEY_USAGE_VERIFY_HASH, policy,
                     public_key, pub_len);

    CHECK_OK(psa_sign_message(pair, alg, g_msg, sizeof(g_msg), sig, sizeof(sig), &sig_len));
    CHECK(sig_len == PSA_SIGN_OUTPUT_SIZE(type, bits, alg));
    CHECK_OK(psa_verify_message(pub, alg, g_msg, sizeof(g_msg), sig, sig_len));
    CHECK_OK(psa_verify_message(pair, alg, g_msg, sizeof(g_msg), sig, sig_len));
    CHECK_STATUS(psa_verify_message(pub, alg, g_msg, sizeof(g_msg) - 1U, sig, sig_len),
                 PSA_ERROR_INVALID_SIGNATURE);
    sig[sig_len - 1U] ^= 1U;
    CHECK_STATUS(psa_verify_message(pub, alg, g_msg, sizeof(g_msg), sig, sig_len), PSA_ERROR_INVALID_SIGNATURE);
    CHECK_STATUS(psa_verify_message(pub, alg, g_msg, sizeof(g_msg), sig, sig_len - 1U),
                 PSA_ERROR_INVALID_SIGNATURE);
    CHECK_STATUS(psa_sign_message(pair, alg, g_msg, sizeof(g_msg), sig, sig_len - 1U, &sig_len),
                 PSA_ERROR_BUFFER_TOO_SMALL);
    CHECK_STATUS(psa_sign_message(pub, alg, g_msg, sizeof(g_msg), sig, sizeof(sig), &sig_len),
                 PSA_ERROR_NOT_PERMITTED);

    if(alg != PSA_ALG_PURE_EDDSA) {
        const psa_algorithm_t hash_alg = PSA_ALG_SIGN_GET_HASH(alg);

        CHECK_OK(psa_hash_compute(hash_alg, g_msg, sizeof(g_msg), hash, sizeof(hash), &hash_len));
        CHECK_OK(psa_sign_hash(pair, alg, hash, hash_len, sig, sizeof(sig), &sig_len));
        CHECK_OK(psa_verify_hash(pub, alg, hash, hash_len, sig, sig_len));
        CHECK_OK(psa_verify_message(pub, alg, g_msg, sizeof(g_msg), sig, sig_len));
        CHECK_STATUS(psa_sign_hash(pair, alg, hash, hash_len - 1U, sig, sizeof(sig), &sig_len),
                     PSA_ERROR_INVALID_ARGUMENT);
    }
    CHECK_OK(psa_destroy_key(pub));
    CHECK_OK(psa_destroy_key(pair));
}

#if NOXTLS_FEATURE_ECDSA
static void test_ecdsa(void)
{
    static const struct { psa_ecc_family_t family; size_t bits; ecc_curve_t curve; } list[] = {
        { PSA_ECC_FAMILY_SECP_R1, 256U, NOXTLS_ECC_SECP256R1 },
#if NOXTLS_ECC_ENABLE_SECP384R1
        { PSA_ECC_FAMILY_SECP_R1, 384U, NOXTLS_ECC_SECP384R1 },
#endif
#if NOXTLS_ECC_ENABLE_SECP521R1
        { PSA_ECC_FAMILY_SECP_R1, 521U, NOXTLS_ECC_SECP521R1 },
#endif
#if NOXTLS_ECC_ENABLE_SECP256K1
        { PSA_ECC_FAMILY_SECP_K1, 256U, NOXTLS_ECC_SECP256K1 },
#endif
#if NOXTLS_ECC_ENABLE_BP256R1
        { PSA_ECC_FAMILY_BRAINPOOL_P_R1, 256U, NOXTLS_ECC_BP256R1 },
#endif
    };
    size_t i;

    for(i = 0U; i < (sizeof(list) / sizeof(list[0])); i += 1U) {
        const psa_key_type_t type = PSA_KEY_TYPE_ECC_KEY_PAIR(list[i].family);
        psa_key_id_t pair;
        psa_key_attributes_t attr = make_attr(type, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT,
                                              PSA_ALG_ECDSA(PSA_ALG_SHA_256));
        uint8_t d[66];
        uint8_t sig[132];
        size_t d_len = 0U;
        size_t sig_len = 0U;
        ecc_key_t native;
        ecdsa_signature_t native_sig;

        check_sign(type, list[i].bits, PSA_ALG_ECDSA(PSA_ALG_SHA_256), PSA_ALG_ECDSA(PSA_ALG_SHA_256));

        /* The native library verifies a PSA signature made with the same scalar. */
        psa_set_key_bits(&attr, list[i].bits);
        CHECK_OK(psa_generate_key(&attr, &pair));
        CHECK_OK(psa_export_key(pair, d, sizeof(d), &d_len));
        CHECK_OK(psa_sign_message(pair, PSA_ALG_ECDSA(PSA_ALG_SHA_256), g_msg, sizeof(g_msg), sig, sizeof(sig),
                                  &sig_len));
        CHECK(noxtls_ecc_key_import_private(&native, list[i].curve, d, (uint32_t)d_len) == NOXTLS_RETURN_SUCCESS);
        CHECK(noxtls_ecdsa_signature_init(&native_sig, (uint32_t)(sig_len / 2U)) == NOXTLS_RETURN_SUCCESS);
        memcpy(native_sig.r, sig, sig_len / 2U);
        memcpy(native_sig.s, &sig[sig_len / 2U], sig_len / 2U);
        CHECK(noxtls_ecdsa_verify(&native, g_msg, sizeof(g_msg), &native_sig, NOXTLS_HASH_SHA_256)
              == NOXTLS_RETURN_SUCCESS);
        (void)noxtls_ecc_key_free(&native);
        CHECK_OK(psa_destroy_key(pair));
    }
    /* Wildcard policy and a key restricted to deterministic ECDSA. */
    check_sign(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
               PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
    {
        psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
                                              PSA_KEY_USAGE_SIGN_HASH,
                                              PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256));
        psa_key_id_t key;
        uint8_t hash[32] = { 1U };
        uint8_t sig[64];
        size_t n = 0U;

        psa_set_key_bits(&attr, 256U);
        CHECK_OK(psa_generate_key(&attr, &key));
#if NOXTLS_FEATURE_HMAC_DRBG
        CHECK_OK(psa_sign_hash(key, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256), hash, sizeof(hash), sig,
                               sizeof(sig), &n));
        CHECK(n == 64U);
#else
        CHECK_STATUS(psa_sign_hash(key, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256), hash, sizeof(hash), sig,
                                   sizeof(sig), &n), PSA_ERROR_NOT_SUPPORTED);
#endif
        CHECK_STATUS(psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, sizeof(hash), sig, sizeof(sig), &n),
                     PSA_ERROR_NOT_PERMITTED);
        CHECK_STATUS(psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH), hash, sizeof(hash), sig, sizeof(sig), &n),
                     PSA_ERROR_INVALID_ARGUMENT);
        CHECK_OK(psa_destroy_key(key));
    }
    {
        /* Invalid keys are refused at import. */
        const psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 0U, 0U);
        const psa_key_attributes_t pub = make_attr(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), 0U, 0U);
        uint8_t bad[65] = { 0U };
        psa_key_id_t key;

        CHECK_STATUS(psa_import_key(&attr, bad, 32U, &key), PSA_ERROR_INVALID_ARGUMENT); /* d = 0 */
        memset(bad, 0xFF, 32U);
        CHECK_STATUS(psa_import_key(&attr, bad, 32U, &key), PSA_ERROR_INVALID_ARGUMENT); /* d >= n */
        memset(bad, 1, sizeof(bad));
        bad[0] = 4U;
        CHECK_STATUS(psa_import_key(&pub, bad, 65U, &key), PSA_ERROR_INVALID_ARGUMENT); /* off curve */
    }
}
#endif

#if NOXTLS_FEATURE_RSA
#if NOXTLS_FEATURE_RSA_OAEP
static void test_rsa_oaep(void)
{
    const psa_algorithm_t alg = PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256);
    psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_RSA_KEY_PAIR, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
                                          alg);
    psa_key_id_t pair = PSA_KEY_ID_NULL;
    uint8_t ct[256];
    uint8_t pt[256];
    size_t n = 0U;

    psa_set_key_bits(&attr, 2048U);
    CHECK_OK(psa_generate_key(&attr, &pair));
    CHECK_OK(psa_asymmetric_encrypt(pair, alg, g_msg, 48U, g_msg, 5U, ct, sizeof(ct), &n));
    CHECK(n == 256U);
    CHECK_OK(psa_asymmetric_decrypt(pair, alg, ct, 256U, g_msg, 5U, pt, sizeof(pt), &n));
    CHECK((n == 48U) && (memcmp(pt, g_msg, 48U) == 0));
    CHECK_STATUS(psa_asymmetric_decrypt(pair, alg, ct, 256U, g_msg, 4U, pt, sizeof(pt), &n),
                 PSA_ERROR_INVALID_PADDING);
    CHECK_OK(psa_destroy_key(pair));
}
#endif

static void test_rsa(void)
{
    psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_RSA_KEY_PAIR,
                                          PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_SIGN_MESSAGE,
                                          PSA_ALG_RSA_PKCS1V15_CRYPT);
    psa_key_id_t pair;
    psa_key_id_t pub;
    psa_key_id_t copy;
    uint8_t der[PSA_EXPORT_KEY_PAIR_MAX_SIZE];
    uint8_t der2[PSA_EXPORT_KEY_PAIR_MAX_SIZE];
    uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    uint8_t ct[256];
    uint8_t pt[256];
    size_t der_len = 0U;
    size_t n = 0U;
    size_t pub_len = 0U;
    psa_key_attributes_t got = PSA_KEY_ATTRIBUTES_INIT;

    check_sign(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048U, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
               PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256));
    check_sign(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048U, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256),
               PSA_ALG_RSA_PSS(PSA_ALG_ANY_HASH));
    check_sign(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048U, PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_SHA_256),
               PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_SHA_256));
#if NOXTLS_FEATURE_RSA_OAEP
    test_rsa_oaep();
#endif

    psa_set_key_bits(&attr, 2048U);
    CHECK_OK(psa_generate_key(&attr, &pair));
    CHECK_OK(psa_export_key(pair, der, sizeof(der), &der_len));
    CHECK((der_len > 1100U) && (der[0] == 0x30U));
    CHECK_OK(psa_export_public_key(pair, public_key, sizeof(public_key), &pub_len));
    CHECK(pub_len == 270U); /* RSAPublicKey of a 2048-bit key with e = 65537 */

    /* DER round trip. */
    CHECK_OK(psa_import_key(&attr, der, der_len, &copy));
    CHECK_OK(psa_get_key_attributes(copy, &got));
    CHECK(psa_get_key_bits(&got) == 2048U);
    CHECK_OK(psa_export_key(copy, der2, sizeof(der2), &n));
    CHECK((n == der_len) && (memcmp(der, der2, n) == 0));
    CHECK_STATUS(psa_import_key(&attr, der, der_len - 1U, &copy), PSA_ERROR_INVALID_ARGUMENT);

    pub = import_key(PSA_KEY_TYPE_RSA_PUBLIC_KEY, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_RSA_PKCS1V15_CRYPT,
                     public_key, pub_len);
    CHECK_OK(psa_asymmetric_encrypt(pub, PSA_ALG_RSA_PKCS1V15_CRYPT, g_msg, 48U, NULL, 0U, ct, sizeof(ct), &n));
    CHECK(n == 256U);
    CHECK_OK(psa_asymmetric_decrypt(pair, PSA_ALG_RSA_PKCS1V15_CRYPT, ct, 256U, NULL, 0U, pt, sizeof(pt), &n));
    CHECK((n == 48U) && (memcmp(pt, g_msg, 48U) == 0));
    CHECK_STATUS(psa_asymmetric_decrypt(pair, PSA_ALG_RSA_PKCS1V15_CRYPT, ct, 256U, NULL, 0U, pt, 47U, &n),
                 PSA_ERROR_BUFFER_TOO_SMALL);
    CHECK_STATUS(psa_asymmetric_encrypt(pub, PSA_ALG_RSA_PKCS1V15_CRYPT, g_msg, 48U, g_msg, 1U, ct, sizeof(ct), &n),
                 PSA_ERROR_INVALID_ARGUMENT);
    CHECK_STATUS(psa_asymmetric_encrypt(pub, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256), g_msg, 48U, NULL, 0U, ct,
                                        sizeof(ct), &n), PSA_ERROR_NOT_PERMITTED);
    memset(ct, 0xFF, sizeof(ct));
    CHECK_STATUS(psa_asymmetric_decrypt(pair, PSA_ALG_RSA_PKCS1V15_CRYPT, ct, 256U, NULL, 0U, pt, sizeof(pt), &n),
                 PSA_ERROR_INVALID_PADDING);
    {
        /* The native key built from the same DER-exported modulus agrees. */
        rsa_key_t native;
        uint32_t ct_len = 256U;

        CHECK(noxtls_rsa_key_init_public(&native, RSA_2048_BIT, &public_key[9], 256U, &public_key[267], 3U)
              == NOXTLS_RETURN_SUCCESS);
        CHECK(noxtls_rsa_encrypt(&native, g_msg, 20U, ct, &ct_len) == NOXTLS_RETURN_SUCCESS);
        CHECK_OK(psa_asymmetric_decrypt(pair, PSA_ALG_RSA_PKCS1V15_CRYPT, ct, ct_len, NULL, 0U, pt, sizeof(pt), &n));
        CHECK((n == 20U) && (memcmp(pt, g_msg, 20U) == 0));
        (void)noxtls_rsa_key_free(&native);
    }
    CHECK_OK(psa_destroy_key(pub));
    CHECK_OK(psa_destroy_key(copy));
    CHECK_OK(psa_destroy_key(pair));
}
#endif

static void test_eddsa(void)
{
#if NOXTLS_FEATURE_ED25519
    uint8_t seed[32];
    uint8_t sig[64];
    uint8_t want[64];
    size_t n = 0U;
    psa_key_id_t key;

    check_sign(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS), 255U, PSA_ALG_PURE_EDDSA,
               PSA_ALG_PURE_EDDSA);
    fill(seed, sizeof(seed), 11U);
    key = import_key(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS), PSA_KEY_USAGE_SIGN_MESSAGE,
                     PSA_ALG_PURE_EDDSA, seed, sizeof(seed));
    CHECK_OK(psa_sign_message(key, PSA_ALG_PURE_EDDSA, g_msg, sizeof(g_msg), sig, sizeof(sig), &n));
    CHECK(noxtls_ed25519_sign(seed, g_msg, sizeof(g_msg), want) == NOXTLS_RETURN_SUCCESS);
    CHECK((n == 64U) && (memcmp(sig, want, 64U) == 0));
    CHECK_STATUS(psa_sign_hash(key, PSA_ALG_PURE_EDDSA, g_msg, 64U, sig, sizeof(sig), &n),
                 PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(psa_destroy_key(key));
#endif
#if NOXTLS_FEATURE_ED448
    check_sign(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS), 448U, PSA_ALG_PURE_EDDSA,
               PSA_ALG_PURE_EDDSA);
#endif
}

static void check_agreement(psa_ecc_family_t family, size_t bits, size_t shared_len)
{
    psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_ECC_KEY_PAIR(family), PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_id_t a;
    psa_key_id_t b;
    uint8_t pa[140];
    uint8_t pb[140];
    uint8_t za[66];
    uint8_t zb[66];
    size_t pa_len = 0U;
    size_t pb_len = 0U;
    size_t za_len = 0U;
    size_t zb_len = 0U;

    psa_set_key_bits(&attr, bits);
    CHECK_OK(psa_generate_key(&attr, &a));
    CHECK_OK(psa_generate_key(&attr, &b));
    CHECK_OK(psa_export_public_key(a, pa, sizeof(pa), &pa_len));
    CHECK_OK(psa_export_public_key(b, pb, sizeof(pb), &pb_len));
    CHECK_OK(psa_raw_key_agreement(PSA_ALG_ECDH, a, pb, pb_len, za, sizeof(za), &za_len));
    CHECK_OK(psa_raw_key_agreement(PSA_ALG_ECDH, b, pa, pa_len, zb, sizeof(zb), &zb_len));
    CHECK((za_len == shared_len) && (zb_len == shared_len) && (memcmp(za, zb, shared_len) == 0));
    CHECK_STATUS(psa_raw_key_agreement(PSA_ALG_ECDH, a, pb, pb_len - 1U, za, sizeof(za), &za_len),
                 PSA_ERROR_INVALID_ARGUMENT);
    CHECK_STATUS(psa_raw_key_agreement(PSA_ALG_ECDH, a, pb, pb_len, za, shared_len - 1U, &za_len),
                 PSA_ERROR_BUFFER_TOO_SMALL);
    memset(pb, 0, pb_len); /* invalid point / low order */
    CHECK_STATUS(psa_raw_key_agreement(PSA_ALG_ECDH, a, pb, pb_len, za, sizeof(za), &za_len),
                 PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(psa_destroy_key(a));
    CHECK_OK(psa_destroy_key(b));
}

#if NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_HMAC_DRBG
/* RFC 6979 appendix A.2.5 (P-256, SHA-256, message "sample"). */
static void test_ecdsa_deterministic(void)
{
    static const uint8_t d[32] = {
        0xC9U, 0xAFU, 0xA9U, 0xD8U, 0x45U, 0xBAU, 0x75U, 0x16U, 0x6BU, 0x5CU, 0x21U, 0x57U, 0x67U, 0xB1U, 0xD6U, 0x93U,
        0x4EU, 0x50U, 0xC3U, 0xDBU, 0x36U, 0xE8U, 0x9BU, 0x12U, 0x7BU, 0x8AU, 0x62U, 0x2BU, 0x12U, 0x0FU, 0x67U, 0x21U };
    static const uint8_t want[64] = {
        0xEFU, 0xD4U, 0x8BU, 0x2AU, 0xACU, 0xB6U, 0xA8U, 0xFDU, 0x11U, 0x40U, 0xDDU, 0x9CU, 0xD4U, 0x5EU, 0x81U, 0xD6U,
        0x9DU, 0x2CU, 0x87U, 0x7BU, 0x56U, 0xAAU, 0xF9U, 0x91U, 0xC3U, 0x4DU, 0x0EU, 0xA8U, 0x4EU, 0xAFU, 0x37U, 0x16U,
        0xF7U, 0xCBU, 0x1CU, 0x94U, 0x2DU, 0x65U, 0x7CU, 0x41U, 0xD4U, 0x36U, 0xC7U, 0xA1U, 0xB6U, 0xE2U, 0x9FU, 0x65U,
        0xF3U, 0xE9U, 0x00U, 0xDBU, 0xB9U, 0xAFU, 0xF4U, 0x06U, 0x4DU, 0xC4U, 0xABU, 0x2FU, 0x84U, 0x3AU, 0xCDU, 0xA8U };
    static const uint8_t msg[6] = { 's', 'a', 'm', 'p', 'l', 'e' };
    const psa_algorithm_t det = PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256);
    const psa_algorithm_t rnd = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    psa_key_id_t key = import_key(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
                                  PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE, det, d, sizeof(d));
    uint8_t sig[64];
    uint8_t other[64];
    size_t n = 0U;

    CHECK_OK(psa_sign_message(key, det, msg, sizeof(msg), sig, sizeof(sig), &n));
    CHECK((n == 64U) && (memcmp(sig, want, sizeof(want)) == 0));
    CHECK_OK(psa_verify_message(key, det, msg, sizeof(msg), sig, n));
    CHECK_OK(psa_destroy_key(key));

    /* PSA_ALG_ECDSA stays randomized (hedged by default): two signatures differ. */
    key = import_key(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
                     PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE, rnd, d, sizeof(d));
    CHECK_OK(psa_sign_message(key, rnd, msg, sizeof(msg), sig, sizeof(sig), &n));
    CHECK_OK(psa_sign_message(key, rnd, msg, sizeof(msg), other, sizeof(other), &n));
#if NOXTLS_ECDSA_NONCE_MODE != NOXTLS_ECDSA_NONCE_DETERMINISTIC
    CHECK(memcmp(sig, other, sizeof(sig)) != 0);
#endif
    CHECK_OK(psa_verify_message(key, rnd, msg, sizeof(msg), other, n));
    CHECK_OK(psa_destroy_key(key));
}
#endif

int main(void)
{
    fill(g_msg, sizeof(g_msg), 2U);
    CHECK_OK(psa_crypto_init());
#if NOXTLS_FEATURE_ECDSA
    test_ecdsa();
#if NOXTLS_FEATURE_HMAC_DRBG
    test_ecdsa_deterministic();
#endif
#endif
#if NOXTLS_FEATURE_RSA
    test_rsa();
#endif
    test_eddsa();
#if NOXTLS_FEATURE_ECDH
    check_agreement(PSA_ECC_FAMILY_SECP_R1, 256U, 32U);
#if NOXTLS_ECC_ENABLE_SECP521R1
    check_agreement(PSA_ECC_FAMILY_SECP_R1, 521U, 66U);
#endif
#endif
#if NOXTLS_FEATURE_X25519
    check_agreement(PSA_ECC_FAMILY_MONTGOMERY, 255U, 32U);
#endif
#if NOXTLS_FEATURE_X448
    check_agreement(PSA_ECC_FAMILY_MONTGOMERY, 448U, 56U);
#endif
    return test_result("psa_asymmetric_test");
}
