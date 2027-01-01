/* PSA hash, MAC, cipher and AEAD operations, cross-checked against the native APIs. */
#include "psa_test_common.h"

#include "mdigest/noxtls_sha.h"
#include "mac/noxtls_hmac.h"
#include "encryption/aes/noxtls_aes.h"
#if NOXTLS_FEATURE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#endif
#if NOXTLS_FEATURE_AES_CCM
#include "encryption/aes/noxtls_aes_ccm.h"
#endif
#if NOXTLS_FEATURE_AES_CMAC
#include "encryption/aes/noxtls_aes_cmac.h"
#endif
#if NOXTLS_FEATURE_ARIA
#include "encryption/aria/noxtls_aria.h"
#endif
#if NOXTLS_FEATURE_CAMELLIA
#include "encryption/camellia/noxtls_camellia.h"
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
#include "encryption/chacha20/noxtls_chacha20.h"
#include "encryption/chacha20/noxtls_chacha20_poly1305.h"
#endif

#define MSG_LEN 200U

static uint8_t g_msg[MSG_LEN];
static uint8_t g_key[32];
static uint8_t g_iv[16];

static void test_hash(void)
{
    static const struct { psa_algorithm_t psa; noxtls_hash_algos_t algo; } list[] = {
        { PSA_ALG_SHA_256, NOXTLS_HASH_SHA_256 },
#if NOXTLS_FEATURE_SHA1
        { PSA_ALG_SHA_1, NOXTLS_HASH_SHA1 },
#endif
#if NOXTLS_FEATURE_SHA512
        { PSA_ALG_SHA_512, NOXTLS_HASH_SHA_512 },
#endif
#if NOXTLS_FEATURE_SHA3
        { PSA_ALG_SHA3_256, NOXTLS_HASH_SHA3_256 },
#endif
    };
    size_t i;

    for(i = 0U; i < (sizeof(list) / sizeof(list[0])); i += 1U) {
        uint8_t want[64];
        uint8_t got[64];
        size_t n = 0U;
        noxtls_sha_ctx_t ctx;
        psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
        psa_hash_operation_t clone = PSA_HASH_OPERATION_INIT;
        const size_t len = PSA_HASH_LENGTH(list[i].psa);

        CHECK(noxtls_sha_init(&ctx, list[i].algo) == NOXTLS_RETURN_SUCCESS);
        (void)noxtls_sha_update(&ctx, g_msg, MSG_LEN);
        (void)noxtls_sha_finish(&ctx, want);

        CHECK_OK(psa_hash_compute(list[i].psa, g_msg, MSG_LEN, got, sizeof(got), &n));
        CHECK((n == len) && (memcmp(got, want, len) == 0));
        CHECK_OK(psa_hash_compare(list[i].psa, g_msg, MSG_LEN, want, len));
        CHECK_STATUS(psa_hash_compare(list[i].psa, g_msg, MSG_LEN - 1U, want, len), PSA_ERROR_INVALID_SIGNATURE);

        CHECK_OK(psa_hash_setup(&op, list[i].psa));
        CHECK_OK(psa_hash_update(&op, g_msg, 1U));
        CHECK_OK(psa_hash_update(&op, NULL, 0U));
        CHECK_OK(psa_hash_update(&op, &g_msg[1], 99U));
        CHECK_OK(psa_hash_clone(&op, &clone));
        CHECK_OK(psa_hash_update(&op, &g_msg[100], 100U));
        CHECK_OK(psa_hash_finish(&op, got, sizeof(got), &n));
        CHECK((n == len) && (memcmp(got, want, len) == 0));
        CHECK_OK(psa_hash_update(&clone, &g_msg[100], 100U));
        CHECK_OK(psa_hash_verify(&clone, want, len));
    }
    {
        psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
        uint8_t out[64];
        size_t n = 0U;

        CHECK_STATUS(psa_hash_update(&op, g_msg, 1U), PSA_ERROR_BAD_STATE);
        CHECK_STATUS(psa_hash_setup(&op, PSA_ALG_SHAKE256_512), PSA_ERROR_NOT_SUPPORTED);
        CHECK_STATUS(psa_hash_setup(&op, PSA_ALG_GCM), PSA_ERROR_INVALID_ARGUMENT);
        CHECK_OK(psa_hash_setup(&op, PSA_ALG_SHA_256));
        CHECK_STATUS(psa_hash_finish(&op, out, 31U, &n), PSA_ERROR_BUFFER_TOO_SMALL);
        CHECK_STATUS(psa_hash_finish(&op, out, sizeof(out), &n), PSA_ERROR_BAD_STATE);
        CHECK_OK(psa_hash_abort(&op));
    }
}

static void check_mac(psa_key_type_t type, psa_algorithm_t alg, size_t key_len, const uint8_t *want, size_t len)
{
    psa_key_id_t key = import_key(type, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE, alg,
                                  g_key, key_len);
    psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
    uint8_t got[64];
    size_t n = 0U;

    CHECK_OK(psa_mac_compute(key, alg, g_msg, MSG_LEN, got, sizeof(got), &n));
    CHECK((n == len) && (memcmp(got, want, len) == 0));
    CHECK_OK(psa_mac_verify(key, alg, g_msg, MSG_LEN, want, len));
    got[0] ^= 1U;
    CHECK_STATUS(psa_mac_verify(key, alg, g_msg, MSG_LEN, got, len), PSA_ERROR_INVALID_SIGNATURE);
    CHECK_STATUS(psa_mac_verify(key, alg, g_msg, MSG_LEN, want, len - 1U), PSA_ERROR_INVALID_SIGNATURE);

    CHECK_OK(psa_mac_sign_setup(&op, key, alg));
    CHECK_OK(psa_mac_update(&op, g_msg, 17U));
    CHECK_OK(psa_mac_update(&op, &g_msg[17], MSG_LEN - 17U));
    CHECK_OK(psa_mac_sign_finish(&op, got, sizeof(got), &n));
    CHECK((n == len) && (memcmp(got, want, len) == 0));
    CHECK_OK(psa_mac_verify_setup(&op, key, alg));
    CHECK_OK(psa_mac_update(&op, g_msg, MSG_LEN));
    CHECK_STATUS(psa_mac_sign_finish(&op, got, sizeof(got), &n), PSA_ERROR_BAD_STATE);
    CHECK_STATUS(psa_mac_update(&op, g_msg, 1U), PSA_ERROR_BAD_STATE);
    CHECK_OK(psa_destroy_key(key));
}

static void test_mac(void)
{
    uint8_t want[64];
    uint32_t n = sizeof(want);

    CHECK(noxtls_hmac_compute(NOXTLS_HASH_SHA_256, g_key, 32U, g_msg, MSG_LEN, want, &n) == NOXTLS_RETURN_SUCCESS);
    check_mac(PSA_KEY_TYPE_HMAC, PSA_ALG_HMAC(PSA_ALG_SHA_256), 32U, want, 32U);
    check_mac(PSA_KEY_TYPE_HMAC, PSA_ALG_TRUNCATED_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 10), 32U, want, 10U);
#if NOXTLS_FEATURE_AES_CMAC
    CHECK(noxtls_aes_cmac(g_key, g_msg, MSG_LEN, want, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_SUCCESS);
    check_mac(PSA_KEY_TYPE_AES, PSA_ALG_CMAC, 16U, want, 16U);
    CHECK(noxtls_aes_cmac(g_key, g_msg, MSG_LEN, want, NOXTLS_AES_256_BIT) == NOXTLS_RETURN_SUCCESS);
    check_mac(PSA_KEY_TYPE_AES, PSA_ALG_CMAC, 32U, want, 16U);
#endif
}

/* One-shot and chunked multipart must agree with the native result @p want (no IV). */
static void check_cipher(psa_key_type_t type, psa_algorithm_t alg, size_t key_len, size_t iv_len,
                         size_t pt_len, const uint8_t *want, size_t ct_len)
{
    static const size_t chunks[] = { 1U, 15U, 16U, 17U, 33U, 200U };
    psa_key_id_t key = import_key(type, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, alg, g_key, key_len);
    uint8_t out[MSG_LEN + 64U];
    uint8_t back[MSG_LEN + 64U];
    size_t n = 0U;
    size_t c;
    int dir;

    CHECK_OK(psa_cipher_encrypt(key, alg, g_msg, pt_len, out, sizeof(out), &n));
    CHECK(n == (iv_len + ct_len));
    CHECK_OK(psa_cipher_decrypt(key, alg, out, n, back, sizeof(back), &n));
    CHECK((n == pt_len) && (memcmp(back, g_msg, pt_len) == 0));

    for(c = 0U; c < (sizeof(chunks) / sizeof(chunks[0])); c += 1U) {
        for(dir = 0; dir < 2; dir += 1) {
            psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
            const uint8_t *in = (dir == 0) ? g_msg : want;
            const uint8_t *expect = (dir == 0) ? want : g_msg;
            const size_t in_len = (dir == 0) ? pt_len : ct_len;
            const size_t out_len = (dir == 0) ? ct_len : pt_len;
            size_t done = 0U;
            size_t total = 0U;

            if(dir == 0) {
                CHECK_OK(psa_cipher_encrypt_setup(&op, key, alg));
            } else {
                CHECK_OK(psa_cipher_decrypt_setup(&op, key, alg));
            }
            if(iv_len != 0U) {
                CHECK_OK(psa_cipher_set_iv(&op, g_iv, iv_len));
            }
            while(done < in_len) {
                const size_t step = ((in_len - done) < chunks[c]) ? (in_len - done) : chunks[c];

                CHECK_OK(psa_cipher_update(&op, &in[done], step, &back[total], sizeof(back) - total, &n));
                done += step;
                total += n;
            }
            CHECK_OK(psa_cipher_finish(&op, &back[total], sizeof(back) - total, &n));
            total += n;
            CHECK((total == out_len) && (memcmp(back, expect, out_len) == 0));
        }
    }
    CHECK_OK(psa_destroy_key(key));
}

static void native_aes(noxtls_aes_mode_t mode, noxtls_aes_type_t type, const uint8_t *in, uint32_t len,
                       uint8_t *out)
{
    noxtls_aes_context_t ctx;
    uint32_t n = 0U;

    CHECK(noxtls_aes_init(&ctx, g_key, g_iv, type, mode, NOXTLS_AES_OP_ENCRYPT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_update(&ctx, in, len, out, &n) == NOXTLS_RETURN_SUCCESS);
    CHECK(n == len);
    noxtls_aes_free(&ctx);
}

static void test_cipher(void)
{
    uint8_t want[MSG_LEN + 32U];
    uint8_t padded[MSG_LEN + 32U];
    const uint32_t blocks = 192U;

    native_aes(NOXTLS_AES_ECB, NOXTLS_AES_128_BIT, g_msg, blocks, want);
    check_cipher(PSA_KEY_TYPE_AES, PSA_ALG_ECB_NO_PADDING, 16U, 0U, blocks, want, blocks);
    native_aes(NOXTLS_AES_CBC, NOXTLS_AES_192_BIT, g_msg, blocks, want);
    check_cipher(PSA_KEY_TYPE_AES, PSA_ALG_CBC_NO_PADDING, 24U, 16U, blocks, want, blocks);
    native_aes(NOXTLS_AES_CTR, NOXTLS_AES_256_BIT, g_msg, MSG_LEN, want);
    check_cipher(PSA_KEY_TYPE_AES, PSA_ALG_CTR, 32U, 16U, MSG_LEN, want, MSG_LEN);
#if NOXTLS_FEATURE_AES_CFB
    native_aes(NOXTLS_AES_CFB, NOXTLS_AES_128_BIT, g_msg, MSG_LEN, want);
    check_cipher(PSA_KEY_TYPE_AES, PSA_ALG_CFB, 16U, 16U, MSG_LEN, want, MSG_LEN);
#endif
#if NOXTLS_FEATURE_AES_OFB
    native_aes(NOXTLS_AES_OFB, NOXTLS_AES_128_BIT, g_msg, MSG_LEN, want);
    check_cipher(PSA_KEY_TYPE_AES, PSA_ALG_OFB, 16U, 16U, MSG_LEN, want, MSG_LEN);
#endif
    /* PKCS#7: a full padding block and a partial one. */
    memcpy(padded, g_msg, blocks);
    memset(&padded[blocks], 16, 16U);
    native_aes(NOXTLS_AES_CBC, NOXTLS_AES_128_BIT, padded, blocks + 16U, want);
    check_cipher(PSA_KEY_TYPE_AES, PSA_ALG_CBC_PKCS7, 16U, 16U, blocks, want, blocks + 16U);
    memcpy(padded, g_msg, 37U);
    memset(&padded[37], 11, 11U);
    native_aes(NOXTLS_AES_CBC, NOXTLS_AES_128_BIT, padded, 48U, want);
    check_cipher(PSA_KEY_TYPE_AES, PSA_ALG_CBC_PKCS7, 16U, 16U, 37U, want, 48U);
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    CHECK(noxtls_chacha20_encrypt(g_key, g_iv, 0U, g_msg, MSG_LEN, want) == NOXTLS_RETURN_SUCCESS);
    check_cipher(PSA_KEY_TYPE_CHACHA20, PSA_ALG_STREAM_CIPHER, 32U, 12U, MSG_LEN, want, MSG_LEN);
#endif
    {
        psa_key_id_t key = import_key(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
                                      PSA_ALG_CBC_PKCS7, g_key, 16U);
        psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
        uint8_t out[64];
        uint8_t bad[48];
        size_t n = 0U;
        uint8_t pad;

        /* Every malformed padding is refused. */
        for(pad = 0U; pad < 3U; pad += 1U) {
            memset(padded, 4, 32U);
            padded[31] = (pad == 0U) ? 0U : ((pad == 1U) ? 17U : 5U);
            memcpy(bad, g_iv, 16U);
            native_aes(NOXTLS_AES_CBC, NOXTLS_AES_128_BIT, padded, 32U, &bad[16]);
            CHECK_STATUS(psa_cipher_decrypt(key, PSA_ALG_CBC_PKCS7, bad, 48U, out, sizeof(out), &n),
                         PSA_ERROR_INVALID_PADDING);
            CHECK(n == 0U);
        }
        CHECK_STATUS(psa_cipher_decrypt(key, PSA_ALG_CBC_PKCS7, bad, 47U, out, sizeof(out), &n),
                     PSA_ERROR_INVALID_ARGUMENT);
        CHECK_STATUS(psa_cipher_decrypt(key, PSA_ALG_CBC_PKCS7, bad, 15U, out, sizeof(out), &n),
                     PSA_ERROR_INVALID_ARGUMENT);
        CHECK_OK(psa_cipher_encrypt_setup(&op, key, PSA_ALG_CBC_PKCS7));
        CHECK_STATUS(psa_cipher_update(&op, g_msg, 16U, out, sizeof(out), &n), PSA_ERROR_BAD_STATE);
        CHECK_OK(psa_cipher_encrypt_setup(&op, key, PSA_ALG_CBC_PKCS7));
        CHECK_STATUS(psa_cipher_set_iv(&op, g_iv, 12U), PSA_ERROR_INVALID_ARGUMENT);
        CHECK_STATUS(psa_cipher_encrypt(key, PSA_ALG_CBC_PKCS7, g_msg, 32U, out, 47U, &n),
                     PSA_ERROR_BUFFER_TOO_SMALL);
        CHECK_OK(psa_destroy_key(key));
    }
}

static void check_aead(psa_key_type_t type, psa_algorithm_t alg, size_t key_len, size_t nonce_len,
                       const uint8_t *want, size_t tag_len)
{
    psa_key_id_t key = import_key(type, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, alg, g_key, key_len);
    uint8_t ct[MSG_LEN + 16U];
    uint8_t pt[MSG_LEN];
    size_t n = 0U;

    CHECK_OK(psa_aead_encrypt(key, alg, g_iv, nonce_len, g_msg, 20U, g_msg, 100U, ct, sizeof(ct), &n));
    CHECK((n == (100U + tag_len)) && (memcmp(ct, want, n) == 0));
    CHECK_OK(psa_aead_decrypt(key, alg, g_iv, nonce_len, g_msg, 20U, ct, n, pt, sizeof(pt), &n));
    CHECK((n == 100U) && (memcmp(pt, g_msg, 100U) == 0));

    ct[100U + tag_len - 1U] ^= 1U;
    CHECK_STATUS(psa_aead_decrypt(key, alg, g_iv, nonce_len, g_msg, 20U, ct, 100U + tag_len, pt, sizeof(pt), &n),
                 PSA_ERROR_INVALID_SIGNATURE);
    ct[100U + tag_len - 1U] ^= 1U;
    ct[0] ^= 1U;
    CHECK_STATUS(psa_aead_decrypt(key, alg, g_iv, nonce_len, g_msg, 20U, ct, 100U + tag_len, pt, sizeof(pt), &n),
                 PSA_ERROR_INVALID_SIGNATURE);
    CHECK(n == 0U);
    ct[0] ^= 1U;
    CHECK_STATUS(psa_aead_decrypt(key, alg, g_iv, nonce_len, g_msg, 19U, ct, 100U + tag_len, pt, sizeof(pt), &n),
                 PSA_ERROR_INVALID_SIGNATURE);
    CHECK_STATUS(psa_aead_decrypt(key, alg, g_iv, nonce_len, g_msg, 20U, ct, tag_len - 1U, pt, sizeof(pt), &n),
                 PSA_ERROR_INVALID_SIGNATURE);
    CHECK_STATUS(psa_aead_encrypt(key, alg, g_iv, nonce_len, NULL, 0U, g_msg, 100U, ct, 99U + tag_len, &n),
                 PSA_ERROR_BUFFER_TOO_SMALL);
    /* Empty plaintext and empty additional data. */
    CHECK_OK(psa_aead_encrypt(key, alg, g_iv, nonce_len, NULL, 0U, NULL, 0U, ct, sizeof(ct), &n));
    CHECK(n == tag_len);
    CHECK_OK(psa_aead_decrypt(key, alg, g_iv, nonce_len, NULL, 0U, ct, n, NULL, 0U, &n));
    CHECK(n == 0U);
    CHECK_OK(psa_destroy_key(key));
}

static void test_aead(void)
{
    uint8_t want[MSG_LEN + 16U];

#if NOXTLS_FEATURE_AES_GCM
    CHECK(noxtls_aes_gcm_encrypt(g_key, NOXTLS_AES_128_BIT, g_iv, g_msg, 20U, g_msg, 100U, want, &want[100])
          == NOXTLS_RETURN_SUCCESS);
    check_aead(PSA_KEY_TYPE_AES, PSA_ALG_GCM, 16U, 12U, want, 16U);
    check_aead(PSA_KEY_TYPE_AES, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 8), 16U, 12U, want, 8U);
#endif
#if NOXTLS_FEATURE_AES_CCM
    CHECK(noxtls_aes_ccm_encrypt(g_key, NOXTLS_AES_256_BIT, g_iv, 13U, g_msg, 20U, g_msg, 100U, want,
                                 &want[100], 16U) == NOXTLS_RETURN_SUCCESS);
    check_aead(PSA_KEY_TYPE_AES, PSA_ALG_CCM, 32U, 13U, want, 16U);
    CHECK(noxtls_aes_ccm_encrypt(g_key, NOXTLS_AES_128_BIT, g_iv, 7U, g_msg, 20U, g_msg, 100U, want,
                                 &want[100], 8U) == NOXTLS_RETURN_SUCCESS);
    check_aead(PSA_KEY_TYPE_AES, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 8), 16U, 7U, want, 8U);
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    CHECK(noxtls_chacha20_poly1305_encrypt(g_key, g_iv, g_msg, 20U, g_msg, 100U, want, &want[100])
          == NOXTLS_RETURN_SUCCESS);
    check_aead(PSA_KEY_TYPE_CHACHA20, PSA_ALG_CHACHA20_POLY1305, 32U, 12U, want, 16U);
#endif
}

/* Multipart in pieces of @p chunk bytes must give the single-part result. */
static void check_aead_multipart(psa_key_type_t type, psa_algorithm_t alg, size_t key_len,
                                 size_t nonce_len, size_t tag_len, size_t chunk)
{
    psa_key_id_t key = import_key(type, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, alg, g_key, key_len);
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    uint8_t want[MSG_LEN + 16U];
    uint8_t ct[100U];
    uint8_t pt[100U];
    uint8_t tag[16U];
    size_t n = 0U;
    size_t tn = 0U;
    size_t off;
    size_t want_len = 0U;
    int decrypt;

    CHECK_OK(psa_aead_encrypt(key, alg, g_iv, nonce_len, g_msg, 20U, g_msg, 100U, want, sizeof(want),
                              &want_len));
    for(decrypt = 0; decrypt < 2; decrypt += 1) {
        const uint8_t *in = (decrypt != 0) ? want : g_msg;
        uint8_t *out = (decrypt != 0) ? pt : ct;

        if(decrypt != 0) {
            CHECK_OK(psa_aead_decrypt_setup(&op, key, alg));
        } else {
            CHECK_OK(psa_aead_encrypt_setup(&op, key, alg));
        }
        CHECK_OK(psa_aead_set_lengths(&op, 20U, 100U));
        CHECK_OK(psa_aead_set_nonce(&op, g_iv, nonce_len));
        for(off = 0U; off < 20U; off += chunk) {
            CHECK_OK(psa_aead_update_ad(&op, &g_msg[off], ((20U - off) < chunk) ? (20U - off) : chunk));
        }
        for(off = 0U; off < 100U; off += chunk) {
            const size_t step = ((100U - off) < chunk) ? (100U - off) : chunk;

            CHECK_OK(psa_aead_update(&op, &in[off], step, &out[off], step, &n));
            CHECK(n == step);
        }
        if(decrypt != 0) {
            CHECK_OK(psa_aead_verify(&op, NULL, 0U, &n, &want[100], tag_len));
            CHECK(memcmp(pt, g_msg, 100U) == 0);
        } else {
            CHECK_OK(psa_aead_finish(&op, NULL, 0U, &n, tag, sizeof(tag), &tn));
            CHECK((n == 0U) && (tn == tag_len));
            CHECK((memcmp(ct, want, 100U) == 0) && (memcmp(tag, &want[100], tag_len) == 0));
        }
    }

    /* A wrong tag, and a finished operation that cannot be reused. */
    CHECK_OK(psa_aead_decrypt_setup(&op, key, alg));
    CHECK_OK(psa_aead_set_lengths(&op, 20U, 100U));
    CHECK_OK(psa_aead_set_nonce(&op, g_iv, nonce_len));
    CHECK_OK(psa_aead_update_ad(&op, g_msg, 20U));
    CHECK_OK(psa_aead_update(&op, want, 100U, pt, sizeof(pt), &n));
    want[100] ^= 1U;
    CHECK_STATUS(psa_aead_verify(&op, NULL, 0U, &n, &want[100], tag_len), PSA_ERROR_INVALID_SIGNATURE);
    CHECK_STATUS(psa_aead_update(&op, want, 1U, pt, sizeof(pt), &n), PSA_ERROR_BAD_STATE);
    CHECK_OK(psa_destroy_key(key));
}

static void test_aead_multipart_states(void)
{
    psa_key_id_t key = import_key(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_CCM, g_key, 16U);
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    uint8_t nonce[13];
    uint8_t out[32];
    uint8_t tag[16];
    size_t n = 0U;
    size_t tn = 0U;

    CHECK_STATUS(psa_aead_decrypt_setup(&op, key, PSA_ALG_CCM), PSA_ERROR_NOT_PERMITTED);
    CHECK_STATUS(psa_aead_set_nonce(&op, g_iv, 13U), PSA_ERROR_BAD_STATE); /* not set up */
    /* CCM needs the lengths before any data. */
    CHECK_OK(psa_aead_encrypt_setup(&op, key, PSA_ALG_CCM));
    CHECK_OK(psa_aead_generate_nonce(&op, nonce, sizeof(nonce), &n));
    CHECK(n == 13U);
    CHECK_STATUS(psa_aead_update(&op, g_msg, 16U, out, sizeof(out), &n), PSA_ERROR_BAD_STATE);
    /* More, or less, data than announced. */
    CHECK_OK(psa_aead_encrypt_setup(&op, key, PSA_ALG_CCM));
    CHECK_OK(psa_aead_set_nonce(&op, g_iv, 13U));
    CHECK_OK(psa_aead_set_lengths(&op, 0U, 16U));
    CHECK_STATUS(psa_aead_update(&op, g_msg, 17U, out, sizeof(out), &n), PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(psa_aead_encrypt_setup(&op, key, PSA_ALG_CCM));
    CHECK_OK(psa_aead_set_nonce(&op, g_iv, 13U));
    CHECK_OK(psa_aead_set_lengths(&op, 0U, 16U));
    CHECK_OK(psa_aead_update(&op, g_msg, 8U, out, sizeof(out), &n));
    CHECK_STATUS(psa_aead_finish(&op, NULL, 0U, &n, tag, sizeof(tag), &tn), PSA_ERROR_INVALID_ARGUMENT);
    /* Associated data after the message, small buffers, wrong direction. */
    CHECK_OK(psa_aead_encrypt_setup(&op, key, PSA_ALG_CCM));
    CHECK_OK(psa_aead_set_lengths(&op, 4U, 4U));
    CHECK_OK(psa_aead_set_nonce(&op, g_iv, 13U));
    CHECK_OK(psa_aead_update_ad(&op, g_msg, 4U));
    CHECK_OK(psa_aead_update(&op, g_msg, 4U, out, sizeof(out), &n));
    CHECK_STATUS(psa_aead_update_ad(&op, g_msg, 1U), PSA_ERROR_BAD_STATE);
    CHECK_OK(psa_aead_encrypt_setup(&op, key, PSA_ALG_CCM));
    CHECK_OK(psa_aead_set_lengths(&op, 0U, 4U));
    CHECK_OK(psa_aead_set_nonce(&op, g_iv, 13U));
    CHECK_STATUS(psa_aead_update(&op, g_msg, 4U, out, 3U, &n), PSA_ERROR_BUFFER_TOO_SMALL);
    CHECK_OK(psa_aead_encrypt_setup(&op, key, PSA_ALG_CCM));
    CHECK_OK(psa_aead_set_lengths(&op, 0U, 0U));
    CHECK_OK(psa_aead_set_nonce(&op, g_iv, 13U));
    CHECK_STATUS(psa_aead_verify(&op, NULL, 0U, &n, tag, 16U), PSA_ERROR_BAD_STATE);
    CHECK_OK(psa_aead_abort(&op));
    CHECK_OK(psa_destroy_key(key));
}

static void test_aead_multipart(void)
{
    static const size_t chunks[3] = { 1U, 17U, 100U };
    size_t i;

    for(i = 0U; i < 3U; i += 1U) {
#if NOXTLS_FEATURE_AES_GCM
        check_aead_multipart(PSA_KEY_TYPE_AES, PSA_ALG_GCM, 16U, 12U, 16U, chunks[i]);
        check_aead_multipart(PSA_KEY_TYPE_AES, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 8), 32U, 12U, 8U,
                             chunks[i]);
#endif
#if NOXTLS_FEATURE_AES_CCM
        check_aead_multipart(PSA_KEY_TYPE_AES, PSA_ALG_CCM, 32U, 13U, 16U, chunks[i]);
        check_aead_multipart(PSA_KEY_TYPE_AES, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 8), 16U, 7U, 8U,
                             chunks[i]);
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
        check_aead_multipart(PSA_KEY_TYPE_CHACHA20, PSA_ALG_CHACHA20_POLY1305, 32U, 12U, 16U, chunks[i]);
#endif
    }
#if NOXTLS_FEATURE_AES_CCM
    test_aead_multipart_states();
#endif
}

#if NOXTLS_FEATURE_ARIA || NOXTLS_FEATURE_CAMELLIA
/* PSA ARIA / Camellia against the native one-shot functions. */
static void check_alt_cipher(psa_key_type_t type, size_t key_len,
                             noxtls_return_t (*native)(const uint8_t *, const uint8_t *, uint32_t,
                                                       const uint8_t *, uint8_t *, uint32_t, uint32_t))
{
    static const psa_algorithm_t algs[5] = { PSA_ALG_ECB_NO_PADDING, PSA_ALG_CBC_NO_PADDING, PSA_ALG_CTR,
                                             PSA_ALG_CFB, PSA_ALG_OFB };
    const uint32_t ktype = (uint32_t)((key_len - 16U) / 8U);
    uint32_t mode;

    for(mode = 0U; mode < 5U; mode += 1U) {
        const size_t len = (mode < 2U) ? 64U : 61U;
        const size_t iv_len = (mode == 0U) ? 0U : 16U;
        uint8_t want[64];

        CHECK(native(g_key, g_msg, (uint32_t)len, g_iv, want, ktype, mode) == NOXTLS_RETURN_SUCCESS);
        check_cipher(type, algs[mode], key_len, iv_len, len, want, len);
    }
}
#endif

#if NOXTLS_FEATURE_ARIA
static noxtls_return_t native_aria(const uint8_t *key, const uint8_t *data, uint32_t len, const uint8_t *iv,
                                   uint8_t *out, uint32_t type, uint32_t mode)
{
    return noxtls_aria_encrypt_data(key, data, len, iv, out, (noxtls_aria_type_t)type, (noxtls_aria_mode_t)mode);
}
#endif
#if NOXTLS_FEATURE_CAMELLIA
static noxtls_return_t native_camellia(const uint8_t *key, const uint8_t *data, uint32_t len,
                                       const uint8_t *iv, uint8_t *out, uint32_t type, uint32_t mode)
{
    return noxtls_camellia_encrypt_data(key, data, len, iv, out, (noxtls_camellia_type_t)type,
                                        (noxtls_camellia_mode_t)mode);
}
#endif

int main(void)
{
    fill(g_msg, sizeof(g_msg), 2U);
    fill(g_key, sizeof(g_key), 0x40U);
    fill(g_iv, sizeof(g_iv), 0x80U);
    CHECK_OK(psa_crypto_init());
    test_hash();
    test_mac();
    test_cipher();
    test_aead();
    test_aead_multipart();
#if NOXTLS_FEATURE_ARIA
    check_alt_cipher(PSA_KEY_TYPE_ARIA, 16U, native_aria);
    check_alt_cipher(PSA_KEY_TYPE_ARIA, 32U, native_aria);
#endif
#if NOXTLS_FEATURE_CAMELLIA
    check_alt_cipher(PSA_KEY_TYPE_CAMELLIA, 24U, native_camellia);
#endif
    return test_result("psa_symmetric_test");
}
