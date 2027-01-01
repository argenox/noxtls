/* HMAC over every digest, HKDF / PBKDF2 over every HMAC digest, and hash / HMAC clone. */
#include <stdlib.h>
#include "gap_test.h"
#include "mac/noxtls_hmac.h"
#include "kdf/noxtls_hkdf.h"
#if NOXTLS_FEATURE_PBKDF2
#include "kdf/noxtls_pbkdf.h"
#endif
#include "mdigest/noxtls_sha.h"
#if NOXTLS_FEATURE_SHA512 || NOXTLS_FEATURE_SHA384
#include "mdigest/sha512/noxtls_sha512.h"
#endif

#define GAP_HAVE_HMAC_SHA3 (NOXTLS_FEATURE_HMAC_SHA3 && NOXTLS_FEATURE_SHA3)

#include "hmac_ext_vectors.h"

static void test_hmac_vectors(void)
{
    static const uint8_t data2[] = "what do ya want for nothing?";
    static const uint8_t data6[] = "Test Using Larger Than Block-Size Key - Hash Key First";
    uint8_t long_key[200];
    size_t v;

    memset(long_key, 0xaa, sizeof(long_key));
    for(v = 0; v < sizeof(hmac_vectors) / sizeof(hmac_vectors[0]); v++) {
        const hmac_vector_t *t = &hmac_vectors[v];
        noxtls_hmac_context_t ctx;
        noxtls_hmac_context_t copy;
        uint8_t mac[64];
        uint8_t mac_copy[64];
        uint32_t len = sizeof(mac);
        uint32_t size = 0;
        uint32_t block = 0;
        uint32_t split;

        CHECK_RC(noxtls_hmac_get_sizes(t->algo, &block, &size));
        CHECK(size == strlen(t->mac2) / 2U);
        CHECK_RC(noxtls_hmac_compute(t->algo, (const uint8_t *)"Jefe", 4U, data2, 28U, mac, &len));
        CHECK(len == size && hex_eq(mac, t->mac2));
        len = sizeof(mac);
        CHECK_RC(noxtls_hmac_compute(t->algo, long_key, sizeof(long_key), data6, 54U, mac, &len));
        CHECK(hex_eq(mac, t->mac6));

        /* Clone at every split point, then reset the original and reuse the key. */
        for(split = 1; split < 54U; split++) {
            CHECK_RC(noxtls_hmac_init(&ctx, t->algo, long_key, sizeof(long_key)));
            CHECK_RC(noxtls_hmac_update(&ctx, data6, split));
            CHECK_RC(noxtls_hmac_clone(&copy, &ctx));
            CHECK_RC(noxtls_hmac_update(&ctx, data6 + split, 54U - split));
            CHECK_RC(noxtls_hmac_update(&copy, data6 + split, 54U - split));
            len = sizeof(mac);
            CHECK_RC(noxtls_hmac_final(&ctx, mac, &len));
            len = sizeof(mac_copy);
            CHECK_RC(noxtls_hmac_final(&copy, mac_copy, &len));
            CHECK(hex_eq(mac, t->mac6) && hex_eq(mac_copy, t->mac6));
        }
        CHECK_RC(noxtls_hmac_reset(&ctx));
        CHECK_RC(noxtls_hmac_update(&ctx, data6, 54U));
        len = sizeof(mac);
        CHECK_RC(noxtls_hmac_final(&ctx, mac, &len));
        CHECK(hex_eq(mac, t->mac6));
        /* A short MAC buffer is refused and reports the size needed. */
        CHECK_RC(noxtls_hmac_reset(&ctx));
        len = size - 1U;
        CHECK(noxtls_hmac_final(&ctx, mac, &len) == NOXTLS_RETURN_FAILED && len == size);
        CHECK_RC(noxtls_hmac_free(&ctx));
        CHECK_RC(noxtls_hmac_free(&copy));
        CHECK(noxtls_hmac_clone(&copy, &ctx) == NOXTLS_RETURN_NOT_INITIALIZED);

        {
            uint8_t salt[13];
            uint8_t ikm[22];
            uint8_t info[10];
            uint8_t prk[64];
            uint8_t okm[80];
            uint32_t prk_len = sizeof(prk);
            uint32_t i;

            for(i = 0; i < 13U; i++) salt[i] = (uint8_t)i;
            memset(ikm, 0x0b, sizeof(ikm));
            for(i = 0; i < 10U; i++) info[i] = (uint8_t)(0xf0U + i);
            CHECK_RC(noxtls_hkdf_extract(t->algo, salt, 13U, ikm, 22U, prk, &prk_len));
            CHECK(prk_len == size);
            CHECK_RC(noxtls_hkdf_expand(t->algo, prk, prk_len, info, 10U, okm, 80U));
            CHECK(hex_eq(okm, t->hkdf));
            CHECK(noxtls_hkdf_expand(t->algo, prk, prk_len, info, 10U, okm, 255U * size + 1U) ==
                  NOXTLS_RETURN_INVALID_PARAM);
        }
#if NOXTLS_FEATURE_PBKDF2
        {
            uint8_t dk[32];
            CHECK_RC(noxtls_pbkdf2_hmac(t->algo, (const uint8_t *)"password", 8U, (const uint8_t *)"salt", 4U,
                                        2U, dk, sizeof(dk)));
            CHECK(hex_eq(dk, t->pbkdf2));
        }
#endif
    }
    CHECK(noxtls_hmac_clone(NULL, NULL) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_hmac_get_sizes(NOXTLS_HASH_RIPEMD160, NULL, NULL) == NOXTLS_RETURN_INVALID_ALGORITHM);
#if !GAP_HAVE_HMAC_SHA3
    CHECK(noxtls_hmac_get_sizes(NOXTLS_HASH_SHA3_256, NULL, NULL) == NOXTLS_RETURN_NOT_SUPPORTED);
#endif
    /* HKDF keeps refusing MD5. */
    {
        uint8_t out[16];
        CHECK(noxtls_hkdf_expand(NOXTLS_HASH_MD5, long_key, 16U, NULL, 0U, out, 16U) ==
              NOXTLS_RETURN_INVALID_ALGORITHM);
    }
}

/* Every hash the dispatcher accepts: a cloned context finishes like the original. */
static void test_hash_clone(void)
{
    noxtls_hash_algos_t algo;
    uint8_t msg[300];
    uint32_t i;
    uint32_t tested = 0;

    for(i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 7U);
    for(algo = NOXTLS_HASH_MD4; algo <= NOXTLS_HASH_BLAKE2B_512; algo++) {
        noxtls_sha_ctx_t a;
        noxtls_sha_ctx_t b;
        uint8_t whole[64] = { 0 };
        uint8_t first[64] = { 0 };
        uint8_t second[64] = { 0 };

        if(noxtls_sha_init(&a, algo) != NOXTLS_RETURN_SUCCESS) continue;
        CHECK_RC(noxtls_sha_update(&a, msg, sizeof(msg)));
        CHECK_RC(noxtls_sha_finish(&a, whole));
        CHECK_RC(noxtls_sha_init(&a, algo));
        CHECK_RC(noxtls_sha_update(&a, msg, 137U));
        CHECK_RC(noxtls_sha_clone(&b, &a));
        CHECK_RC(noxtls_sha_update(&a, msg + 137, sizeof(msg) - 137U));
        CHECK_RC(noxtls_sha_finish(&a, first));
        CHECK_RC(noxtls_sha_update(&b, msg + 137, sizeof(msg) - 137U));
        CHECK_RC(noxtls_sha_finish(&b, second));
        CHECK(memcmp(whole, first, sizeof(whole)) == 0);
        CHECK(memcmp(whole, second, sizeof(whole)) == 0);
        tested++;
    }
    CHECK(tested >= 2U);
    CHECK(noxtls_sha_clone(NULL, NULL) == NOXTLS_RETURN_NULL);
}

int main(void)
{
    test_hmac_vectors();
    test_hash_clone();
    return gap_report("hmac_ext_test");
}
