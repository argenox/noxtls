/* Runtime symmetric / hash / RNG hooks, driven by a mock provider that does the
 * work with NoxTLS software (its own calls are not hooked again) and counts it. */
#include "gap_test.h"
#include "common/noxtls_crypto_provider.h"
#include "drbg/noxtls_drbg.h"
#include "mdigest/noxtls_sha.h"
#if NOXTLS_FEATURE_AES
#include "encryption/aes/noxtls_aes.h"
#include "encryption/aes/noxtls_aes_internal.h"
#endif
#if NOXTLS_FEATURE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#endif

typedef struct {
    unsigned aes;
    unsigned gcm_enc;
    unsigned gcm_dec;
    unsigned sha256;
    unsigned sha512;
    unsigned random;
    noxtls_return_t answer; /* SUCCESS: serve; anything else: return it */
} mock_t;

static mock_t g_mock;
static noxtls_crypto_hooks_t g_hooks;

/* Run the software operation with the hooks removed. */
#define IN_SOFTWARE(expr) \
    do { \
        (void)noxtls_crypto_set_hooks(NULL); \
        (expr); \
        (void)noxtls_crypto_set_hooks(&g_hooks); \
    } while(0)

#if NOXTLS_FEATURE_AES
static noxtls_return_t mock_aes(void *ctx, int encrypt, const uint8_t *key, uint32_t key_len,
                                const uint8_t *in, uint8_t *out)
{
    mock_t *m = (mock_t *)ctx;
    const noxtls_aes_type_t type = (noxtls_aes_type_t)((key_len - 16U) / 8U);
    noxtls_return_t rc;

    m->aes++;
    if(m->answer != NOXTLS_RETURN_SUCCESS) {
        if(m->answer != NOXTLS_RETURN_NOT_SUPPORTED) memset(out, 0xAB, 16U); /* dirty on a hard failure */
        return m->answer;
    }
    IN_SOFTWARE(rc = (encrypt != 0) ? noxtls_aes_encrypt_block_internal(key, in, out, type)
                                    : noxtls_aes_decrypt_block_internal(key, in, out, type));
    return rc;
}
#endif

#if NOXTLS_FEATURE_AES_GCM
static noxtls_return_t mock_gcm_enc(void *ctx, const uint8_t *key, uint32_t key_len, const uint8_t *nonce,
                                    const uint8_t *aad, uint32_t aad_len, const uint8_t *in, uint32_t len,
                                    uint8_t *out, uint8_t *tag)
{
    mock_t *m = (mock_t *)ctx;
    noxtls_return_t rc;

    m->gcm_enc++;
    if(m->answer != NOXTLS_RETURN_SUCCESS) {
        return m->answer;
    }
    IN_SOFTWARE(rc = noxtls_aes_gcm_encrypt(key, (noxtls_aes_type_t)((key_len - 16U) / 8U), nonce, aad,
                                            aad_len, in, len, out, tag));
    return rc;
}

static noxtls_return_t mock_gcm_dec(void *ctx, const uint8_t *key, uint32_t key_len, const uint8_t *nonce,
                                    const uint8_t *aad, uint32_t aad_len, const uint8_t *in, uint32_t len,
                                    const uint8_t *tag, uint8_t *out)
{
    mock_t *m = (mock_t *)ctx;
    noxtls_return_t rc;

    m->gcm_dec++;
    if(m->answer != NOXTLS_RETURN_SUCCESS) {
        if(m->answer != NOXTLS_RETURN_NOT_SUPPORTED) memset(out, 0xAB, len);
        return m->answer;
    }
    IN_SOFTWARE(rc = noxtls_aes_gcm_decrypt(key, (noxtls_aes_type_t)((key_len - 16U) / 8U), nonce, aad,
                                            aad_len, in, len, tag, out));
    return rc;
}
#endif

/* The SHA-2 hooks cannot call back into the library without the compression
 * function, so they only count and either decline or corrupt their working copy. */
static noxtls_return_t mock_sha256(void *ctx, uint32_t state[8], const uint8_t *blocks, uint32_t count)
{
    mock_t *m = (mock_t *)ctx;

    (void)blocks;
    (void)count;
    m->sha256++;
    state[0] ^= 0xFFFFFFFFU; /* must not reach the caller unless SUCCESS */
    return m->answer;
}

static noxtls_return_t mock_sha512(void *ctx, uint64_t state[8], const uint8_t *blocks, uint32_t count)
{
    mock_t *m = (mock_t *)ctx;

    (void)blocks;
    (void)count;
    m->sha512++;
    state[0] ^= 1U;
    return m->answer;
}

static noxtls_return_t mock_random(void *ctx, uint8_t *out, uint32_t len)
{
    mock_t *m = (mock_t *)ctx;

    m->random++;
    if(m->answer != NOXTLS_RETURN_SUCCESS) {
        memset(out, 0xAB, len);
        return m->answer;
    }
    memset(out, 0x5C, len);
    return NOXTLS_RETURN_SUCCESS;
}

static void reset(noxtls_return_t answer)
{
    memset(&g_mock, 0, sizeof(g_mock));
    g_mock.answer = answer;
}

static int all_byte(const uint8_t *p, size_t len, uint8_t v)
{
    size_t i;
    for(i = 0U; i < len; i++) {
        if(p[i] != v) return 0;
    }
    return 1;
}

#if NOXTLS_FEATURE_AES
static void test_aes(void)
{
    static const uint8_t key[32] = { 1U, 2U, 3U };
    static const uint8_t pt[48] = { 4U, 5U, 6U };
    static const uint8_t iv[16] = { 7U };
    uint8_t want[48];
    uint8_t got[48];
    uint8_t back[48];

    IN_SOFTWARE((void)noxtls_aes_encrypt_cbc(key, pt, sizeof(pt), iv, want, NOXTLS_AES_256_BIT));
    reset(NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_aes_encrypt_cbc(key, pt, sizeof(pt), iv, got, NOXTLS_AES_256_BIT));
    CHECK(g_mock.aes == 3U && memcmp(got, want, sizeof(want)) == 0);
    CHECK_RC(noxtls_aes_decrypt_cbc(key, got, sizeof(got), iv, back, NOXTLS_AES_256_BIT));
    CHECK(g_mock.aes == 6U && memcmp(back, pt, sizeof(pt)) == 0);

    reset(NOXTLS_RETURN_NOT_SUPPORTED); /* software fallback */
    CHECK_RC(noxtls_aes_encrypt_cbc(key, pt, sizeof(pt), iv, got, NOXTLS_AES_256_BIT));
    CHECK(g_mock.aes == 3U && memcmp(got, want, sizeof(want)) == 0);

    reset(NOXTLS_RETURN_TIMEOUT); /* fail closed */
    CHECK(noxtls_aes_encrypt_cbc(key, pt, sizeof(pt), iv, got, NOXTLS_AES_256_BIT) == NOXTLS_RETURN_TIMEOUT);
    CHECK(all_byte(got, sizeof(got), 0U));
}
#endif

#if NOXTLS_FEATURE_AES_GCM
static void test_gcm(void)
{
    static const uint8_t key[16] = { 9U };
    static const uint8_t nonce[12] = { 8U };
    static const uint8_t pt[20] = { 7U };
    uint8_t want[20], want_tag[16], got[20], tag[16], back[20];

    IN_SOFTWARE((void)noxtls_aes_gcm_encrypt(key, NOXTLS_AES_128_BIT, nonce, NULL, 0U, pt, sizeof(pt),
                                             want, want_tag));
    reset(NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_aes_gcm_encrypt(key, NOXTLS_AES_128_BIT, nonce, NULL, 0U, pt, sizeof(pt), got, tag));
    CHECK(g_mock.gcm_enc == 1U && memcmp(got, want, 20U) == 0 && memcmp(tag, want_tag, 16U) == 0);
    CHECK_RC(noxtls_aes_gcm_decrypt(key, NOXTLS_AES_128_BIT, nonce, NULL, 0U, got, sizeof(got), tag, back));
    CHECK(g_mock.gcm_dec == 1U && memcmp(back, pt, sizeof(pt)) == 0);

    reset(NOXTLS_RETURN_NOT_SUPPORTED);
    CHECK_RC(noxtls_aes_gcm_encrypt(key, NOXTLS_AES_128_BIT, nonce, NULL, 0U, pt, sizeof(pt), got, tag));
    CHECK(g_mock.gcm_enc == 1U && memcmp(got, want, 20U) == 0 && memcmp(tag, want_tag, 16U) == 0);

    reset(NOXTLS_RETURN_BAD_DATA);
    CHECK(noxtls_aes_gcm_decrypt(key, NOXTLS_AES_128_BIT, nonce, NULL, 0U, want, sizeof(want), want_tag, back)
          == NOXTLS_RETURN_BAD_DATA);
    CHECK(all_byte(back, sizeof(back), 0U));
}
#endif

static void digest(noxtls_hash_algos_t algo, const uint8_t *data, uint32_t len, uint8_t *out)
{
    noxtls_sha_ctx_t ctx;

    CHECK_RC(noxtls_sha_init(&ctx, algo));
    CHECK_RC(noxtls_sha_update(&ctx, data, len));
    CHECK_RC(noxtls_sha_finish(&ctx, out));
}

static void test_hash(void)
{
    static const uint8_t data[300] = { 1U };
    uint8_t want[64];
    uint8_t got[64];

#if NOXTLS_FEATURE_SHA256
    IN_SOFTWARE(digest(NOXTLS_HASH_SHA_256, data, sizeof(data), want));
    reset(NOXTLS_RETURN_NOT_SUPPORTED);
    digest(NOXTLS_HASH_SHA_256, data, sizeof(data), got);
    CHECK(g_mock.sha256 != 0U && memcmp(got, want, 32U) == 0);
    reset(NOXTLS_RETURN_FAILED); /* accelerator only: software takes over */
    digest(NOXTLS_HASH_SHA_256, data, sizeof(data), got);
    CHECK(g_mock.sha256 != 0U && memcmp(got, want, 32U) == 0);
    reset(NOXTLS_RETURN_SUCCESS); /* the hook's state is what the digest is made of */
    digest(NOXTLS_HASH_SHA_256, data, sizeof(data), got);
    CHECK(g_mock.sha256 != 0U && memcmp(got, want, 32U) != 0);
#endif
#if NOXTLS_FEATURE_SHA512
    IN_SOFTWARE(digest(NOXTLS_HASH_SHA_512, data, sizeof(data), want));
    reset(NOXTLS_RETURN_NOT_SUPPORTED);
    digest(NOXTLS_HASH_SHA_512, data, sizeof(data), got);
    CHECK(g_mock.sha512 != 0U && memcmp(got, want, 64U) == 0);
    reset(NOXTLS_RETURN_SUCCESS);
    digest(NOXTLS_HASH_SHA_512, data, sizeof(data), got);
    CHECK(g_mock.sha512 != 0U && memcmp(got, want, 64U) != 0);
#endif
    (void)want;
    (void)got;
}

static void test_random(void)
{
    static const uint8_t entropy[48] = { 3U };
    drbg_state_t drbg;
    uint8_t out[40];

    reset(NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_instantiate(&drbg, DRBG_AES256, NULL, 0U, NULL, 0U, NULL, 0U));
    CHECK_RC(drbg_generate(&drbg, out, sizeof(out) * 8U, NULL, 0U));
    CHECK(g_mock.random == 1U && all_byte(out, sizeof(out), 0x5CU));

    reset(NOXTLS_RETURN_NOT_SUPPORTED);
    CHECK_RC(drbg_generate(&drbg, out, sizeof(out) * 8U, NULL, 0U));
    CHECK(g_mock.random == 1U && !all_byte(out, sizeof(out), 0xABU));

    reset(NOXTLS_RETURN_TIMEOUT);
    CHECK(drbg_generate(&drbg, out, sizeof(out) * 8U, NULL, 0U) == NOXTLS_RETURN_TIMEOUT);
    CHECK(all_byte(out, sizeof(out), 0U));

    /* A caller-seeded instance keeps its own output. */
    reset(NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_instantiate(&drbg, DRBG_AES256, entropy, sizeof(entropy), NULL, 0U, NULL, 0U));
    CHECK_RC(drbg_generate(&drbg, out, sizeof(out) * 8U, NULL, 0U));
    CHECK(g_mock.random == 0U);
    (void)noxtls_drbg_uninstantiate(&drbg);
}

int main(void)
{
    memset(&g_hooks, 0, sizeof(g_hooks));
    g_hooks.ctx = &g_mock;
#if NOXTLS_FEATURE_AES
    g_hooks.aes_block = mock_aes;
#endif
#if NOXTLS_FEATURE_AES_GCM
    g_hooks.aes_gcm_encrypt = mock_gcm_enc;
    g_hooks.aes_gcm_decrypt = mock_gcm_dec;
#endif
    g_hooks.sha256_blocks = mock_sha256;
    g_hooks.sha512_blocks = mock_sha512;
    g_hooks.random = mock_random;
    CHECK(noxtls_crypto_get_hooks() != NULL && noxtls_crypto_get_hooks()->random == NULL);
    CHECK_RC(noxtls_crypto_set_hooks(&g_hooks));

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_CBC
    test_aes();
#endif
#if NOXTLS_FEATURE_AES_GCM
    test_gcm();
#endif
    test_hash();
    test_random();

    CHECK_RC(noxtls_crypto_set_hooks(NULL));
    CHECK(noxtls_crypto_get_hooks()->aes_block == NULL);
    return gap_report("crypto_hooks_test");
}
