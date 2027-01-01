/*
 * scrypt and Argon2id memory and work ceilings: the configured defaults and the
 * _with_limit variants. A rejected call must leave no output and do no work.
 */
#include <stdlib.h>

#include "gap_test.h"
#if NOXTLS_FEATURE_SCRYPT
#include "kdf/noxtls_scrypt.h"
#endif
#if NOXTLS_FEATURE_ARGON2
#include "kdf/noxtls_argon2.h"
#endif

static const uint8_t pw[] = "password";
static const uint8_t salt[] = "somesalt";

static int all_zero(const uint8_t *p, uint32_t n)
{
    uint8_t acc = 0U;
    uint32_t i;

    for(i = 0U; i < n; i++) acc |= p[i];
    return acc == 0U;
}

#define CHECK_REFUSED(expr) \
    do { \
        memset(out, 0xa5, sizeof(out)); \
        CHECK((expr) == NOXTLS_RETURN_NOT_SUPPORTED); \
        CHECK(all_zero(out, sizeof(out))); \
    } while(0)

/* The same for a heap output of len bytes. */
#define CHECK_REFUSED_LONG(expr, buf, len) \
    do { \
        memset((buf), 0xa5, (len)); \
        CHECK((expr) == NOXTLS_RETURN_NOT_SUPPORTED); \
        CHECK(all_zero((buf), (len))); \
    } while(0)

#if NOXTLS_FEATURE_SCRYPT
static void test_scrypt(void)
{
    uint8_t out[32];
    uint8_t ref[32];
    uint8_t longer[160];
    static uint64_t work[2432U / 8U];
    const uint32_t huge_len = 16U * 1024U * 1024U;
    const uint32_t long_len = 1024U * 1024U;
    uint8_t *huge;

    /* Default ceilings: 64 MiB of memory, then 512 MiB of work in 1 MiB of memory. */
    CHECK_REFUSED(noxtls_scrypt(pw, 8U, salt, 8U, 65536U, 8U, 1U, NULL, 0U, out, 32U));
    CHECK_REFUSED(noxtls_scrypt(pw, 8U, salt, 8U, 1024U, 8U, 513U, NULL, 0U, out, 32U));

    /* N=16, r=1, p=1, 32 output bytes: 2432 bytes, 2 + 1 block operations. Exact limits pass, one less does not. */
    CHECK_RC(noxtls_scrypt(pw, 8U, salt, 8U, 16U, 1U, 1U, work, sizeof(work), ref, 32U));
    CHECK_RC(noxtls_scrypt_with_limit(pw, 8U, salt, 8U, 16U, 1U, 1U, 2432U, 3U, work, sizeof(work), out, 32U));
    CHECK(memcmp(out, ref, 32U) == 0);
    CHECK_REFUSED(noxtls_scrypt_with_limit(pw, 8U, salt, 8U, 16U, 1U, 1U, 2431U, 3U, work, sizeof(work), out, 32U));
    CHECK_REFUSED(noxtls_scrypt_with_limit(pw, 8U, salt, 8U, 16U, 1U, 1U, 2432U, 2U, work, sizeof(work), out, 32U));
    /* A limit is reported before the work buffer is looked at. */
    CHECK_REFUSED(noxtls_scrypt_with_limit(pw, 8U, salt, 8U, 16U, 1U, 1U, 2431U, 3U, work, 1U, out, 32U));
    /* A cost far beyond any memory is refused without trying to allocate it. */
    CHECK_REFUSED(noxtls_scrypt(pw, 8U, salt, 8U, 0x80000000U, 8U, 1U, NULL, 0U, out, 32U));

    /* The final PBKDF2 is part of the work: 32 output bytes fit in 3 block operations here, 64 need 4. */
    CHECK_REFUSED_LONG(noxtls_scrypt_with_limit(pw, 8U, salt, 8U, 16U, 1U, 1U, 2432U, 3U, work, sizeof(work),
                                                longer, 64U), longer, 64U);
    CHECK_RC(noxtls_scrypt_with_limit(pw, 8U, salt, 8U, 16U, 1U, 1U, 2432U, 4U, work, sizeof(work), longer, 160U));
    /* Cheap N and p, huge output: about 4 GiB of hashing, refused under the default ceiling. */
    huge = (uint8_t *)malloc(huge_len);
    CHECK(huge != NULL);
    if(huge != NULL) {
        CHECK_REFUSED_LONG(noxtls_scrypt(pw, 8U, salt, 8U, 16U, 1U, 64U, NULL, 0U, huge, huge_len), huge, huge_len);
        free(huge);
    }

    /* The first PBKDF2 hashes the salt 4 * r * p times: 1 GiB here with a 1 MiB salt. */
    huge = (uint8_t *)malloc(long_len);
    CHECK(huge != NULL);
    if(huge != NULL) {
        memset(huge, 0x5a, long_len);
        CHECK_REFUSED(noxtls_scrypt(pw, 8U, huge, long_len, 16U, 1U, 256U, NULL, 0U, out, 32U));
        CHECK_REFUSED(noxtls_scrypt(huge, long_len, salt, 8U, 16U, 1U, 256U, NULL, 0U, out, 32U));
        CHECK_RC(noxtls_scrypt(pw, 8U, huge, 8U, 16U, 1U, 256U, NULL, 0U, out, 32U));
        free(huge);
    }
}
#endif

#if NOXTLS_FEATURE_ARGON2
static void test_argon2(void)
{
    noxtls_argon2id_params_t p;
    uint8_t out[32];
    uint8_t ref[32];
    uint8_t longer[65];
    const uint32_t huge_len = 80U * 1024U * 1024U;
    uint8_t *huge;

    memset(&p, 0, sizeof(p));
    p.password = pw;
    p.password_len = 8U;
    p.salt = salt;
    p.salt_len = 8U;
    p.lanes = 1U;

    /* Default ceilings: 64 MiB of memory, then 257 MiB of work in 1 MiB of memory. */
    p.passes = 1U;
    p.memory_kib = 65536U;
    CHECK_REFUSED(noxtls_argon2id(&p, NULL, 0U, out, 32U));
    p.passes = 257U;
    p.memory_kib = 1024U;
    CHECK_REFUSED(noxtls_argon2id(&p, NULL, 0U, out, 32U));

    /* m=32, t=3: 35 KiB of working memory, 96 block operations. */
    p.passes = 3U;
    p.memory_kib = 32U;
    CHECK_RC(noxtls_argon2id(&p, NULL, 0U, ref, 32U));
    CHECK_RC(noxtls_argon2id_with_limit(&p, 35U * 1024U, 96U, NULL, 0U, out, 32U));
    CHECK(memcmp(out, ref, 32U) == 0);
    CHECK_REFUSED(noxtls_argon2id_with_limit(&p, (35U * 1024U) - 1U, 96U, NULL, 0U, out, 32U));
    CHECK_REFUSED(noxtls_argon2id_with_limit(&p, 35U * 1024U, 95U, NULL, 0U, out, 32U));
    /* A tag over 64 bytes is part of the work; up to 64 bytes it is not counted. */
    CHECK_RC(noxtls_argon2id_with_limit(&p, 35U * 1024U, 96U, NULL, 0U, longer, 64U));
    CHECK_REFUSED_LONG(noxtls_argon2id_with_limit(&p, 35U * 1024U, 96U, NULL, 0U, longer, 65U), longer, 65U);
    CHECK_RC(noxtls_argon2id_with_limit(&p, 35U * 1024U, 97U, NULL, 0U, longer, 65U));
    /* Cheap m and t, huge tag: 320 MiB of hashing, refused under the default ceiling. */
    huge = (uint8_t *)malloc(huge_len);
    CHECK(huge != NULL);
    if(huge != NULL) {
        CHECK_REFUSED_LONG(noxtls_argon2id(&p, NULL, 0U, huge, huge_len), huge, huge_len);
        free(huge);
    }
    /* H0 hashes each input once: every whole KiB of it is one block operation. */
    {
        static uint8_t big[64U * 1024U];
        noxtls_argon2id_params_t q;
        uint32_t i;

        memset(big, 0x5a, sizeof(big));
        for(i = 0U; i < 4U; i++) {
            q = p;
            if(i == 0U) { q.password = big; q.password_len = sizeof(big); }
            if(i == 1U) { q.salt = big; q.salt_len = sizeof(big); }
            if(i == 2U) { q.secret = big; q.secret_len = sizeof(big); }
            if(i == 3U) { q.ad = big; q.ad_len = sizeof(big); }
            /* 64 KiB plus the other input bytes: 96 + 64 block operations. */
            CHECK_REFUSED(noxtls_argon2id_with_limit(&q, 35U * 1024U, 159U, NULL, 0U, out, 32U));
            CHECK_RC(noxtls_argon2id_with_limit(&q, 35U * 1024U, 160U, NULL, 0U, out, 32U));
        }
        q = p;
        q.salt = big;
        q.salt_len = 8U;
        CHECK_RC(noxtls_argon2id_with_limit(&q, 35U * 1024U, 96U, NULL, 0U, out, 32U));
    }
    /* A cost far beyond any memory or time is refused at once. */
    p.passes = 0xFFFFFFFFU;
    p.memory_kib = 0x3FFFFFU;
    CHECK_REFUSED(noxtls_argon2id(&p, NULL, 0U, out, 32U));
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_SCRYPT
    test_scrypt();
#endif
#if NOXTLS_FEATURE_ARGON2
    test_argon2();
#endif
    return gap_report("kdf_limits_test");
}
