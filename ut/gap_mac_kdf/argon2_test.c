/* Argon2id: RFC 9106 section 5.3 and a pyca/cryptography cross-check with a long tag. */
#include "gap_test.h"
#include "kdf/noxtls_argon2.h"

int main(void)
{
    noxtls_argon2id_params_t p;
    uint8_t out[80];
    static uint64_t work[(32U + 3U) * 128U];

    CHECK_RC(noxtls_argon2id_self_test());
    memset(&p, 0, sizeof(p));
    p.password = (const uint8_t *)"password";
    p.password_len = 8U;
    p.salt = (const uint8_t *)"somesalt";
    p.salt_len = 8U;
    p.passes = 2U;
    p.memory_kib = 1024U;
    p.lanes = 1U;
    CHECK_RC(noxtls_argon2id(&p, NULL, 0U, out, 80U));
    CHECK(hex_eq(out, "4f95f78a72df17aea08deeea0b9ff0db0f2c6d9a762619f7ce09984e7c4d994b0b031d09f3a110b72f5f5dea"
                      "ad7ca75feb48b73937f8814edccca5b2e1f1dccf92f166684712288ac30e69613dbe9f94"));

    p.memory_kib = 32U;
    CHECK(noxtls_argon2id_work_size(32U, 4U) == 35U * 1024U);
    CHECK(noxtls_argon2id_work_size(31U, 4U) == 0U);
    CHECK(noxtls_argon2id_work_size(32U, 0U) == 0U);
    CHECK_RC(noxtls_argon2id(&p, work, sizeof(work), out, 32U));
    CHECK(noxtls_argon2id(&p, work, sizeof(work) - 1U, out, 32U) == NOXTLS_RETURN_BUFFER_TOO_SMALL);
    CHECK(noxtls_argon2id(&p, work, sizeof(work), out, 3U) == NOXTLS_RETURN_INVALID_PARAM);
    p.salt_len = 7U;
    CHECK(noxtls_argon2id(&p, work, sizeof(work), out, 32U) == NOXTLS_RETURN_INVALID_PARAM);
    p.salt_len = 8U;
    p.passes = 0U;
    CHECK(noxtls_argon2id(&p, work, sizeof(work), out, 32U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_argon2id(NULL, work, sizeof(work), out, 32U) == NOXTLS_RETURN_NULL);
    return gap_report("argon2_test");
}
