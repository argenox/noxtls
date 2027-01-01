/*
 * scrypt: N must be below 2^(128 * r / 8) (RFC 7914 section 2). Only r = 1 can
 * reach the bound with a 32-bit N. Expected keys come from Python hashlib.scrypt.
 */
#include "gap_test.h"
#include "kdf/noxtls_scrypt.h"

int main(void)
{
    const uint8_t *pw = (const uint8_t *)"password";
    const uint8_t *salt = (const uint8_t *)"NaCl";
    uint8_t out[32];

    CHECK(noxtls_scrypt_work_size(65536U, 1U, 1U) == 0U);
    CHECK(noxtls_scrypt_work_size(0x80000000U, 1U, 1U) == 0U);
    CHECK(noxtls_scrypt(pw, 8U, salt, 4U, 65536U, 1U, 1U, NULL, 0U, out, 32U) == NOXTLS_RETURN_INVALID_PARAM);

    /* The largest N allowed for r = 1, and N = 65536 with r = 2, still work. */
    CHECK_RC(noxtls_scrypt(pw, 8U, salt, 4U, 32768U, 1U, 1U, NULL, 0U, out, 32U));
    CHECK(hex_eq(out, "7e37b5ae41f3c4ea8f0a6c2e7aa0fb3e622118d22f3b6ce70a87d85dbcb905bc"));
    CHECK_RC(noxtls_scrypt(pw, 8U, salt, 4U, 65536U, 2U, 1U, NULL, 0U, out, 32U));
    CHECK(hex_eq(out, "f3c9ec012ff5b30edf905eded88a010b9bc6116d4174e8ff427d5d03fa6e7fba"));
    return gap_report("scrypt_n_bound_test");
}
