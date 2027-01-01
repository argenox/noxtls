/* scrypt test vectors of RFC 7914 section 12 (the 1 GiB case is omitted). */
#include <stdlib.h>
#include "gap_test.h"
#include "kdf/noxtls_scrypt.h"

int main(void)
{
    uint8_t out[64];
    static uint64_t work[1024];

    CHECK_RC(noxtls_scrypt_self_test());
    CHECK_RC(noxtls_scrypt(NULL, 0U, NULL, 0U, 16U, 1U, 1U, NULL, 0U, out, 64U));
    CHECK(hex_eq(out, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
                      "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"));
    CHECK_RC(noxtls_scrypt((const uint8_t *)"password", 8U, (const uint8_t *)"NaCl", 4U,
                           1024U, 8U, 16U, NULL, 0U, out, 64U));
    CHECK(hex_eq(out, "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
                      "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"));
    CHECK_RC(noxtls_scrypt((const uint8_t *)"pleaseletmein", 13U, (const uint8_t *)"SodiumChloride", 14U,
                           16384U, 8U, 1U, NULL, 0U, out, 64U));
    CHECK(hex_eq(out, "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
                      "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"));

    CHECK(noxtls_scrypt_work_size(16U, 1U, 1U) == 2432U);
    CHECK(noxtls_scrypt_work_size(15U, 1U, 1U) == 0U);
    CHECK(noxtls_scrypt_work_size(1U, 1U, 1U) == 0U);
    CHECK(noxtls_scrypt_work_size(16U, 0U, 1U) == 0U);
    CHECK(noxtls_scrypt_work_size(16U, 1U, 0U) == 0U);
    CHECK(noxtls_scrypt_work_size(16U, 0x10000U, 0x10000U) == 0U);
    CHECK(noxtls_scrypt(NULL, 0U, NULL, 0U, 16U, 1U, 1U, work, 2431U, out, 64U) == NOXTLS_RETURN_BUFFER_TOO_SMALL);
    CHECK(noxtls_scrypt(NULL, 0U, NULL, 0U, 17U, 1U, 1U, work, sizeof(work), out, 64U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_scrypt(NULL, 1U, NULL, 0U, 16U, 1U, 1U, work, sizeof(work), out, 64U) == NOXTLS_RETURN_NULL);
    return gap_report("scrypt_test");
}
