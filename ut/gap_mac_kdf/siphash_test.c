/* SipHash-2-4: the 64 reference vectors. */
#include "gap_test.h"
#include "mac/noxtls_siphash.h"
#include "siphash_vectors.h"

int main(void)
{
    uint8_t key[16];
    uint8_t msg[64];
    uint8_t tag[8];
    uint32_t i;

    for(i = 0; i < 64U; i++) msg[i] = (uint8_t)i;
    for(i = 0; i < 16U; i++) key[i] = (uint8_t)i;
    CHECK_RC(noxtls_siphash_self_test());
    for(i = 0; i < 64U; i++) {
        CHECK_RC(noxtls_siphash24(key, msg, i, tag));
        CHECK(memcmp(tag, siphash_vectors[i], 8U) == 0);
    }
    CHECK(noxtls_siphash24(NULL, msg, 1U, tag) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_siphash24(key, NULL, 1U, tag) == NOXTLS_RETURN_NULL);
    return gap_report("siphash_test");
}
