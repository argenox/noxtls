/*
 * Volatile key identifiers are never reused (issue 271). The frontend sources are
 * compiled into this test with two slots and three generations per slot.
 */
#include "psa_test_common.h"

#define CREATIONS 6U /* slots x generations */

int main(void)
{
    static const uint8_t secret[16] = { 1U, 2U, 3U };
    const psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_RAW_DATA, PSA_KEY_USAGE_EXPORT, PSA_ALG_NONE);
    psa_key_id_t ids[CREATIONS];
    psa_key_id_t id = PSA_KEY_ID_NULL;
    uint8_t out[16];
    size_t n = 0U;
    size_t i;
    size_t j;

    (void)&fill;
    (void)&import_key;
    CHECK_OK(psa_crypto_init());
    for(i = 0U; i < CREATIONS; i += 1U) {
        ids[i] = PSA_KEY_ID_NULL;
        CHECK_OK(psa_import_key(&attr, secret, sizeof(secret), &ids[i]));
        CHECK((ids[i] >= PSA_KEY_ID_VENDOR_MIN) && (ids[i] <= PSA_KEY_ID_VENDOR_MAX));
        for(j = 0U; j < i; j += 1U) {
            CHECK(ids[i] != ids[j]);
        }
        CHECK_OK(psa_destroy_key(ids[i]));
    }
    /* Every generation of every slot is spent: no identifier may be handed out again. */
    CHECK_STATUS(psa_import_key(&attr, secret, sizeof(secret), &id), PSA_ERROR_INSUFFICIENT_MEMORY);
    CHECK(id == PSA_KEY_ID_NULL);
    for(i = 0U; i < CREATIONS; i += 1U) {
        CHECK_STATUS(psa_export_key(ids[i], out, sizeof(out), &n), PSA_ERROR_INVALID_HANDLE);
    }
    /* Restarting the frontend does not restart the generations. */
    noxtls_psa_crypto_deinit();
    CHECK_OK(psa_crypto_init());
    CHECK_STATUS(psa_import_key(&attr, secret, sizeof(secret), &id), PSA_ERROR_INSUFFICIENT_MEMORY);
    return test_result("psa_volatile_id_test");
}
