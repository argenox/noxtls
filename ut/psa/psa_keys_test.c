/*
 * PSA key management: initialization, spec values, attributes, import / export /
 * generate / copy / destroy, usage and algorithm policy, slot table, persistent
 * keys through a RAM storage callback.
 */
#include "psa_test_common.h"

/* ---- RAM storage ----------------------------------------------------------- */

#define STORE_RECORDS 4U

typedef struct
{
    psa_key_id_t id;
    size_t length;
    uint8_t data[NOXTLS_PSA_STORAGE_RECORD_MAX_SIZE];
} record_t;

static record_t g_store[STORE_RECORDS];

static record_t *store_find(psa_key_id_t id)
{
    size_t i;

    for(i = 0U; i < STORE_RECORDS; i += 1U) {
        if(g_store[i].id == id) {
            return &g_store[i];
        }
    }
    return NULL;
}

static psa_status_t store_read(void *user, psa_key_id_t id, uint8_t *data, size_t size, size_t *length)
{
    const record_t *r = store_find(id);

    (void)user;
    if(r == NULL) {
        return PSA_ERROR_DOES_NOT_EXIST;
    }
    if(r->length > size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(data, r->data, r->length);
    *length = r->length;
    return PSA_SUCCESS;
}

static psa_status_t store_write(void *user, psa_key_id_t id, const uint8_t *data, size_t length)
{
    record_t *r = store_find(id);

    (void)user;
    if(r == NULL) {
        r = store_find(PSA_KEY_ID_NULL);
    }
    if((r == NULL) || (length > sizeof(r->data))) {
        return PSA_ERROR_INSUFFICIENT_STORAGE;
    }
    r->id = id;
    r->length = length;
    memcpy(r->data, data, length);
    return PSA_SUCCESS;
}

static psa_status_t store_remove(void *user, psa_key_id_t id)
{
    record_t *r = store_find(id);

    (void)user;
    if(r == NULL) {
        return PSA_ERROR_DOES_NOT_EXIST;
    }
    memset(r, 0, sizeof(*r));
    return PSA_SUCCESS;
}

/* ---- Tests ----------------------------------------------------------------- */

static void test_before_init(void)
{
    uint8_t out[8];
    psa_key_id_t key;
    const uint8_t data[16] = { 0 };
    const psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_GCM);

    CHECK_STATUS(psa_generate_random(out, sizeof(out)), PSA_ERROR_BAD_STATE);
    CHECK_STATUS(psa_import_key(&attr, data, sizeof(data), &key), PSA_ERROR_BAD_STATE);
    CHECK_STATUS(psa_destroy_key(1U), PSA_ERROR_BAD_STATE);
}

static void test_spec_values(void)
{
    CHECK(PSA_ERROR_GENERIC_ERROR == -132);
    CHECK(PSA_ERROR_INVALID_SIGNATURE == -149);
    CHECK(PSA_ERROR_DATA_INVALID == -153);
    CHECK(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1) == 0x7112);
    CHECK(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_MONTGOMERY) == 0x4141);
    CHECK(PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(PSA_KEY_TYPE_RSA_KEY_PAIR) == PSA_KEY_TYPE_RSA_PUBLIC_KEY);
    CHECK(PSA_ALG_HMAC(PSA_ALG_SHA_256) == 0x03800009U);
    CHECK(PSA_ALG_TRUNCATED_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 16) == 0x03900009U);
    CHECK(PSA_ALG_RSA_PSS(PSA_ALG_SHA_384) == 0x0600030aU);
    CHECK(PSA_ALG_ECDSA(PSA_ALG_SHA_256) == 0x06000609U);
    CHECK(PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256) == 0x06000709U);
    CHECK(PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 8) == 0x05480200U);
    CHECK(PSA_ALG_AEAD_GET_TAG_LENGTH(PSA_ALG_CHACHA20_POLY1305) == 16U);
    CHECK(PSA_ALG_HKDF(PSA_ALG_SHA_256) == 0x08000109U);
    CHECK(PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256) == 0x08800109U);
    CHECK(PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256)) == 0x09020109U);
    CHECK(PSA_ALG_KEY_AGREEMENT_GET_KDF(0x09020109U) == PSA_ALG_HKDF(PSA_ALG_SHA_256));
    CHECK(PSA_BLOCK_CIPHER_BLOCK_LENGTH(PSA_KEY_TYPE_AES) == 16U);
    CHECK(PSA_MAC_LENGTH(PSA_KEY_TYPE_AES, 128, PSA_ALG_CMAC) == 16U);
}

static void test_import_export(void)
{
    uint8_t data[32];
    uint8_t out[32];
    size_t n = 0U;
    psa_key_id_t key;
    psa_key_id_t key2;
    psa_key_attributes_t got = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t attr;

    fill(data, sizeof(data), 3U);
    key = import_key(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT, PSA_ALG_GCM,
                     data, sizeof(data));
    CHECK_OK(psa_get_key_attributes(key, &got));
    CHECK(psa_get_key_bits(&got) == 256U);
    CHECK(psa_get_key_type(&got) == PSA_KEY_TYPE_AES);
    CHECK(psa_get_key_algorithm(&got) == PSA_ALG_GCM);
    CHECK(psa_get_key_id(&got) == key);
    CHECK(psa_get_key_lifetime(&got) == PSA_KEY_LIFETIME_VOLATILE);
    CHECK_OK(psa_export_key(key, out, sizeof(out), &n));
    CHECK((n == sizeof(data)) && (memcmp(out, data, n) == 0));
    CHECK_STATUS(psa_export_key(key, out, 16U, &n), PSA_ERROR_BUFFER_TOO_SMALL);
    CHECK_STATUS(psa_export_public_key(key, out, sizeof(out), &n), PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(psa_destroy_key(key));
    CHECK_STATUS(psa_export_key(key, out, sizeof(out), &n), PSA_ERROR_INVALID_HANDLE);
    CHECK_STATUS(psa_destroy_key(key), PSA_ERROR_INVALID_HANDLE);
    CHECK_OK(psa_destroy_key(PSA_KEY_ID_NULL));

    /* Not exportable without the usage flag. */
    key = import_key(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_HASH, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, 20U);
    CHECK_STATUS(psa_export_key(key, out, sizeof(out), &n), PSA_ERROR_NOT_PERMITTED);
    CHECK_OK(psa_get_key_attributes(key, &got));
    CHECK((psa_get_key_usage_flags(&got) & PSA_KEY_USAGE_SIGN_MESSAGE) != 0U);
    CHECK_OK(psa_destroy_key(key));

    /* Bad material and attributes. */
    attr = make_attr(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_GCM);
    CHECK_STATUS(psa_import_key(&attr, data, 15U, &key), PSA_ERROR_INVALID_ARGUMENT);
    CHECK_STATUS(psa_import_key(&attr, data, 0U, &key), PSA_ERROR_INVALID_ARGUMENT);
    psa_set_key_bits(&attr, 128U);
    CHECK_STATUS(psa_import_key(&attr, data, 32U, &key), PSA_ERROR_INVALID_ARGUMENT);
    attr = make_attr((psa_key_type_t)0x2405U, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_GCM);
    CHECK_STATUS(psa_import_key(&attr, data, 16U, &key), PSA_ERROR_NOT_SUPPORTED);

    /* Copy: usage is intersected, COPY is required, type must match. */
    key = import_key(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_COPY | PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT,
                     PSA_ALG_GCM, data, 16U);
    attr = make_attr(PSA_KEY_TYPE_NONE, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_DECRYPT, PSA_ALG_GCM);
    CHECK_OK(psa_copy_key(key, &attr, &key2));
    CHECK(key2 != key);
    CHECK_OK(psa_get_key_attributes(key2, &got));
    CHECK(psa_get_key_usage_flags(&got) == PSA_KEY_USAGE_EXPORT);
    CHECK_OK(psa_export_key(key2, out, sizeof(out), &n));
    CHECK((n == 16U) && (memcmp(out, data, n) == 0));
    {
        psa_key_id_t key3;
        CHECK_STATUS(psa_copy_key(key2, &attr, &key3), PSA_ERROR_NOT_PERMITTED);
    }
    CHECK_OK(psa_destroy_key(key2));
    attr = make_attr(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_EXPORT, PSA_ALG_GCM);
    CHECK_STATUS(psa_copy_key(key, &attr, &key2), PSA_ERROR_INVALID_ARGUMENT);
    attr = make_attr(PSA_KEY_TYPE_NONE, PSA_KEY_USAGE_EXPORT, PSA_ALG_CCM);
    CHECK_STATUS(psa_copy_key(key, &attr, &key2), PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(psa_destroy_key(key));
}

static void test_generate_and_random(void)
{
    uint8_t a[32];
    uint8_t b[32];
    size_t n = 0U;
    psa_key_id_t key;
    psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_EXPORT, PSA_ALG_GCM);

    psa_set_key_bits(&attr, 256U);
    CHECK_OK(psa_generate_key(&attr, &key));
    CHECK_OK(psa_export_key(key, a, sizeof(a), &n));
    CHECK(n == 32U);
    CHECK_OK(psa_destroy_key(key));
    CHECK_OK(psa_generate_key(&attr, &key));
    CHECK_OK(psa_export_key(key, b, sizeof(b), &n));
    CHECK(memcmp(a, b, 32U) != 0);
    CHECK_OK(psa_destroy_key(key));

    psa_set_key_bits(&attr, 100U);
    CHECK_STATUS(psa_generate_key(&attr, &key), PSA_ERROR_INVALID_ARGUMENT);
    psa_set_key_bits(&attr, 512U);
    CHECK_STATUS(psa_generate_key(&attr, &key), PSA_ERROR_INVALID_ARGUMENT);

    CHECK_OK(psa_generate_random(a, sizeof(a)));
    CHECK_OK(psa_generate_random(b, sizeof(b)));
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    CHECK_OK(psa_generate_random(NULL, 0U));
    {
        static uint8_t big[70000];
        CHECK_OK(psa_generate_random(big, sizeof(big)));
    }
}

static void test_policy(void)
{
    uint8_t data[32];
    uint8_t mac[64];
    uint8_t out[64];
    size_t n = 0U;
    psa_key_id_t key;

    fill(data, sizeof(data), 9U);

    /* Wrong usage flag. */
    key = import_key(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_VERIFY_MESSAGE, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                     data, sizeof(data));
    CHECK_STATUS(psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, 4U, mac, sizeof(mac), &n),
                 PSA_ERROR_NOT_PERMITTED);
    /* Wrong algorithm. */
    CHECK_STATUS(psa_mac_verify(key, PSA_ALG_HMAC(PSA_ALG_SHA_384), data, 4U, mac, 48U),
                 PSA_ERROR_NOT_PERMITTED);
    /* A truncation the policy does not allow. */
    CHECK_STATUS(psa_mac_verify(key, PSA_ALG_TRUNCATED_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 16), data, 4U, mac,
                                16U), PSA_ERROR_NOT_PERMITTED);
    CHECK_OK(psa_destroy_key(key));

    /* Minimum-length MAC wildcard. */
    key = import_key(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_MESSAGE,
                     PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 16), data, sizeof(data));
    CHECK_OK(psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, 4U, mac, sizeof(mac), &n));
    CHECK(n == 32U);
    CHECK_OK(psa_mac_compute(key, PSA_ALG_TRUNCATED_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 20), data, 4U, mac,
                             sizeof(mac), &n));
    CHECK(n == 20U);
    CHECK_STATUS(psa_mac_compute(key, PSA_ALG_TRUNCATED_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 8), data, 4U, mac,
                                 sizeof(mac), &n), PSA_ERROR_NOT_PERMITTED);
    /* A wildcard is a policy, not an operation. */
    CHECK_STATUS(psa_mac_compute(key, PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 16),
                                 data, 4U, mac, sizeof(mac), &n), PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(psa_destroy_key(key));

    /* Cipher and AEAD usage. */
    key = import_key(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_DECRYPT, PSA_ALG_GCM, data, 16U);
    CHECK_STATUS(psa_aead_encrypt(key, PSA_ALG_GCM, data, 12U, NULL, 0U, data, 16U, out, sizeof(out), &n),
                 PSA_ERROR_NOT_PERMITTED);
    CHECK_STATUS(psa_cipher_decrypt(key, PSA_ALG_CTR, data, 32U, out, sizeof(out), &n),
                 PSA_ERROR_NOT_PERMITTED);
    CHECK_OK(psa_destroy_key(key));

    /* A key without an algorithm permits none. */
    key = import_key(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_NONE, data, 16U);
    CHECK_STATUS(psa_cipher_encrypt(key, PSA_ALG_CTR, data, 16U, out, sizeof(out), &n),
                 PSA_ERROR_NOT_PERMITTED);
    CHECK_OK(psa_destroy_key(key));
}

static void test_slots(void)
{
    static psa_key_id_t keys[NOXTLS_PSA_KEY_SLOT_COUNT];
    uint8_t data[16];
    psa_key_id_t extra;
    psa_key_id_t stale;
    const psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_RAW_DATA, PSA_KEY_USAGE_EXPORT, PSA_ALG_NONE);
    uint32_t i;

    fill(data, sizeof(data), 1U);
    for(i = 0U; i < (uint32_t)NOXTLS_PSA_KEY_SLOT_COUNT; i += 1U) {
        CHECK_OK(psa_import_key(&attr, data, sizeof(data), &keys[i]));
    }
    CHECK_STATUS(psa_import_key(&attr, data, sizeof(data), &extra), PSA_ERROR_INSUFFICIENT_MEMORY);
    stale = keys[0];
    CHECK_OK(psa_destroy_key(stale));
    CHECK_OK(psa_import_key(&attr, data, sizeof(data), &keys[0]));
    CHECK(keys[0] != stale); /* the slot is reused, the identifier is not */
    for(i = 0U; i < (uint32_t)NOXTLS_PSA_KEY_SLOT_COUNT; i += 1U) {
        CHECK_OK(psa_destroy_key(keys[i]));
    }
}

static void test_persistent(void)
{
    const noxtls_psa_storage_t storage = { store_read, store_write, store_remove, NULL };
    noxtls_psa_storage_t bad = storage;
    uint8_t data[32];
    uint8_t out[32];
    uint8_t mac1[32];
    uint8_t mac2[32];
    size_t n = 0U;
    psa_key_id_t key;
    psa_key_attributes_t attr = make_attr(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT,
                                          PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_key_attributes_t got = PSA_KEY_ATTRIBUTES_INIT;

    fill(data, sizeof(data), 5U);
    psa_set_key_id(&attr, 7U);
    CHECK(psa_get_key_lifetime(&attr) == PSA_KEY_LIFETIME_PERSISTENT);
    CHECK_STATUS(psa_import_key(&attr, data, sizeof(data), &key), PSA_ERROR_NOT_SUPPORTED); /* no storage */

    bad.read = NULL;
    CHECK_STATUS(noxtls_psa_set_storage(&bad), PSA_ERROR_INVALID_ARGUMENT);
    CHECK_OK(noxtls_psa_set_storage(&storage));
    CHECK_OK(psa_import_key(&attr, data, sizeof(data), &key));
    CHECK(key == 7U);
    CHECK_STATUS(psa_import_key(&attr, data, sizeof(data), &key), PSA_ERROR_ALREADY_EXISTS);
    CHECK_OK(psa_mac_compute(7U, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, 8U, mac1, sizeof(mac1), &n));

    /* Restart: the key comes back from storage with its policy. */
    noxtls_psa_crypto_deinit();
    CHECK_OK(psa_crypto_init());
    CHECK_STATUS(psa_import_key(&attr, data, sizeof(data), &key), PSA_ERROR_ALREADY_EXISTS);
    CHECK_OK(psa_get_key_attributes(7U, &got));
    CHECK(psa_get_key_type(&got) == PSA_KEY_TYPE_HMAC);
    CHECK(psa_get_key_bits(&got) == 256U);
    CHECK(psa_get_key_usage_flags(&got) == psa_get_key_usage_flags(&attr));
    CHECK(psa_get_key_algorithm(&got) == PSA_ALG_HMAC(PSA_ALG_SHA_256));
    CHECK_OK(psa_mac_compute(7U, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, 8U, mac2, sizeof(mac2), &n));
    CHECK(memcmp(mac1, mac2, n) == 0);

    /* Purge drops only the cached copy. */
    CHECK_OK(psa_purge_key(7U));
    CHECK_OK(psa_export_key(7U, out, sizeof(out), &n));
    CHECK((n == sizeof(data)) && (memcmp(out, data, n) == 0));

    /* A damaged record is refused. */
    CHECK_OK(psa_purge_key(7U));
    store_find(7U)->data[0] ^= 1U;
    CHECK_STATUS(psa_export_key(7U, out, sizeof(out), &n), PSA_ERROR_DATA_INVALID);
    store_find(7U)->data[0] ^= 1U;
    store_find(7U)->length -= 1U;
    CHECK_STATUS(psa_export_key(7U, out, sizeof(out), &n), PSA_ERROR_DATA_INVALID);
    store_find(7U)->length += 1U;

    CHECK_OK(psa_destroy_key(7U));
    CHECK(store_find(7U) == NULL);
    CHECK_STATUS(psa_export_key(7U, out, sizeof(out), &n), PSA_ERROR_INVALID_HANDLE);

    /* Identifiers outside the user range and unsupported lifetimes. */
    psa_set_key_id(&attr, PSA_KEY_ID_VENDOR_MIN);
    CHECK_STATUS(psa_import_key(&attr, data, sizeof(data), &key), PSA_ERROR_INVALID_HANDLE);
    psa_set_key_id(&attr, 8U);
    psa_set_key_lifetime(&attr, 0x00000101U); /* another location */
    CHECK_STATUS(psa_import_key(&attr, data, sizeof(data), &key), PSA_ERROR_NOT_SUPPORTED);
    CHECK_OK(noxtls_psa_set_storage(NULL));
}

/* Only the defined ECC public-key (0x41xx) and key-pair (0x71xx) types are ECC (issue 287). */
static void test_undefined_ecc_types(void)
{
    static const psa_key_type_t bad[] = { 0x5112U, 0x6112U, 0x5141U, 0x6141U, 0x5142U, 0x6142U };
    uint8_t secret[32];
    size_t i;

    fill(secret, sizeof(secret), 1U);
    for(i = 0U; i < (sizeof(bad) / sizeof(bad[0])); i += 1U) {
        psa_key_attributes_t attr = make_attr(bad[i], PSA_KEY_USAGE_EXPORT, PSA_ALG_NONE);
        psa_key_id_t key = PSA_KEY_ID_NULL;

        CHECK(!PSA_KEY_TYPE_IS_ECC(bad[i]));
        CHECK_STATUS(psa_import_key(&attr, secret, sizeof(secret), &key), PSA_ERROR_NOT_SUPPORTED);
        CHECK(key == PSA_KEY_ID_NULL);
        psa_set_key_bits(&attr, ((bad[i] & 0xFFU) == 0x12U) ? 256U : 255U);
        CHECK_STATUS(psa_generate_key(&attr, &key), PSA_ERROR_NOT_SUPPORTED);
        CHECK(key == PSA_KEY_ID_NULL);
    }
    CHECK(PSA_KEY_TYPE_IS_ECC(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)));
    CHECK(PSA_KEY_TYPE_IS_ECC(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)));
}

/*
 * Copy a key of policy @p source requesting @p requested: the copy gets @p expected,
 * or the call is refused when that is PSA_ALG_NONE (PSA 1.2 section 9.6).
 */
static void check_copy_policy(psa_key_type_t type, psa_key_usage_t usage, psa_algorithm_t source,
                              psa_algorithm_t requested, psa_algorithm_t expected)
{
    uint8_t secret[16];
    psa_key_attributes_t attr = make_attr(type, usage | PSA_KEY_USAGE_COPY, requested);
    psa_key_attributes_t got = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t from;
    psa_key_id_t to = PSA_KEY_ID_NULL;

    fill(secret, sizeof(secret), 3U);
    from = import_key(type, usage | PSA_KEY_USAGE_COPY, source, secret, sizeof(secret));
    if(expected == PSA_ALG_NONE) {
        CHECK_STATUS(psa_copy_key(from, &attr, &to), PSA_ERROR_INVALID_ARGUMENT);
    } else {
        CHECK_OK(psa_copy_key(from, &attr, &to));
        CHECK_OK(psa_get_key_attributes(to, &got));
        CHECK(psa_get_key_algorithm(&got) == expected);
        CHECK_OK(psa_destroy_key(to));
    }
    CHECK_OK(psa_destroy_key(from));
}

/* Two "at least" policies intersect to the stricter minimum (issue 288). */
static void test_copy_at_least_policies(void)
{
    const psa_algorithm_t hmac = PSA_ALG_HMAC(PSA_ALG_SHA_256);
    const psa_algorithm_t mac16 = PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(hmac, 16U);
    const psa_algorithm_t mac20 = PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(hmac, 20U);
    const psa_algorithm_t gcm12 = PSA_ALG_AEAD_WITH_AT_LEAST_THIS_LENGTH_TAG(PSA_ALG_GCM, 12U);
    const psa_algorithm_t gcm14 = PSA_ALG_AEAD_WITH_AT_LEAST_THIS_LENGTH_TAG(PSA_ALG_GCM, 14U);
    const psa_key_usage_t mac_use = PSA_KEY_USAGE_SIGN_MESSAGE;
    const psa_key_usage_t aead_use = PSA_KEY_USAGE_ENCRYPT;

    check_copy_policy(PSA_KEY_TYPE_HMAC, mac_use, mac16, mac20, mac20);
    check_copy_policy(PSA_KEY_TYPE_HMAC, mac_use, mac20, mac16, mac20);
    check_copy_policy(PSA_KEY_TYPE_HMAC, mac_use, mac16,
                      PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_512), 20U), PSA_ALG_NONE);
    /* One side names an exact length: it is kept when it meets the minimum of the other. */
    check_copy_policy(PSA_KEY_TYPE_HMAC, mac_use, mac16, PSA_ALG_TRUNCATED_MAC(hmac, 20U),
                      PSA_ALG_TRUNCATED_MAC(hmac, 20U));
    check_copy_policy(PSA_KEY_TYPE_HMAC, mac_use, PSA_ALG_TRUNCATED_MAC(hmac, 20U), mac16,
                      PSA_ALG_TRUNCATED_MAC(hmac, 20U));
    check_copy_policy(PSA_KEY_TYPE_HMAC, mac_use, mac16, PSA_ALG_TRUNCATED_MAC(hmac, 12U), PSA_ALG_NONE);
    check_copy_policy(PSA_KEY_TYPE_HMAC, mac_use, PSA_ALG_TRUNCATED_MAC(hmac, 12U), mac16, PSA_ALG_NONE);

    check_copy_policy(PSA_KEY_TYPE_AES, aead_use, gcm12, gcm14, gcm14);
    check_copy_policy(PSA_KEY_TYPE_AES, aead_use, gcm14, gcm12, gcm14);
    check_copy_policy(PSA_KEY_TYPE_AES, aead_use, gcm12,
                      PSA_ALG_AEAD_WITH_AT_LEAST_THIS_LENGTH_TAG(PSA_ALG_CCM, 14U), PSA_ALG_NONE);
    check_copy_policy(PSA_KEY_TYPE_AES, aead_use, gcm12, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 14U),
                      PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 14U));
    check_copy_policy(PSA_KEY_TYPE_AES, aead_use, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 14U), gcm12,
                      PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 14U));
    check_copy_policy(PSA_KEY_TYPE_AES, aead_use, gcm14, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 12U),
                      PSA_ALG_NONE);
}

int main(void)
{
    test_spec_values();
    test_before_init();
    CHECK_OK(psa_crypto_init());
    CHECK_OK(psa_crypto_init());
    test_import_export();
    test_generate_and_random();
    test_policy();
    test_undefined_ecc_types();
    test_copy_at_least_policies();
    test_slots();
    test_persistent();
    return test_result("psa_keys_test");
}
