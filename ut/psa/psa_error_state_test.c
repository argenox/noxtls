/*
 * The module error state stops operations that are already open and the random
 * helper (issue 272). The error state is sticky, so everything is opened first.
 */
#include "psa_test_common.h"

#include "noxtls_psa_internal.h"
#include "selftest/noxtls_selftest_state.h"

#define FAILED PSA_ERROR_SERVICE_FAILURE

static const uint8_t g_data[32] = { 0x11U, 0x22U, 0x33U };

static psa_key_id_t g_hmac_key;
static psa_key_id_t g_aes_key;
static psa_key_id_t g_gcm_key;

static void open_cipher(psa_cipher_operation_t *op, int with_iv)
{
    CHECK_OK(psa_cipher_encrypt_setup(op, g_aes_key, PSA_ALG_CTR));
    if(with_iv != 0) {
        CHECK_OK(psa_cipher_set_iv(op, g_data, 16U));
    }
}

static void open_aead(psa_aead_operation_t *op, int encrypt, int with_nonce)
{
    if(encrypt != 0) {
        CHECK_OK(psa_aead_encrypt_setup(op, g_gcm_key, PSA_ALG_GCM));
    } else {
        CHECK_OK(psa_aead_decrypt_setup(op, g_gcm_key, PSA_ALG_GCM));
    }
    if(with_nonce != 0) {
        CHECK_OK(psa_aead_set_nonce(op, g_data, 12U));
    }
}

static void open_kdf(psa_key_derivation_operation_t *op)
{
    CHECK_OK(psa_key_derivation_setup(op, PSA_ALG_HKDF(PSA_ALG_SHA_256)));
    CHECK_OK(psa_key_derivation_input_bytes(op, PSA_KEY_DERIVATION_INPUT_SECRET, g_data, sizeof(g_data)));
    CHECK_OK(psa_key_derivation_input_bytes(op, PSA_KEY_DERIVATION_INPUT_INFO, g_data, 4U));
}

int main(void)
{
    psa_hash_operation_t hash_u = PSA_HASH_OPERATION_INIT;
    psa_hash_operation_t hash_f = PSA_HASH_OPERATION_INIT;
    psa_hash_operation_t hash_v = PSA_HASH_OPERATION_INIT;
    psa_hash_operation_t hash_c = PSA_HASH_OPERATION_INIT;
    psa_hash_operation_t hash_t = PSA_HASH_OPERATION_INIT;
    psa_mac_operation_t mac_u = PSA_MAC_OPERATION_INIT;
    psa_mac_operation_t mac_s = PSA_MAC_OPERATION_INIT;
    psa_mac_operation_t mac_v = PSA_MAC_OPERATION_INIT;
    psa_cipher_operation_t cip_iv = PSA_CIPHER_OPERATION_INIT;
    psa_cipher_operation_t cip_gen = PSA_CIPHER_OPERATION_INIT;
    psa_cipher_operation_t cip_u = PSA_CIPHER_OPERATION_INIT;
    psa_cipher_operation_t cip_f = PSA_CIPHER_OPERATION_INIT;
    psa_aead_operation_t ae_nonce = PSA_AEAD_OPERATION_INIT;
    psa_aead_operation_t ae_gen = PSA_AEAD_OPERATION_INIT;
    psa_aead_operation_t ae_len = PSA_AEAD_OPERATION_INIT;
    psa_aead_operation_t ae_ad = PSA_AEAD_OPERATION_INIT;
    psa_aead_operation_t ae_u = PSA_AEAD_OPERATION_INIT;
    psa_aead_operation_t ae_f = PSA_AEAD_OPERATION_INIT;
    psa_aead_operation_t ae_v = PSA_AEAD_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_cap = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_bytes = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_int = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_key = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_agree = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_out = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_okey = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_vb = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t kdf_vk = PSA_KEY_DERIVATION_OPERATION_INIT;
    const psa_key_attributes_t raw = make_attr(PSA_KEY_TYPE_RAW_DATA, PSA_KEY_USAGE_EXPORT, PSA_ALG_NONE);
    psa_key_id_t id = PSA_KEY_ID_NULL;
    uint8_t out[64];
    uint8_t tag[16];
    size_t n = 0U;
    size_t m = 0U;

    (void)&fill;
    CHECK_OK(psa_crypto_init());
    g_hmac_key = import_key(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
                            PSA_ALG_HMAC(PSA_ALG_SHA_256), g_data, sizeof(g_data));
    g_aes_key = import_key(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_CTR, g_data, sizeof(g_data));
    g_gcm_key = import_key(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, PSA_ALG_GCM,
                           g_data, sizeof(g_data));

    CHECK_OK(psa_hash_setup(&hash_u, PSA_ALG_SHA_256));
    CHECK_OK(psa_hash_setup(&hash_f, PSA_ALG_SHA_256));
    CHECK_OK(psa_hash_setup(&hash_v, PSA_ALG_SHA_256));
    CHECK_OK(psa_hash_setup(&hash_c, PSA_ALG_SHA_256));
    CHECK_OK(psa_mac_sign_setup(&mac_u, g_hmac_key, PSA_ALG_HMAC(PSA_ALG_SHA_256)));
    CHECK_OK(psa_mac_sign_setup(&mac_s, g_hmac_key, PSA_ALG_HMAC(PSA_ALG_SHA_256)));
    CHECK_OK(psa_mac_verify_setup(&mac_v, g_hmac_key, PSA_ALG_HMAC(PSA_ALG_SHA_256)));
    open_cipher(&cip_iv, 0);
    open_cipher(&cip_gen, 0);
    open_cipher(&cip_u, 1);
    open_cipher(&cip_f, 1);
    open_aead(&ae_nonce, 1, 0);
    open_aead(&ae_gen, 1, 0);
    open_aead(&ae_len, 1, 0);
    open_aead(&ae_ad, 1, 1);
    open_aead(&ae_u, 1, 1);
    open_aead(&ae_f, 1, 1);
    open_aead(&ae_v, 0, 1);
    open_kdf(&kdf_cap);
    CHECK_OK(psa_key_derivation_setup(&kdf_bytes, PSA_ALG_HKDF(PSA_ALG_SHA_256)));
    CHECK_OK(psa_key_derivation_setup(&kdf_int, PSA_ALG_HKDF(PSA_ALG_SHA_256)));
    CHECK_OK(psa_key_derivation_setup(&kdf_key, PSA_ALG_HKDF(PSA_ALG_SHA_256)));
    CHECK_OK(psa_key_derivation_setup(&kdf_agree, PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH,
                                                                        PSA_ALG_HKDF(PSA_ALG_SHA_256))));
    open_kdf(&kdf_out);
    open_kdf(&kdf_okey);
    open_kdf(&kdf_vb);
    open_kdf(&kdf_vk);
    CHECK(g_failures == 0);

    noxtls_selftest_set_error();

    CHECK_STATUS(psa_i_random(out, 16U), FAILED);
    CHECK_STATUS(psa_cipher_generate_iv(&cip_gen, out, sizeof(out), &n), FAILED);
    CHECK(n == 0U);
    CHECK_STATUS(psa_aead_generate_nonce(&ae_gen, out, sizeof(out), &n), FAILED);

    CHECK_STATUS(psa_hash_update(&hash_u, g_data, 4U), FAILED);
    CHECK_STATUS(psa_hash_finish(&hash_f, out, sizeof(out), &n), FAILED);
    CHECK_STATUS(psa_hash_verify(&hash_v, g_data, 32U), FAILED);
    CHECK_STATUS(psa_hash_clone(&hash_c, &hash_t), FAILED);
    CHECK_STATUS(psa_mac_update(&mac_u, g_data, 4U), FAILED);
    CHECK_STATUS(psa_mac_sign_finish(&mac_s, out, sizeof(out), &n), FAILED);
    CHECK_STATUS(psa_mac_verify_finish(&mac_v, g_data, 32U), FAILED);

    CHECK_STATUS(psa_cipher_set_iv(&cip_iv, g_data, 16U), FAILED);
    CHECK_STATUS(psa_cipher_update(&cip_u, g_data, 16U, out, sizeof(out), &n), FAILED);
    CHECK_STATUS(psa_cipher_finish(&cip_f, out, sizeof(out), &n), FAILED);

    CHECK_STATUS(psa_aead_set_nonce(&ae_nonce, g_data, 12U), FAILED);
    CHECK_STATUS(psa_aead_set_lengths(&ae_len, 0U, 16U), FAILED);
    CHECK_STATUS(psa_aead_update_ad(&ae_ad, g_data, 4U), FAILED);
    CHECK_STATUS(psa_aead_update(&ae_u, g_data, 16U, out, sizeof(out), &n), FAILED);
    CHECK_STATUS(psa_aead_finish(&ae_f, out, sizeof(out), &n, tag, sizeof(tag), &m), FAILED);
    CHECK_STATUS(psa_aead_verify(&ae_v, out, sizeof(out), &n, g_data, 16U), FAILED);

    CHECK_STATUS(psa_key_derivation_set_capacity(&kdf_cap, 16U), FAILED);
    CHECK_STATUS(psa_key_derivation_input_bytes(&kdf_bytes, PSA_KEY_DERIVATION_INPUT_SECRET, g_data, 16U),
                 FAILED);
    CHECK_STATUS(psa_key_derivation_input_integer(&kdf_int, PSA_KEY_DERIVATION_INPUT_COST, 2U), FAILED);
    CHECK_STATUS(psa_key_derivation_input_key(&kdf_key, PSA_KEY_DERIVATION_INPUT_SECRET, g_hmac_key), FAILED);
    CHECK_STATUS(psa_key_derivation_key_agreement(&kdf_agree, PSA_KEY_DERIVATION_INPUT_SECRET, g_hmac_key,
                                                  g_data, sizeof(g_data)), FAILED);
    CHECK_STATUS(psa_key_derivation_output_bytes(&kdf_out, out, 16U), FAILED);
    CHECK_STATUS(psa_key_derivation_output_key(&raw, &kdf_okey, &id), FAILED);
    CHECK_STATUS(psa_key_derivation_verify_bytes(&kdf_vb, g_data, 16U), FAILED);
    CHECK_STATUS(psa_key_derivation_verify_key(&kdf_vk, g_hmac_key), FAILED);

    /* The failed operations were aborted, and abort itself stays available. */
    CHECK((hash_u.alg == PSA_ALG_NONE) && (mac_u.alg == PSA_ALG_NONE));
    CHECK((cip_u.alg == PSA_ALG_NONE) && (ae_u.alg == PSA_ALG_NONE) && (kdf_out.alg == PSA_ALG_NONE));
    CHECK_OK(psa_cipher_abort(&cip_u));
    CHECK_OK(psa_aead_abort(&ae_u));
    return test_result("psa_error_state_test");
}
