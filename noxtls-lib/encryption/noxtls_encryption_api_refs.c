/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_encryption_api_refs.c
* Summary: Second-TU references for public encryption APIs (MISRA Rule 8.7).
*****************************************************************************/

#include <stdint.h>
#include "noxtls_misra_refs.h"

#include "aes/noxtls_aes.h"
#include "aes/noxtls_aes_cmac.h"
#include "aes/noxtls_aes_debug.h"
#include "aria/noxtls_aria.h"
#include "camellia/noxtls_camellia.h"
#include "chacha20/noxtls_chacha20.h"
#include "chacha20/noxtls_chacha20_poly1305.h"
#include "des/noxtls_des.h"
#include "rc4/noxtls_rc4.h"
#include "aead/noxtls_aead.h"
#include "aead/noxtls_gcm.h"
#include "aead/noxtls_ccm.h"
#include "aead/noxtls_aes_eax.h"
#include "aead/noxtls_aes_siv.h"
#include "aead/noxtls_aes_gcm_siv.h"
#include "aead/noxtls_aes_ocb.h"
#include "aes/noxtls_aes_keywrap.h"
#include "chacha20/noxtls_chacha20_poly1305_stream.h"
#include "sm4/noxtls_sm4.h"

/**
 * @brief Take addresses of public encryption APIs so they are referenced from a
 *        second translation unit (Rule 8.7) without changing behavior.
 */
#include "aes/noxtls_aes_internal.h"

#include "camellia/noxtls_camellia_internal.h"
static void noxtls_encryption_misra_api_refs(void)
{
    /* Only reference ciphers compiled into this build. */
#if NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_CBC_PKCS7
    NOXTLS_MISRA_REF_FN(&noxtls_aes_encrypt_cbc_pkcs7);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_decrypt_cbc_pkcs7);
#endif
#if NOXTLS_FEATURE_AES_CFB && NOXTLS_FEATURE_AES_CFB_SEGMENT
    NOXTLS_MISRA_REF_FN(&noxtls_aes_encrypt_cfb8);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_decrypt_cfb8);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_encrypt_cfb1);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_decrypt_cfb1);
#endif
#if NOXTLS_FEATURE_AES_ECB && NOXTLS_FEATURE_AES_KWP
    NOXTLS_MISRA_REF_FN(&noxtls_aes_key_wrap_pad);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_key_unwrap_pad);
#endif
#if NOXTLS_AEAD_HAVE_GCM
    NOXTLS_MISRA_REF_FN(&noxtls_gcm_init);
    NOXTLS_MISRA_REF_FN(&noxtls_gcm_update_aad);
    NOXTLS_MISRA_REF_FN(&noxtls_gcm_update);
    NOXTLS_MISRA_REF_FN(&noxtls_gcm_finish);
    NOXTLS_MISRA_REF_FN(&noxtls_gcm_verify_finish);
    NOXTLS_MISRA_REF_FN(&noxtls_gcm_abort);
    NOXTLS_MISRA_REF_FN(&noxtls_gcm_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_gcm_decrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_gmac);
    NOXTLS_MISRA_REF_FN(&noxtls_gmac_verify);
#endif
#if NOXTLS_AEAD_HAVE_CCM
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_init);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_update_aad);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_update);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_finish);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_verify_finish);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_abort);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_decrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_star_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_ccm_star_decrypt);
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_poly1305_init);
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_poly1305_update_aad);
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_poly1305_update);
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_poly1305_finish);
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_poly1305_verify_finish);
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_poly1305_abort);
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_XCHACHA20_POLY1305
    NOXTLS_MISRA_REF_FN(&noxtls_xchacha20_poly1305_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_xchacha20_poly1305_decrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_hchacha20);
#endif
#if NOXTLS_FEATURE_SM4
    NOXTLS_MISRA_REF_FN(&noxtls_sm4_set_key);
    NOXTLS_MISRA_REF_FN(&noxtls_sm4_encrypt_block);
    NOXTLS_MISRA_REF_FN(&noxtls_sm4_decrypt_block);
    NOXTLS_MISRA_REF_FN(&noxtls_sm4_encrypt_ecb);
    NOXTLS_MISRA_REF_FN(&noxtls_sm4_decrypt_ecb);
    NOXTLS_MISRA_REF_FN(&noxtls_sm4_encrypt_cbc);
    NOXTLS_MISRA_REF_FN(&noxtls_sm4_decrypt_cbc);
    NOXTLS_MISRA_REF_FN(&noxtls_sm4_crypt_ctr);
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_EAX
    NOXTLS_MISRA_REF_FN(&noxtls_aes_eax_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_eax_decrypt);
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV
    NOXTLS_MISRA_REF_FN(&noxtls_aes_siv_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_siv_decrypt);
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM_SIV
    NOXTLS_MISRA_REF_FN(&noxtls_aes_gcm_siv_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_gcm_siv_decrypt);
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB
    NOXTLS_MISRA_REF_FN(&noxtls_aes_ocb_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_ocb_decrypt);
#endif
#if NOXTLS_FEATURE_AEAD_API
    NOXTLS_MISRA_REF_FN(&noxtls_aead_is_supported);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_setup);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_decrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_start);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_update_aad);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_update);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_finish);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_verify_finish);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_abort);
    NOXTLS_MISRA_REF_FN(&noxtls_aead_free);
#endif
#if NOXTLS_FEATURE_AES_CMAC
    NOXTLS_MISRA_REF_FN(&noxtls_aes_cmac);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_cmac_final);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_cmac_init);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_cmac_update);
#endif
#if NOXTLS_FEATURE_AES
    NOXTLS_MISRA_REF_FN(&noxtls_print_state);
    NOXTLS_MISRA_REF_FN(&noxtls_print_state_matrix);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_add_round_key);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_encrypt_block_ctx_internal);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_get_accel_backend);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_init);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_init_block);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_key_expansion);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_mix_columns);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_shift_rows);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_sub_bytes);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_update);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_final);
    NOXTLS_MISRA_REF_FN(&noxtls_aes_free);
    { uint32_t v = (uint32_t)(NOXTLS_AES_DEBUG); (void)v; }
#endif
#if NOXTLS_FEATURE_AES_ECB
    NOXTLS_MISRA_REF_FN(&noxtls_aes_decrypt_ecb);
#endif
#if NOXTLS_FEATURE_ARIA
    NOXTLS_MISRA_REF_FN(&noxtls_aria_decrypt_data);
    NOXTLS_MISRA_REF_FN(&noxtls_aria_encrypt_data);
    NOXTLS_MISRA_REF_FN(&noxtls_aria_init);
    NOXTLS_MISRA_REF_FN(&noxtls_aria_update);
    NOXTLS_MISRA_REF_FN(&noxtls_aria_final);
    NOXTLS_MISRA_REF_FN(&noxtls_aria_self_test);
    NOXTLS_MISRA_REF_FN(&noxtls_aria_decrypt_block);
    { uint32_t v = (uint32_t)(NOXTLS_ARIA_DEBUG); (void)v; }
#endif
#if NOXTLS_FEATURE_CAMELLIA
    NOXTLS_MISRA_REF_FN(&noxtls_camellia_decrypt_data);
    NOXTLS_MISRA_REF_FN(&noxtls_camellia_encrypt_data);
    NOXTLS_MISRA_REF_FN(&noxtls_camellia_init);
    NOXTLS_MISRA_REF_FN(&noxtls_camellia_update);
    NOXTLS_MISRA_REF_FN(&noxtls_camellia_final);
    NOXTLS_MISRA_REF_FN(&noxtls_camellia_self_test);
    NOXTLS_MISRA_REF_FN(&noxtls_camellia_decrypt_block_internal);
    NOXTLS_MISRA_REF_FN(&noxtls_camellia_key_schedule);
    { uint32_t v = (uint32_t)(NOXTLS_CAMELLIA_DEBUG); (void)v; }
    { uint32_t v = (uint32_t)(NOXTLS_CAMELLIA_128_ROUNDS); (void)v; }
    { uint32_t v = (uint32_t)(NOXTLS_CAMELLIA_192_ROUNDS); (void)v; }
    { uint32_t v = (uint32_t)(NOXTLS_CAMELLIA_256_ROUNDS); (void)v; }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_self_test);
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_poly1305_self_test);
    NOXTLS_MISRA_REF_FN(&noxtls_poly1305_init);
    NOXTLS_MISRA_REF_FN(&noxtls_chacha20_decrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_poly1305_final);
    NOXTLS_MISRA_REF_FN(&noxtls_poly1305_mac);
    NOXTLS_MISRA_REF_FN(&noxtls_poly1305_update);
    { uint32_t v = (uint32_t)(NOXTLS_CHACHA20_POLY1305_KEY_SIZE); (void)v; }
    { uint32_t v = (uint32_t)(NOXTLS_CHACHA20_POLY1305_NONCE_SIZE); (void)v; }
    { uint32_t v = (uint32_t)(NOXTLS_CHACHA20_POLY1305_TAG_SIZE); (void)v; }
#endif
#if NOXTLS_FEATURE_DES
    NOXTLS_MISRA_REF_FN(&noxtls_des_decrypt_cbc);
    NOXTLS_MISRA_REF_FN(&noxtls_des_encrypt_cbc);
    NOXTLS_MISRA_REF_FN(&noxtls_des_self_test);
    NOXTLS_MISRA_REF_FN(&noxtls_des_decrypt_block);
    NOXTLS_MISRA_REF_FN(&noxtls_des_encrypt_block);
    { uint32_t v = (uint32_t)(NOXTLS_DES_KEY_LENGTH); (void)v; }
    { uint32_t v = (uint32_t)(NOXTLS_DES3_KEY_LENGTH); (void)v; }
#endif
#if NOXTLS_FEATURE_RC4
    NOXTLS_MISRA_REF_FN(&noxtls_rc4_decrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_rc4_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_rc4_init);
    NOXTLS_MISRA_REF_FN(&noxtls_rc4_process);
    NOXTLS_MISRA_REF_FN(&noxtls_rc4_self_test);
#endif
}

/* Keep refs TU live for analyzers without exporting linkage (Rule 8.7). */
NOXTLS_MISRA_KEEP static void noxtls_encryption_misra_api_refs_keep(void)
{
    noxtls_encryption_misra_api_refs();

#if NOXTLS_FEATURE_DES
    (void)(NOXTLS_DES_56_BIT);
    (void)(NOXTLS_DES3_2KEY);
    (void)(NOXTLS_DES3_3KEY);
#endif
}

/* Hash / MAC / KDF / Ascon / HPKE additions. */
#if NOXTLS_FEATURE_ASCON
#include "ascon/noxtls_ascon.h"
#endif
static void noxtls_encryption_misra_gap_refs(void)
{
#if NOXTLS_FEATURE_ASCON
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_aead128_encrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_aead128_decrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_hash256);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_hash256_init);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_hash256_final);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_xof128_init);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_cxof128_init);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_update);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_squeeze);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_clone);
    NOXTLS_MISRA_REF_FN(&noxtls_ascon_self_test);
#endif
}

NOXTLS_MISRA_KEEP static void noxtls_encryption_misra_gap_refs_keep(void)
{
    noxtls_encryption_misra_gap_refs();
}
