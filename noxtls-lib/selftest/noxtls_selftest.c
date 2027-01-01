/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from
* Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxtls_selftest.c
* Summary: Unified self-test runner
*
*****************************************************************************/

#include <stddef.h>

#include "noxtls_selftest.h"
#include "noxtls_selftest_internal.h"
#include "common/noxtls_ct.h"

#if NOXTLS_FEATURE_AES_ECB
#include "encryption/aes/noxtls_aes_keywrap.h"
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
#include "encryption/chacha20/noxtls_chacha20.h"
#include "encryption/chacha20/noxtls_chacha20_poly1305.h"
#endif
#if NOXTLS_FEATURE_ARIA
#include "encryption/aria/noxtls_aria.h"
#endif
#if NOXTLS_FEATURE_CAMELLIA
#include "encryption/camellia/noxtls_camellia.h"
#endif
#if NOXTLS_FEATURE_DES
#include "encryption/des/noxtls_des.h"
#endif
#if NOXTLS_FEATURE_RC4
#include "encryption/rc4/noxtls_rc4.h"
#endif
#if NOXTLS_FEATURE_PBKDF2
#include "kdf/noxtls_pbkdf.h"
#endif
#if NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL
#include "vendor/silabs/efr32xg2x/noxtls_efr32_selftest.h"
#endif
#if NOXTLS_FEATURE_HMAC_DRBG
#include "drbg/noxtls_drbg_hmac.h"
#endif
#if NOXTLS_FEATURE_HASH_DRBG
#include "drbg/noxtls_drbg_hash.h"
#endif
#if (NOXTLS_FEATURE_SP800_108 && NOXTLS_FEATURE_SHA256) || (NOXTLS_FEATURE_SP800_56C && NOXTLS_FEATURE_SHA256) || (NOXTLS_FEATURE_X963KDF && NOXTLS_FEATURE_SHA256)
#include "kdf/noxtls_kbkdf.h"
#endif
#if NOXTLS_FEATURE_SP800_185
#include "mdigest/sha3/noxtls_sp800_185.h"
#endif
#if NOXTLS_FEATURE_SIPHASH
#include "mac/noxtls_siphash.h"
#endif
#if NOXTLS_FEATURE_ASCON
#include "encryption/ascon/noxtls_ascon.h"
#endif
#if NOXTLS_FEATURE_SCRYPT
#include "kdf/noxtls_scrypt.h"
#endif
#if NOXTLS_FEATURE_ARGON2
#include "kdf/noxtls_argon2.h"
#endif
#if NOXTLS_FEATURE_HPKE && NOXTLS_FEATURE_X25519 && NOXTLS_FEATURE_AES_GCM
#include "pkc/hpke/noxtls_hpke.h"
#endif
#if NOXTLS_FEATURE_SM3
#include "mdigest/sm3/noxtls_sm3.h"
#endif
#if NOXTLS_FEATURE_BLAKE3
#include "mdigest/blake3/noxtls_blake3.h"
#endif

typedef struct
{
    noxtls_selftest_mask_t bit;
    const char *name;
    noxtls_return_t (*run)(void);
} st_entry_t;

#if NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL
/* Known-answer tests through the RADIOAES and Secure Engine drivers. A unit that
 * cannot run is skipped by the driver; a wrong result fails. */
static noxtls_return_t st_efr32(void)
{
    noxtls_efr32_selftest_t result;

    return noxtls_efr32_selftest(&result, 0U);
}
#endif

/* One row per algorithm family compiled into this build.
 * EXTENSION POINT: register new known-answer tests here (bit in noxtls_selftest.h). */
static const st_entry_t st_table[] = {
#if NOXTLS_FEATURE_SHA1
    { NOXTLS_SELFTEST_SHA1, "SHA-1", noxtls_st_sha1 },
#endif
#if NOXTLS_FEATURE_SHA224 || NOXTLS_FEATURE_SHA256
    { NOXTLS_SELFTEST_SHA2_256, "SHA-224/256", noxtls_st_sha2_256 },
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
    { NOXTLS_SELFTEST_SHA2_512, "SHA-384/512", noxtls_st_sha2_512 },
#endif
#if NOXTLS_FEATURE_SHA3
    { NOXTLS_SELFTEST_SHA3, "SHA-3", noxtls_st_sha3 },
    { NOXTLS_SELFTEST_SHAKE, "SHAKE", noxtls_st_shake },
#endif
#if NOXTLS_FEATURE_MD4 || NOXTLS_FEATURE_MD5 || NOXTLS_FEATURE_RIPEMD160 || NOXTLS_FEATURE_BLAKE2
    { NOXTLS_SELFTEST_OTHER_HASH, "MD/RIPEMD/BLAKE2", noxtls_st_other_hash },
#endif
#if NOXTLS_FEATURE_HMAC
    { NOXTLS_SELFTEST_HMAC, "HMAC", noxtls_st_hmac },
#endif
#if NOXTLS_FEATURE_HKDF && NOXTLS_FEATURE_SHA256
    { NOXTLS_SELFTEST_HKDF, "HKDF", noxtls_st_hkdf },
#endif
#if NOXTLS_FEATURE_PBKDF2 && (NOXTLS_FEATURE_SHA1 || NOXTLS_FEATURE_SHA256)
    { NOXTLS_SELFTEST_PBKDF2, "PBKDF2", noxtls_pbkdf2_self_test },
#endif
#if NOXTLS_FEATURE_AES_ECB
    { NOXTLS_SELFTEST_AES_ECB, "AES-ECB", noxtls_st_aes_ecb },
    { NOXTLS_SELFTEST_AES_KEYWRAP, "AES-KW", noxtls_aes_keywrap_self_test },
#endif
#if NOXTLS_FEATURE_AES_CBC
    { NOXTLS_SELFTEST_AES_CBC, "AES-CBC", noxtls_st_aes_cbc },
#endif
#if NOXTLS_FEATURE_AES_CTR
    { NOXTLS_SELFTEST_AES_CTR, "AES-CTR", noxtls_st_aes_ctr },
#endif
#if NOXTLS_FEATURE_AES_CFB
    { NOXTLS_SELFTEST_AES_CFB, "AES-CFB", noxtls_st_aes_cfb },
#endif
#if NOXTLS_FEATURE_AES_OFB
    { NOXTLS_SELFTEST_AES_OFB, "AES-OFB", noxtls_st_aes_ofb },
#endif
#if NOXTLS_FEATURE_AES_GCM
    { NOXTLS_SELFTEST_AES_GCM, "AES-GCM", noxtls_st_aes_gcm },
#endif
#if NOXTLS_FEATURE_AES_CCM
    { NOXTLS_SELFTEST_AES_CCM, "AES-CCM", noxtls_st_aes_ccm },
#endif
#if NOXTLS_FEATURE_AES_XTS
    { NOXTLS_SELFTEST_AES_XTS, "AES-XTS", noxtls_st_aes_xts },
#endif
#if NOXTLS_FEATURE_AES_CMAC
    { NOXTLS_SELFTEST_AES_CMAC, "AES-CMAC", noxtls_st_aes_cmac },
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    { NOXTLS_SELFTEST_CHACHA20, "ChaCha20", noxtls_chacha20_self_test },
    { NOXTLS_SELFTEST_CHACHA20_POLY1305, "ChaCha20-Poly1305", noxtls_chacha20_poly1305_self_test },
#endif
#if NOXTLS_FEATURE_ARIA
    { NOXTLS_SELFTEST_ARIA, "ARIA", noxtls_aria_self_test },
#endif
#if NOXTLS_FEATURE_CAMELLIA
    { NOXTLS_SELFTEST_CAMELLIA, "Camellia", noxtls_camellia_self_test },
#endif
#if NOXTLS_FEATURE_DES
    { NOXTLS_SELFTEST_DES, "DES", noxtls_des_self_test },
#endif
#if NOXTLS_FEATURE_RC4
    { NOXTLS_SELFTEST_RC4, "RC4", noxtls_rc4_self_test },
#endif
#if NOXTLS_FEATURE_DRBG && NOXTLS_FEATURE_CTR_DRBG
    { NOXTLS_SELFTEST_CTR_DRBG, "CTR_DRBG", noxtls_st_ctr_drbg },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    { NOXTLS_SELFTEST_RSA_SIGN, "RSA sign", noxtls_st_rsa_sign },
    { NOXTLS_SELFTEST_RSA_DECRYPT, "RSA decrypt", noxtls_st_rsa_decrypt },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDSA
    { NOXTLS_SELFTEST_ECDSA, "ECDSA", noxtls_st_ecdsa },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH
    { NOXTLS_SELFTEST_ECDH, "ECDH", noxtls_st_ecdh },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
    { NOXTLS_SELFTEST_ED25519, "Ed25519", noxtls_st_ed25519 },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
    { NOXTLS_SELFTEST_ED448, "Ed448", noxtls_st_ed448 },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X25519
    { NOXTLS_SELFTEST_X25519, "X25519", noxtls_st_x25519 },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X448
    { NOXTLS_SELFTEST_X448, "X448", noxtls_st_x448 },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_DH
    { NOXTLS_SELFTEST_DH, "FFDH", noxtls_st_dh },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ML_KEM
    { NOXTLS_SELFTEST_ML_KEM, "ML-KEM", noxtls_st_mlkem },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ML_DSA
    { NOXTLS_SELFTEST_ML_DSA, "ML-DSA", noxtls_st_mldsa },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_SLH_DSA
    { NOXTLS_SELFTEST_SLH_DSA, "SLH-DSA", noxtls_st_slhdsa },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_FALCON
    { NOXTLS_SELFTEST_FALCON, "Falcon", noxtls_st_falcon },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_LMS_HSS
    { NOXTLS_SELFTEST_LMS, "LMS/HSS", noxtls_st_lms },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_XMSS
    { NOXTLS_SELFTEST_XMSS, "XMSS", noxtls_st_xmss },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_HQC
    { NOXTLS_SELFTEST_HQC, "HQC", noxtls_st_hqc },
#endif
#if NOXTLS_FEATURE_HMAC_DRBG
    { NOXTLS_SELFTEST_HMAC_DRBG, "HMAC_DRBG", noxtls_hmac_drbg_self_test },
#endif
#if NOXTLS_FEATURE_HASH_DRBG
    { NOXTLS_SELFTEST_HASH_DRBG, "Hash_DRBG", noxtls_hash_drbg_self_test },
#endif
#if NOXTLS_FEATURE_SP800_108 && NOXTLS_FEATURE_SHA256
    { NOXTLS_SELFTEST_SP800_108, "SP800-108", noxtls_kbkdf_self_test },
#endif
#if NOXTLS_FEATURE_SP800_56C && NOXTLS_FEATURE_SHA256
    { NOXTLS_SELFTEST_SP800_56C, "SP800-56C", noxtls_sp800_56c_self_test },
#endif
#if NOXTLS_FEATURE_X963KDF && NOXTLS_FEATURE_SHA256
    { NOXTLS_SELFTEST_X963_KDF, "X9.63 KDF", noxtls_x963_kdf_self_test },
#endif
#if NOXTLS_FEATURE_SP800_185
    { NOXTLS_SELFTEST_SP800_185, "SP800-185", noxtls_sp800_185_self_test },
#endif
#if NOXTLS_FEATURE_SIPHASH
    { NOXTLS_SELFTEST_SIPHASH, "SipHash", noxtls_siphash_self_test },
#endif
#if NOXTLS_FEATURE_ASCON
    { NOXTLS_SELFTEST_ASCON, "Ascon", noxtls_ascon_self_test },
#endif
#if NOXTLS_FEATURE_SCRYPT
    { NOXTLS_SELFTEST_SCRYPT, "scrypt", noxtls_scrypt_self_test },
#endif
#if NOXTLS_FEATURE_ARGON2
    { NOXTLS_SELFTEST_ARGON2ID, "Argon2id", noxtls_argon2id_self_test },
#endif
#if NOXTLS_FEATURE_HPKE && NOXTLS_FEATURE_X25519 && NOXTLS_FEATURE_AES_GCM
    { NOXTLS_SELFTEST_HPKE, "HPKE", noxtls_hpke_self_test },
#endif
#if NOXTLS_FEATURE_SM3
    { NOXTLS_SELFTEST_SM3, "SM3", noxtls_sm3_self_test },
#endif
#if NOXTLS_FEATURE_BLAKE3
    { NOXTLS_SELFTEST_BLAKE3, "BLAKE3", noxtls_blake3_self_test },
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_RSA_OAEP
    { NOXTLS_SELFTEST_RSA_OAEP, "RSA-OAEP", noxtls_st_rsa_oaep },
#endif
#if NOXTLS_FEATURE_AEAD_STREAMING && NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM
    { NOXTLS_SELFTEST_AEAD_STREAMING, "AES-GCM streaming", noxtls_st_aead_streaming },
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV
    { NOXTLS_SELFTEST_AES_SIV, "AES-SIV", noxtls_st_aes_siv },
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB
    { NOXTLS_SELFTEST_AES_OCB, "AES-OCB", noxtls_st_aes_ocb },
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_XCHACHA20_POLY1305
    { NOXTLS_SELFTEST_XCHACHA20_POLY1305, "XChaCha20-Poly1305", noxtls_st_xchacha20_poly1305 },
#endif
#if NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL
    { NOXTLS_SELFTEST_HW_BACKEND, "EFR32 drivers", st_efr32 },
#endif
};

#define ST_TABLE_LEN (sizeof(st_table) / sizeof(st_table[0]))

#if defined(NOXTLS_SELFTEST_FAULT_INJECTION) && (NOXTLS_SELFTEST_FAULT_INJECTION != 0)
static noxtls_selftest_mask_t st_fault_mask = 0U;

void noxtls_selftest_inject_fault(noxtls_selftest_mask_t mask)
{
    st_fault_mask = mask;
}
#endif

noxtls_return_t noxtls_st_equal(const uint8_t *got, const uint8_t *want, size_t len)
{
    return (noxtls_ct_memcmp(got, want, len) == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

noxtls_selftest_mask_t noxtls_selftest_available(void)
{
    noxtls_selftest_mask_t mask = 0U;
    size_t i = 0U;

    for(i = 0U; i < ST_TABLE_LEN; i += 1U) {
        mask |= st_table[i].bit;
    }
    return mask;
}

const char *noxtls_selftest_name(noxtls_selftest_mask_t test)
{
    const char *name = NULL;
    size_t i = 0U;

    for(i = 0U; i < ST_TABLE_LEN; i += 1U) {
        if(st_table[i].bit == test) {
            name = st_table[i].name;
        }
    }
    return name;
}

noxtls_return_t noxtls_selftest_run(noxtls_selftest_mask_t mask, noxtls_selftest_report_t *report)
{
    noxtls_selftest_report_t result;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    noxtls_selftest_state_t state;
    size_t i = 0U;

    noxtls_secure_zero(&result, sizeof(result));
    result.requested = mask;
    result.unavailable = mask & (noxtls_selftest_mask_t)(~noxtls_selftest_available());

    /* The known-answer tests generate keys, also when re-run in the error state. */
    noxtls_selftest_set_running(1);
    for(i = 0U; i < ST_TABLE_LEN; i += 1U) {
        noxtls_return_t test_rc;

        if((mask & st_table[i].bit) == 0U) {
            continue;
        }
        test_rc = st_table[i].run();
#if defined(NOXTLS_SELFTEST_FAULT_INJECTION) && (NOXTLS_SELFTEST_FAULT_INJECTION != 0)
        if((st_fault_mask & st_table[i].bit) != 0U) {
            test_rc = NOXTLS_RETURN_FAILED;
        }
#endif
        result.tests_run += 1U;
        if(test_rc == NOXTLS_RETURN_SUCCESS) {
            result.passed |= st_table[i].bit;
        } else {
            result.failed |= st_table[i].bit;
            result.tests_failed += 1U;
            noxtls_selftest_set_error();
        }
    }

    noxtls_selftest_set_running(0);

    state = noxtls_selftest_get_state();
    if((result.tests_failed != 0U) || (state == NOXTLS_SELFTEST_STATE_FAILED)) {
        rc = NOXTLS_RETURN_FAILED;
    } else if(result.tests_run == 0U) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else if((mask & noxtls_selftest_available()) == noxtls_selftest_available()) {
        /* Only a complete run marks the module as tested. */
        noxtls_selftest_set_passed();
    } else {
        /* Partial run: the state is unchanged. */
    }

    if(report != NULL) {
        *report = result;
    }
    return rc;
}

noxtls_return_t noxtls_selftest_power_on(void)
{
    noxtls_selftest_state_t state = noxtls_selftest_get_state();

    if(state == NOXTLS_SELFTEST_STATE_PASSED) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(state == NOXTLS_SELFTEST_STATE_FAILED) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_selftest_run(NOXTLS_SELFTEST_ALL, NULL);
}
