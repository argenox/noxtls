/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_kdf_api_refs.c
* Summary: Second-TU references for public HKDF APIs (MISRA Rule 8.7).
*****************************************************************************/
#include <stdint.h>
#include "noxtls_misra_refs.h"
#include "noxtls_hkdf.h"
static void noxtls_kdf_misra_api_refs(void)
{
    NOXTLS_MISRA_REF_FN(&hkdf_expand);
    NOXTLS_MISRA_REF_FN(&hkdf_extract);
}

/* Keep refs TU live for analyzers without exporting linkage (Rule 8.7). */
NOXTLS_MISRA_KEEP static void noxtls_kdf_misra_api_refs_keep(void)
{
    noxtls_kdf_misra_api_refs();
}

/* Hash / MAC / KDF / Ascon / HPKE additions. */
#if NOXTLS_FEATURE_SP800_108
#include "noxtls_kbkdf.h"
#endif
#if NOXTLS_FEATURE_SP800_56C
#include "noxtls_kbkdf.h"
#endif
#if NOXTLS_FEATURE_X963KDF
#include "noxtls_kbkdf.h"
#endif
#if NOXTLS_FEATURE_SCRYPT
#include "noxtls_scrypt.h"
#endif
#if NOXTLS_FEATURE_ARGON2
#include "noxtls_argon2.h"
#endif
static void noxtls_kdf_misra_gap_refs(void)
{
#if NOXTLS_FEATURE_SP800_108
    NOXTLS_MISRA_REF_FN(&noxtls_kbkdf);
    NOXTLS_MISRA_REF_FN(&noxtls_kbkdf_fixed);
    NOXTLS_MISRA_REF_FN(&noxtls_kbkdf_cmac_k0);
    NOXTLS_MISRA_REF_FN(&noxtls_kbkdf_fixed_cmac_k0);
    NOXTLS_MISRA_REF_FN(&noxtls_kbkdf_self_test);
#endif
#if NOXTLS_FEATURE_SP800_56C
    NOXTLS_MISRA_REF_FN(&noxtls_sp800_56c_one_step_hash);
    NOXTLS_MISRA_REF_FN(&noxtls_sp800_56c_one_step_hmac);
    NOXTLS_MISRA_REF_FN(&noxtls_sp800_56c_two_step);
    NOXTLS_MISRA_REF_FN(&noxtls_sp800_56c_self_test);
#endif
#if NOXTLS_FEATURE_X963KDF
    NOXTLS_MISRA_REF_FN(&noxtls_x963_kdf);
    NOXTLS_MISRA_REF_FN(&noxtls_x963_kdf_self_test);
#endif
#if NOXTLS_FEATURE_SCRYPT
    NOXTLS_MISRA_REF_FN(&noxtls_scrypt);
    NOXTLS_MISRA_REF_FN(&noxtls_scrypt_with_limit);
    NOXTLS_MISRA_REF_FN(&noxtls_scrypt_work_size);
    NOXTLS_MISRA_REF_FN(&noxtls_scrypt_self_test);
#endif
#if NOXTLS_FEATURE_ARGON2
    NOXTLS_MISRA_REF_FN(&noxtls_argon2id);
    NOXTLS_MISRA_REF_FN(&noxtls_argon2id_with_limit);
    NOXTLS_MISRA_REF_FN(&noxtls_argon2id_work_size);
    NOXTLS_MISRA_REF_FN(&noxtls_argon2id_self_test);
#endif
}

NOXTLS_MISRA_KEEP static void noxtls_kdf_misra_gap_refs_keep(void)
{
    noxtls_kdf_misra_gap_refs();
}
