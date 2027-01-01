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
* File:    noxtls_drbg_compat.c
* Summary: drbg_*() interface over HMAC_DRBG / Hash_DRBG when CTR_DRBG is compiled out
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"

#if NOXTLS_FEATURE_DRBG && !NOXTLS_FEATURE_CTR_DRBG

#include "noxtls_drbg.h"
#include "noxtls_drbg_internal.h"

#if NOXTLS_DRBG_DEFAULT_MECHANISM == NOXTLS_DRBG_MECHANISM_HMAC
#define DRBG_COMPAT_INSTANTIATE   noxtls_hmac_drbg_internal_instantiate
#define DRBG_COMPAT_RESEED        noxtls_hmac_drbg_reseed
#define DRBG_COMPAT_GENERATE      noxtls_hmac_drbg_generate
#define DRBG_COMPAT_UNINSTANTIATE noxtls_hmac_drbg_uninstantiate
#else
#define DRBG_COMPAT_INSTANTIATE   noxtls_hash_drbg_internal_instantiate
#define DRBG_COMPAT_RESEED        noxtls_hash_drbg_reseed
#define DRBG_COMPAT_GENERATE      noxtls_hash_drbg_generate
#define DRBG_COMPAT_UNINSTANTIATE noxtls_hash_drbg_uninstantiate
#endif

/* Security strength in bytes selected by the AES variant argument; 0 if unknown. */
static uint32_t drbg_compat_strength(drbg_aes_type_t type)
{
    uint32_t strength = 0U;

    if (type == DRBG_AES128) {
        strength = DRBG_KEYLEN_AES128;
    } else if (type == DRBG_AES192) {
        strength = DRBG_KEYLEN_AES192;
    } else if (type == DRBG_AES256) {
        strength = DRBG_KEYLEN_AES256;
    } else {
        /* MISRA 15.7: unknown variant */
    }
    return strength;
}

noxtls_return_t drbg_instantiate_ex(drbg_state_t *state, drbg_aes_type_t aes_type, uint32_t flags,
                                    const uint8_t *entropy_input, uint32_t entropy_input_len,
                                    const uint8_t *nonce, uint32_t nonce_len,
                                    const uint8_t *personalization_string, uint32_t pers_len)
{
    const uint32_t strength = drbg_compat_strength(aes_type);

    if (state == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (strength == 0U) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    return DRBG_COMPAT_INSTANTIATE(state, NOXTLS_HASH_SHA_256, strength, flags,
                                   entropy_input, entropy_input_len, nonce, nonce_len,
                                   personalization_string, pers_len);
}

noxtls_return_t drbg_instantiate(drbg_state_t *state, drbg_aes_type_t aes_type,
                                 const uint8_t *entropy_input, uint32_t entropy_input_len,
                                 const uint8_t *nonce, uint32_t nonce_len,
                                 const uint8_t *personalization_string, uint32_t pers_len)
{
    return drbg_instantiate_ex(state, aes_type, 0U, entropy_input, entropy_input_len,
                               nonce, nonce_len, personalization_string, pers_len);
}

noxtls_return_t drbg_reseed(drbg_state_t *state, const uint8_t *entropy_input, uint32_t entropy_input_len,
                            const uint8_t *additional_input, uint32_t add_input_len)
{
    return DRBG_COMPAT_RESEED(state, entropy_input, entropy_input_len, additional_input, add_input_len);
}

noxtls_return_t drbg_generate(drbg_state_t *state, uint8_t *output_buffer, uint32_t requested_bits,
                              const uint8_t *additional_input, uint32_t add_input_len)
{
    return DRBG_COMPAT_GENERATE(state, output_buffer, requested_bits, additional_input, add_input_len);
}

noxtls_return_t noxtls_drbg_uninstantiate(drbg_state_t *state)
{
    return DRBG_COMPAT_UNINSTANTIATE(state);
}

#endif /* NOXTLS_FEATURE_DRBG && !NOXTLS_FEATURE_CTR_DRBG */
