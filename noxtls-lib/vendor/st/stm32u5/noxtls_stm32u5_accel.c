/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File: noxtls_stm32u5_accel.c
* Summary: STM32U5 AES acceleration backend (AES-IP register-level core).
*****************************************************************************/

#include "vendor/st/common/noxtls_stm32_u5_aes_core.h"
#include "vendor/st/noxtls_target_detect.h"

/**
 * @brief Aes accel stm32u5 encrypt block.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_accel_stm32u5_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
#if defined(NOXTLS_STM32_U5_HAS_AES)
    return noxtls_stm32_u5_aes_encrypt_block(key, data, output, type);
#else
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Aes accel stm32u5 decrypt block.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_aes_accel_stm32u5_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
#if defined(NOXTLS_STM32_U5_HAS_AES)
    return noxtls_stm32_u5_aes_decrypt_block(key, data, output, type);
#else
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
