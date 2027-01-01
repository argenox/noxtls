/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/* Minimal host mock of esp32s31_aes.h for unit-testing noxtls_esp32s31_port_aes.c + CTR-DRBG. */
#ifndef NOXTLS_UT_ESP32S31_AES_H
#define NOXTLS_UT_ESP32S31_AES_H

#include <stddef.h>
#include <stdint.h>

typedef int32_t noxdrv_ret_t;
#define NOXDRV_SUCCESS            ((noxdrv_ret_t)0)
#define NOXDRV_ERROR_FAILURE      ((noxdrv_ret_t)-1)
#define NOXDRV_ERROR_TIMEOUT      ((noxdrv_ret_t)-2)
#define NOXDRV_ERROR_BAD_PARAMS   ((noxdrv_ret_t)-4)

#define ESP32S31_AES_BLOCK_BYTES   16U
#define ESP32S31_AES_KEY_128_BYTES 16U
#define ESP32S31_AES_KEY_256_BYTES 32U

noxdrv_ret_t esp32s31_aes_init(void);
noxdrv_ret_t esp32s31_aes_deinit(void);
noxdrv_ret_t esp32s31_aes_ecb(const uint8_t *key, uint16_t key_len, int encrypt,
                              const uint8_t *in, uint8_t *out, size_t len);
noxdrv_ret_t esp32s31_aes_cbc(const uint8_t *key, uint16_t key_len, int encrypt, uint8_t *iv,
                              const uint8_t *in, uint8_t *out, size_t len);
noxdrv_ret_t esp32s31_aes_ctr(const uint8_t *key, uint16_t key_len, uint8_t *counter,
                              const uint8_t *in, uint8_t *out, size_t len);

#endif /* NOXTLS_UT_ESP32S31_AES_H */
