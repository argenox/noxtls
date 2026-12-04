/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#ifndef NOXTLS_HQC_INTERNAL_H_
#define NOXTLS_HQC_INTERNAL_H_

#include "noxtls_hqc.h"

typedef noxtls_return_t (*hqc_keygen_fn)(const uint8_t *, uint8_t *, uint8_t *);
typedef noxtls_return_t (*hqc_encaps_fn)(const uint8_t *, const uint8_t *, const uint8_t *,
                                         uint8_t *, uint8_t *);
typedef noxtls_return_t (*hqc_decaps_fn)(const uint8_t *, const uint8_t *, uint8_t *);

typedef struct {
    uint32_t public_key_len;
    uint32_t ciphertext_len;
    uint32_t message_len;
    uint8_t last_key_byte_mask;
    hqc_keygen_fn keygen;
    hqc_encaps_fn encaps;
    hqc_decaps_fn decaps;
} hqc_backend_t;

extern const hqc_backend_t noxtls_hqc128_backend;
extern const hqc_backend_t noxtls_hqc192_backend;
extern const hqc_backend_t noxtls_hqc256_backend;
#endif
