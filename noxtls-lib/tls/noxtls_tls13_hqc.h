/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#ifndef NOXTLS_TLS13_HQC_H_
#define NOXTLS_TLS13_HQC_H_

#include "noxtls_tls13.h"
#include "pkc/hqc/noxtls_hqc.h"

typedef struct {
    uint16_t group;
    noxtls_hqc_param_t hqc;
    noxtls_mlkem_param_t mlkem;
    uint32_t ecdh_len;
} tls13_hqc_group_t;

const tls13_hqc_group_t *tls13_hqc_group(uint16_t group);
uint32_t tls13_hqc_client_share_len(const tls13_hqc_group_t *group);
uint32_t tls13_hqc_server_share_len(const tls13_hqc_group_t *group);
noxtls_return_t tls13_hqc_make_client_share(tls13_context_t *ctx);
noxtls_return_t tls13_hqc_server_encaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer,
                                         uint8_t *output);
noxtls_return_t tls13_hqc_client_decaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer);
#endif
