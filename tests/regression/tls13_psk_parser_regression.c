/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#include "tls/noxtls_tls13_psk.h"
#include <stdio.h>
#include <string.h>

#define PSK_TEST_CLIENT_HELLO_CAPACITY 4096U

static void psk_test_write_u16(uint8_t *out, uint32_t offset, uint16_t value)
{
    out[offset] = (uint8_t)(value >> 8U);
    out[offset + 1U] = (uint8_t)value;
}

static uint32_t psk_test_build_client_hello(uint8_t *out, uint16_t identity_count,
                                            uint16_t binder_count, uint8_t binder_len,
                                            int dtls)
{
    uint32_t offset = 0U;
    uint32_t extensions_len_offset = 0U;
    uint32_t extension_len_offset = 0U;
    uint32_t extension_body_offset = 0U;
    uint32_t identities_len_offset = 0U;
    uint32_t identities_offset = 0U;
    uint32_t binders_len_offset = 0U;
    uint32_t binders_offset = 0U;
    uint32_t body_len = 0U;
    uint16_t i = 0U;

    (void)memset(out, 0, PSK_TEST_CLIENT_HELLO_CAPACITY);
    out[offset] = TLS_HANDSHAKE_CLIENT_HELLO;
    offset += 4U;
    out[offset++] = (dtls != 0) ? 0xFEU : 0x03U;
    out[offset++] = (dtls != 0) ? 0xFDU : 0x03U;
    offset += 32U;
    out[offset++] = 0U; /* legacy_session_id */
    if(dtls != 0) {
        out[offset++] = 0U; /* legacy_cookie */
    }
    psk_test_write_u16(out, offset, 2U);
    offset += 2U;
    out[offset++] = 0x13U;
    out[offset++] = 0x01U;
    out[offset++] = 1U;
    out[offset++] = 0U;

    extensions_len_offset = offset;
    offset += 2U;
    psk_test_write_u16(out, offset, TLS_EXTENSION_PRE_SHARED_KEY);
    offset += 2U;
    extension_len_offset = offset;
    offset += 2U;
    extension_body_offset = offset;
    identities_len_offset = offset;
    offset += 2U;
    identities_offset = offset;
    for(i = 0U; i < identity_count; i += 1U) {
        uint16_t identity_len = (i == 0U) ? 16U : ((i == 1U) ? 5U : 1U);
        psk_test_write_u16(out, offset, identity_len);
        offset += 2U;
        (void)memset(&out[offset], (int)(0x40U + i), identity_len);
        offset += identity_len;
        offset += 4U; /* obfuscated_ticket_age */
    }
    psk_test_write_u16(out, identities_len_offset, (uint16_t)(offset - identities_offset));

    binders_len_offset = offset;
    offset += 2U;
    binders_offset = offset;
    for(i = 0U; i < binder_count; i += 1U) {
        out[offset++] = binder_len;
        (void)memset(&out[offset], (int)(0xA0U + i), binder_len);
        offset += binder_len;
    }
    psk_test_write_u16(out, binders_len_offset, (uint16_t)(offset - binders_offset));
    psk_test_write_u16(out, extension_len_offset, (uint16_t)(offset - extension_body_offset));
    psk_test_write_u16(out, extensions_len_offset,
                       (uint16_t)(offset - extensions_len_offset - 2U));

    body_len = offset - 4U;
    out[1U] = (uint8_t)(body_len >> 16U);
    out[2U] = (uint8_t)(body_len >> 8U);
    out[3U] = (uint8_t)body_len;
    return offset;
}

static int psk_test_valid_pairs(int dtls)
{
    uint8_t client_hello[PSK_TEST_CLIENT_HELLO_CAPACITY];
    tls13_psk_clienthello_t parsed;
    const uint16_t count = (uint16_t)NOXTLS_TLS13_PSK_MAX_IDENTITIES;
    uint32_t length = psk_test_build_client_hello(client_hello, count, count, 32U, dtls);

    if((tls13_psk_parse_clienthello(client_hello, length, &parsed) != NOXTLS_RETURN_SUCCESS) ||
       (parsed.count != count) || (parsed.entries[0U].identity_len != 16U) ||
       (parsed.entries[0U].binder_len != 32U) ||
       (client_hello[parsed.entries[0U].identity_offset] != 0x40U) ||
       (client_hello[parsed.entries[0U].binder_offset] != 0xA0U)) {
        return 1;
    }
#if NOXTLS_TLS13_PSK_MAX_IDENTITIES >= 2U
    if((parsed.entries[1U].identity_len != 5U) ||
       (client_hello[parsed.entries[1U].identity_offset] != 0x41U) ||
       (client_hello[parsed.entries[1U].binder_offset] != 0xA1U)) {
        return 1;
    }
#endif
    return 0;
}

static int psk_test_rejects_invalid_vectors(void)
{
    uint8_t client_hello[PSK_TEST_CLIENT_HELLO_CAPACITY];
    tls13_psk_clienthello_t parsed;
    uint16_t over_limit = (uint16_t)(NOXTLS_TLS13_PSK_MAX_IDENTITIES + 1U);
    uint32_t length = psk_test_build_client_hello(client_hello, over_limit, over_limit, 32U, 0);

    if((tls13_psk_parse_clienthello(client_hello, length, &parsed) != NOXTLS_RETURN_BAD_DATA) ||
       (parsed.count != 0U)) {
        return 1;
    }

#if NOXTLS_TLS13_PSK_MAX_IDENTITIES >= 2U
    length = psk_test_build_client_hello(client_hello, 2U, 1U, 32U, 0);
#else
    length = psk_test_build_client_hello(client_hello, 1U, 2U, 32U, 0);
#endif
    if(tls13_psk_parse_clienthello(client_hello, length, &parsed) != NOXTLS_RETURN_BAD_DATA) {
        return 1;
    }

    length = psk_test_build_client_hello(client_hello, 1U, 1U, 31U, 0);
    return (tls13_psk_parse_clienthello(client_hello, length, &parsed) == NOXTLS_RETURN_BAD_DATA) ? 0 : 1;
}

static int psk_test_indexed_api(void)
{
    uint8_t client_hello[PSK_TEST_CLIENT_HELLO_CAPACITY];
    uint8_t identity[16];
    uint32_t binder_offset = 0U;
    uint16_t binder_len = 0U;
    uint16_t selected = 0U;
    uint16_t identity_len = (uint16_t)sizeof(identity);
    uint32_t length = psk_test_build_client_hello(client_hello, 1U, 1U, 32U, 0);

    if(tls13_psk_find_clienthello_binder(client_hello, length, 0U, &binder_offset,
                                         &binder_len, &selected, identity,
                                         &identity_len) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    return ((binder_len == 32U) && (selected == 0U) && (identity_len == 16U) &&
            (identity[0U] == 0x40U) && (client_hello[binder_offset] == 0xA0U)) ? 0 : 1;
}

int main(void)
{
    if((psk_test_valid_pairs(0) != 0) || (psk_test_valid_pairs(1) != 0) ||
       (psk_test_rejects_invalid_vectors() != 0) || (psk_test_indexed_api() != 0)) {
        fprintf(stderr, "TLS 1.3 PSK ClientHello parser regression\n");
        return 1;
    }
    return 0;
}
