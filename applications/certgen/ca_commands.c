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
* File:    ca_commands.c
* Summary: certgen ca/crl commands and shared X.509 extension/serial helpers
*
*****************************************************************************/

/** @file ca_commands.c
 * @brief certgen "ca" (sign a certificate request), "crl" (write a CRL) commands,
 *        and shared OpenSSL-compatible extension/serial parsers.
 *        "ca" and "crl" need NOXTLS_FEATURE_X509_CA (cmake -D NOXTLS_CFG_FEATURE_X509_CA=ON).
 */
#include "noxtls_config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca_commands.h"
#include "noxtls_common.h"
#include "noxtls-lib/drbg/noxtls_drbg.h"

/* ============================================================================
 * Shared string, serial number, IP literal, and X.509 extension parsers
 * ============================================================================ */

#if NOXTLS_HAVE_CERT_WRITE || NOXTLS_FEATURE_X509_CA
/**
 * @internal
 * @brief Cg tolower.
 * @param c Parameter.
 * @return Status code or result value.
 */
static uint8_t cg_tolower(uint8_t c)
{
    return ((c >= (uint8_t)'A') && (c <= (uint8_t)'Z')) ? (uint8_t)(c + 32U) : c;
}

/**
 * @internal
 * @brief Cg ieq n.
 * @param a Parameter.
 * @param a_len Parameter.
 * @param b Parameter.
 * @return Status code or result value.
 */
static int cg_ieq_n(const char *a, size_t a_len, const char *b)
{
    size_t i;

    for(i = 0U; i < a_len; i++) {
        if(b[i] == '\0') {
            return 0;
        }
        if(cg_tolower((uint8_t)a[i]) != cg_tolower((uint8_t)b[i])) {
            return 0;
        }
    }
    return (b[a_len] == '\0') ? 1 : 0;
}
#endif

#if NOXTLS_HAVE_CERT_WRITE
/**
 * @internal
 * @brief Cg isspace.
 * @param c Parameter.
 * @return Status code or result value.
 */
static int cg_isspace(char c)
{
    return ((c == ' ') || (c == '\t') || (c == '\r') || (c == '\n')) ? 1 : 0;
}

/**
 * @internal
 * @brief Cg trim.
 * @param p Parameter.
 * @param len Parameter.
 */
static void cg_trim(const char **p, size_t *len)
{
    const char *s = *p;
    size_t n = *len;

    while((n > 0U) && (cg_isspace(s[0]) != 0)) {
        s++;
        n--;
    }
    while((n > 0U) && (cg_isspace(s[n - 1U]) != 0)) {
        n--;
    }
    *p = s;
    *len = n;
}
#endif

/**
 * @internal
 * @brief Hex string (optionally 0x-prefixed) to bytes. Returns the length or 0.
 * @param text Parameter.
 * @param text_len Parameter.
 * @param out Parameter.
 * @param cap Parameter.
 * @return Status code or result value.
 */
static uint32_t ca_hex(const char *text, uint32_t text_len, uint8_t *out, uint32_t cap)
{
    uint32_t i = 0U;
    uint32_t n = 0U;
    uint32_t v = 0U;

    if((text_len >= 2U) && (text[0] == '0') && ((text[1] == 'x') || (text[1] == 'X'))) {
        i = 2U;
    }
    if((i >= text_len) || (((text_len - i + 1U) / 2U) > cap)) {
        return 0U;
    }
    v = 0U;
    for(; i < text_len; i++) {
        char c = text[i];
        uint32_t d;
        if((c >= '0') && (c <= '9')) {
            d = (uint32_t)(c - '0');
        } else if((c >= 'a') && (c <= 'f')) {
            d = (uint32_t)(c - 'a') + 10U;
        } else if((c >= 'A') && (c <= 'F')) {
            d = (uint32_t)(c - 'A') + 10U;
        } else {
            return 0U;
        }
        v = (v << 4U) | d;
        if(((text_len - i) % 2U) == 1U) {
            out[n++] = (uint8_t)v;
            v = 0U;
        }
    }
    return n;
}

/**
 * @internal
 * @brief Strip leading zeros and check RFC 5280 positive <=20-octet DER INTEGER rule.
 * @param buf Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static uint32_t cg_serial_normalize(uint8_t *buf, uint32_t len)
{
    uint32_t off = 0U;
    uint32_t rem;
    uint32_t encoded;

    while((off < len) && (buf[off] == 0U)) {
        off++;
    }
    if(off == len) {
        return 0U;
    }
    rem = len - off;
    if(off > 0U) {
        memmove(buf, &buf[off], (size_t)rem);
    }
    encoded = rem + (((buf[0] & 0x80U) != 0U) ? 1U : 0U);
    if(encoded > 20U) {
        return 0U;
    }
    return rem;
}

/**
 * @brief Certgen serial random.
 * @param out Parameter.
 * @return Status code or result value.
 */
uint32_t certgen_serial_random(uint8_t out[20])
{
    if(out == NULL) {
        return 0U;
    }
    memset(out, 0, 20U);
    if(noxtls_drbg_get_entropy(out, 16U) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    /* Clear top bit so DER INTEGER needs no 0x00 sign pad; set bit 0 so MSB != 0 (positive, 16 octets). */
    out[0] = (uint8_t)((out[0] & 0x7FU) | 0x01U);
    return 16U;
}

/**
 * @brief Certgen serial parse.
 * @param text Parameter.
 * @param force_hex Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
uint32_t certgen_serial_parse(const char *text, int force_hex, uint8_t out[20])
{
    size_t text_len;
    size_t i;
    int is_hex = force_hex;

    if((text == NULL) || (out == NULL)) {
        return 0U;
    }
    text_len = strlen(text);
    if(text_len == 0U) {
        return 0U;
    }
    if((text_len >= 2U) && (text[0] == '0') && ((text[1] == 'x') || (text[1] == 'X'))) {
        is_hex = 1;
    } else if(is_hex == 0) {
        for(i = 0U; i < text_len; i++) {
            char c = text[i];
            if(((c >= 'a') && (c <= 'f')) || ((c >= 'A') && (c <= 'F'))) {
                is_hex = 1;
                break;
            }
            if((c < '0') || (c > '9')) {
                return 0U;
            }
        }
    }

    memset(out, 0, 20U);
    if(is_hex != 0) {
        uint32_t n = ca_hex(text, (uint32_t)text_len, out, 20U);
        if(n == 0U) {
            return 0U;
        }
        return cg_serial_normalize(out, n);
    }

    /* Unsigned arbitrary-precision decimal into 20-byte big-endian buffer. */
    for(i = 0U; i < text_len; i++) {
        uint32_t carry = (uint32_t)(text[i] - '0');
        int j;
        for(j = 19; j >= 0; j--) {
            uint32_t acc = ((uint32_t)out[j] * 10U) + carry;
            out[j] = (uint8_t)(acc & 0xFFU);
            carry = acc >> 8U;
        }
        if(carry != 0U) {
            return 0U;
        }
    }
    return cg_serial_normalize(out, 20U);
}

#if NOXTLS_HAVE_CERT_WRITE

/**
 * @internal
 * @brief Cg parse ipv4.
 * @param s Parameter.
 * @param len Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
static int cg_parse_ipv4(const char *s, size_t len, uint8_t out[4])
{
    size_t i = 0U;
    int part;

    for(part = 0; part < 4; part++) {
        uint32_t val = 0U;
        uint32_t digits = 0U;
        size_t start = i;

        while((i < len) && (s[i] >= '0') && (s[i] <= '9')) {
            val = (val * 10U) + (uint32_t)(s[i] - '0');
            if(val > 255U) {
                return 0;
            }
            digits++;
            i++;
        }
        if((digits == 0U) || ((digits > 1U) && (s[start] == '0'))) {
            return 0;
        }
        out[part] = (uint8_t)val;
        if(part < 3) {
            if((i >= len) || (s[i] != '.')) {
                return 0;
            }
            i++;
        }
    }
    return (i == len) ? 1 : 0;
}

/**
 * @internal
 * @brief Cg parse ipv6.
 * @param s Parameter.
 * @param len Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
static int cg_parse_ipv6(const char *s, size_t len, uint8_t out[16])
{
    uint16_t head[8];
    uint16_t tail[8];
    uint32_t head_n = 0U;
    uint32_t tail_n = 0U;
    int seen_dc = 0;
    size_t i = 0U;
    uint32_t k;

    if(len < 2U) {
        return 0;
    }
    if((s[0] == ':') && (s[1] == ':')) {
        seen_dc = 1;
        i = 2U;
    } else if(s[0] == ':') {
        return 0;
    }

    while(i < len) {
        /* Check for embedded IPv4 tail in current/remaining segment. */
        int has_dot = 0;
        size_t scan = i;
        while((scan < len) && (s[scan] != ':')) {
            if(s[scan] == '.') {
                has_dot = 1;
            }
            scan++;
        }
        if(has_dot != 0) {
            uint8_t v4[4];
            if(cg_parse_ipv4(&s[i], len - i, v4) == 0) {
                return 0;
            }
            if(seen_dc != 0) {
                if((head_n + tail_n + 2U) > 7U) {
                    return 0;
                }
                tail[tail_n++] = (uint16_t)(((uint32_t)v4[0] << 8U) | (uint32_t)v4[1]);
                tail[tail_n++] = (uint16_t)(((uint32_t)v4[2] << 8U) | (uint32_t)v4[3]);
            } else {
                if((head_n + 2U) > 8U) {
                    return 0;
                }
                head[head_n++] = (uint16_t)(((uint32_t)v4[0] << 8U) | (uint32_t)v4[1]);
                head[head_n++] = (uint16_t)(((uint32_t)v4[2] << 8U) | (uint32_t)v4[3]);
            }
            i = len;
            break;
        }

        /* Parse 1..4 hex digits for one 16-bit group. */
        {
            uint32_t val = 0U;
            uint32_t digits = 0U;
            while((i < len) && (s[i] != ':')) {
                char c = s[i];
                uint32_t d;
                if((c >= '0') && (c <= '9')) {
                    d = (uint32_t)(c - '0');
                } else if((c >= 'a') && (c <= 'f')) {
                    d = (uint32_t)(c - 'a') + 10U;
                } else if((c >= 'A') && (c <= 'F')) {
                    d = (uint32_t)(c - 'A') + 10U;
                } else {
                    return 0;
                }
                if(digits >= 4U) {
                    return 0;
                }
                val = (val << 4U) | d;
                digits++;
                i++;
            }
            if(digits == 0U) {
                return 0;
            }
            if(seen_dc != 0) {
                if((head_n + tail_n) >= 7U) {
                    return 0;
                }
                tail[tail_n++] = (uint16_t)val;
            } else {
                if(head_n >= 8U) {
                    return 0;
                }
                head[head_n++] = (uint16_t)val;
            }
        }

        if(i < len) {
            if(s[i] != ':') {
                return 0;
            }
            i++;
            if(i >= len) {
                return 0; /* trailing single ':' */
            }
            if(s[i] == ':') {
                if(seen_dc != 0) {
                    return 0; /* multiple '::' */
                }
                seen_dc = 1;
                i++;
            }
        }
    }

    if(seen_dc != 0) {
        if((head_n + tail_n) > 7U) {
            return 0;
        }
    } else if(head_n != 8U) {
        return 0;
    }

    memset(out, 0, 16U);
    for(k = 0U; k < head_n; k++) {
        out[2U * k] = (uint8_t)(head[k] >> 8U);
        out[(2U * k) + 1U] = (uint8_t)(head[k] & 0xFFU);
    }
    for(k = 0U; k < tail_n; k++) {
        uint32_t idx = (8U - tail_n) + k;
        out[2U * idx] = (uint8_t)(tail[k] >> 8U);
        out[(2U * idx) + 1U] = (uint8_t)(tail[k] & 0xFFU);
    }
    return 1;
}

/**
 * @internal
 * @brief Cg parse ip.
 * @param s Parameter.
 * @param len Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
static uint32_t cg_parse_ip(const char *s, size_t len, uint8_t out[16])
{
    if(cg_parse_ipv4(s, len, out) != 0) {
        return 4U;
    }
    if(cg_parse_ipv6(s, len, out) != 0) {
        return 16U;
    }
    return 0U;
}

/**
 * @brief Certgen ext builder init.
 * @param b Parameter.
 */
void certgen_ext_builder_init(certgen_ext_builder_t *b)
{
    if(b == NULL) {
        return;
    }
    memset(b, 0, sizeof(*b));
    b->ext.san = b->san_entries;
}

/**
 * @brief Certgen ext add dns san.
 * @param b Parameter.
 * @param dns Parameter.
 * @param dns_len Parameter.
 * @return Status code or result value.
 */
int certgen_ext_add_dns_san(certgen_ext_builder_t *b, const uint8_t *dns, uint32_t dns_len)
{
    uint32_t idx;

    if((b == NULL) || (dns == NULL) || (dns_len == 0U) ||
       (dns_len >= CERTGEN_EXT_SAN_BUF_MAX) || (b->ext.san_count >= CERTGEN_EXT_SAN_MAX)) {
        return 0;
    }
    idx = b->ext.san_count;
    memcpy(b->san_storage[idx], dns, (size_t)dns_len);
    b->san_storage[idx][dns_len] = 0U;
    b->san_entries[idx].type = NOXTLS_X509_SAN_DNS;
    b->san_entries[idx].value = b->san_storage[idx];
    b->san_entries[idx].value_len = dns_len;
    b->ext.san = b->san_entries;
    b->ext.san_count = idx + 1U;
    b->has_san = 1;
    b->has_any = 1;
    return 1;
}

/**
 * @brief Certgen ext add san.
 * @param b Parameter.
 * @param val Parameter.
 * @param allow_bare Parameter.
 * @return Status code or result value.
 */
int certgen_ext_add_san(certgen_ext_builder_t *b, const char *val, int allow_bare)
{
    const char *p = val;
    int added = 0;

    if((b == NULL) || (val == NULL)) {
        return 0;
    }

    while(*p != '\0') {
        const char *comma = strchr(p, ',');
        const char *tok = p;
        size_t tok_len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);
        const char *colon;
        uint8_t san_type = 0U;
        const char *body = NULL;
        size_t body_len = 0U;
        uint32_t idx;

        p = (comma != NULL) ? (comma + 1) : (p + tok_len);
        cg_trim(&tok, &tok_len);
        if(tok_len == 0U) {
            continue;
        }
        if((added == 0) && (cg_ieq_n(tok, tok_len, "critical") != 0)) {
            continue;
        }

        colon = (const char *)memchr(tok, ':', tok_len);
        if((colon != NULL) && (cg_ieq_n(tok, (size_t)(colon - tok), "DNS") != 0)) {
            san_type = NOXTLS_X509_SAN_DNS;
            body = colon + 1;
            body_len = tok_len - (size_t)(body - tok);
        } else if((colon != NULL) && (cg_ieq_n(tok, (size_t)(colon - tok), "IP") != 0)) {
            san_type = NOXTLS_X509_SAN_IP;
            body = colon + 1;
            body_len = tok_len - (size_t)(body - tok);
        } else if((colon != NULL) && (cg_ieq_n(tok, (size_t)(colon - tok), "URI") != 0)) {
            san_type = NOXTLS_X509_SAN_URI;
            body = colon + 1;
            body_len = tok_len - (size_t)(body - tok);
        } else if((colon != NULL) &&
                  ((cg_ieq_n(tok, (size_t)(colon - tok), "email") != 0) ||
                   (cg_ieq_n(tok, (size_t)(colon - tok), "rfc822Name") != 0))) {
            san_type = NOXTLS_X509_SAN_EMAIL;
            body = colon + 1;
            body_len = tok_len - (size_t)(body - tok);
        } else if(allow_bare != 0) {
            uint8_t ip_tmp[16];
            body = tok;
            body_len = tok_len;
            if(cg_parse_ip(body, body_len, ip_tmp) != 0U) {
                san_type = NOXTLS_X509_SAN_IP;
            } else if((colon != NULL) && ((size_t)(colon - tok) + 2U < tok_len) &&
                      (colon[1] == '/') && (colon[2] == '/')) {
                san_type = NOXTLS_X509_SAN_URI;
            } else if(memchr(tok, '@', tok_len) != NULL) {
                san_type = NOXTLS_X509_SAN_EMAIL;
            } else {
                san_type = NOXTLS_X509_SAN_DNS;
            }
        } else {
            fprintf(stderr, "Error: unsupported subjectAltName entry '%.*s' (use DNS:, IP:, URI:, email:)\n",
                    (int)tok_len, tok);
            return 0;
        }

        cg_trim(&body, &body_len);
        if(body_len == 0U) {
            fprintf(stderr, "Error: empty subjectAltName value in '%.*s'\n", (int)tok_len, tok);
            return 0;
        }
        if(b->ext.san_count >= CERTGEN_EXT_SAN_MAX) {
            fprintf(stderr, "Error: too many subjectAltName entries (max %u)\n", (unsigned)CERTGEN_EXT_SAN_MAX);
            return 0;
        }

        idx = b->ext.san_count;
        if(san_type == NOXTLS_X509_SAN_IP) {
            uint32_t ip_len = cg_parse_ip(body, body_len, b->san_storage[idx]);
            if(ip_len == 0U) {
                fprintf(stderr, "Error: invalid IP literal '%.*s' in subjectAltName\n", (int)body_len, body);
                return 0;
            }
            b->san_entries[idx].type = NOXTLS_X509_SAN_IP;
            b->san_entries[idx].value = b->san_storage[idx];
            b->san_entries[idx].value_len = ip_len;
        } else {
            if(body_len >= CERTGEN_EXT_SAN_BUF_MAX) {
                fprintf(stderr, "Error: subjectAltName entry too long\n");
                return 0;
            }
            memcpy(b->san_storage[idx], body, body_len);
            b->san_storage[idx][body_len] = 0U;
            b->san_entries[idx].type = san_type;
            b->san_entries[idx].value = b->san_storage[idx];
            b->san_entries[idx].value_len = (uint32_t)body_len;
        }
        b->ext.san = b->san_entries;
        b->ext.san_count = idx + 1U;
        b->has_san = 1;
        b->has_any = 1;
        added++;
    }

    if(added == 0) {
        fprintf(stderr, "Error: empty subjectAltName list\n");
        return 0;
    }
    return 1;
}

/**
 * @brief Certgen ext set ca.
 * @param b Parameter.
 * @param is_ca Parameter.
 * @return Status code or result value.
 */
int certgen_ext_set_ca(certgen_ext_builder_t *b, int is_ca)
{
    if(b == NULL) {
        return 0;
    }
    b->ext.basic_constraints = (is_ca != 0) ? NOXTLS_X509_BC_CA : NOXTLS_X509_BC_END_ENTITY;
    if(is_ca == 0) {
        b->ext.has_path_len = 0U;
        b->ext.path_len = 0U;
    }
    b->has_basic_constraints = 1;
    b->has_any = 1;
    return 1;
}

/**
 * @brief Certgen ext set pathlen.
 * @param b Parameter.
 * @param pathlen Parameter.
 * @return Status code or result value.
 */
int certgen_ext_set_pathlen(certgen_ext_builder_t *b, long pathlen)
{
    if((b == NULL) || (pathlen < 0L) || (pathlen > 65535L)) {
        fprintf(stderr, "Error: pathlen must be in 0..65535\n");
        return 0;
    }
    if(b->ext.basic_constraints == NOXTLS_X509_BC_END_ENTITY) {
        fprintf(stderr, "Error: pathlen is only valid when CA:TRUE\n");
        return 0;
    }
    b->ext.basic_constraints = NOXTLS_X509_BC_CA;
    b->ext.has_path_len = 1U;
    b->ext.path_len = (uint16_t)pathlen;
    b->has_basic_constraints = 1;
    b->has_any = 1;
    return 1;
}

/**
 * @internal
 * @brief Cg parse bc.
 * @param b Parameter.
 * @param val Parameter.
 * @return Status code or result value.
 */
static int cg_parse_bc(certgen_ext_builder_t *b, const char *val)
{
    const char *p = val;
    int seen_ca = 0;
    int is_ca = 0;
    int seen_pathlen = 0;
    long pathlen = 0L;

    while(*p != '\0') {
        const char *comma = strchr(p, ',');
        const char *tok = p;
        size_t tok_len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);
        const char *colon;

        p = (comma != NULL) ? (comma + 1) : (p + tok_len);
        cg_trim(&tok, &tok_len);
        if(tok_len == 0U) {
            continue;
        }
        if(cg_ieq_n(tok, tok_len, "critical") != 0) {
            continue;
        }
        colon = (const char *)memchr(tok, ':', tok_len);
        if(colon == NULL) {
            fprintf(stderr, "Error: invalid basicConstraints item '%.*s'\n", (int)tok_len, tok);
            return 0;
        }
        {
            const char *k = tok;
            size_t k_len = (size_t)(colon - tok);
            const char *v = colon + 1;
            size_t v_len = tok_len - (size_t)(v - tok);
            cg_trim(&k, &k_len);
            cg_trim(&v, &v_len);
            if(cg_ieq_n(k, k_len, "CA") != 0) {
                if(cg_ieq_n(v, v_len, "TRUE") != 0) {
                    is_ca = 1;
                    seen_ca = 1;
                } else if(cg_ieq_n(v, v_len, "FALSE") != 0) {
                    is_ca = 0;
                    seen_ca = 1;
                } else {
                    fprintf(stderr, "Error: basicConstraints CA must be TRUE or FALSE\n");
                    return 0;
                }
            } else if(cg_ieq_n(k, k_len, "pathlen") != 0) {
                char num_buf[32];
                char *end = NULL;
                if((v_len == 0U) || (v_len >= sizeof(num_buf))) {
                    fprintf(stderr, "Error: invalid pathlen in basicConstraints\n");
                    return 0;
                }
                memcpy(num_buf, v, v_len);
                num_buf[v_len] = '\0';
                pathlen = strtol(num_buf, &end, 10);
                if((end == num_buf) || (*end != '\0') || (pathlen < 0L) || (pathlen > 65535L)) {
                    fprintf(stderr, "Error: invalid pathlen '%s'\n", num_buf);
                    return 0;
                }
                seen_pathlen = 1;
            } else {
                fprintf(stderr, "Error: unknown basicConstraints field '%.*s'\n", (int)k_len, k);
                return 0;
            }
        }
    }

    if(seen_ca == 0) {
        fprintf(stderr, "Error: basicConstraints requires CA:TRUE or CA:FALSE\n");
        return 0;
    }
    if((seen_pathlen != 0) && (is_ca == 0)) {
        fprintf(stderr, "Error: pathlen cannot be set with CA:FALSE\n");
        return 0;
    }
    (void)certgen_ext_set_ca(b, is_ca);
    if(seen_pathlen != 0) {
        return certgen_ext_set_pathlen(b, pathlen);
    }
    return 1;
}

/**
 * @brief Certgen ext add ku.
 * @param b Parameter.
 * @param val Parameter.
 * @return Status code or result value.
 */
int certgen_ext_add_ku(certgen_ext_builder_t *b, const char *val)
{
    const char *p = val;
    uint16_t bits = 0U;

    if((b == NULL) || (val == NULL)) {
        return 0;
    }
    while(*p != '\0') {
        const char *comma = strchr(p, ',');
        const char *tok = p;
        size_t tok_len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);

        p = (comma != NULL) ? (comma + 1) : (p + tok_len);
        cg_trim(&tok, &tok_len);
        if(tok_len == 0U) {
            continue;
        }
        if(cg_ieq_n(tok, tok_len, "critical") != 0) {
            continue;
        } else if(cg_ieq_n(tok, tok_len, "digitalSignature") != 0) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_DIGITAL_SIGNATURE);
        } else if((cg_ieq_n(tok, tok_len, "nonRepudiation") != 0) ||
                  (cg_ieq_n(tok, tok_len, "contentCommitment") != 0)) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_NON_REPUDIATION);
        } else if(cg_ieq_n(tok, tok_len, "keyEncipherment") != 0) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_KEY_ENCIPHERMENT);
        } else if(cg_ieq_n(tok, tok_len, "dataEncipherment") != 0) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_DATA_ENCIPHERMENT);
        } else if(cg_ieq_n(tok, tok_len, "keyAgreement") != 0) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_KEY_AGREEMENT);
        } else if(cg_ieq_n(tok, tok_len, "keyCertSign") != 0) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_KEY_CERT_SIGN);
        } else if(cg_ieq_n(tok, tok_len, "cRLSign") != 0) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_CRL_SIGN);
        } else if(cg_ieq_n(tok, tok_len, "encipherOnly") != 0) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_ENCIPHER_ONLY);
        } else if(cg_ieq_n(tok, tok_len, "decipherOnly") != 0) {
            bits = (uint16_t)(bits | X509_KEY_USAGE_DECIPHER_ONLY);
        } else {
            fprintf(stderr, "Error: unknown keyUsage value '%.*s'\n", (int)tok_len, tok);
            return 0;
        }
    }
    if(bits == 0U) {
        fprintf(stderr, "Error: empty keyUsage list\n");
        return 0;
    }
    b->ext.key_usage_bits = (uint16_t)(b->ext.key_usage_bits | bits);
    b->has_key_usage = 1;
    b->has_any = 1;
    return 1;
}

/**
 * @brief Certgen ext add eku.
 * @param b Parameter.
 * @param val Parameter.
 * @return Status code or result value.
 */
int certgen_ext_add_eku(certgen_ext_builder_t *b, const char *val)
{
    const char *p = val;
    uint32_t bits = 0U;

    if((b == NULL) || (val == NULL)) {
        return 0;
    }
    while(*p != '\0') {
        const char *comma = strchr(p, ',');
        const char *tok = p;
        size_t tok_len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);

        p = (comma != NULL) ? (comma + 1) : (p + tok_len);
        cg_trim(&tok, &tok_len);
        if(tok_len == 0U) {
            continue;
        }
        if(cg_ieq_n(tok, tok_len, "critical") != 0) {
            continue;
        } else if(cg_ieq_n(tok, tok_len, "serverAuth") != 0) {
            bits |= X509_EKU_SERVER_AUTH;
        } else if(cg_ieq_n(tok, tok_len, "clientAuth") != 0) {
            bits |= X509_EKU_CLIENT_AUTH;
        } else if(cg_ieq_n(tok, tok_len, "codeSigning") != 0) {
            bits |= X509_EKU_CODE_SIGNING;
        } else if(cg_ieq_n(tok, tok_len, "emailProtection") != 0) {
            bits |= X509_EKU_EMAIL_PROTECTION;
        } else if(cg_ieq_n(tok, tok_len, "timeStamping") != 0) {
            bits |= X509_EKU_TIME_STAMPING;
        } else if(cg_ieq_n(tok, tok_len, "OCSPSigning") != 0) {
            bits |= X509_EKU_OCSP_SIGNING;
        } else if(cg_ieq_n(tok, tok_len, "anyExtendedKeyUsage") != 0) {
            bits |= X509_EKU_ANY;
        } else {
            fprintf(stderr, "Error: unknown extendedKeyUsage value '%.*s'\n", (int)tok_len, tok);
            return 0;
        }
    }
    if(bits == 0U) {
        fprintf(stderr, "Error: empty extendedKeyUsage list\n");
        return 0;
    }
    b->ext.ext_key_usage_bits |= bits;
    b->has_ext_key_usage = 1;
    b->has_any = 1;
    return 1;
}

/**
 * @brief Certgen ext add addext.
 * @param b Parameter.
 * @param spec Parameter.
 * @return Status code or result value.
 */
int certgen_ext_add_addext(certgen_ext_builder_t *b, const char *spec)
{
    const char *eq;
    const char *name;
    size_t name_len;
    const char *val;

    if((b == NULL) || (spec == NULL)) {
        return 0;
    }
    eq = strchr(spec, '=');
    if(eq == NULL) {
        fprintf(stderr, "Error: -addext expects '<name>=<value>', got '%s'\n", spec);
        return 0;
    }
    name = spec;
    name_len = (size_t)(eq - spec);
    cg_trim(&name, &name_len);
    val = eq + 1;
    while(cg_isspace(*val) != 0) {
        val++;
    }

    if(cg_ieq_n(name, name_len, "subjectAltName") != 0) {
        return certgen_ext_add_san(b, val, 0);
    }
    if(cg_ieq_n(name, name_len, "basicConstraints") != 0) {
        return cg_parse_bc(b, val);
    }
    if(cg_ieq_n(name, name_len, "keyUsage") != 0) {
        return certgen_ext_add_ku(b, val);
    }
    if(cg_ieq_n(name, name_len, "extendedKeyUsage") != 0) {
        return certgen_ext_add_eku(b, val);
    }
    if(cg_ieq_n(name, name_len, "subjectKeyIdentifier") != 0) {
        b->ext.add_subject_key_id = 1U;
        b->has_any = 1;
        return 1;
    }
    if(cg_ieq_n(name, name_len, "authorityKeyIdentifier") != 0) {
        b->ext.add_authority_key_id = 1U;
        b->has_any = 1;
        return 1;
    }
    fprintf(stderr, "Error: unsupported -addext extension '%.*s'\n", (int)name_len, name);
    return 0;
}

#endif /* NOXTLS_HAVE_CERT_WRITE */

/* ============================================================================
 * certgen ca / crl commands (require NOXTLS_FEATURE_X509_CA)
 * ============================================================================ */

#if NOXTLS_FEATURE_X509_CA

#include <time.h>

#include "noxtls-lib/certs/noxtls_x509_ca.h"
#include "utility/base64.h"

#define CA_FILE_MAX    65536U
#define CA_OUT_MAX     65536U
#define CA_REVOKED_MAX 256U

static uint8_t s_csr_file[CA_FILE_MAX];
static uint8_t s_csr_der[CA_FILE_MAX];
static uint8_t s_key_file[CA_FILE_MAX];
static uint8_t s_cert_file[CA_FILE_MAX];
static uint8_t s_out[CA_OUT_MAX];

/**
 * @internal
 * @brief Read a whole file and NUL terminate it. Returns the length or 0.
 * @param path Parameter.
 * @param buf Parameter.
 * @param cap Parameter.
 * @return Status code or result value.
 */
static uint32_t ca_read(const char *path, uint8_t *buf, uint32_t cap)
{
    FILE *fp = fopen(path, "rb");
    size_t n = 0U;

    if(fp == NULL) {
        fprintf(stderr, "Error: cannot open %s\n", path);
        return 0U;
    }
    n = fread(buf, 1U, (size_t)cap - 1U, fp);
    if((n >= ((size_t)cap - 1U)) || (ferror(fp) != 0)) {
        fprintf(stderr, "Error: %s is too large or unreadable\n", path);
        n = 0U;
    }
    (void)fclose(fp);
    buf[n] = 0U;
    return (uint32_t)n;
}

/**
 * @internal
 * @brief Ca is pem.
 * @param buf Parameter.
 * @return Status code or result value.
 */
static int ca_is_pem(const uint8_t *buf)
{
    return (strstr((const char *)buf, "-----BEGIN") != NULL) ? 1 : 0;
}

/**
 * @internal
 * @brief Ca load cert.
 * @param path Parameter.
 * @param cert Parameter.
 * @return Status code or result value.
 */
static int ca_load_cert(const char *path, x509_certificate_t *cert)
{
    uint32_t len = ca_read(path, s_cert_file, CA_FILE_MAX);
    noxtls_return_t rc;

    if(len == 0U) {
        return 0;
    }
    (void)noxtls_x509_certificate_init(cert);
    rc = (ca_is_pem(s_cert_file) != 0) ? noxtls_x509_certificate_parse_pem(cert, s_cert_file, len) :
                                         noxtls_x509_certificate_parse_der(cert, s_cert_file, len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: cannot parse certificate %s\n", path);
        return 0;
    }
    return 1;
}

/**
 * @internal
 * @brief Ca load signer.
 * @param path Parameter.
 * @param hash_algo Parameter.
 * @param signer Parameter.
 * @return Status code or result value.
 */
static int ca_load_signer(const char *path, noxtls_hash_algos_t hash_algo, noxtls_x509_signer_t *signer)
{
    uint32_t len = ca_read(path, s_key_file, CA_FILE_MAX);

    if((len == 0U) ||
       (noxtls_x509_signer_init_key(signer, s_key_file, len, hash_algo) != NOXTLS_RETURN_SUCCESS)) {
        fprintf(stderr, "Error: cannot load private key %s\n", path);
        return 0;
    }
    return 1;
}

/**
 * @internal
 * @brief Write @p der as DER or PEM with @p label.
 * @param path Parameter.
 * @param der Parameter.
 * @param len Parameter.
 * @param label Parameter.
 * @param as_der Parameter.
 * @return Status code or result value.
 */
static int ca_write(const char *path, const uint8_t *der, uint32_t len, const char *label, int as_der)
{
    FILE *fp = fopen(path, "wb");
    int ok = 1;

    if(fp == NULL) {
        fprintf(stderr, "Error: cannot write %s\n", path);
        return 0;
    }
    if(as_der != 0) {
        ok = (fwrite(der, 1U, len, fp) == (size_t)len) ? 1 : 0;
    } else {
        uint32_t off = 0U;
        (void)fprintf(fp, "-----BEGIN %s-----\n", label);
        while((off < len) && (ok != 0)) {
            uint8_t line[68];
            uint32_t chunk = ((len - off) > 48U) ? 48U : (len - off);
            int32_t n = noxtls_base64_encode_ex(&der[off], chunk, line, (uint32_t)sizeof(line));
            if(n <= 0) {
                ok = 0;
            } else {
                (void)fprintf(fp, "%.*s\n", (int)n, (const char *)line);
            }
            off += chunk;
        }
        (void)fprintf(fp, "-----END %s-----\n", label);
    }
    if(fclose(fp) != 0) {
        ok = 0;
    }
    return ok;
}

/**
 * @internal
 * @brief Ca number.
 * @param text Parameter.
 * @param min Parameter.
 * @param max Parameter.
 * @return Status code or result value.
 */
static long ca_number(const char *text, long min, long max)
{
    char *end = NULL;
    long v = strtol(text, &end, 10);

    return ((end == text) || (*end != '\0') || (v < min) || (v > max)) ? -1L : v;
}

/**
 * @internal
 * @brief Ca parse outform.
 * @param v Parameter.
 * @param as_der Parameter.
 * @return Status code or result value.
 */
static int ca_parse_outform(const char *v, int *as_der)
{
    if(cg_ieq_n(v, strlen(v), "DER") != 0) {
        *as_der = 1;
        return 1;
    }
    if(cg_ieq_n(v, strlen(v), "PEM") != 0) {
        *as_der = 0;
        return 1;
    }
    fprintf(stderr, "Error: -outform must be PEM or DER\n");
    return 0;
}

/**
 * @internal
 * @brief Ca usage.
 */
static void ca_usage(void)
{
    fprintf(stderr,
            "Usage: certgen ca -in <csr> -cert <ca cert> -key <ca key> -out <cert> [options]\n"
            "  -days <n>             validity, default 365\n"
            "  -set_serial <hex|dec> explicit serial number (default: 16 random bytes)\n"
            "  -serial <hex>         explicit hex serial number\n"
            "  -profile <name>       server (default), client, codesign or ca\n"
            "  -addext <spec>        repeatable OpenSSL extension (subjectAltName, basicConstraints,\n"
            "                        keyUsage, extendedKeyUsage)\n"
            "  --san <list>          alias for subjectAltName\n"
            "  --ca                  alias for basicConstraints=critical,CA:TRUE\n"
            "  --pathlen <n>         set CA pathlen constraint\n"
            "  --ku <list>           alias for keyUsage\n"
            "  --eku <list>          alias for extendedKeyUsage\n"
            "  -sha256|-sha384|-sha512  signature hash algorithm (default: sha256)\n"
            "  -no_copy_san          do not copy subjectAltName from the request\n"
            "  -outform PEM|DER\n"
            "Usage: certgen crl -cert <ca cert> -key <ca key> -out <crl> [options]\n"
            "  -revoke <serialhex>[:<reason 0-10>]   repeatable\n"
            "  -days <n>             nextUpdate, default 30\n"
            "  -number <n>           cRLNumber, default: current time\n"
            "  -sha256|-sha384|-sha512  signature hash algorithm (default: sha256)\n"
            "  -outform PEM|DER\n");
}

/**
 * @brief Certgen cmd ca.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int certgen_cmd_ca(int argc, uint8_t **argv)
{
    const char *in = NULL;
    const char *cert_path = NULL;
    const char *key_path = NULL;
    const char *out_path = NULL;
    const char *profile = "server";
    const char *serial_text = NULL;
    int serial_force_hex = 0;
    long days = 365;
    int copy_san = 1;
    int as_der = 0;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    certgen_ext_builder_t ext_builder;
    int i;
    uint8_t serial[20];
    uint32_t serial_len = 0U;
    uint32_t len = 0U;
    uint32_t out_len = 0U;
    x509_certificate_t ca;
    noxtls_x509_csr_t csr;
    noxtls_x509_signer_t signer;
    noxtls_x509_extensions_t ext;
    noxtls_x509_issue_policy_t policy;
    noxtls_x509_issue_params_t params;
    noxtls_return_t rc;
    int result = 1;

    certgen_ext_builder_init(&ext_builder);

    for(i = 2; i < argc; i++) {
        const char *a = (const char *)argv[i];
        const char *v = ((i + 1) < argc) ? (const char *)argv[i + 1] : NULL;
        if(strcmp(a, "-no_copy_san") == 0) {
            copy_san = 0;
            continue;
        }
        if(strcmp(a, "-sha256") == 0) {
            hash_algo = NOXTLS_HASH_SHA_256;
            continue;
        }
        if(strcmp(a, "-sha384") == 0) {
            hash_algo = NOXTLS_HASH_SHA_384;
            continue;
        }
        if(strcmp(a, "-sha512") == 0) {
            hash_algo = NOXTLS_HASH_SHA_512;
            continue;
        }
        if(strcmp(a, "--ca") == 0) {
            (void)certgen_ext_set_ca(&ext_builder, 1);
            continue;
        }
        if(v == NULL) {
            ca_usage();
            return 1;
        }
        i++;
        if(strcmp(a, "-in") == 0) {
            in = v;
        }
        else if(strcmp(a, "-cert") == 0) {
            cert_path = v;
        }
        else if(strcmp(a, "-key") == 0) {
            key_path = v;
        }
        else if(strcmp(a, "-out") == 0) {
            out_path = v;
        }
        else if(strcmp(a, "-profile") == 0) {
            profile = v;
        }
        else if(strcmp(a, "-serial") == 0) { serial_text = v; serial_force_hex = 1; }
        else if(strcmp(a, "-set_serial") == 0) { serial_text = v; serial_force_hex = 0; }
        else if(strcmp(a, "-days") == 0) {
            days = ca_number(v, 1, 36500);
        }
        else if(strcmp(a, "-outform") == 0) {
            if(ca_parse_outform(v, &as_der) == 0) {
                return 1;
            }
        } else if(strcmp(a, "-addext") == 0) {
            if(certgen_ext_add_addext(&ext_builder, v) == 0) {
                return 1;
            }
        } else if(strcmp(a, "--san") == 0) {
            if(certgen_ext_add_san(&ext_builder, v, 1) == 0) {
                return 1;
            }
        } else if(strcmp(a, "--pathlen") == 0) {
            long pl = ca_number(v, 0, 65535);
            if((pl < 0L) || (certgen_ext_set_pathlen(&ext_builder, pl) == 0)) {
                return 1;
            }
        } else if(strcmp(a, "--ku") == 0) {
            if(certgen_ext_add_ku(&ext_builder, v) == 0) {
                return 1;
            }
        } else if(strcmp(a, "--eku") == 0) {
            if(certgen_ext_add_eku(&ext_builder, v) == 0) {
                return 1;
            }
        } else {
            ca_usage();
            return 1;
        }
    }
    if((in == NULL) || (cert_path == NULL) || (key_path == NULL) || (out_path == NULL) || (days < 0)) {
        ca_usage();
        return 1;
    }

    memset(&ext, 0, sizeof(ext));
    memset(&policy, 0, sizeof(policy));
    ext.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    if(strcmp(profile, "server") == 0) {
        ext.ext_key_usage_bits = X509_EKU_SERVER_AUTH;
    } else if(strcmp(profile, "client") == 0) {
        ext.ext_key_usage_bits = X509_EKU_CLIENT_AUTH;
    } else if(strcmp(profile, "codesign") == 0) {
        ext.ext_key_usage_bits = X509_EKU_CODE_SIGNING;
    } else if(strcmp(profile, "ca") == 0) {
        ext.basic_constraints = NOXTLS_X509_BC_CA;
        ext.has_path_len = 1U;
        ext.path_len = 0U;
        ext.key_usage_bits = X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN;
        copy_san = 0;
    } else {
        ca_usage();
        return 1;
    }

    /* Overlay explicit -addext / alias flags on top of profile defaults. */
    if(ext_builder.has_basic_constraints != 0) {
        ext.basic_constraints = ext_builder.ext.basic_constraints;
        ext.has_path_len = ext_builder.ext.has_path_len;
        ext.path_len = ext_builder.ext.path_len;
        if(ext.basic_constraints == NOXTLS_X509_BC_CA) {
            if(ext_builder.has_ext_key_usage == 0) {
                ext.ext_key_usage_bits = 0U;
            }
            if(ext_builder.has_key_usage == 0) {
                ext.key_usage_bits = X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN;
            }
            copy_san = 0;
        }
    }
    if(ext_builder.has_key_usage != 0) {
        ext.key_usage_bits = ext_builder.ext.key_usage_bits;
    }
    if(ext_builder.has_ext_key_usage != 0) {
        ext.ext_key_usage_bits = ext_builder.ext.ext_key_usage_bits;
    }
    if(ext_builder.has_san != 0) {
        ext.san = ext_builder.ext.san;
        ext.san_count = ext_builder.ext.san_count;
    }

    policy.extensions = &ext;
    policy.copy_flags = (copy_san != 0) ? NOXTLS_X509_COPY_SAN : 0U;

    if(serial_text != NULL) {
        serial_len = certgen_serial_parse(serial_text, serial_force_hex, serial);
    } else {
        serial_len = certgen_serial_random(serial);
    }
    if(serial_len == 0U) {
        fprintf(stderr, "Error: no usable serial number\n");
        return 1;
    }

    len = ca_read(in, s_csr_file, CA_FILE_MAX);
    if(len == 0U) {
        return 1;
    }
    rc = (ca_is_pem(s_csr_file) != 0) ?
         noxtls_x509_csr_parse_pem(&csr, s_csr_file, len, s_csr_der, CA_FILE_MAX) :
         noxtls_x509_csr_parse_der(&csr, s_csr_file, len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: cannot parse certificate request %s\n", in);
        return 1;
    }
    if(ca_load_cert(cert_path, &ca) == 0) {
        return 1;
    }
    if(ca_load_signer(key_path, hash_algo, &signer) != 0) {
        memset(&params, 0, sizeof(params));
        params.issuer = &ca;
        params.csr = &csr;
        params.serial = serial;
        params.serial_len = serial_len;
        params.not_before = (int64_t)time(NULL);
        params.not_after = params.not_before + ((int64_t)days * 86400);
        params.policy = &policy;
        rc = noxtls_x509_issue_certificate(&params, &signer, s_out, CA_OUT_MAX, &out_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: issuance failed (%d)\n", (int)rc);
        } else if(ca_write(out_path, s_out, out_len, "CERTIFICATE", as_der) != 0) {
            printf("Wrote certificate to %s\n", out_path);
            result = 0;
        }
    }
    (void)noxtls_x509_certificate_free(&ca);
    memset(s_key_file, 0, sizeof(s_key_file));
    return result;
}

/**
 * @brief Certgen cmd crl.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int certgen_cmd_crl(int argc, uint8_t **argv)
{
    static noxtls_x509_revoked_t revoked[CA_REVOKED_MAX];
    static uint8_t serials[CA_REVOKED_MAX][20];
    const char *cert_path = NULL;
    const char *key_path = NULL;
    const char *out_path = NULL;
    long days = 30;
    long number = -1;
    int as_der = 0;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    int i;
    uint32_t count = 0U;
    uint32_t out_len = 0U;
    x509_certificate_t ca;
    noxtls_x509_signer_t signer;
    noxtls_x509_crl_params_t params;
    noxtls_return_t rc;
    int64_t now = (int64_t)time(NULL);
    int result = 1;

    for(i = 2; i < argc; i++) {
        const char *a = (const char *)argv[i];
        const char *v = ((i + 1) < argc) ? (const char *)argv[i + 1] : NULL;
        if(strcmp(a, "-sha256") == 0) {
            hash_algo = NOXTLS_HASH_SHA_256;
            continue;
        }
        if(strcmp(a, "-sha384") == 0) {
            hash_algo = NOXTLS_HASH_SHA_384;
            continue;
        }
        if(strcmp(a, "-sha512") == 0) {
            hash_algo = NOXTLS_HASH_SHA_512;
            continue;
        }
        if(v == NULL) {
            ca_usage();
            return 1;
        }
        i++;
        if(strcmp(a, "-cert") == 0) {
            cert_path = v;
        }
        else if(strcmp(a, "-key") == 0) {
            key_path = v;
        }
        else if(strcmp(a, "-out") == 0) {
            out_path = v;
        }
        else if(strcmp(a, "-days") == 0) {
            days = ca_number(v, 1, 36500);
        }
        else if(strcmp(a, "-number") == 0) {
            number = ca_number(v, 0, 2147483647);
        }
        else if(strcmp(a, "-outform") == 0) {
            if(ca_parse_outform(v, &as_der) == 0) {
                return 1;
            }
        } else if(strcmp(a, "-revoke") == 0) {
            const char *colon = strchr(v, ':');
            uint32_t hex_len = (colon != NULL) ? (uint32_t)(colon - v) : (uint32_t)strlen(v);
            long reason = (colon != NULL) ? ca_number(colon + 1, 0, 10) : 0;
            uint32_t n = (count < CA_REVOKED_MAX) ? ca_hex(v, hex_len, serials[count], 20U) : 0U;
            if((n == 0U) || (reason < 0)) {
                fprintf(stderr, "Error: bad -revoke value '%s' (or too many)\n", v);
                return 1;
            }
            revoked[count].serial = serials[count];
            revoked[count].serial_len = n;
            revoked[count].revocation_time = now;
            revoked[count].reason = (int32_t)reason;
            count++;
        } else {
            ca_usage();
            return 1;
        }
    }
    if((cert_path == NULL) || (key_path == NULL) || (out_path == NULL) || (days < 0)) {
        ca_usage();
        return 1;
    }
    if(ca_load_cert(cert_path, &ca) == 0) {
        return 1;
    }
    if(ca_load_signer(key_path, hash_algo, &signer) != 0) {
        memset(&params, 0, sizeof(params));
        params.issuer = &ca;
        params.this_update = now;
        params.next_update = now + ((int64_t)days * 86400);
        params.crl_number = (number >= 0) ? (uint64_t)number : (uint64_t)now;
        params.revoked = revoked;
        params.revoked_count = count;
        rc = noxtls_x509_write_crl(&params, &signer, s_out, CA_OUT_MAX, &out_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: CRL generation failed (%d)\n", (int)rc);
        } else if(ca_write(out_path, s_out, out_len, "X509 CRL", as_der) != 0) {
            printf("Wrote CRL with %u revoked certificate(s) to %s\n", (unsigned)count, out_path);
            result = 0;
        }
    }
    (void)noxtls_x509_certificate_free(&ca);
    memset(s_key_file, 0, sizeof(s_key_file));
    return result;
}

#else /* !NOXTLS_FEATURE_X509_CA */

/**
 * @internal
 * @brief Ca disabled.
 * @return Status code or result value.
 */
static int ca_disabled(void)
{
    fprintf(stderr, "Error: this certgen was built without NOXTLS_FEATURE_X509_CA\n");
    return 1;
}

/**
 * @brief Certgen cmd ca.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int certgen_cmd_ca(int argc, uint8_t **argv)
{
    (void)argc;
    (void)argv;
    return ca_disabled();
}

/**
 * @brief Certgen cmd crl.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int certgen_cmd_crl(int argc, uint8_t **argv)
{
    (void)argc;
    (void)argv;
    return ca_disabled();
}

#endif /* NOXTLS_FEATURE_X509_CA */
