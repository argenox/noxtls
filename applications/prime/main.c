/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Alternatively, this file may be used under the terms of a
* commercial license from Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    main.c
* Summary: OpenSSL-compatible Prime Primality Check & Generation Utility
*
*****************************************************************************/

/**
 * @file main.c
 * @brief Prime number testing and CSPRNG prime generation utility.
 * @defgroup noxtls_app_prime Prime utility
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy) */
#include "noxtls_config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>

#include "noxtls-lib/common/noxtls_version.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "noxtls-lib/pkc/rsa/noxtls_bignum.h"

#define PRIME_MAX_BYTES 512U   /* Up to 4096 bits */
#define PRIME_MAX_DEC   1300U  /* ceil(4096 * log10(2)) + slack */

void print_usage(const uint8_t *name);
void print_version(void);

/**
 * @brief Print usage.
 * @param name Parameter.
 */
void print_usage(const uint8_t *name)
{
    const char *prog = (name != NULL) ? (const char *)name : "prime";
    printf("usage: %s [-hex] [-checks <N>] <number> [number...]\n", prog);
    printf("       %s -generate -bits <N> [-safe] [-hex]\n\n", prog);
    printf("Options:\n");
    printf("  -hex          Treat input/output numbers as hexadecimal\n");
    printf("  -checks <N>   Number of Miller-Rabin rounds (default: 40)\n");
    printf("  -generate     Generate a prime number using CSPRNG DRBG\n");
    printf("  -bits <N>     Bit length of generated prime (2..4096; safe: 3..4096)\n");
    printf("  -safe         Generate a safe prime p = 2q + 1 with q prime\n");
    printf("  -v, --version Version information\n");
    printf("  -h, --help    Show this help\n\n");
    printf("Examples:\n");
    printf("  %s 104729 104730\n", prog);
    printf("  %s -hex 19919\n", prog);
    printf("  %s -generate -bits 128\n", prog);
    printf("  %s -generate -bits 128 -safe -hex\n\n", prog);
}

/**
 * @brief Print version.
 */
void print_version(void)
{
    printf("NoxTLS Prime v%s\n", NOXTLS_VERSION_STRING);
    printf("Build %s %s\n", __DATE__, __TIME__);
    printf("Copyright Argenox Technologies LLC. All Rights Reserved.\n");
}

/**
 * @internal
 * @brief Prime hex nibble.
 * @param c Parameter.
 * @return Status code or result value.
 */
static int prime_hex_nibble(char c)
{
    if((c >= '0') && (c <= '9')) {
        return (int)(c - '0');
    }
    if((c >= 'a') && (c <= 'f')) {
        return 10 + (int)(c - 'a');
    }
    if((c >= 'A') && (c <= 'F')) {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

/**
 * @internal
 * @brief Prime parse hex.
 * @param str Parameter.
 * @param out Parameter.
 * @param max_bytes Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int prime_parse_hex(const char *str, uint8_t *out, uint32_t max_bytes, uint32_t *out_len)
{
    const char *p = str;
    size_t slen;
    size_t byte_len;
    size_t i = 0U;
    size_t out_idx = 0U;

    if((str == NULL) || (out == NULL) || (out_len == NULL)) {
        return -1;
    }
    if((p[0] == '0') && ((p[1] == 'x') || (p[1] == 'X'))) {
        p += 2;
    }
    while(*p == '0') {
        p++;
    }
    if(*p == '\0') {
        if((str[0] == '\0') || ((str[0] == '0') && ((str[1] == 'x') || (str[1] == 'X')) && (str[2] == '\0'))) {
            return -1;
        }
        out[0] = 0U;
        *out_len = 1U;
        return 0;
    }

    slen = strlen(p);
    byte_len = (slen + 1U) / 2U;
    if(byte_len > (size_t)max_bytes) {
        return -1;
    }

    if((slen & 1U) != 0U) {
        int hi = prime_hex_nibble(p[0]);
        if(hi < 0) {
            return -1;
        }
        out[out_idx++] = (uint8_t)hi;
        i = 1U;
    }
    while(i < slen) {
        int hi = prime_hex_nibble(p[i]);
        int lo = prime_hex_nibble(p[i + 1U]);
        if((hi < 0) || (lo < 0)) {
            return -1;
        }
        out[out_idx++] = (uint8_t)(((uint32_t)hi << 4U) | (uint32_t)lo);
        i += 2U;
    }
    *out_len = (uint32_t)out_idx;
    return 0;
}

/**
 * @internal
 * @brief Prime parse dec.
 * @param str Parameter.
 * @param out Parameter.
 * @param max_bytes Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int prime_parse_dec(const char *str, uint8_t *out, uint32_t max_bytes, uint32_t *out_len)
{
    uint8_t le[PRIME_MAX_BYTES];
    uint32_t le_len = 1U;
    const char *p = str;
    uint32_t i;

    if((str == NULL) || (str[0] == '\0') || (out == NULL) || (out_len == NULL)) {
        return -1;
    }
    if(max_bytes > PRIME_MAX_BYTES) {
        max_bytes = PRIME_MAX_BYTES;
    }
    memset(le, 0, sizeof(le));

    while(*p != '\0') {
        uint32_t carry;
        if((*p < '0') || (*p > '9')) {
            return -1;
        }
        carry = (uint32_t)(*p - '0');
        for(i = 0U; i < le_len; i += 1U) {
            uint32_t acc = ((uint32_t)le[i] * 10U) + carry;
            le[i] = (uint8_t)(acc & 0xFFU);
            carry = acc >> 8U;
        }
        while(carry > 0U) {
            if(le_len >= max_bytes) {
                return -1;
            }
            le[le_len++] = (uint8_t)(carry & 0xFFU);
            carry >>= 8U;
        }
        p++;
    }

    while((le_len > 1U) && (le[le_len - 1U] == 0U)) {
        le_len -= 1U;
    }
    for(i = 0U; i < le_len; i += 1U) {
        out[i] = le[le_len - 1U - i];
    }
    *out_len = le_len;
    return 0;
}

/**
 * @internal
 * @brief Prime format hex.
 * @param num Parameter.
 * @param len Parameter.
 * @param out Parameter.
 * @param out_cap Parameter.
 */
static void prime_format_hex(const uint8_t *num, uint32_t len, char *out, size_t out_cap)
{
    static const char hex_chars[] = "0123456789ABCDEF";
    uint32_t start = 0U;
    size_t pos = 0U;
    uint32_t i;

    while((start < len) && (num[start] == 0U)) {
        start += 1U;
    }
    if(start == len) {
        if(out_cap >= 2U) {
            out[0] = '0';
            out[1] = '\0';
        }
        return;
    }

    for(i = start; i < len; i += 1U) {
        uint8_t b = num[i];
        if((i == start) && ((b >> 4U) == 0U)) {
            if(pos + 1U < out_cap) {
                out[pos++] = hex_chars[b & 0x0FU];
            }
        } else {
            if(pos + 2U < out_cap) {
                out[pos++] = hex_chars[(b >> 4U) & 0x0FU];
                out[pos++] = hex_chars[b & 0x0FU];
            }
        }
    }
    if(out_cap > 0U) {
        out[pos] = '\0';
    }
}

/**
 * @internal
 * @brief Prime format dec.
 * @param num Parameter.
 * @param len Parameter.
 * @param out Parameter.
 * @param out_cap Parameter.
 */
static void prime_format_dec(const uint8_t *num, uint32_t len, char *out, size_t out_cap)
{
    uint8_t work[PRIME_MAX_BYTES];
    char rev[PRIME_MAX_DEC];
    size_t rev_len = 0U;
    uint32_t start = 0U;
    uint32_t i;

    if((out == NULL) || (out_cap == 0U)) {
        return;
    }
    if(len > PRIME_MAX_BYTES) {
        out[0] = '\0';
        return;
    }
    memcpy(work, num, (size_t)len);

    while((start < len) && (work[start] == 0U)) {
        start += 1U;
    }
    if(start == len) {
        if(out_cap >= 2U) {
            out[0] = '0';
            out[1] = '\0';
        } else {
            out[0] = '\0';
        }
        return;
    }

    while(start < len) {
        uint32_t rem = 0U;
        for(i = start; i < len; i += 1U) {
            uint32_t acc = (rem << 8U) | (uint32_t)work[i];
            work[i] = (uint8_t)(acc / 10U);
            rem = acc % 10U;
        }
        if(rev_len < sizeof(rev)) {
            rev[rev_len++] = (char)('0' + rem);
        }
        while((start < len) && (work[start] == 0U)) {
            start += 1U;
        }
    }

    if(rev_len >= out_cap) {
        rev_len = out_cap - 1U;
    }
    for(i = 0U; i < (uint32_t)rev_len; i += 1U) {
        out[i] = rev[rev_len - 1U - i];
    }
    out[rev_len] = '\0';
}

/**
 * @internal
 * @brief Prime parse u32.
 * @param s Parameter.
 * @param val Parameter.
 * @return Status code or result value.
 */
static int prime_parse_u32(const char *s, uint32_t *val)
{
    char *end = NULL;
    unsigned long v;

    if((s == NULL) || (s[0] == '\0') || (s[0] == '-') || (val == NULL)) {
        return -1;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if((errno != 0) || (end == s) || (*end != '\0') || (v > (unsigned long)UINT32_MAX)) {
        return -1;
    }
    *val = (uint32_t)v;
    return 0;
}

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    int hex_mode = 0;
    int generate_mode = 0;
    int safe_mode = 0;
    uint32_t bits = 0U;
    int32_t checks = 40;
    int arg_idx = 1;
    int first_num_idx = -1;

    if(argc < 2) {
        print_usage((const uint8_t *)argv[0]);
        return 1;
    }

    while(arg_idx < argc) {
        const char *arg = argv[arg_idx];
        if((strcmp(arg, "-h") == 0) || (strcmp(arg, "--help") == 0)) {
            print_usage((const uint8_t *)argv[0]);
            return 0;
        } else if((strcmp(arg, "-v") == 0) || (strcmp(arg, "--version") == 0)) {
            print_version();
            return 0;
        } else if(strcmp(arg, "-hex") == 0) {
            hex_mode = 1;
            arg_idx++;
        } else if(strcmp(arg, "-generate") == 0) {
            generate_mode = 1;
            arg_idx++;
        } else if(strcmp(arg, "-safe") == 0) {
            safe_mode = 1;
            arg_idx++;
        } else if(strcmp(arg, "-bits") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -bits requires a bit length\n");
                return 1;
            }
            if(prime_parse_u32(argv[arg_idx + 1], &bits) != 0) {
                fprintf(stderr, "Error: invalid bit length '%s'\n", argv[arg_idx + 1]);
                return 1;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "-checks") == 0) {
            uint32_t cval = 0U;
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -checks requires a round count\n");
                return 1;
            }
            if((prime_parse_u32(argv[arg_idx + 1], &cval) != 0) || (cval == 0U) || (cval > 1000U)) {
                fprintf(stderr, "Error: invalid -checks value '%s'\n", argv[arg_idx + 1]);
                return 1;
            }
            checks = (int32_t)cval;
            arg_idx += 2;
        } else if(arg[0] == '-') {
            fprintf(stderr, "Error: unknown option '%s'\n", arg);
            return 1;
        } else {
            first_num_idx = arg_idx;
            break;
        }
    }

#if !NOXTLS_FEATURE_RSA
    (void)hex_mode;
    (void)generate_mode;
    (void)safe_mode;
    (void)bits;
    (void)checks;
    (void)first_num_idx;
    fprintf(stderr, "Error: prime operations require NOXTLS_FEATURE_RSA\n");
    return 1;
#else
    if(generate_mode != 0) {
        uint8_t buf[PRIME_MAX_BYTES];
        uint32_t byte_len;
        char text[PRIME_MAX_DEC];
        noxtls_return_t rc;

        if(bits == 0U) {
            fprintf(stderr, "Error: -generate requires -bits <N>\n");
            return 1;
        }
        if((bits < 2U) || (bits > 4096U) || ((safe_mode != 0) && (bits < 3U))) {
            fprintf(stderr, "Error: -bits must be in range %u..4096\n",
                    (safe_mode != 0) ? 3U : 2U);
            return 1;
        }
        byte_len = (bits + 7U) / 8U;
        rc = noxtls_bn_generate_prime(buf, byte_len, bits, safe_mode);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: prime generation failed (rc=%u)\n", (unsigned int)rc);
            return 1;
        }
        if(hex_mode != 0) {
            prime_format_hex(buf, byte_len, text, sizeof(text));
        } else {
            prime_format_dec(buf, byte_len, text, sizeof(text));
        }
        printf("%s\n", text);
        noxtls_secure_zero(buf, sizeof(buf));
        return 0;
    }

    if(first_num_idx < 0) {
        fprintf(stderr, "Error: no number specified\n");
        print_usage((const uint8_t *)argv[0]);
        return 1;
    }

    for(arg_idx = first_num_idx; arg_idx < argc; arg_idx++) {
        uint8_t num[PRIME_MAX_BYTES];
        uint32_t num_len = 0U;
        char display[PRIME_MAX_DEC];
        int parse_rc;
        int32_t is_p;

        if(hex_mode != 0) {
            parse_rc = prime_parse_hex(argv[arg_idx], num, PRIME_MAX_BYTES, &num_len);
        } else {
            parse_rc = prime_parse_dec(argv[arg_idx], num, PRIME_MAX_BYTES, &num_len);
        }
        if(parse_rc != 0) {
            fprintf(stderr, "Error: invalid %s number '%s'\n",
                    (hex_mode != 0) ? "hex" : "decimal", argv[arg_idx]);
            return 1;
        }

        is_p = noxtls_bn_is_prime(num, num_len, checks);
        if(is_p < 0) {
            fprintf(stderr, "Error: primality test failed for '%s'\n", argv[arg_idx]);
            return 1;
        }

        if(hex_mode != 0) {
            prime_format_hex(num, num_len, display, sizeof(display));
        } else {
            prime_format_dec(num, num_len, display, sizeof(display));
        }
        printf("%s %s\n", display, (is_p != 0) ? "is prime" : "is not prime");
    }

    return 0;
#endif
}
