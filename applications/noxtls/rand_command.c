/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    rand_command.c
* Summary: OpenSSL-compatible `noxtls rand` CSPRNG command
*
*****************************************************************************/

#include "noxtls_config.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "rand_command.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "noxtls-lib/drbg/noxtls_drbg.h"
#include "utility/base64.h"

#define RAND_CHUNK_BYTES 3072U  /* Divisible by 3 and <= DRBG_MAX_BITS_PER_REQUEST / 8 */
#define RAND_B64_LINE    64U

typedef enum {
    RAND_FMT_RAW = 0,
    RAND_FMT_HEX,
    RAND_FMT_BASE64
} rand_fmt_t;

/**
 * @brief Print rand usage.
 */
void print_rand_usage(void)
{
    printf("usage: noxtls rand [-hex | -base64] [-out <file>] <numbytes>\n\n");
    printf("Options:\n");
    printf("  -hex            Output random bytes as lowercase hexadecimal\n");
    printf("  -base64         Output random bytes as Base64\n");
    printf("  -out, -o <file> Write output to file (default: stdout)\n");
    printf("  -h, --help      Show this help\n\n");
    printf("Examples:\n");
    printf("  noxtls rand -hex 32\n");
    printf("  noxtls rand -base64 24\n");
    printf("  noxtls rand -out random.bin 64\n\n");
}

/**
 * @internal
 * @brief Parse num bytes.
 * @param s Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
static int parse_num_bytes(const char *s, size_t *out)
{
    char *end = NULL;
    unsigned long long v;

    if((s == NULL) || (s[0] == '\0') || (s[0] == '-') || (out == NULL)) {
        return -1;
    }
    errno = 0;
    v = strtoull(s, &end, 10);
    if((errno != 0) || (end == s) || (*end != '\0') || (v == 0ULL) || (v > (unsigned long long)SIZE_MAX)) {
        return -1;
    }
    *out = (size_t)v;
    return 0;
}

/**
 * @brief Noxtls rand command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int noxtls_rand_command(int argc, uint8_t **argv)
{
    rand_fmt_t fmt = RAND_FMT_RAW;
    const char *out_path = NULL;
    const char *num_arg = NULL;
    size_t total_bytes = 0U;
    size_t remaining;
    FILE *out_fp = NULL;
    drbg_state_t drbg;
    int drbg_ready = 0;
    uint8_t buf[RAND_CHUNK_BYTES];
    uint8_t b64_buf[4100U];
    uint32_t b64_col = 0U;
    int arg_idx = 0;
    int rc = 1;
    static const uint8_t pers[] = "noxtls-cli-rand";
    static const char hex_chars[] = "0123456789abcdef";

    if((argc <= 0) || (argv == NULL)) {
        print_rand_usage();
        return 1;
    }

    while(arg_idx < argc) {
        const char *arg = (const char *)argv[arg_idx];
        if((strcmp(arg, "-h") == 0) || (strcmp(arg, "--help") == 0) || (strcmp(arg, "help") == 0)) {
            print_rand_usage();
            return 0;
        } else if(strcmp(arg, "-hex") == 0) {
            fmt = RAND_FMT_HEX;
            arg_idx++;
        } else if(strcmp(arg, "-base64") == 0) {
            fmt = RAND_FMT_BASE64;
            arg_idx++;
        } else if((strcmp(arg, "-out") == 0) || (strcmp(arg, "-o") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a file path\n", arg);
                return 1;
            }
            out_path = (const char *)argv[arg_idx + 1];
            arg_idx += 2;
        } else if(arg[0] == '-') {
            fprintf(stderr, "Error: unknown option '%s'\n", arg);
            return 1;
        } else if(num_arg == NULL) {
            num_arg = arg;
            arg_idx++;
        } else {
            fprintf(stderr, "Error: unexpected argument '%s'\n", arg);
            return 1;
        }
    }

    if((num_arg == NULL) || (parse_num_bytes(num_arg, &total_bytes) != 0)) {
        fprintf(stderr, "Error: positive byte count <numbytes> is required\n");
        return 1;
    }

    memset(&drbg, 0, sizeof(drbg));
    if(drbg_instantiate(&drbg, DRBG_AES256, NULL, 0U, NULL, 0U, pers, (uint32_t)(sizeof(pers) - 1U)) !=
       NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: failed to initialize CSPRNG DRBG\n");
        return 1;
    }
    drbg_ready = 1;

    if((out_path != NULL) && (strcmp(out_path, "-") != 0)) {
        out_fp = fopen(out_path, "wb");
        if(out_fp == NULL) {
            fprintf(stderr, "Error: cannot open output file '%s'\n", out_path);
            goto cleanup;
        }
    } else {
        out_fp = stdout;
#ifdef _WIN32
        (void)_setmode(_fileno(stdout), _O_BINARY);
#endif
    }

    remaining = total_bytes;
    while(remaining > 0U) {
        uint32_t chunk = (remaining > (size_t)RAND_CHUNK_BYTES)
            ? RAND_CHUNK_BYTES
            : (uint32_t)remaining;
        if(drbg_generate(&drbg, buf, chunk * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: CSPRNG generation failed\n");
            goto cleanup;
        }

        if(fmt == RAND_FMT_RAW) {
            if(fwrite(buf, 1U, (size_t)chunk, out_fp) != (size_t)chunk) {
                fprintf(stderr, "Error: failed writing output\n");
                goto cleanup;
            }
        } else if(fmt == RAND_FMT_HEX) {
            uint32_t i;
            for(i = 0U; i < chunk; i += 1U) {
                if((fputc(hex_chars[(buf[i] >> 4U) & 0x0FU], out_fp) == EOF) ||
                   (fputc(hex_chars[buf[i] & 0x0FU], out_fp) == EOF)) {
                    fprintf(stderr, "Error: failed writing output\n");
                    goto cleanup;
                }
            }
        } else {
            int32_t enc_len = noxtls_base64_encode_ex(buf, chunk, b64_buf, (uint32_t)sizeof(b64_buf));
            uint32_t pos = 0U;
            if(enc_len < 0) {
                fprintf(stderr, "Error: Base64 encoding failed\n");
                goto cleanup;
            }
            while(pos < (uint32_t)enc_len) {
                uint32_t room = RAND_B64_LINE - b64_col;
                uint32_t take = (uint32_t)enc_len - pos;
                if(take > room) {
                    take = room;
                }
                if(fwrite(b64_buf + pos, 1U, (size_t)take, out_fp) != (size_t)take) {
                    fprintf(stderr, "Error: failed writing output\n");
                    goto cleanup;
                }
                pos += take;
                b64_col += take;
                if(b64_col >= RAND_B64_LINE) {
                    if(fputc('\n', out_fp) == EOF) {
                        goto cleanup;
                    }
                    b64_col = 0U;
                }
            }
        }

        remaining -= (size_t)chunk;
    }

    if((fmt == RAND_FMT_HEX) || ((fmt == RAND_FMT_BASE64) && (b64_col > 0U))) {
        if(fputc('\n', out_fp) == EOF) {
            goto cleanup;
        }
    }

    rc = 0;

cleanup:
    noxtls_secure_zero(buf, sizeof(buf));
    noxtls_secure_zero(b64_buf, sizeof(b64_buf));
    if(drbg_ready != 0) {
        (void)noxtls_drbg_uninstantiate(&drbg);
    }
    if((out_fp != NULL) && (out_fp != stdout)) {
        (void)fclose(out_fp);
    } else if(out_fp == stdout) {
        (void)fflush(stdout);
    }
    return rc;
}
