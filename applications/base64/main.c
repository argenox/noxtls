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
* Summary: Base64 / Base64url Encode & Decode Utility
*
*****************************************************************************/

/**
 * @file main.c
 * @brief OpenSSL-compatible Base64 / Base64url encode and decode CLI utility.
 * @defgroup noxtls_app_base64 Base64 utility
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy) */
#include "noxtls_config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "noxtls-lib/common/noxtls_version.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "noxtls-lib/common/string_common.h"
#include "base64.h"

/* Application-private static workspace (per project policy). */
static uint8_t g_app_workspace[NOXTLS_APP_STATIC_BUFFER_SIZE];
static size_t  g_app_workspace_off = 0U;
#define APP_WORKSPACE_ALIGN ((size_t)16U)

static void *app_workspace_alloc(size_t n)
{
    size_t off = (g_app_workspace_off + (APP_WORKSPACE_ALIGN - 1U)) &
                 ~(APP_WORKSPACE_ALIGN - 1U);
    if((n == 0U) || (off > sizeof(g_app_workspace)) ||
       (n > (sizeof(g_app_workspace) - off))) {
        return NULL;
    }
    g_app_workspace_off = off + n;
    return &g_app_workspace[off];
}

/**
 * @internal
 * @brief App workspace free.
 * @param p Parameter.
 */
static void app_workspace_free(void *p)
{
    (void)p;
}

/**
 * @internal
 * @brief App workspace reset.
 */
static void app_workspace_reset(void)
{
    if(g_app_workspace_off > 0U) {
        noxtls_secure_zero(g_app_workspace, g_app_workspace_off);
    }
    g_app_workspace_off = 0U;
}

#undef malloc
#undef free
#define malloc(n) app_workspace_alloc(n)
#define free(p)   app_workspace_free(p)

#define B64_ENC_CHUNK_IN  3072U  /* Multiple of 3 and yields 4096 chars (multiple of 64) */
#define B64_ENC_CHUNK_OUT 4096U
#define B64_DEC_CHUNK_IN  4096U  /* Multiple of 4 */
#define B64_DEC_CHUNK_OUT 3072U
#define B64_LINE_WRAP     64U

void print_usage(const uint8_t *name);
void print_version(void);

/**
 * @brief Print usage.
 * @param name Parameter.
 */
void print_usage(const uint8_t *name)
{
    const char *prog = (name != NULL) ? (const char *)name : "base64";
    printf("usage: %s [options] [input]\n\n", prog);
    printf("Options:\n");
    printf("  -e            Encode input to Base64 (default)\n");
    printf("  -d            Decode Base64 input\n");
    printf("  -D            Decode Base64 input and print uppercase hex (legacy)\n");
    printf("  -in <file>    Read input from file (use '-' for stdin)\n");
    printf("  -f <file>     Alias for -in <file>\n");
    printf("  -out <file>   Write output to file (use '-' for stdout)\n");
    printf("  -o <file>     Alias for -out <file>\n");
    printf("  -A            Single-line output (disable 64-char line wrapping)\n");
    printf("  -url          Use RFC 4648 base64url (unpadded, '-' and '_')\n");
    printf("  -s <string>   Encode literal string (legacy)\n");
    printf("  -x <hex>      Encode hexadecimal bytes (legacy)\n");
    printf("  -v, --version Version information\n");
    printf("  -h, --help    Show this help\n\n");
    printf("Examples:\n");
    printf("  echo -n \"hello\" | %s\n", prog);
    printf("  echo -n \"hello\" | %s -A\n", prog);
    printf("  %s -in data.bin -out data.b64\n", prog);
    printf("  %s -d -in data.b64 -out data.bin\n", prog);
    printf("  %s -url \"hello\"\n\n", prog);
}

/**
 * @brief Print version.
 */
void print_version(void)
{
    printf("NoxTLS Base64 v%s\n", NOXTLS_VERSION_STRING);
    printf("Build %s %s\n", __DATE__, __TIME__);
    printf("Copyright Argenox Technologies LLC. All Rights Reserved.\n");
}

/**
 * @internal
 * @brief B64 write wrapped.
 * @param out Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @param single_line Parameter.
 * @param col Parameter.
 * @return Status code or result value.
 */
static int b64_write_wrapped(FILE *out, const uint8_t *data, uint32_t len, int single_line, uint32_t *col)
{
    uint32_t pos = 0U;

    if(single_line != 0) {
        if((len > 0U) && (fwrite(data, 1U, (size_t)len, out) != (size_t)len)) {
            return -1;
        }
        return 0;
    }

    while(pos < len) {
        uint32_t room = B64_LINE_WRAP - *col;
        uint32_t take = len - pos;
        if(take > room) {
            take = room;
        }
        if(fwrite(data + pos, 1U, (size_t)take, out) != (size_t)take) {
            return -1;
        }
        pos += take;
        *col += take;
        if(*col >= B64_LINE_WRAP) {
            if(fputc('\n', out) == EOF) {
                return -1;
            }
            *col = 0U;
        }
    }
    return 0;
}

/**
 * @internal
 * @brief B64 write hex upper.
 * @param out Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int b64_write_hex_upper(FILE *out, const uint8_t *data, uint32_t len)
{
    static const char hex_upper[] = "0123456789ABCDEF";
    uint32_t i = 0U;
    for(i = 0U; i < len; i += 1U) {
        if((fputc(hex_upper[(data[i] >> 4U) & 0x0FU], out) == EOF) ||
           (fputc(hex_upper[data[i] & 0x0FU], out) == EOF)) {
            return -1;
        }
    }
    return 0;
}

/**
 * @internal
 * @brief B64 encode buffer.
 * @param data Parameter.
 * @param len Parameter.
 * @param out Parameter.
 * @param url_mode Parameter.
 * @param single_line Parameter.
 * @return Status code or result value.
 */
static int b64_encode_buffer(const uint8_t *data, uint32_t len, FILE *out, int url_mode, int single_line)
{
    uint32_t out_cap;
    uint8_t *encoded;
    int32_t enc_len;
    uint32_t col = 0U;

    if(len == 0U) {
        return 0;
    }
    if(len > BASE64_MAX_ENCODE_INPUT_LEN) {
        fprintf(stderr, "Error: input too large\n");
        return -1;
    }

    /* Exact output size: ((len + 2) / 3) * 4 + 1 (NUL slack). */
    out_cap = (((len + 2U) / 3U) * 4U) + 1U;
    encoded = (uint8_t *)malloc((size_t)out_cap);
    if(encoded == NULL) {
        fprintf(stderr, "Error: memory allocation failed\n");
        return -1;
    }

    if(url_mode != 0) {
        enc_len = noxtls_base64url_encode(data, len, encoded, out_cap);
    } else {
        enc_len = noxtls_base64_encode_ex(data, len, encoded, out_cap);
    }
    if(enc_len < 0) {
        fprintf(stderr, "Error: Base64 encoding failed\n");
        free(encoded);
        return -1;
    }

    if(b64_write_wrapped(out, encoded, (uint32_t)enc_len, single_line, &col) != 0) {
        fprintf(stderr, "Error: failed to write output\n");
        free(encoded);
        return -1;
    }
    if((single_line == 0) && (col > 0U)) {
        if(fputc('\n', out) == EOF) {
            free(encoded);
            return -1;
        }
    }
    free(encoded);
    return 0;
}

/**
 * @internal
 * @brief B64 encode stream.
 * @param in Parameter.
 * @param out Parameter.
 * @param url_mode Parameter.
 * @param single_line Parameter.
 * @return Status code or result value.
 */
static int b64_encode_stream(FILE *in, FILE *out, int url_mode, int single_line)
{
    uint8_t in_buf[B64_ENC_CHUNK_IN];
    uint8_t out_buf[B64_ENC_CHUNK_OUT + 4U];
    uint32_t col = 0U;
    uint32_t total_out = 0U;

    for(;;) {
        size_t n = 0U;
        while(n < B64_ENC_CHUNK_IN) {
            size_t got = fread(in_buf + n, 1U, B64_ENC_CHUNK_IN - n, in);
            n += got;
            if(got == 0U) {
                break;
            }
        }
        if(ferror(in) != 0) {
            fprintf(stderr, "Error: failed reading input\n");
            return -1;
        }
        if(n == 0U) {
            break;
        }

        int32_t enc_len = (url_mode != 0)
            ? noxtls_base64url_encode(in_buf, (uint32_t)n, out_buf, (uint32_t)sizeof(out_buf))
            : noxtls_base64_encode_ex(in_buf, (uint32_t)n, out_buf, (uint32_t)sizeof(out_buf));
        if(enc_len < 0) {
            fprintf(stderr, "Error: Base64 encoding failed\n");
            return -1;
        }
        if(b64_write_wrapped(out, out_buf, (uint32_t)enc_len, single_line, &col) != 0) {
            fprintf(stderr, "Error: failed writing output\n");
            return -1;
        }
        total_out += (uint32_t)enc_len;
        if(n < B64_ENC_CHUNK_IN) {
            break;
        }
    }

    if((single_line == 0) && (total_out > 0U) && (col > 0U)) {
        if(fputc('\n', out) == EOF) {
            return -1;
        }
    }
    return 0;
}

/**
 * @internal
 * @brief B64 is ws.
 * @param ch Parameter.
 * @return Status code or result value.
 */
static int b64_is_ws(uint8_t ch)
{
    return (ch == (uint8_t)' ') || (ch == (uint8_t)'\t') ||
           (ch == (uint8_t)'\r') || (ch == (uint8_t)'\n');
}

/**
 * @internal
 * @brief B64 decode chunk.
 * @param in Parameter.
 * @param len Parameter.
 * @param out Parameter.
 * @param url_mode Parameter.
 * @param hex_out Parameter.
 * @return Status code or result value.
 */
static int b64_decode_chunk(const uint8_t *in, uint32_t len, FILE *out, int url_mode, int hex_out)
{
    uint8_t dec_buf[B64_DEC_CHUNK_OUT + 4U];
    int32_t dec_len;

    if(len == 0U) {
        return 0;
    }
    if(url_mode != 0) {
        dec_len = noxtls_base64url_decode(in, len, dec_buf, (uint32_t)sizeof(dec_buf));
    } else {
        dec_len = noxtls_base64_decode_ex(in, len, dec_buf, (uint32_t)sizeof(dec_buf));
    }
    if(dec_len < 0) {
        fprintf(stderr, "Error: invalid Base64 input\n");
        return -1;
    }
    if(dec_len > 0) {
        if(hex_out != 0) {
            if(b64_write_hex_upper(out, dec_buf, (uint32_t)dec_len) != 0) {
                return -1;
            }
        } else {
            if(fwrite(dec_buf, 1U, (size_t)dec_len, out) != (size_t)dec_len) {
                fprintf(stderr, "Error: failed writing output\n");
                return -1;
            }
        }
    }
    return 0;
}

/**
 * @internal
 * @brief B64 decode stream.
 * @param in Parameter.
 * @param out Parameter.
 * @param url_mode Parameter.
 * @param hex_out Parameter.
 * @return Status code or result value.
 */
static int b64_decode_stream(FILE *in, FILE *out, int url_mode, int hex_out)
{
    uint8_t raw_buf[B64_DEC_CHUNK_IN];
    uint8_t clean_buf[B64_DEC_CHUNK_IN];
    uint32_t clean_len = 0U;
    int saw_pad = 0;

    for(;;) {
        size_t got = fread(raw_buf, 1U, sizeof(raw_buf), in);
        size_t i = 0U;

        if(ferror(in) != 0) {
            fprintf(stderr, "Error: failed reading input\n");
            return -1;
        }
        for(i = 0U; i < got; i += 1U) {
            uint8_t ch = raw_buf[i];
            if(b64_is_ws(ch) != 0) {
                continue;
            }
            if((saw_pad != 0) && (ch != (uint8_t)'=')) {
                fprintf(stderr, "Error: trailing data after Base64 padding\n");
                return -1;
            }
            if(ch == (uint8_t)'=') {
                saw_pad = 1;
            }
            clean_buf[clean_len++] = ch;
            if(clean_len == B64_DEC_CHUNK_IN) {
                if(b64_decode_chunk(clean_buf, clean_len, out, url_mode, hex_out) != 0) {
                    return -1;
                }
                clean_len = 0U;
            }
        }
        if(got == 0U) {
            break;
        }
    }

    if(clean_len > 0U) {
        if(b64_decode_chunk(clean_buf, clean_len, out, url_mode, hex_out) != 0) {
            return -1;
        }
    }
    if(hex_out != 0) {
        if(fputc('\n', out) == EOF) {
            return -1;
        }
    }
    return 0;
}

/**
 * @internal
 * @brief B64 decode buffer.
 * @param data Parameter.
 * @param len Parameter.
 * @param out Parameter.
 * @param url_mode Parameter.
 * @param hex_out Parameter.
 * @return Status code or result value.
 */
static int b64_decode_buffer(const uint8_t *data, uint32_t len, FILE *out, int url_mode, int hex_out)
{
    uint32_t clean_len = 0U;
    uint8_t *clean;
    uint32_t out_cap;
    uint8_t *decoded;
    int32_t dec_len;
    uint32_t i = 0U;

    clean = (uint8_t *)malloc((size_t)len + 1U);
    if(clean == NULL) {
        fprintf(stderr, "Error: memory allocation failed\n");
        return -1;
    }
    for(i = 0U; i < len; i += 1U) {
        if(b64_is_ws(data[i]) == 0) {
            clean[clean_len++] = data[i];
        }
    }
    if(clean_len == 0U) {
        free(clean);
        if(hex_out != 0) {
            (void)fputc('\n', out);
        }
        return 0;
    }

    out_cap = (((clean_len + 3U) / 4U) * 3U) + 4U;
    decoded = (uint8_t *)malloc((size_t)out_cap);
    if(decoded == NULL) {
        fprintf(stderr, "Error: memory allocation failed\n");
        free(clean);
        return -1;
    }

    if(url_mode != 0) {
        dec_len = noxtls_base64url_decode(clean, clean_len, decoded, out_cap);
    } else {
        dec_len = noxtls_base64_decode_ex(clean, clean_len, decoded, out_cap);
    }
    free(clean);

    if(dec_len < 0) {
        fprintf(stderr, "Error: invalid Base64 input\n");
        free(decoded);
        return -1;
    }
    if(dec_len > 0) {
        if(hex_out != 0) {
            if(b64_write_hex_upper(out, decoded, (uint32_t)dec_len) != 0) {
                free(decoded);
                return -1;
            }
        } else {
            if(fwrite(decoded, 1U, (size_t)dec_len, out) != (size_t)dec_len) {
                fprintf(stderr, "Error: failed writing output\n");
                free(decoded);
                return -1;
            }
        }
    }
    if(hex_out != 0) {
        if(fputc('\n', out) == EOF) {
            free(decoded);
            return -1;
        }
    }
    free(decoded);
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
    int decode_mode = 0;
    int hex_output = 0;
    int single_line = 0;
    int url_mode = 0;
    int input_is_hex = 0;
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *literal_input = NULL;
    int arg_idx = 1;
    FILE *in_fp = NULL;
    FILE *out_fp = NULL;
    int rc = 1;

    app_workspace_reset();

    while(arg_idx < argc) {
        const char *arg = argv[arg_idx];
        if((strcmp(arg, "-h") == 0) || (strcmp(arg, "--help") == 0)) {
            print_usage((const uint8_t *)argv[0]);
            app_workspace_reset();
            return 0;
        } else if((strcmp(arg, "-v") == 0) || (strcmp(arg, "--version") == 0)) {
            print_version();
            app_workspace_reset();
            return 0;
        } else if(strcmp(arg, "-e") == 0) {
            decode_mode = 0;
            hex_output = 0;
            arg_idx++;
        } else if(strcmp(arg, "-d") == 0) {
            decode_mode = 1;
            arg_idx++;
        } else if(strcmp(arg, "-D") == 0) {
            decode_mode = 1;
            hex_output = 1;
            arg_idx++;
        } else if(strcmp(arg, "-A") == 0) {
            single_line = 1;
            arg_idx++;
        } else if(strcmp(arg, "-url") == 0) {
            url_mode = 1;
            arg_idx++;
        } else if((strcmp(arg, "-in") == 0) || (strcmp(arg, "-f") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a file path\n", arg);
                goto done;
            }
            in_path = argv[arg_idx + 1];
            arg_idx += 2;
        } else if((strcmp(arg, "-out") == 0) || (strcmp(arg, "-o") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a file path\n", arg);
                goto done;
            }
            out_path = argv[arg_idx + 1];
            arg_idx += 2;
        } else if(strcmp(arg, "-s") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -s requires a string argument\n");
                goto done;
            }
            decode_mode = 0;
            input_is_hex = 0;
            literal_input = argv[arg_idx + 1];
            arg_idx += 2;
        } else if(strcmp(arg, "-x") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -x requires a hex argument\n");
                goto done;
            }
            decode_mode = 0;
            input_is_hex = 1;
            literal_input = argv[arg_idx + 1];
            arg_idx += 2;
        } else if(strcmp(arg, "--") == 0) {
            arg_idx++;
            if(arg_idx < argc) {
                literal_input = argv[arg_idx];
                arg_idx++;
            }
            break;
        } else if((arg[0] == '-') && (arg[1] != '\0')) {
            fprintf(stderr, "Error: unknown option '%s'\n", arg);
            goto done;
        } else {
            if(strcmp(arg, "-") == 0) {
                in_path = "-";
            } else {
                literal_input = arg;
            }
            arg_idx++;
        }
    }

    if((out_path != NULL) && (strcmp(out_path, "-") != 0)) {
        out_fp = fopen(out_path, "wb");
        if(out_fp == NULL) {
            fprintf(stderr, "Error: cannot open output file '%s'\n", out_path);
            goto done;
        }
    } else {
        out_fp = stdout;
#ifdef _WIN32
        (void)_setmode(_fileno(stdout), _O_BINARY);
#endif
    }

    if(literal_input != NULL) {
        size_t in_len = strlen(literal_input);
        if(in_len > (size_t)UINT32_MAX) {
            fprintf(stderr, "Error: input too large\n");
            goto done;
        }
        if(decode_mode != 0) {
            if(b64_decode_buffer((const uint8_t *)literal_input, (uint32_t)in_len,
                                 out_fp, url_mode, hex_output) != 0) {
                goto done;
            }
        } else if(input_is_hex != 0) {
            uint32_t bin_len;
            uint8_t *bin_buf;
            int parsed;
            if((in_len % 2U) != 0U) {
                fprintf(stderr, "Error: hex input must have even length\n");
                goto done;
            }
            bin_len = (uint32_t)(in_len / 2U);
            bin_buf = (uint8_t *)malloc((bin_len == 0U) ? 1U : (size_t)bin_len);
            if(bin_buf == NULL) {
                fprintf(stderr, "Error: memory allocation failed\n");
                goto done;
            }
            parsed = noxtls_hex_string_to_bytes((const uint8_t *)literal_input, bin_buf, bin_len);
            if((parsed < 0) || ((uint32_t)parsed != bin_len)) {
                fprintf(stderr, "Error: invalid hexadecimal input\n");
                free(bin_buf);
                goto done;
            }
            if(b64_encode_buffer(bin_buf, bin_len, out_fp, url_mode, single_line) != 0) {
                free(bin_buf);
                goto done;
            }
            free(bin_buf);
        } else {
            if(b64_encode_buffer((const uint8_t *)literal_input, (uint32_t)in_len,
                                 out_fp, url_mode, single_line) != 0) {
                goto done;
            }
        }
        rc = 0;
        goto done;
    }

    if((in_path != NULL) && (strcmp(in_path, "-") != 0)) {
        in_fp = fopen(in_path, "rb");
        if(in_fp == NULL) {
            fprintf(stderr, "Error: cannot open input file '%s'\n", in_path);
            goto done;
        }
    } else {
        in_fp = stdin;
#ifdef _WIN32
        (void)_setmode(_fileno(stdin), _O_BINARY);
#endif
    }

    if(decode_mode != 0) {
        if(b64_decode_stream(in_fp, out_fp, url_mode, hex_output) != 0) {
            goto done;
        }
    } else {
        if(b64_encode_stream(in_fp, out_fp, url_mode, single_line) != 0) {
            goto done;
        }
    }
    rc = 0;

done:
    if((in_fp != NULL) && (in_fp != stdin)) {
        (void)fclose(in_fp);
    }
    if((out_fp != NULL) && (out_fp != stdout)) {
        (void)fclose(out_fp);
    } else if(out_fp == stdout) {
        (void)fflush(stdout);
    }
    app_workspace_reset();
    return rc;
}
