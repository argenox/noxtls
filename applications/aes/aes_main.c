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
* File:    aes_main.c
* Summary: AES Utility Main Application (Encrypt & Decrypt)
*
*****************************************************************************/

/**
 * @file aes_main.c
 * @brief AES encryption/decryption command-line utility (ECB, CBC, CTR, CFB, OFB, XTS, GCM).
 * @defgroup noxtls_app_aes AES utility
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy) */
#include "noxtls_config.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define strcasecmp  _stricmp
#define strncasecmp _strnicmp
#endif

#include "noxtls-lib/common/noxtls_version.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "noxtls-lib/common/string_common.h"
#include "noxtls-lib/mdigest/noxtls_hash.h"
#include "noxtls-lib/encryption/aes/noxtls_aes.h"
#if NOXTLS_FEATURE_AES_GCM
#include "noxtls-lib/encryption/aes/noxtls_aes_gcm.h"
#endif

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
static NOXTLS_UNUSED_ATTR void app_workspace_free(void *p)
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

#define AES_CLI_GCM_IV_LENGTH  12U
#define AES_CLI_GCM_TAG_LENGTH 16U

static uint8_t debug_lvl = 0U;

void print_usage(const uint8_t *name);
void print_version(void);

/**
 * @brief Print usage.
 * @param name Parameter.
 */
void print_usage(const uint8_t *name)
{
    const char *prog = (name != NULL) ? (const char *)name : "aes";
    printf("usage: %s <128|192|256> [options] [data...]\n\n", prog);
    printf("Options:\n");
    printf("  -k <hex_key>    Encryption key in hexadecimal (required)\n");
    printf("  -m <mode>       Cipher mode: ecb, cbc, ctr, cfb, ofb, xts, gcm (default: ecb)\n");
    printf("  -i <hex_iv>     IV/tweak (16B) or GCM nonce (12B) in hexadecimal\n");
    printf("  -d              Decrypt mode (default: encrypt)\n");
    printf("  --tag <hex>     16-byte GCM authentication tag for decrypt (default: last 16B)\n");
    printf("  -h              After algorithm: interpret input data as hexadecimal\n");
    printf("  -f <file>       Read input from file\n");
    printf("  -s <offset>     Start processing at byte offset when using -f\n");
    printf("  -o <file>       Write binary output to file when using -f\n");
    printf("  -D, --debug     Enable debug output\n");
    printf("  -v, --version   Version information\n");
    printf("  --help          Show this help\n\n");
    printf("Key Sizes:\n");
    printf("  128: 16 bytes (32 hex chars)\n");
    printf("  192: 24 bytes (48 hex chars)\n");
    printf("  256: 32 bytes (64 hex chars)\n\n");
}

/**
 * @brief Print version.
 */
void print_version(void)
{
    printf("NoxTLS AES v%s\n", NOXTLS_VERSION_STRING);
    printf("Build %s %s\n", __DATE__, __TIME__);
    printf("Copyright (c) 2019-2026 Argenox Technologies LLC. All Rights Reserved.\n");
}

/**
 * @internal
 * @brief Parse offset value.
 * @param value Parameter.
 * @param offset Parameter.
 * @return Status code or result value.
 */
static int parse_offset_value(const char *value, size_t *offset)
{
    char *endptr = NULL;
    unsigned long long parsed;
    if((value == NULL) || (offset == NULL) || (value[0] == '\0') || (value[0] == '-')) {
        return -1;
    }
    errno = 0;
    parsed = strtoull(value, &endptr, 0);
    if((errno != 0) || (endptr == value) || (*endptr != '\0')) {
        return -1;
    }
    *offset = (size_t)parsed;
    return 0;
}

/**
 * @internal
 * @brief Read binary file.
 * @param path Parameter.
 * @param buffer Parameter.
 * @param length Parameter.
 * @return Status code or result value.
 */
static int read_binary_file(const char *path, uint8_t **buffer, size_t *length)
{
    FILE *file;
    long file_size;
    uint8_t *file_buffer;

    file = fopen(path, "rb");
    if(file == NULL) {
        return -1;
    }
    if(fseek(file, 0L, SEEK_END) != 0) {
        (void)fclose(file);
        return -1;
    }
    file_size = ftell(file);
    if(file_size < 0L) {
        (void)fclose(file);
        return -1;
    }
    if(fseek(file, 0L, SEEK_SET) != 0) {
        (void)fclose(file);
        return -1;
    }
    file_buffer = (uint8_t *)malloc((file_size == 0L) ? 1U : (size_t)file_size);
    if(file_buffer == NULL) {
        (void)fclose(file);
        return -1;
    }
    if(file_size > 0L) {
        if(fread(file_buffer, 1U, (size_t)file_size, file) != (size_t)file_size) {
            (void)fclose(file);
            return -1;
        }
    }
    (void)fclose(file);
    *buffer = file_buffer;
    *length = (size_t)file_size;
    return 0;
}

/**
 * @internal
 * @brief Write binary file.
 * @param path Parameter.
 * @param buffer Parameter.
 * @param length Parameter.
 * @return Status code or result value.
 */
static int write_binary_file(const char *path, const uint8_t *buffer, size_t length)
{
    FILE *file = fopen(path, "wb");
    if(file == NULL) {
        return -1;
    }
    if((length > 0U) && (fwrite(buffer, 1U, length, file) != length)) {
        (void)fclose(file);
        return -1;
    }
    (void)fclose(file);
    return 0;
}

/**
 * @internal
 * @brief Parse hex buf.
 * @param hex Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int parse_hex_buf(const char *hex, uint8_t **out, uint32_t *out_len)
{
    size_t hlen = strlen(hex);
    uint8_t *buf;
    int parsed;

    if((hlen % 2U) != 0U) {
        return -1;
    }
    buf = (uint8_t *)malloc((hlen / 2U == 0U) ? 1U : (hlen / 2U));
    if(buf == NULL) {
        return -1;
    }
    if(hlen == 0U) {
        *out = buf;
        *out_len = 0U;
        return 0;
    }
    parsed = noxtls_hex_string_to_bytes((const uint8_t *)hex, buf, hlen / 2U);
    if((parsed < 0) || ((size_t)parsed != (hlen / 2U))) {
        return -1;
    }
    *out = buf;
    *out_len = (uint32_t)parsed;
    return 0;
}

/**
 * @internal
 * @brief Aes process buffer.
 * @param decrypt_mode Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @param key Parameter.
 * @param key_bits Parameter.
 * @param mode Parameter.
 * @param iv Parameter.
 * @param explicit_tag Parameter.
 * @param output Parameter.
 * @param output_len Parameter.
 * @param tag Parameter.
 * @param has_tag Parameter.
 * @return Status code or result value.
 */
static int aes_process_buffer(
    int decrypt_mode,
    const uint8_t *data,
    uint32_t len,
    const uint8_t *key,
    noxtls_aes_type_t key_bits,
    noxtls_aes_mode_t mode,
    const uint8_t *iv,
    const uint8_t *explicit_tag,
    uint8_t **output,
    uint32_t *output_len,
    uint8_t tag[AES_CLI_GCM_TAG_LENGTH],
    int *has_tag)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    *output = NULL;
    *output_len = 0U;
    *has_tag = 0;

#if NOXTLS_FEATURE_AES_GCM
    if(mode == NOXTLS_AES_GCM) {
        if(decrypt_mode == 0) {
            uint8_t *ct = (uint8_t *)malloc((len == 0U) ? 1U : (size_t)len);
            if(ct == NULL) {
                return -1;
            }
            rc = noxtls_aes_gcm_encrypt(key, key_bits, iv, NULL, 0U, data, len, ct, tag);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return -1;
            }
            *output = ct;
            *output_len = len;
            *has_tag = 1;
            return 0;
        } else {
            const uint8_t *use_tag;
            uint32_t ct_len;
            uint8_t *pt;
            if(explicit_tag != NULL) {
                use_tag = explicit_tag;
                ct_len = len;
            } else {
                if(len < AES_CLI_GCM_TAG_LENGTH) {
                    fprintf(stderr, "Error: GCM ciphertext must include 16-byte tag or pass --tag\n");
                    return -1;
                }
                ct_len = len - AES_CLI_GCM_TAG_LENGTH;
                use_tag = data + ct_len;
            }
            pt = (uint8_t *)malloc((ct_len == 0U) ? 1U : (size_t)ct_len);
            if(pt == NULL) {
                return -1;
            }
            rc = noxtls_aes_gcm_decrypt(key, key_bits, iv, NULL, 0U, data, ct_len, use_tag, pt);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: AES-GCM authentication failed\n");
                return -1;
            }
            *output = pt;
            *output_len = ct_len;
            return 0;
        }
    }
#else
    (void)explicit_tag;
    (void)tag;
    if(mode == NOXTLS_AES_GCM) {
        fprintf(stderr, "Error: AES-GCM is disabled in this build\n");
        return -1;
    }
#endif

#if NOXTLS_FEATURE_AES_XTS
    if(mode == NOXTLS_AES_XTS) {
        uint8_t *out_buf = (uint8_t *)malloc((len == 0U) ? 1U : (size_t)len);
        if(out_buf == NULL) {
            return -1;
        }
        rc = (decrypt_mode != 0)
            ? noxtls_aes_decrypt_xts(key, data, len, iv, out_buf, key_bits)
            : noxtls_aes_encrypt_xts(key, data, len, iv, out_buf, key_bits);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        *output = out_buf;
        *output_len = len;
        return 0;
    }
#else
    if(mode == NOXTLS_AES_XTS) {
        fprintf(stderr, "Error: AES-XTS is disabled in this build\n");
        return -1;
    }
#endif

    if(decrypt_mode != 0) {
        noxtls_aes_context_t ctx;
        uint32_t ulen = 0U;
        uint32_t flen = 0U;
        uint8_t *out_buf;

        if(((mode == NOXTLS_AES_ECB) || (mode == NOXTLS_AES_CBC)) &&
           ((len % NOXTLS_AES_BLOCK_LENGTH) != 0U)) {
            fprintf(stderr, "Error: ciphertext length must be a multiple of 16 bytes for ECB/CBC\n");
            return -1;
        }
        out_buf = (uint8_t *)malloc((size_t)len + NOXTLS_AES_BLOCK_LENGTH);
        if(out_buf == NULL) {
            return -1;
        }
        rc = noxtls_aes_init(&ctx, key, iv, key_bits, mode, NOXTLS_AES_OP_DECRYPT);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_aes_update(&ctx, data, len, out_buf, &ulen);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_aes_final(&ctx, out_buf + ulen, &flen);
        } else {
            noxtls_aes_free(&ctx);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        *output = out_buf;
        *output_len = ulen + flen;
        return 0;
    } else {
        uint32_t enc_len = len;
        uint8_t *padded = NULL;
        uint8_t *out_buf = NULL;

        if((mode == NOXTLS_AES_ECB) || (mode == NOXTLS_AES_CBC)) {
            enc_len = ((len + NOXTLS_AES_BLOCK_LENGTH - 1U) / NOXTLS_AES_BLOCK_LENGTH) * NOXTLS_AES_BLOCK_LENGTH;
        }
        padded = (uint8_t *)malloc((enc_len == 0U) ? 1U : (size_t)enc_len);
        out_buf = (uint8_t *)malloc((enc_len == 0U) ? 1U : (size_t)enc_len);
        if((padded == NULL) || (out_buf == NULL)) {
            return -1;
        }
        if(enc_len > 0U) {
            memset(padded, 0, (size_t)enc_len);
            if(len > 0U) {
                memcpy(padded, data, (size_t)len);
            }
        }
        rc = noxtls_aes_encrypt_data(key, padded, enc_len, iv, out_buf, key_bits, mode);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        *output = out_buf;
        *output_len = enc_len;
        return 0;
    }
}

/**
 * @internal
 * @brief Print hex line.
 * @param data Parameter.
 * @param len Parameter.
 */
static void print_hex_line(const uint8_t *data, uint32_t len)
{
    static const char hex_chars[] = "0123456789abcdef";
    uint32_t i;
    for(i = 0U; i < len; i += 1U) {
        (void)fputc(hex_chars[(data[i] >> 4U) & 0x0FU], stdout);
        (void)fputc(hex_chars[data[i] & 0x0FU], stdout);
    }
    (void)fputc('\n', stdout);
}

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    noxtls_aes_type_t key_bits = NOXTLS_AES_128_BIT;
    uint32_t expected_key_len = 16U;
    noxtls_aes_mode_t cipher_mode = NOXTLS_AES_ECB;
    int decrypt_mode = 0;
    int input_is_hex = 0;
    const char *input_file_path = NULL;
    const char *output_file_path = NULL;
    size_t file_offset = 0U;
    uint8_t *key_buffer = NULL;
    uint32_t key_length = 0U;
    uint8_t *iv_buffer = NULL;
    uint32_t iv_length = 0U;
    uint8_t *tag_buffer = NULL;
    uint32_t tag_length = 0U;
    uint8_t *data_buffer = NULL;
    uint32_t data_length = 0U;
    int arg_idx = 2;
    int data_start_idx = -1;
    int rc = 1;

    app_workspace_reset();

    if(argc < 2) {
        fprintf(stderr, "Error: no algorithm specified\n");
        print_usage((const uint8_t *)argv[0]);
        goto done;
    }
    if((strcmp(argv[1], "-v") == 0) || (strcmp(argv[1], "--version") == 0)) {
        print_version();
        rc = 0;
        goto done;
    }
    if((strcmp(argv[1], "-h") == 0) || (strcmp(argv[1], "--help") == 0)) {
        print_usage((const uint8_t *)argv[0]);
        rc = 0;
        goto done;
    }

    if(strcmp(argv[1], "128") == 0) {
        key_bits = NOXTLS_AES_128_BIT;
        expected_key_len = 16U;
    } else if(strcmp(argv[1], "192") == 0) {
        key_bits = NOXTLS_AES_192_BIT;
        expected_key_len = 24U;
    } else if(strcmp(argv[1], "256") == 0) {
        key_bits = NOXTLS_AES_256_BIT;
        expected_key_len = 32U;
    } else {
        fprintf(stderr, "Error: unknown AES algorithm '%s' (expected 128, 192, or 256)\n", argv[1]);
        print_usage((const uint8_t *)argv[0]);
        goto done;
    }

    while(arg_idx < argc) {
        const char *arg = argv[arg_idx];
        if(arg[0] != '-') {
            data_start_idx = arg_idx;
            break;
        }
        if(strcmp(arg, "--help") == 0) {
            print_usage((const uint8_t *)argv[0]);
            rc = 0;
            goto done;
        } else if((strcmp(arg, "-v") == 0) || (strcmp(arg, "--version") == 0)) {
            print_version();
            rc = 0;
            goto done;
        } else if(strcmp(arg, "-d") == 0) {
            decrypt_mode = 1;
            arg_idx++;
        } else if((strcmp(arg, "-D") == 0) || (strcmp(arg, "--debug") == 0)) {
            debug_lvl = 1U;
            arg_idx++;
        } else if((strcmp(arg, "-h") == 0) || (strcmp(arg, "-hex") == 0)) {
            input_is_hex = 1;
            arg_idx++;
        } else if(strcmp(arg, "-k") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -k requires a hex key\n");
                goto done;
            }
            if(parse_hex_buf(argv[arg_idx + 1], &key_buffer, &key_length) != 0) {
                fprintf(stderr, "Error: invalid hex key\n");
                goto done;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "-i") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -i requires a hex IV/nonce\n");
                goto done;
            }
            if(parse_hex_buf(argv[arg_idx + 1], &iv_buffer, &iv_length) != 0) {
                fprintf(stderr, "Error: invalid hex IV/nonce\n");
                goto done;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "--tag") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: --tag requires a 16-byte hex tag\n");
                goto done;
            }
            if((parse_hex_buf(argv[arg_idx + 1], &tag_buffer, &tag_length) != 0) ||
               (tag_length != AES_CLI_GCM_TAG_LENGTH)) {
                fprintf(stderr, "Error: --tag must be 16 bytes (32 hex chars)\n");
                goto done;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "-m") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -m requires a mode\n");
                goto done;
            }
            if(strcasecmp(argv[arg_idx + 1], "ecb") == 0) {
                cipher_mode = NOXTLS_AES_ECB;
            } else if(strcasecmp(argv[arg_idx + 1], "cbc") == 0) {
                cipher_mode = NOXTLS_AES_CBC;
            } else if(strcasecmp(argv[arg_idx + 1], "ctr") == 0) {
                cipher_mode = NOXTLS_AES_CTR;
            } else if(strcasecmp(argv[arg_idx + 1], "cfb") == 0) {
                cipher_mode = NOXTLS_AES_CFB;
            } else if(strcasecmp(argv[arg_idx + 1], "ofb") == 0) {
                cipher_mode = NOXTLS_AES_OFB;
            } else if(strcasecmp(argv[arg_idx + 1], "xts") == 0) {
                cipher_mode = NOXTLS_AES_XTS;
            } else if(strcasecmp(argv[arg_idx + 1], "gcm") == 0) {
                cipher_mode = NOXTLS_AES_GCM;
            } else {
                fprintf(stderr, "Error: unknown mode '%s'\n", argv[arg_idx + 1]);
                goto done;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "-f") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -f requires an input file path\n");
                goto done;
            }
            input_file_path = argv[arg_idx + 1];
            arg_idx += 2;
        } else if(strcmp(arg, "-o") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -o requires an output file path\n");
                goto done;
            }
            output_file_path = argv[arg_idx + 1];
            arg_idx += 2;
        } else if(strcmp(arg, "-s") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -s requires an offset value\n");
                goto done;
            }
            if(parse_offset_value(argv[arg_idx + 1], &file_offset) != 0) {
                fprintf(stderr, "Error: invalid offset '%s'\n", argv[arg_idx + 1]);
                goto done;
            }
            arg_idx += 2;
        } else {
            fprintf(stderr, "Error: unknown option '%s'\n", arg);
            goto done;
        }
    }

    if(key_buffer == NULL) {
        fprintf(stderr, "Error: key not specified (use -k <hex_key>)\n");
        goto done;
    }
    if(key_length != expected_key_len) {
        fprintf(stderr, "Error: key length mismatch for AES-%s (expected %u bytes, got %u)\n",
                argv[1], (unsigned int)expected_key_len, (unsigned int)key_length);
        goto done;
    }
    if(cipher_mode != NOXTLS_AES_ECB) {
        if(iv_buffer == NULL) {
            fprintf(stderr, "Error: IV/nonce required for this mode (use -i <hex_iv>)\n");
            goto done;
        }
        if(cipher_mode == NOXTLS_AES_GCM) {
            if(iv_length != AES_CLI_GCM_IV_LENGTH) {
                fprintf(stderr, "Error: GCM nonce must be 12 bytes (24 hex chars)\n");
                goto done;
            }
        } else if(iv_length != NOXTLS_AES_BLOCK_LENGTH) {
            fprintf(stderr, "Error: IV must be 16 bytes (32 hex chars)\n");
            goto done;
        }
    }

    if(input_file_path != NULL) {
        uint8_t *file_buf = NULL;
        size_t file_len = 0U;
        uint8_t *proc_buf = NULL;
        uint32_t proc_len = 0U;
        uint8_t gcm_tag[AES_CLI_GCM_TAG_LENGTH];
        int has_tag = 0;
        size_t out_total;
        uint8_t *out_all;

        if(output_file_path == NULL) {
            fprintf(stderr, "Error: -o <file> is required when using -f <file>\n");
            goto done;
        }
        if(read_binary_file(input_file_path, &file_buf, &file_len) != 0) {
            fprintf(stderr, "Error: failed to read input file '%s'\n", input_file_path);
            goto done;
        }
        if(file_offset > file_len) {
            fprintf(stderr, "Error: offset %zu is beyond end of file\n", file_offset);
            goto done;
        }
        if((file_len - file_offset) > (size_t)UINT32_MAX) {
            fprintf(stderr, "Error: input region too large\n");
            goto done;
        }

        if(aes_process_buffer(decrypt_mode,
                              file_buf + file_offset, (uint32_t)(file_len - file_offset),
                              key_buffer, key_bits, cipher_mode, iv_buffer, tag_buffer,
                              &proc_buf, &proc_len, gcm_tag, &has_tag) != 0) {
            fprintf(stderr, "Error: AES %s failed\n", (decrypt_mode != 0) ? "decryption" : "encryption");
            goto done;
        }

        out_total = file_offset + (size_t)proc_len + ((has_tag != 0) ? AES_CLI_GCM_TAG_LENGTH : 0U);
        out_all = (uint8_t *)malloc((out_total == 0U) ? 1U : out_total);
        if(out_all == NULL) {
            fprintf(stderr, "Error: memory allocation failed\n");
            goto done;
        }
        if(file_offset > 0U) {
            memcpy(out_all, file_buf, file_offset);
        }
        if(proc_len > 0U) {
            memcpy(out_all + file_offset, proc_buf, (size_t)proc_len);
        }
        if(has_tag != 0) {
            memcpy(out_all + file_offset + proc_len, gcm_tag, AES_CLI_GCM_TAG_LENGTH);
        }
        if(write_binary_file(output_file_path, out_all, out_total) != 0) {
            fprintf(stderr, "Error: failed writing output file '%s'\n", output_file_path);
            goto done;
        }
        printf("%s %u bytes from offset %zu into %s\n",
               (decrypt_mode != 0) ? "Decrypted" : "Encrypted",
               (unsigned int)(file_len - file_offset), file_offset, output_file_path);
        rc = 0;
        goto done;
    }

    if(data_start_idx < 0) {
        fprintf(stderr, "Error: missing input data\n");
        goto done;
    }

    if(input_is_hex != 0) {
        if(parse_hex_buf(argv[data_start_idx], &data_buffer, &data_length) != 0) {
            fprintf(stderr, "Error: invalid hex input\n");
            goto done;
        }
    } else {
        int j;
        size_t total = 0U;
        for(j = data_start_idx; j < argc; j++) {
            total += strlen(argv[j]) + ((j < (argc - 1)) ? 1U : 0U);
        }
        if(total > (size_t)UINT32_MAX) {
            fprintf(stderr, "Error: input too long\n");
            goto done;
        }
        data_buffer = (uint8_t *)malloc((total == 0U) ? 1U : total);
        if(data_buffer == NULL) {
            fprintf(stderr, "Error: memory allocation failed\n");
            goto done;
        }
        total = 0U;
        for(j = data_start_idx; j < argc; j++) {
            size_t alen = strlen(argv[j]);
            memcpy(data_buffer + total, argv[j], alen);
            total += alen;
            if(j < (argc - 1)) {
                data_buffer[total++] = (uint8_t)' ';
            }
        }
        data_length = (uint32_t)total;
    }

    {
        uint8_t *out_buf = NULL;
        uint32_t out_len = 0U;
        uint8_t gcm_tag[AES_CLI_GCM_TAG_LENGTH];
        int has_tag = 0;

        if(debug_lvl > 0U) {
            printf("AES-%s %s: %u bytes, mode=%u\n", argv[1],
                   (decrypt_mode != 0) ? "decrypt" : "encrypt",
                   (unsigned int)data_length, (unsigned int)cipher_mode);
        }
        if(aes_process_buffer(decrypt_mode, data_buffer, data_length,
                              key_buffer, key_bits, cipher_mode, iv_buffer, tag_buffer,
                              &out_buf, &out_len, gcm_tag, &has_tag) != 0) {
            fprintf(stderr, "Error: AES %s failed\n", (decrypt_mode != 0) ? "decryption" : "encryption");
            goto done;
        }

        if(decrypt_mode != 0) {
            printf("Decrypted data (hex): ");
            print_hex_line(out_buf, out_len);
        } else {
            printf("Encrypted data:\n");
            print_hex_line(out_buf, out_len);
            if(has_tag != 0) {
                printf("Tag:\n");
                print_hex_line(gcm_tag, AES_CLI_GCM_TAG_LENGTH);
            }
        }
        rc = 0;
    }

done:
    app_workspace_reset();
    return rc;
}
