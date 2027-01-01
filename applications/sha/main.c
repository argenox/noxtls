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
* Summary: SHA / message digest application
*
*****************************************************************************/

/**
 * @file main.c
 * @brief Message digest (SHA, MD5, BLAKE2, BLAKE3, SM3, HMAC) command-line utility.
 * @defgroup noxtls_app_sha SHA utility
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy) */
#include "noxtls_config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noxtls-lib/common/noxtls_version.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "message_digest.h"

void print_usage(const uint8_t *name);
void print_version(void);

/**
 * @brief Print usage.
 * @param name Parameter.
 */
void print_usage(const uint8_t *name)
{
    const char *prog = (name != NULL) ? (const char *)name : "sha";
    printf("usage: %s <algorithm> [options] [text...]\n", prog);
    printf("       %s <algorithm> -f <file> [options]\n\n", prog);
    printf("Commandline Switches:\n\n");
    printf("  -v, --version    Version Information\n");
    printf("  -h, --help       Help\n\n");
}

/**
 * @brief Print version.
 */
void print_version(void)
{
    printf("NoxTLS SHA v%s\n", NOXTLS_VERSION_STRING);
    printf("Build %s %s\n", __DATE__, __TIME__);
    printf("Copyright Argenox Technologies LLC. All Rights Reserved.\n");
}

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    if(argc < 2) {
        print_digest_usage();
        return 0;
    }

    if((strcmp(argv[1], "-v") == 0) || (strcmp(argv[1], "--version") == 0)) {
        print_version();
        return 0;
    }
    if((strcmp(argv[1], "-h") == 0) || (strcmp(argv[1], "--help") == 0)) {
        print_digest_usage();
        return 0;
    }

    return message_digest(argc - 1, (uint8_t **)&argv[1]);
}
