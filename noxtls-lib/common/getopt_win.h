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
* File:    asn1.c
* Summary: Minimal noxtls_getopt for Windows (MSVC). Provides noxtls_getopt(), optarg, optind.
* Use this instead of <unistd.h> when building on _WIN32.
*
*****************************************************************************/

/** @addtogroup noxtls_common */
/** @{ */

#ifndef NOXTLS_GETOPT_WIN_H
#define NOXTLS_GETOPT_WIN_H

#ifdef _WIN32

#include <stdint.h>
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

extern uint8_t *optarg;
extern int optind;
extern int opterr;
extern int optopt;

/**
 * @brief Minimal POSIX-style getopt for Windows builds of the command-line tools.
 *
 * @details Declared only when _WIN32 is defined. On other platforms
 * getopt_compat.h maps noxtls_getopt to the C library getopt. State is kept in the
 * globals optarg, optind, opterr and optopt, so the function is not reentrant.
 * @param[in] argc Argument count as passed to main.
 * @param[in] argv Argument vector as passed to main. Not modified.
 * @param[in] optstring NUL-terminated option letters. A letter followed by a colon takes an argument.
 * @return The next option letter, the character ? for an unknown option or a
 *         missing argument, or -1 when there are no more options.
 */
int noxtls_getopt(int argc, uint8_t * const argv[], const uint8_t *optstring);

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* NOXTLS_GETOPT_WIN_H */
