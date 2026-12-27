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
* File:    noxtls_debug_printf.h
* Summary: NoxTLS debug printf abstraction layer
* Provides platform-independent printf functionality for debugging
*
*****************************************************************************/

/** @addtogroup noxtls_common */
/** @{ */

#ifndef NOXTLS_DEBUG_PRINTF_H_
#define NOXTLS_DEBUG_PRINTF_H_

#include <stddef.h>
#include <stdint.h>
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Print formatted debug output (similar to printf)
 * 
 * This function provides a platform-independent way to print formatted debug output.
 * Currently, it wraps the standard printf function, but can be customized
 * for different platforms (e.g., embedded systems, different logging mechanisms).
 * 
 * @param[in] format Format string (same as printf)
 * @param[in] ... Variable arguments (same as printf)
 * 
 * @return Number of characters printed, or negative value on error
 */
#if defined(NOXTLS_DEBUG_PRINTF_STDIO) && (NOXTLS_DEBUG_PRINTF_STDIO != 0)
/** @brief 1 when noxtls_debug_printf() is a real function (its arguments are evaluated). */
#define NOXTLS_DEBUG_PRINTF_ENABLED 1
/**
 * @brief Print formatted debug output (printf semantics).
 *
 * @details A real function only when the library is built with the CMake option
 * NOXTLS_DEBUG_PRINTF_STDIO=ON (or the port defines NOXTLS_DEBUG_PRINTF_IMPLEMENTATION
 * and supplies its own). In the default build it is a macro that evaluates to 0 and
 * does not evaluate its arguments, so the library uses neither stdio nor stdarg.
 * With the stdio backend, output goes to stdout and to the log file set with
 * noxtls_debug_set_log_file(). Nothing is printed at debug level 0 (the default) or
 * when the library is compiled with NDEBUG.
 * @param[in] format NUL-terminated printf format string. Not retained. NULL prints nothing.
 * @param[in] ... Arguments matching the conversions in format.
 * @return Number of characters written to stdout, 0 when the call was suppressed, or
 *         a negative value when the C library reports an output error.
 */
int noxtls_debug_printf(const uint8_t *format, ...);
/**
 * @brief Optional va_list debug printer (stdio backend only).
 *
 * Declared only when the stdio backend header support is enabled so library
 * translation units do not pull in <stdarg.h> (MISRA 17.1).
 */
#include <stdarg.h>
/**
 * @brief Print formatted debug output from a va_list (vprintf semantics).
 *
 * @details Declared only when the library is built with NOXTLS_DEBUG_PRINTF_STDIO=ON.
 * Use it to build your own variadic logging wrapper. The same level filtering as
 * noxtls_debug_printf() applies.
 * @param[in] format NUL-terminated printf format string. Not retained. NULL prints nothing.
 * @param[in] args Argument list started by the caller with va_start. The caller calls va_end.
 * @return Number of characters written to stdout, 0 when the call was suppressed, or
 *         a negative value when the C library reports an output error.
 */
int noxtls_debug_vprintf(const uint8_t *format, va_list args);
#elif defined(NOXTLS_DEBUG_PRINTF_IMPLEMENTATION)
#define NOXTLS_DEBUG_PRINTF_ENABLED 1
int noxtls_debug_printf(const uint8_t *format, ...);
#else
/* Freestanding/MISRA stub builds: discard call-site string literals (Rule 7.4 vs Dir 1.1).
 * The arguments are not evaluated, so values computed only for a debug print should be
 * guarded with #if NOXTLS_DEBUG_PRINTF_ENABLED to avoid dead stores. */
#define NOXTLS_DEBUG_PRINTF_ENABLED 0
#define noxtls_debug_printf(...) (0)
#endif

/**
 * @brief Set runtime debug verbosity level for noxtls_debug_printf.
 *
 * Levels:
 *   0 = disabled
 *   1 = standard debug: drops [TLS13_DEBUG] lines (including their per-byte
 *       continuation calls) and every bare hex-byte dump ("%02X" style
 *       formats)
 *   2 = full debug output, including public handshake message dumps. The
 *       library does not print secrets or traffic keys at any level; use the
 *       SSLKEYLOGFILE support for decrypting captures
 *
 * The level is process-wide and starts at 0. Changing it is not synchronized
 * with printing from other threads.
 *
 * @param[in] level Debug level: 0, 1 or 2. Values above 2 behave as 2.
 */
void noxtls_debug_set_level(unsigned char level);

/**
 * @brief Get runtime debug verbosity level.
 *
 * @return Current debug level.
 */
unsigned char noxtls_debug_get_level(void);

/**
 * @brief Configure optional debug log output file.
 *
 * When configured, debug output is still printed to stdout and also appended
 * to the specified file. Pass NULL or an empty string to disable file logging.
 *
 * Has an effect only with the stdio backend (NOXTLS_DEBUG_PRINTF_STDIO=ON) and
 * without NDEBUG. A previously configured file is closed first.
 *
 * @param[in] path NUL-terminated log file path, opened in append mode. The string is
 *                 not retained. NULL or an empty string disables file logging.
 * @return 0 on success or when file logging was disabled. -1 when the file cannot be opened.
 */
int noxtls_debug_set_log_file(const uint8_t *path);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DEBUG_PRINTF_H_ */

