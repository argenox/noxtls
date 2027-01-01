/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    utility.c
* Summary: NoxTLS Utility functions
*****************************************************************************/

/** @addtogroup noxtls_utility */

#include <stdint.h>
#include <string.h>
#include "noxtls_config.h"
#include "utility.h"
#include "noxtls_common.h"
#include "noxtls_memory.h"

#if NOXTLS_HAVE_FILE_IO
#include <stdio.h>
#include <limits.h>
#include <errno.h>

static FILE *noxtls_fopen(const uint8_t *filename, const uint8_t *mode)
{
#ifdef _MSC_VER
    FILE *fp = NULL;
    if (fopen_s(&fp, (const char *)(const void *)filename, (const char *)(const void *)mode) != 0) {
        return NULL;
    }
    return fp;
#else
    return fopen((const char *)(const void *)filename, (const char *)(const void *)mode);
#endif
}

/**
 * @brief Flush and close a stream that was written to.
 *
 * Buffered data may reach the file only in fflush() or fclose(), so a full disk
 * or a similar fault can show up only there.
 *
 * @param[in] fp      Open output stream; closed on return.
 * @param[in] written Byte count returned by fwrite().
 * @return @p written, or -1 on a stream, flush or close error.
 */
static int noxtls_finish_write(FILE *fp, size_t written)
{
    int result = -1;
    const int flush_status = fflush(fp);
    const int stream_error = (ferror)(fp);

    if ((flush_status == 0) && (stream_error == 0) && (written <= (size_t)INT_MAX)) {
        result = (int)written;
    }
    if (fclose(fp) != 0) {
        result = -1;
    }
    return result;
}

static int noxtls_load_file_impl(const uint8_t *filename, const uint8_t *mode,
                                 uint8_t text_mode, uint8_t **buffer)
{
    FILE *fp = NULL;
    uint8_t *data = NULL;
    int32_t result = -1;
    uint8_t ok = 0U;
    long file_size = 0L;
    int32_t sz = 0;

    if ((filename == NULL) || (buffer == NULL)) {
        return -1;
    }

    fp = noxtls_fopen(filename, mode);
    if (fp == NULL) {
        return -1;
    }

    if (fseek(fp, 0L, SEEK_END) == 0) {
        errno = 0;
        file_size = ftell(fp);
        if ((errno == 0) && (file_size <= (long)INT_MAX) &&
            ((text_mode != 0U) ? (file_size >= 0L) : (file_size > 0L))) {
            sz = (int32_t)file_size;
            data = (uint8_t *)noxtls_malloc((size_t)sz * sizeof(uint8_t));
            if (data != NULL) {
                if (fseek(fp, 0L, SEEK_SET) == 0) {
                    size_t got = fread(data, sizeof(uint8_t), (size_t)sz, fp);
                    if (text_mode != 0U) {
                        /* Text mode may translate line endings (CRLF to LF on Windows), so fewer
                         * bytes than the ftell() size can be read; only a stream error is a failure. */
                        const int stream_error = (ferror)(fp);
                        if ((stream_error == 0) && (got <= (size_t)sz)) {
                            sz = (int32_t)got;
                            ok = 1U;
                        }
                    } else {
                        if (got == (size_t)sz) {
                            ok = 1U;
                        }
                    }
                }
            }
        }
    }

    if (fclose(fp) != 0) {
        ok = 0U;
    }

    if (ok != 0U) {
        *buffer = data;
        result = sz;
    } else {
        if (data != NULL) {
            noxtls_free(data);
        }
        *buffer = NULL;
    }
    return (int)result;
}

static int noxtls_write_file_impl(const uint8_t *filename, const uint8_t *mode,
                                  const uint8_t *buffer, uint32_t len)
{
    size_t sz = 0U;
    FILE *fp = NULL;

    if ((filename == NULL) || (buffer == NULL)) {
        return -1;
    }

    fp = noxtls_fopen(filename, mode);
    if (fp == NULL) {
        return -1;
    }

    sz = fwrite(buffer, sizeof(uint8_t), (size_t)len, fp);

    return noxtls_finish_write(fp, sz);
}

int noxtls_load_file(const uint8_t * filename, uint8_t ** buffer)
{
    static const uint8_t mode[] = "rb";
    return noxtls_load_file_impl(filename, mode, 0U, buffer);
}

int noxtls_load_text_file(const uint8_t * filename, uint8_t ** buffer)
{
    static const uint8_t mode[] = "r";
    return noxtls_load_file_impl(filename, mode, 1U, buffer);
}

int noxtls_write_text_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len)
{
    static const uint8_t mode[] = "w";
    return noxtls_write_file_impl(filename, mode, buffer, len);
}

int noxtls_write_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len)
{
    static const uint8_t mode[] = "wb";
    return noxtls_write_file_impl(filename, mode, buffer, len);
}

#else /* !NOXTLS_HAVE_FILE_IO */

int noxtls_load_file(const uint8_t * filename, uint8_t ** buffer)
{
    if ((filename == NULL) || (buffer == NULL)) {
        return -1;
    }
    (void)filename;
    *buffer = NULL;
    return -1;
}

int noxtls_load_text_file(const uint8_t * filename, uint8_t ** buffer)
{
    if ((filename == NULL) || (buffer == NULL)) {
        return -1;
    }
    (void)filename;
    *buffer = NULL;
    return -1;
}

int noxtls_write_text_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len)
{
    (void)filename;
    (void)buffer;
    (void)len;
    return -1;
}

int noxtls_write_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len)
{
    (void)filename;
    (void)buffer;
    (void)len;
    return -1;
}

#endif /* NOXTLS_HAVE_FILE_IO */
