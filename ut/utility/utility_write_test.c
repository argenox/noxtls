/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    utility_write_test.c
* Summary: noxtls_write_file() and noxtls_write_text_file() report stream errors
*
* A full disk cannot be produced portably, so this test compiles utility.c into
* itself with ferror(), fflush() and fclose() replaced by stubs that can fail.
*****************************************************************************/

#include <stdio.h>
#include <stdint.h>
#include "noxtls_config.h"

#if NOXTLS_HAVE_FILE_IO

static int s_fail_ferror;
static int s_fail_fflush;
static int s_fail_fclose;
static int s_open_streams;

static int test_ferror(FILE *fp)
{
    return (s_fail_ferror != 0) ? 1 : ferror(fp);
}

static int test_fflush(FILE *fp)
{
    int rc = fflush(fp);
    return (s_fail_fflush != 0) ? EOF : rc;
}

/* The stream is always closed, as the C library does when fclose() fails. */
static int test_fclose(FILE *fp)
{
    int rc = fclose(fp);
    s_open_streams--;
    return (s_fail_fclose != 0) ? EOF : rc;
}

#undef ferror
#define ferror test_ferror
#define fflush test_fflush
#define fclose test_fclose

#include "utility.c"

#undef ferror
#undef fflush
#undef fclose

typedef int (*write_fn_t)(const uint8_t *filename, const uint8_t *buffer, uint32_t len);

static int s_failures;

static void check(const char *name, const char *what, int got, int expected)
{
    if(got != expected) {
        (void)printf("FAIL %s, %s: got %d, expected %d\n", name, what, got, expected);
        s_failures++;
    }
}

static void check_write(const char *name, const char *what, write_fn_t write_fn, int expected)
{
    static const uint8_t path[] = "utility_write_test.tmp";
    static const uint8_t data[] = "noxtls";

    s_open_streams = 1;
    check(name, what, write_fn(path, data, (uint32_t)sizeof(data) - 1U), expected);
    check(name, "streams left open", s_open_streams, 0);
    (void)remove((const char *)path);
}

static void run(const char *name, write_fn_t write_fn)
{
    check_write(name, "no error", write_fn, 6);

    s_fail_ferror = 1;
    check_write(name, "ferror() set", write_fn, -1);
    s_fail_ferror = 0;

    s_fail_fflush = 1;
    check_write(name, "fflush() fails", write_fn, -1);
    s_fail_fflush = 0;

    s_fail_fclose = 1;
    check_write(name, "fclose() fails", write_fn, -1);
    s_fail_fclose = 0;
}

int main(void)
{
    run("noxtls_write_file", noxtls_write_file);
    run("noxtls_write_text_file", noxtls_write_text_file);
    if(s_failures != 0) {
        (void)printf("%d check(s) failed\n", s_failures);
        return 1;
    }
    (void)printf("utility write tests passed\n");
    return 0;
}

#else /* !NOXTLS_HAVE_FILE_IO */

int main(void)
{
    (void)printf("NOXTLS_HAVE_FILE_IO is 0, nothing to test\n");
    return 0;
}

#endif /* NOXTLS_HAVE_FILE_IO */
