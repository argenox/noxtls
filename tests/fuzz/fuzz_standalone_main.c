/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_standalone_main.c
* Summary: Deterministic standalone corpus replay driver for NoxTLS fuzz targets.
*****************************************************************************/

#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static int run_file(const char *path, size_t *count)
{
    FILE *fp = fopen(path, "rb");
    long file_size = 0;
    size_t len = 0;
    uint8_t *buf = NULL;
    size_t nread = 0;
    uint8_t empty_byte = 0;

    if (fp == NULL) {
        fprintf(stderr, "fuzz_standalone: failed to open '%s': %s\n", path, strerror(errno));
        return -1;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fprintf(stderr, "fuzz_standalone: fseek failed on '%s'\n", path);
        fclose(fp);
        return -1;
    }
    file_size = ftell(fp);
    if (file_size < 0) {
        fprintf(stderr, "fuzz_standalone: ftell failed on '%s'\n", path);
        fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fprintf(stderr, "fuzz_standalone: rewind failed on '%s'\n", path);
        fclose(fp);
        return -1;
    }

    len = (size_t)file_size;
    if (len == 0U) {
        (void)LLVMFuzzerTestOneInput(&empty_byte, 0U);
        fclose(fp);
        (*count)++;
        return 0;
    }

    buf = (uint8_t *)malloc(len);
    if (buf == NULL) {
        fprintf(stderr, "fuzz_standalone: out of memory reading '%s' (%lu bytes)\n",
                path, (unsigned long)len);
        fclose(fp);
        return -1;
    }

    nread = fread(buf, 1U, len, fp);
    fclose(fp);
    if (nread != len) {
        fprintf(stderr, "fuzz_standalone: short read on '%s' (%lu/%lu bytes)\n",
                path, (unsigned long)nread, (unsigned long)len);
        free(buf);
        return -1;
    }

    (void)LLVMFuzzerTestOneInput(buf, len);
    free(buf);
    (*count)++;
    return 0;
}

static int run_path(const char *path, size_t *count)
{
    struct stat st;

    if (stat(path, &st) != 0) {
        fprintf(stderr, "fuzz_standalone: stat failed on '%s': %s\n", path, strerror(errno));
        return -1;
    }

    if (S_ISREG(st.st_mode)) {
        return run_file(path, count);
    }

    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        struct dirent *ent = NULL;
        int rc = 0;

        if (dir == NULL) {
            fprintf(stderr, "fuzz_standalone: opendir failed on '%s': %s\n", path, strerror(errno));
            return -1;
        }

        while ((ent = readdir(dir)) != NULL) {
            size_t path_len = strlen(path);
            size_t name_len = strlen(ent->d_name);
            char *child = NULL;

            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            /* Skip macOS Finder metadata files if present */
            if (strcmp(ent->d_name, ".DS_Store") == 0) {
                continue;
            }

            child = (char *)malloc(path_len + 1U + name_len + 1U);
            if (child == NULL) {
                fprintf(stderr, "fuzz_standalone: out of memory\n");
                rc = -1;
                break;
            }
            memcpy(child, path, path_len);
            child[path_len] = '/';
            memcpy(child + path_len + 1U, ent->d_name, name_len + 1U);

            if (run_path(child, count) != 0) {
                free(child);
                rc = -1;
                break;
            }
            free(child);
        }

        closedir(dir);
        return rc;
    }

    return 0;
}

int main(int argc, char **argv)
{
    size_t count = 0U;
    uint8_t empty_byte = 0U;
    int i;

    /* Always exercise the 0-byte empty input edge case */
    (void)LLVMFuzzerTestOneInput(&empty_byte, 0U);
    count++;

    for (i = 1; i < argc; i++) {
        if (run_path(argv[i], &count) != 0) {
            return 1;
        }
    }

    printf("fuzz_standalone: executed %lu input(s) cleanly\n", (unsigned long)count);
    return 0;
}
