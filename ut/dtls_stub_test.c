/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    dtls_stub_test.c
* Summary: Unit test for noxtls_dtls_stub.c when NOXTLS_FEATURE_DTLS=0.
*****************************************************************************/

#include <stdio.h>
#include <string.h>

#include "noxtls_common.h"
#include "tls/noxtls_dtls_common.h"

int main(void)
{
    dtls_context_t ctx;
    int fails = 0;

    if (noxtls_dtls_context_init(NULL, TLS_ROLE_CLIENT, TLS_VERSION_1_3) != NOXTLS_RETURN_NULL) {
        (void)fprintf(stderr, "FAIL: init NULL\n");
        fails += 1;
    }
    if (noxtls_dtls_context_free(NULL) != NOXTLS_RETURN_NULL) {
        (void)fprintf(stderr, "FAIL: free NULL\n");
        fails += 1;
    }
    if (noxtls_dtls_context_init(&ctx, TLS_ROLE_CLIENT, TLS_VERSION_1_3) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL: init valid client\n");
        fails += 1;
    }
    if (noxtls_dtls_context_free(&ctx) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL: free valid client\n");
        fails += 1;
    }
    if (noxtls_dtls_context_init(&ctx, TLS_ROLE_SERVER, TLS_VERSION_1_2) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL: init valid server\n");
        fails += 1;
    }
    if (noxtls_dtls_context_free(&ctx) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL: free valid server\n");
        fails += 1;
    }
    if (fails != 0) {
        return 1;
    }
    (void)printf("dtls_stub_test: PASS\n");
    return 0;
}
