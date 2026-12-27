/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */

#include <stdio.h>

#include "noxtls_tls_unified.h"

#define CHECK(expression) do { \
    if (!(expression)) { \
        (void)fprintf(stderr, "CNSA policy check failed at line %d: %s\n", __LINE__, #expression); \
        return 1; \
    } \
} while (0)

int main(void)
{
    static noxtls_tls_connection_t connection;
    static noxtls_tls13_session_t session;
    static tls13_context_t direct;

    CHECK(noxtls_tls_connection_init(&connection, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_connection_is_cnsa2(&connection) == 0);
    CHECK(noxtls_tls_connection_set_cnsa2_mode(&connection, (noxtls_tls13_cnsa2_mode_t)99) ==
          NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_tls_connection_set_cnsa2_mode(&connection, NOXTLS_TLS13_CNSA2_STRICT) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_connection_set_tls13_session(&connection, &session) == NOXTLS_RETURN_NOT_SUPPORTED);
#if NOXTLS_CNSA2_TLS13
    CHECK(noxtls_tls_connection_set_cnsa2_mode(&connection, NOXTLS_TLS13_CNSA2_PREFER) ==
          NOXTLS_RETURN_NOT_SUPPORTED);
    CHECK(noxtls_tls_connection_set_cnsa2_mode(&connection, NOXTLS_TLS13_CNSA2_DISABLED) ==
          NOXTLS_RETURN_NOT_SUPPORTED);
#else
    CHECK(noxtls_tls_connection_set_cnsa2_mode(&connection, NOXTLS_TLS13_CNSA2_PREFER) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_connection_set_cnsa2_mode(&connection, NOXTLS_TLS13_CNSA2_DISABLED) ==
          NOXTLS_RETURN_SUCCESS);
#endif
    CHECK(noxtls_tls_connection_free(&connection) == NOXTLS_RETURN_SUCCESS);

#if NOXTLS_FEATURE_TLS12
    CHECK(noxtls_tls_connection_init_version(&connection, TLS_ROLE_CLIENT, TLS_VERSION_1_2) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_connection_set_cnsa2_mode(&connection, NOXTLS_TLS13_CNSA2_STRICT) ==
          NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_tls_connection_free(&connection) == NOXTLS_RETURN_SUCCESS);
#else
    CHECK(noxtls_tls_connection_init_version(&connection, TLS_ROLE_CLIENT, TLS_VERSION_1_2) ==
          NOXTLS_RETURN_NOT_SUPPORTED);
#endif

    CHECK(noxtls_tls13_context_init(&direct, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls13_is_cnsa2(&direct) == 0);
    CHECK(noxtls_tls13_set_cnsa2_mode(&direct, NOXTLS_TLS13_CNSA2_STRICT) == NOXTLS_RETURN_SUCCESS);
#if NOXTLS_CNSA2_TLS13
    CHECK(noxtls_tls13_set_cnsa2_mode(&direct, NOXTLS_TLS13_CNSA2_DISABLED) !=
          NOXTLS_RETURN_SUCCESS);
#endif
    CHECK(noxtls_tls13_context_free(&direct) == NOXTLS_RETURN_SUCCESS);
    return 0;
}
