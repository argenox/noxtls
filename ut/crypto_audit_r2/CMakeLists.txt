# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
#
# Round 2 security audit regression suite (PQC, core crypto, firmware policy).

add_executable(crypto_audit_r2_test crypto_audit_r2_test.c)
target_link_libraries(crypto_audit_r2_test PRIVATE
    noxtls_pkc
    noxtls_encryption
    noxtls_hash
    noxtls_drbg
    noxtls_common
)
target_include_directories(crypto_audit_r2_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../.."
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
)
add_test(NAME crypto_audit_r2_test COMMAND crypto_audit_r2_test)
