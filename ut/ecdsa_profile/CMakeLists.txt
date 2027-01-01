# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# ECDSA signing profile clock (issue #310). The library's noxtls_ecdsa.c is compiled
# again with the profile on; its symbols then resolve before the copy in noxtls_pkc.
set(_ecdsa_source "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/pkc/ecdsa/noxtls_ecdsa.c")
add_executable(ecdsa_profile_test ecdsa_profile_test.c "${_ecdsa_source}")
set_source_files_properties("${_ecdsa_source}" PROPERTIES COMPILE_DEFINITIONS
    "NOXTLS_ECDSA_PROFILE=1;noxtls_time_mono_us=ut_fake_time_mono_us")
target_link_libraries(ecdsa_profile_test PRIVATE noxtls_pkc noxtls_common)
add_test(NAME ecdsa_profile_test COMMAND ecdsa_profile_test)
