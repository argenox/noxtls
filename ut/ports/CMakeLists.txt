# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# Host tests of the platform ports (ports/common, ports/freertos, ports/lwip).
# The lwIP test needs lwIP sources: -D NOXTLS_LWIP_DIR=<path to the lwip tree>.

set(_ports "${CMAKE_CURRENT_SOURCE_DIR}/../../ports")

add_library(noxtls_port_tls_host STATIC
    "${_ports}/common/noxtls_port_tls.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/../tls_loopback/loopback_pki.c"
)
target_include_directories(noxtls_port_tls_host PUBLIC
    "${_ports}/common"
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../tls_loopback"
    "${CMAKE_CURRENT_SOURCE_DIR}/../.."
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/common"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/certs"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/pkc"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/tls"
)
target_link_libraries(noxtls_port_tls_host PUBLIC noxtls_tls noxtls_cert noxtls_pkc noxtls_drbg noxtls_common)

function(noxtls_port_add_suite exe)
    foreach(test_name ${ARGN})
        add_test(NAME ${exe}_${test_name} COMMAND ${exe} ${test_name})
        set_tests_properties(${exe}_${test_name} PROPERTIES TIMEOUT 120 LABELS "ports")
    endforeach()
endfunction()

add_executable(port_tls_test port_tls_test.c)
target_link_libraries(port_tls_test PRIVATE noxtls_port_tls_host)
noxtls_port_add_suite(port_tls_test
    tls13 tls12 untrusted_ca no_anchors wrong_hostname no_hostname mtls mtls_missing_cert ecdsa_chain config_errors
    alpn verify_modes psk resumption)

add_executable(port_transport_test port_transport_test.c "${_ports}/freertos/noxtls_transport.c")
target_include_directories(port_transport_test PRIVATE "${_ports}/freertos" "${CMAKE_CURRENT_SOURCE_DIR}/mocks")
target_link_libraries(port_transport_test PRIVATE noxtls_port_tls_host)
noxtls_port_add_suite(port_transport_test echo handshake_timeout bad_server)

add_executable(port_freertos_test port_freertos_test.c "${_ports}/freertos/noxtls_freertos_threading.c")
target_include_directories(port_freertos_test PRIVATE "${_ports}/freertos" "${CMAKE_CURRENT_SOURCE_DIR}/mocks")
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/common/noxtls_threading.h")
    target_include_directories(port_freertos_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/mocks/threading")
    target_compile_definitions(port_freertos_test PRIVATE NOXTLS_PORT_TEST_MOCK_CORE=1)
endif()
target_link_libraries(port_freertos_test PRIVATE noxtls_port_tls_host)
noxtls_port_add_suite(port_freertos_test adapters)

add_executable(port_esp_tls_test port_esp_tls_test.c "${_ports}/esp-idf/src/noxtls_esp_tls_stack.c")
target_include_directories(port_esp_tls_test PRIVATE "${_ports}/esp-idf/include" "${CMAKE_CURRENT_SOURCE_DIR}/mocks/esp")
target_link_libraries(port_esp_tls_test PRIVATE noxtls_port_tls_host)
noxtls_port_add_suite(port_esp_tls_test session policy alpn_resumption psk)

set(NOXTLS_LWIP_DIR "" CACHE PATH "lwIP source tree used by the altcp_tls host test")
if(NOXTLS_LWIP_DIR)
    include("${CMAKE_CURRENT_SOURCE_DIR}/lwip_port/lwip_test.cmake")
endif()
