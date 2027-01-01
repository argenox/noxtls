# altcp_tls backend test against real lwIP sources (NOXTLS_LWIP_DIR).
set(_lwip "${NOXTLS_LWIP_DIR}/src")
file(GLOB _lwip_core "${_lwip}/core/*.c" "${_lwip}/core/ipv4/*.c")
add_executable(port_lwip_altcp_test
    "${CMAKE_CURRENT_LIST_DIR}/lwip_altcp_test.c"
    "${CMAKE_CURRENT_LIST_DIR}/../../../ports/lwip/altcp_tls_noxtls.c"
    ${_lwip_core}
    "${_lwip}/netif/ethernet.c"
    "${_lwip}/apps/http/http_client.c"
    "${_lwip}/apps/mqtt/mqtt.c"
)
target_include_directories(port_lwip_altcp_test PRIVATE
    "${CMAKE_CURRENT_LIST_DIR}"
    "${_lwip}/include"
    "${CMAKE_CURRENT_LIST_DIR}/../../../ports/lwip"
)
target_link_libraries(port_lwip_altcp_test PRIVATE noxtls_port_tls_host)
noxtls_port_add_suite(port_lwip_altcp_test echo wrong_hostname untrusted_ca no_hostname mtls http_client mqtt alpn_session connected_error)
