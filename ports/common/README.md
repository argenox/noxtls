# Shared port layer

`noxtls_port_tls.c` / `.h` is the TLS session layer used by the lwIP, FreeRTOS,
ESP-IDF and Zephyr ports. Compile it together with the port you use and add this
directory to the include path. The API is documented in the header.

It covers ALPN for both roles, pre-shared keys, TLS 1.3 client session
save/restore and the REQUIRED (default), OPTIONAL and NONE verification modes.
OPTIONAL and NONE need `NOXTLS_FEATURE_TLS_APP_CALLBACKS`.

A REQUIRED client needs a server name (`noxtls_port_tls_set_hostname()`) or
`allow_no_hostname`. OPTIONAL and NONE clients connect without one; OPTIONAL then
reports `NOXTLS_RETURN_SERVER_NAME_REQUIRED` as the verification result.
