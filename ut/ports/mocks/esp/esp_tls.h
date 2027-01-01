#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "esp_err.h"

#define ESP_TLS_ERR_SSL_WANT_READ  (-0x6900)
#define ESP_TLS_ERR_SSL_WANT_WRITE (-0x6880)

typedef enum { ESP_TLS_INIT, ESP_TLS_CONNECTING, ESP_TLS_HANDSHAKE, ESP_TLS_FAIL, ESP_TLS_DONE } esp_tls_conn_state_t;
typedef enum { ESP_TLS_CLIENT, ESP_TLS_SERVER } esp_tls_role_t;
typedef enum { ESP_TLS_VER_ANY, ESP_TLS_VER_TLS_1_2, ESP_TLS_VER_TLS_1_3, ESP_TLS_VER_TLS_MAX } esp_tls_proto_ver_t;

typedef struct psk_key_hint {
    const uint8_t *key;
    size_t key_size;
    const char *hint;
} psk_hint_key_t;

typedef struct esp_tls_client_session esp_tls_client_session_t;

typedef struct esp_tls_cfg {
    const char **alpn_protos;
    const unsigned char *cacert_buf;
    unsigned int cacert_bytes;
    const unsigned char *clientcert_buf;
    unsigned int clientcert_bytes;
    const unsigned char *clientkey_buf;
    unsigned int clientkey_bytes;
    const unsigned char *clientkey_password;
    unsigned int clientkey_password_len;
    bool use_ecdsa_peripheral;
    bool use_secure_element;
    bool use_global_ca_store;
    const char *common_name;
    bool skip_common_name;
    esp_err_t (*crt_bundle_attach)(void *conf);
    void *ds_data;
    const int *ciphersuites_list;
    esp_tls_proto_ver_t tls_version;
    const psk_hint_key_t *psk_hint_key;
    esp_tls_client_session_t *client_session;
} esp_tls_cfg_t;

typedef struct esp_tls_cfg_server {
    const char **alpn_protos;
    const unsigned char *cacert_buf;
    unsigned int cacert_bytes;
    const unsigned char *servercert_buf;
    unsigned int servercert_bytes;
    const unsigned char *serverkey_buf;
    unsigned int serverkey_bytes;
    const unsigned char *serverkey_password;
    unsigned int serverkey_password_len;
    bool use_ecdsa_peripheral;
    bool use_secure_element;
    uint32_t tls_handshake_timeout_ms;
    esp_tls_proto_ver_t tls_version;
    const int *ciphersuites_list;
    const psk_hint_key_t *psk_hint_key;
} esp_tls_cfg_server_t;

typedef struct esp_tls esp_tls_t;
