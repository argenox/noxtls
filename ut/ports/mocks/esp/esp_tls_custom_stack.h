#pragma once
#include "esp_tls.h"
#define ESP_TLS_STACK_OPS_VERSION 1
typedef struct esp_tls_stack_ops {
    uint32_t version;
    esp_err_t (*create_ssl_handle)(void *, const char *, size_t, const void *, esp_tls_t *, void *);
    int (*handshake)(void *, esp_tls_t *, const esp_tls_cfg_t *);
    ssize_t (*read)(void *, esp_tls_t *, char *, size_t);
    ssize_t (*write)(void *, esp_tls_t *, const char *, size_t);
    void (*conn_delete)(void *, esp_tls_t *);
    void (*net_init)(void *, esp_tls_t *);
    void *(*get_ssl_context)(void *, esp_tls_t *);
    ssize_t (*get_bytes_avail)(void *, esp_tls_t *);
    esp_err_t (*init_global_ca_store)(void *);
    esp_err_t (*set_global_ca_store)(void *, const unsigned char *, const unsigned int);
    void *(*get_global_ca_store)(void *);
    void (*free_global_ca_store)(void *);
    const int *(*get_ciphersuites_list)(void *);
    void *(*get_client_session)(void *, esp_tls_t *);
    void (*free_client_session)(void *, void *);
    int (*server_session_create)(void *, esp_tls_cfg_server_t *, int, esp_tls_t *);
    esp_err_t (*server_session_init)(void *, esp_tls_cfg_server_t *, int, esp_tls_t *);
    int (*server_session_continue_async)(void *, esp_tls_t *);
    void (*server_session_delete)(void *, esp_tls_t *);
} esp_tls_stack_ops_t;
esp_err_t esp_tls_register_stack(const esp_tls_stack_ops_t *ops, void *user_ctx);
