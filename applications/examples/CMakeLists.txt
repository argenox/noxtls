# Minimal example programs. The Start Here tutorials in docs/docs/start-here/
# show this exact code, and BUILD_APPLICATIONS=ON compiles it on every CI
# platform so the tutorials cannot drift from the library.
#
# Each example links only noxtls_tls. That target carries its include
# directories and its dependencies (certificates, public key, ciphers, hashes,
# DRBG, common), so one target_link_libraries() line is enough.
#
# The executables stay in the build tree (build/applications/examples/...);
# they are not copied to the binary/ release directory.

if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_CERT)
  add_subdirectory(tls_client_min)
  if(NOXTLS_CFG_FEATURE_ECC AND NOXTLS_CFG_FEATURE_ECDSA)
    add_subdirectory(tls_server_min)
  endif()
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_DTLS)
  add_subdirectory(dtls_psk_min)
endif()
