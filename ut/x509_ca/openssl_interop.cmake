# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# Cross-check NoxTLS certificates, CSRs, CRLs, OCSP and CMS with the openssl CLI in both
# directions. Inputs: TEST_EXE, OPENSSL, WORK_DIR, CA, OCSP, CMS.
file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}")

function(run)
    execute_process(COMMAND ${ARGN} WORKING_DIRECTORY "${WORK_DIR}"
                    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "command failed (${rc}): ${ARGN}\n${out}\n${err}")
    endif()
    set(LAST_OUT "${out}${err}" PARENT_SCOPE)
endfunction()

function(expect pattern)
    if(NOT LAST_OUT MATCHES "${pattern}")
        message(FATAL_ERROR "openssl output lacks '${pattern}':\n${LAST_OUT}")
    endif()
endfunction()

set(nox "${TEST_EXE}" --artifacts "${WORK_DIR}")
run(${nox} x509_ca_cert_writer)
run(${nox} x509_ca_csr_signers)
run(${nox} x509_ca_legacy_csr_rsa)

# Certificates written by NoxTLS.
run("${OPENSSL}" x509 -inform DER -in ca.der -out ca.pem)
run("${OPENSSL}" x509 -inform DER -in leaf.der -out leaf.pem)
run("${OPENSSL}" x509 -in ca.pem -noout -text)
expect("CA:TRUE")
expect("Certificate Sign, CRL Sign")
expect("Jan  1 00:00:00 2060 GMT")
run("${OPENSSL}" x509 -in leaf.pem -noout -text)
foreach(p "DNS:leaf.test" "IP Address:192.0.2.7" "IP Address:2001:DB8" "URI:https://leaf.test/id"
        "email:leaf@example.com" "Authority Key Identifier" "Subject Key Identifier"
        "URI:http://crl.test/ca.crl" "OCSP - URI:http://ocsp.test" "CA Issuers - URI:http://ca.test/ca.der"
        "X509v3 Any Policy" "TLS Web Server Authentication")
    expect("${p}")
endforeach()
run("${OPENSSL}" verify -x509_strict -CAfile ca.pem leaf.pem)

# Requests written by NoxTLS, including provider-signed ones.
foreach(name csr_ec csr_rsa csr_ed25519 csr_ec_provider csr_rsa_provider csr_ed25519_provider)
    run("${OPENSSL}" req -inform DER -in ${name}.der -noout -verify -text)
    expect("DNS:leaf.test")
    expect("challengePassword")
endforeach()
run("${OPENSSL}" req -inform DER -in csr_rsa_legacy.der -noout -verify)

# Requests written by openssl.
if(CA)
    set(subj "/CN=ossl.test")
    file(WRITE "${WORK_DIR}/req.cnf" "[req]\ndistinguished_name=dn\nreq_extensions=ext\nprompt=no\n[dn]\nCN=ossl.test\n[ext]\nsubjectAltName=DNS:ossl.test,IP:192.0.2.9\nkeyUsage=digitalSignature\n")
    run("${OPENSSL}" req -new -newkey rsa:2048 -nodes -config req.cnf -keyout k_rsa.pem -out ossl_csr_rsa.pem)
    run("${OPENSSL}" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out k_ec.pem)
    run("${OPENSSL}" req -new -key k_ec.pem -config req.cnf -out ossl_csr_ec.pem)
    run("${OPENSSL}" genpkey -algorithm ED25519 -out k_ed.pem)
    run("${OPENSSL}" req -new -key k_ed.pem -config req.cnf -out ossl_csr_ed25519.pem)
    run(${nox} x509_ca_ext_csr)

    run(${nox} x509_ca_issue)
    run("${OPENSSL}" x509 -inform DER -in issued.der -out issued.pem)
    run("${OPENSSL}" verify -x509_strict -purpose sslclient -CAfile ca.pem issued.pem)

    run(${nox} x509_ca_crl)
    run("${OPENSSL}" crl -inform DER -in crl.der -out crl.pem)
    run("${OPENSSL}" crl -in crl.pem -CAfile ca.pem -noout -text)
    expect("verify OK")
    expect("Key Compromise")
    expect("X509v3 CRL Number")
    run("${OPENSSL}" crl -inform DER -in crl_empty.der -CAfile ca.pem -noout)
    expect("verify OK")
    # crl.der revokes serial 2 (the leaf).
    run(${nox} x509_ca_crl)
    execute_process(COMMAND "${OPENSSL}" verify -crl_check -CAfile ca.pem -CRLfile crl.pem leaf.pem
                    WORKING_DIRECTORY "${WORK_DIR}" RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(rc EQUAL 0 OR NOT "${out}${err}" MATCHES "certificate revoked")
        message(FATAL_ERROR "openssl did not report the revocation:\n${out}\n${err}")
    endif()
endif()

# OCSP: openssl answers the NoxTLS request, NoxTLS verifies the answer.
if(OCSP)
    run(${nox} x509_ca_ocsp)
    run("${OPENSSL}" ocsp -reqin ocsp_req.der -req_text)
    expect("OCSP Nonce")
    # The CA key is the loopback PKI's EC CSR key.
    run(${nox} x509_ca_export_ca_key)
    run("${OPENSSL}" pkey -inform DER -in ca_key.der -out ca_key.pem)
    file(WRITE "${WORK_DIR}/index_good.txt" "V\t491231235959Z\t\t02\tunknown\t/CN=leaf.test\n")
    file(WRITE "${WORK_DIR}/index_revoked.txt" "R\t491231235959Z\t260101000000Z,keyCompromise\t02\tunknown\t/CN=leaf.test\n")
    foreach(state good revoked)
        run("${OPENSSL}" ocsp -index index_${state}.txt -CA ca.pem -rsigner ca.pem -rkey ca_key.pem
            -reqin ocsp_req.der -respout ocsp_${state}.der -ndays 7)
    endforeach()
    run(${nox} x509_ca_ext_ocsp)
endif()

# CMS in both directions.
if(CMS)
    run(${nox} x509_ca_cms)
    foreach(alg ec rsa ed)
        run("${OPENSSL}" x509 -inform DER -in cms_${alg}_cert.der -out cms_${alg}_cert.pem)
    endforeach()
    # OpenSSL 1.1.1 has no EdDSA CMS support, so only EC and RSA are checked here.
    foreach(alg ec rsa)
        run("${OPENSSL}" cms -verify -binary -inform DER -in cms_${alg}.der -CAfile ca.pem -purpose any
            -out verified_${alg}.bin)
        run("${CMAKE_COMMAND}" -E compare_files verified_${alg}.bin content.bin)
        run("${OPENSSL}" cms -verify -binary -inform DER -in cms_${alg}_det.der -content content.bin
            -CAfile ca.pem -purpose any -out verified_${alg}_det.bin)
    endforeach()

    run("${OPENSSL}" req -x509 -newkey rsa:2048 -nodes -subj /CN=ossl-rsa -days 30 -keyout s_rsa.pem -out s_rsa_cert.pem)
    run("${OPENSSL}" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out s_ec.pem)
    run("${OPENSSL}" req -x509 -new -key s_ec.pem -subj /CN=ossl-ec -days 30 -out s_ec_cert.pem)
    run("${OPENSSL}" x509 -in s_rsa_cert.pem -outform DER -out ossl_rsa_cert.der)
    run("${OPENSSL}" x509 -in s_ec_cert.pem -outform DER -out ossl_ec_cert.der)
    set(sign "${OPENSSL}" cms -sign -binary -in content.bin -outform DER)
    run(${sign} -nodetach -signer s_ec_cert.pem -inkey s_ec.pem -out ossl_cms_ec.der)
    run(${sign} -signer s_ec_cert.pem -inkey s_ec.pem -out ossl_cms_ec_det.der)
    run(${sign} -nodetach -noattr -signer s_ec_cert.pem -inkey s_ec.pem -out ossl_cms_ec_noattr.der)
    run(${sign} -nodetach -md sha384 -signer s_rsa_cert.pem -inkey s_rsa.pem -out ossl_cms_rsa.der)
    run(${nox} x509_ca_ext_cms)
endif()
# CMS EnvelopedData in both directions.
if(CMS)
    run(${nox} x509_ca_cms_enveloped)
    foreach(alg ec rsa)
        run("${OPENSSL}" x509 -inform DER -in env_${alg}_cert.der -out env_${alg}_cert.pem)
    endforeach()
    run("${OPENSSL}" pkey -inform DER -in env_ec_key.der -out env_ec_key.pem)
    run("${OPENSSL}" pkey -inform DER -in env_rsa_key.der -out env_rsa_key.pem)
    set(enc "${OPENSSL}" cms -encrypt -binary -in env_content.bin -outform DER)
    run(${enc} -aes256 -out ossl_env_ec.der env_ec_cert.pem)
    run(${enc} -aes128 -out ossl_env_ec128.der -recip env_ec_cert.pem -keyopt ecdh_kdf_md:sha256)
    # AuthEnvelopedData (AES-GCM) needs OpenSSL 3.
    execute_process(COMMAND "${OPENSSL}" version OUTPUT_VARIABLE ossl_version)
    set(aead OFF)
    if(ossl_version MATCHES "^OpenSSL ([3-9]|[1-9][0-9])\\.")
        set(aead ON)
        set(genc "${OPENSSL}" cms -encrypt -binary -in env_content.bin -outform DER)
        run(${genc} -aes-256-gcm -out ossl_aenv_ec.der env_ec_cert.pem)
        run(${genc} -aes-128-gcm -out ossl_aenv_ec128.der -recip env_ec_cert.pem -keyopt ecdh_kdf_md:sha256)
        run(${genc} -aes-192-gcm -out ossl_aenv_ec192.der -recip env_ec_cert.pem -keyopt ecdh_kdf_md:sha256)
        if(OAEP)
            foreach(pair "256;ossl_aenv_rsa" "128;ossl_aenv_rsa128" "192;ossl_aenv_rsa192")
                list(GET pair 0 bits)
                list(GET pair 1 name)
                run(${genc} -aes-${bits}-gcm -out ${name}.der -recip env_rsa_cert.pem -keyopt rsa_padding_mode:oaep
                    -keyopt rsa_oaep_md:sha256)
            endforeach()
        endif()
    endif()
    if(OAEP AND aead)
        foreach(alg ec rsa)
            foreach(name env_nox env_nox_128 env_nox_192)
                run("${OPENSSL}" cms -decrypt -binary -inform DER -in ${name}.der -recip env_${alg}_cert.pem
                    -inkey env_${alg}_key.pem -out env_dec_gcm_${alg}.bin)
                run("${CMAKE_COMMAND}" -E compare_files env_dec_gcm_${alg}.bin env_content.bin)
            endforeach()
        endforeach()
    endif()
    if(OAEP)
        run("${OPENSSL}" cms -decrypt -binary -inform DER -in env_nox_cbc.der -recip env_ec_cert.pem
            -inkey env_ec_key.pem -out env_dec_ec.bin)
        run("${CMAKE_COMMAND}" -E compare_files env_dec_ec.bin env_content.bin)
        run("${OPENSSL}" cms -decrypt -binary -inform DER -in env_nox_cbc.der -recip env_rsa_cert.pem
            -inkey env_rsa_key.pem -out env_dec_rsa.bin)
        run("${CMAKE_COMMAND}" -E compare_files env_dec_rsa.bin env_content.bin)
        run(${enc} -aes256 -out ossl_env_rsa.der -recip env_rsa_cert.pem -keyopt rsa_padding_mode:oaep
            -keyopt rsa_oaep_md:sha256)
        run(${enc} -aes192 -out ossl_env_rsa_sha1.der -recip env_rsa_cert.pem -keyopt rsa_padding_mode:oaep)
    endif()
    run(${nox} x509_ca_ext_enveloped)
endif()

# RSASSA-PSS certificates, request, CRL.
if(PSS AND CA)
    run(${nox} x509_ca_pss)
    foreach(n pss_ca pss_leaf)
        run("${OPENSSL}" x509 -inform DER -in ${n}.der -out ${n}.pem)
    endforeach()
    run("${OPENSSL}" verify -x509_strict -CAfile pss_ca.pem pss_leaf.pem)
    run("${OPENSSL}" x509 -in pss_leaf.pem -noout -text)
    expect("rsassaPss")
    run("${OPENSSL}" req -inform DER -in pss_csr.der -noout -verify)
    run("${OPENSSL}" crl -inform DER -in pss_crl.der -CAfile pss_ca.pem -noout)
    expect("verify OK")
endif()

# PKCS#12 written by NoxTLS.
if(PKCS12)
    run(${nox} x509_ca_pkcs12)
    run("${OPENSSL}" pkcs12 -in nox_ascii.p12 -passin pass:noxtls -nodes -info)
    expect("BEGIN PRIVATE KEY")
    expect("BEGIN CERTIFICATE")
    expect("PBES2")
endif()

message(STATUS "openssl interop passed")
