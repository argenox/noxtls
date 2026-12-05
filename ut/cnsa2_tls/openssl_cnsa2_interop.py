#!/usr/bin/env python3
# Copyright (c) [2019] - [2026], Argenox Technologies LLC
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""CNSA 2.0 TLS 1.3 interoperability against a native OpenSSL CLI peer.

The suite generates short-lived ML-DSA-87 PKI material with the selected
OpenSSL, runs an independent OpenSSL s_server/s_client on localhost, and
captures the ClientHello at a byte-forwarding proxy to check the wire policy.
OpenSSL versions without TLS MLKEM1024/MLDSA87 support are reported as skipped
(CTest return 77), or failed when --require-openssl is set for CI.
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import threading
import time


class UnsupportedOpenSSL(Exception):
    pass


class InteropError(Exception):
    pass


def run(argv, cwd, timeout=60, input_data=None):
    try:
        proc = subprocess.run(argv, cwd=cwd, input=input_data, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        raise InteropError("timed out after %ss: %s\n%s" % (timeout, " ".join(argv), output))
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def openssl_capability(openssl, work, required, require_mlkem_tls=True):
    if not openssl or (not os.path.isfile(openssl) and shutil.which(openssl) is None):
        message = "OpenSSL executable was not found: %r" % openssl
        if required:
            raise InteropError(message)
        raise UnsupportedOpenSSL(message)
    rc, version = run([openssl, "version"], work)
    if rc != 0:
        message = "cannot execute OpenSSL: %s" % version
        if required:
            raise InteropError(message)
        raise UnsupportedOpenSSL(message)
    rc_sig, sigs = run([openssl, "list", "-signature-algorithms"], work)
    gaps = []
    if (rc_sig != 0) or ("ML-DSA-87" not in sigs.upper() and "MLDSA87" not in sigs.upper()):
        gaps.append("ML-DSA-87 signature implementation")
    if require_mlkem_tls:
        rc_group, groups = run([openssl, "list", "-tls-groups"], work)
        if (rc_group != 0) or ("MLKEM1024" not in groups.upper()):
            gaps.append("TLS named group MLKEM1024 (0x0202)")
        # `list` reports provider algorithms, while this command validates
        # the names used by the TLS CLI.
        _, probe = run([openssl, "s_client", "-connect", "127.0.0.1:1", "-tls1_3",
                        "-groups", "MLKEM1024", "-sigalgs", "mldsa87",
                        "-ciphersuites", "TLS_AES_256_GCM_SHA384"], work, timeout=10)
        unsupported = ("unknown group" in probe.lower() or "no such group" in probe.lower() or
                       "cannot be set" in probe.lower() or "unsupported signature" in probe.lower() or
                       "no suitable signature" in probe.lower() or "invalid value" in probe.lower() or
                       "unknown option" in probe.lower())
        if unsupported:
            gaps.append("TLS CLI support for -groups MLKEM1024 -sigalgs mldsa87")
    if gaps:
        message = "%s lacks %s" % (version.strip(), ", ".join(gaps))
        if required:
            raise InteropError(message + " (NOXTLS_REQUIRE_CNSA2_INTEROP=ON)")
        raise UnsupportedOpenSSL(message)
    if require_mlkem_tls:
        print("OpenSSL peer capability: %s; native TLS MLKEM1024 (0x0202) and ML-DSA-87 (0x0906) available" %
              version.strip())
    else:
        print("OpenSSL certificate capability: %s; ML-DSA-87 key/certificate operations available" % version.strip())


def openssl_command(openssl, args, cwd, timeout=60):
    rc, output = run([openssl] + args, cwd, timeout=timeout)
    if rc != 0:
        raise InteropError("OpenSSL fixture generation failed: openssl %s (exit %d)\n%s" %
                           (" ".join(args), rc, output))
    return output


def generate_pki(openssl, work):
    """Generate root -> ML-DSA-87 intermediate -> TLS leaves with scoped CRLs."""
    os.makedirs(work, exist_ok=True)
    for dirname in ("root-newcerts", "intermediate-newcerts"):
        os.makedirs(os.path.join(work, dirname), exist_ok=True)
    for name, value in (("root-index.txt", ""), ("root-serial", "1000\n"),
                        ("root-crlnumber", "1000\n"), ("intermediate-index.txt", ""),
                        ("intermediate-serial", "2000\n"), ("intermediate-crlnumber", "2000\n")):
        with open(os.path.join(work, name), "w", encoding="ascii") as f:
            f.write(value)

    root_conf = r"""# ML-DSA-87 root issuer and CA-only CRL
dir = {dir}
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $dir
database = $dir/root-index.txt
new_certs_dir = $dir/root-newcerts
certificate = $dir/root.pem
private_key = $dir/root.key
serial = $dir/root-serial
crlnumber = $dir/root-crlnumber
default_md = default
default_days = 120
default_crl_days = 14
policy = policy_any
crl_extensions = crl_ext
copy_extensions = none
unique_subject = no
[ policy_any ]
commonName = supplied
[ req ]
prompt = no
distinguished_name = subject_dn
[ subject_dn ]
CN = unused
[ v3_root_ca ]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
[ v3_intermediate_ca ]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
crlDistributionPoints = URI:http://localhost/cnsa2-root.crl
[ crl_ext ]
authorityKeyIdentifier = keyid:always
issuingDistributionPoint = critical,@idp_scope
[ idp_scope ]
fullname = URI:http://localhost/cnsa2-root.crl
onlyCA = TRUE
""".format(dir=os.path.abspath(work).replace("\\", "/"))
    intermediate_conf = r"""# ML-DSA-87 intermediate issuer and user-certificate CRL
dir = {dir}
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $dir
database = $dir/intermediate-index.txt
new_certs_dir = $dir/intermediate-newcerts
certificate = $dir/intermediate.pem
private_key = $dir/intermediate.key
serial = $dir/intermediate-serial
crlnumber = $dir/intermediate-crlnumber
default_md = default
default_days = 120
default_crl_days = 14
policy = policy_any
crl_extensions = crl_ext
copy_extensions = none
unique_subject = no
[ policy_any ]
commonName = supplied
[ req ]
prompt = no
distinguished_name = subject_dn
[ subject_dn ]
CN = unused
[ server_cert ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
crlDistributionPoints = URI:http://localhost/cnsa2-intermediate.crl
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
[ client_cert ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
crlDistributionPoints = URI:http://localhost/cnsa2-intermediate.crl
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
[ crl_ext ]
authorityKeyIdentifier = keyid:always
issuingDistributionPoint = critical,@idp_scope
[ idp_scope ]
fullname = URI:http://localhost/cnsa2-intermediate.crl
onlyuser = TRUE
""".format(dir=os.path.abspath(work).replace("\\", "/"))
    root_conf_path = os.path.join(work, "root-openssl.cnf")
    intermediate_conf_path = os.path.join(work, "intermediate-openssl.cnf")
    for path, contents in ((root_conf_path, root_conf), (intermediate_conf_path, intermediate_conf)):
        with open(path, "w", encoding="ascii") as f:
            f.write(contents)

    def key_and_csr(base, common_name):
        openssl_command(openssl, ["genpkey", "-algorithm", "ML-DSA-87", "-out", base + ".key"], work)
        openssl_command(openssl, ["req", "-new", "-key", base + ".key", "-out", base + ".csr",
                                 "-subj", "/CN=" + common_name], work)
        openssl_command(openssl, ["pkey", "-in", base + ".key", "-outform", "DER", "-out", base + "-key.der"], work)

    key_and_csr("root", "NoxTLS CNSA2 test root")
    openssl_command(openssl, ["req", "-new", "-x509", "-key", "root.key", "-out", "root.pem",
                              "-config", root_conf_path, "-extensions", "v3_root_ca", "-days", "120"], work)
    key_and_csr("intermediate", "NoxTLS CNSA2 test intermediate")
    openssl_command(openssl, ["ca", "-batch", "-config", root_conf_path, "-extensions", "v3_intermediate_ca",
                              "-in", "intermediate.csr", "-out", "intermediate.pem", "-notext"], work)
    key_and_csr("server", "localhost")
    openssl_command(openssl, ["ca", "-batch", "-config", intermediate_conf_path, "-extensions", "server_cert",
                              "-in", "server.csr", "-out", "server.pem", "-notext"], work)
    key_and_csr("client", "cnsa2-client")
    openssl_command(openssl, ["ca", "-batch", "-config", intermediate_conf_path, "-extensions", "client_cert",
                              "-in", "client.csr", "-out", "client.pem", "-notext"], work)
    openssl_command(openssl, ["ca", "-gencrl", "-config", root_conf_path, "-out", "root.crl"], work)
    openssl_command(openssl, ["ca", "-gencrl", "-config", intermediate_conf_path,
                              "-out", "intermediate.crl"], work)
    openssl_command(openssl, ["ca", "-revoke", "server.pem", "-config", intermediate_conf_path], work)
    openssl_command(openssl, ["ca", "-gencrl", "-config", intermediate_conf_path,
                              "-out", "revoked-intermediate.crl"], work)
    for name in ("root", "intermediate", "server", "client"):
        openssl_command(openssl, ["x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der"], work)
    for name in ("root", "intermediate"):
        openssl_command(openssl, ["crl", "-in", name + ".crl", "-outform", "DER", "-out", name + "-crl.der"], work)
    openssl_command(openssl, ["crl", "-in", "revoked-intermediate.crl", "-outform", "DER",
                              "-out", "revoked-intermediate-crl.der"], work)
    for purpose, cert in (("sslserver", "server.pem"), ("sslclient", "client.pem")):
        openssl_command(openssl, ["verify", "-CAfile", "root.pem", "-untrusted", "intermediate.pem",
                                  "-purpose", purpose, cert], work)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_listening(port, proc=None, timeout=60.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def read_log(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


class ProcessLog:
    def __init__(self, argv, cwd, log_path):
        self.argv = argv
        self.log_path = log_path
        self.file = open(log_path, "w", encoding="utf-8", errors="replace")
        self.proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE, stdout=self.file,
                                     stderr=subprocess.STDOUT)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.file.close()

    def output(self):
        self.file.flush()
        return read_log(self.log_path)


class TcpProxy:
    """Forward one localhost TCP connection and retain its first client TLS record."""
    def __init__(self, target_port):
        self.target_port = target_port
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.client_socket = None
        self.upstream_socket = None
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        self.client_hello = bytearray()
        self.first_record_len = None
        self.error = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _capture(self, data):
        if self.first_record_len is None:
            self.client_hello.extend(data)
            if len(self.client_hello) >= 5:
                self.first_record_len = 5 + int.from_bytes(self.client_hello[3:5], "big")
        return self.first_record_len is not None and len(self.client_hello) >= self.first_record_len

    def _forward(self, source, dest, capture=False):
        try:
            while not self.stop_event.is_set():
                data = source.recv(65536)
                if not data:
                    break
                if capture and not self._capture(data):
                    # No ClientHello by the time the first record is complete is
                    # itself diagnosed by the later protocol parser.
                    pass
                dest.sendall(data)
        except OSError:
            pass
        try:
            dest.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _run(self):
        try:
            self.listener.settimeout(90)
            self.client_socket, _ = self.listener.accept()
            self.client_socket.settimeout(None)
            self.upstream_socket = socket.create_connection(("127.0.0.1", self.target_port), timeout=60)
            self.upstream_socket.settimeout(None)
            self.ready.set()
            a = threading.Thread(target=self._forward,
                                 args=(self.client_socket, self.upstream_socket, True), daemon=True)
            b = threading.Thread(target=self._forward,
                                 args=(self.upstream_socket, self.client_socket, False), daemon=True)
            a.start(); b.start()
            a.join(180); b.join(180)
            if a.is_alive() or b.is_alive():
                self.error = TimeoutError("TCP forwarding exceeded 180 seconds")
        except Exception as exc:  # the main thread reports proxy failures
            self.error = exc
        finally:
            self.stop_event.set()
            for s in (self.client_socket, self.upstream_socket, self.listener):
                if s is not None:
                    try: s.close()
                    except OSError: pass

    def stop(self):
        self.stop_event.set()
        for s in (self.client_socket, self.upstream_socket, self.listener):
            if s is not None:
                try: s.close()
                except OSError: pass
        self.thread.join(3)


def parse_client_hello(record):
    if len(record) < 5 or record[0] != 22:
        raise InteropError("captured bytes are not a TLS handshake record: %s" % record[:8].hex())
    record_len = int.from_bytes(record[3:5], "big")
    if len(record) < 5 + record_len:
        raise InteropError("captured first TLS record is incomplete (%d of %d bytes)" % (len(record), 5 + record_len))
    body = record[5:5 + record_len]
    if len(body) < 4 or body[0] != 1:
        raise InteropError("first TLS handshake message is not ClientHello")
    msg_len = int.from_bytes(body[1:4], "big")
    if len(body) < 4 + msg_len:
        raise InteropError("ClientHello handshake message is truncated")
    p = 4
    legacy_version = int.from_bytes(body[p:p + 2], "big"); p += 2
    random = body[p:p + 32]; p += 32
    sid_len = body[p]; p += 1
    session_id = body[p:p + sid_len]; p += sid_len
    suites_len = int.from_bytes(body[p:p + 2], "big"); p += 2
    if suites_len % 2 or p + suites_len > len(body):
        raise InteropError("bad ClientHello cipher-suite vector")
    suites = [int.from_bytes(body[i:i + 2], "big") for i in range(p, p + suites_len, 2)]
    p += suites_len
    comp_len = body[p]; p += 1 + comp_len
    if p + 2 > len(body):
        raise InteropError("ClientHello has no extensions")
    exts_len = int.from_bytes(body[p:p + 2], "big"); p += 2
    if p + exts_len > len(body):
        raise InteropError("ClientHello extension vector is truncated")
    extensions = {}
    end = p + exts_len
    while p < end:
        if p + 4 > end:
            raise InteropError("truncated extension header")
        ext_type = int.from_bytes(body[p:p + 2], "big")
        ext_len = int.from_bytes(body[p + 2:p + 4], "big")
        p += 4
        if p + ext_len > end:
            raise InteropError("truncated extension payload")
        if ext_type in extensions:
            raise InteropError("duplicate extension 0x%04x" % ext_type)
        extensions[ext_type] = body[p:p + ext_len]
        p += ext_len

    def vector16(ext_type):
        val = extensions.get(ext_type)
        if val is None or len(val) < 2:
            return []
        n = int.from_bytes(val[:2], "big")
        if n != len(val) - 2 or n % 2:
            raise InteropError("malformed uint16 list in extension 0x%04x" % ext_type)
        return [int.from_bytes(val[i:i + 2], "big") for i in range(2, len(val), 2)]

    versions = []
    if 43 in extensions:
        val = extensions[43]
        if not val or val[0] != len(val) - 1 or (val[0] % 2):
            raise InteropError("malformed supported_versions ClientHello extension")
        versions = [int.from_bytes(val[i:i + 2], "big") for i in range(1, len(val), 2)]
    key_shares = []
    if 51 in extensions:
        val = extensions[51]
        if len(val) < 2 or int.from_bytes(val[:2], "big") != len(val) - 2:
            raise InteropError("malformed key_share extension vector")
        p = 2
        while p < len(val):
            if p + 4 > len(val):
                raise InteropError("truncated key_share entry")
            group = int.from_bytes(val[p:p + 2], "big")
            n = int.from_bytes(val[p + 2:p + 4], "big")
            p += 4
            if p + n > len(val):
                raise InteropError("truncated key_share bytes")
            key_shares.append((group, n))
            p += n
    return {"legacy_version": legacy_version, "random": random, "session_id": session_id,
            "ciphers": suites, "versions": versions, "groups": vector16(10),
            "sigalgs": vector16(13), "key_shares": key_shares, "extensions": extensions}


def assert_strict_hello(hello, label, allow_psk_modes=False):
    expect(hello["legacy_version"] == 0x0303, "%s legacy_version != TLS1.2 compatibility value" % label)
    expect(hello["versions"] == [0x0304], "%s supported_versions=%s (expected TLS1.3 only)" %
           (label, fmt_ids(hello["versions"])))
    expect(hello["ciphers"] == [0x1302], "%s cipher_suites=%s (expected TLS_AES_256_GCM_SHA384 only)" %
           (label, fmt_ids(hello["ciphers"])))
    expect(hello["groups"] == [0x0202], "%s supported_groups=%s (expected MLKEM1024 only)" %
           (label, fmt_ids(hello["groups"])))
    expect(hello["key_shares"] == [(0x0202, 1568)],
           "%s key_share is not a single MLKEM1024 share (expected 1568-byte public key): %s" %
           (label, hello["key_shares"]))
    expect(hello["sigalgs"] == [0x0906], "%s signature_algorithms=%s (expected ML-DSA-87 only)" %
           (label, fmt_ids(hello["sigalgs"])))
    assert_no_early_data(hello, label, allow_psk_modes=allow_psk_modes)


def assert_no_early_data(hello, label, allow_psk_modes=False):
    # psk_key_exchange_modes (45) alone does not offer a PSK; the pre_shared_key
    # identity extension (41) is required to use one. OpenSSL 3.6 emits 45 even
    # with -no_ticket, so independent-peer checks allow that standalone vector.
    forbidden_extensions = (41, 42) if allow_psk_modes else (41, 42, 45)
    for ext in forbidden_extensions:
        expect(ext not in hello["extensions"], "%s unexpectedly offered extension 0x%04x (PSK/early data)" %
               (label, ext))


def assert_prefer_hello(hello, label):
    expect(hello["versions"] and hello["versions"][0] == 0x0304,
           "%s supported_versions=%s (expected TLS1.3 first)" %
           (label, fmt_ids(hello["versions"])))
    expect(hello["ciphers"] and hello["ciphers"][0] == 0x1302,
           "%s did not prefer TLS_AES_256_GCM_SHA384: %s" % (label, fmt_ids(hello["ciphers"])))
    expect(hello["groups"] and hello["groups"][0] == 0x0202,
           "%s did not prefer MLKEM1024: %s" % (label, fmt_ids(hello["groups"])))
    expect(hello["sigalgs"] and hello["sigalgs"][0] == 0x0906,
           "%s did not prefer ML-DSA-87: %s" % (label, fmt_ids(hello["sigalgs"])))
    assert_no_early_data(hello, label)


def fmt_ids(items):
    return "[" + ", ".join("0x%04x" % x for x in items) + "]"


def expect(condition, message):
    if not condition:
        raise InteropError(message)


def client_hello_from(proxy, label, peer_rc=None, peer_output=None):
    if proxy.error:
        peer_detail = ""
        if peer_rc is not None:
            peer_detail = "\npeer exit code: %d\npeer output:\n%s" % (peer_rc, peer_output or "")
        raise InteropError("%s proxy failed: %s%s" % (label, proxy.error, peer_detail))
    if proxy.first_record_len is None or len(proxy.client_hello) < proxy.first_record_len:
        raise InteropError("%s did not capture a complete ClientHello (%d bytes)" %
                           (label, len(proxy.client_hello)))
    hello = parse_client_hello(proxy.client_hello)
    print("%s ClientHello: cipher=%s group=%s sigalg=%s extensions=%s" %
          (label, fmt_ids(hello["ciphers"]), fmt_ids(hello["groups"]), fmt_ids(hello["sigalgs"]),
           fmt_ids(sorted(hello["extensions"].keys()))))
    return hello


def wait_for_c_endpoint(path, proc, timeout=60.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        if "LISTENING" in read_log(path):
            return True
        time.sleep(0.05)
    return False


def stop(proc):
    if proc is not None:
        proc.stop()


def test_client_against_openssl(a, work, pki, require_mtls=False):
    server_port = free_port()
    server_log = os.path.join(work, "openssl_s_server_%d.log" % server_port)
    args = [a.openssl, "s_server", "-accept", str(server_port), "-www", "-tls1_3",
            "-groups", "MLKEM1024", "-sigalgs", "mldsa87", "-ciphersuites", "TLS_AES_256_GCM_SHA384",
            "-no_ticket", "-cert", pki["server_pem"], "-key", pki["server_key"],
            "-cert_chain", pki["intermediate_pem"]]
    if require_mtls:
        # OpenSSL's default CertificateRequest excludes ML-DSA on some builds.
        # Keep the independent peer's request aligned with the strict CNSA profile.
        args += ["-Verify", "1", "-CAfile", pki["ca_pem"], "-client_sigalgs", "mldsa87"]
    srv = ProcessLog(args, work, server_log)
    proxy = None
    try:
        expect(wait_listening(server_port, srv.proc), "OpenSSL s_server did not listen\n" + srv.output())
        proxy = TcpProxy(server_port)
        peer_args = [a.peer, "client", "localhost", str(proxy.port), pki["ca_der"],
                     pki["intermediate_crl_der"], pki["root_crl_der"]]
        if require_mtls:
            peer_args += [pki["client_der"], pki["client_key_der"], pki["intermediate_der"]]
        rc, out = run(peer_args, work, timeout=120)
        proxy.stop()
        hello = client_hello_from(proxy, "NoxTLS client mTLS" if require_mtls else "NoxTLS client", rc, out)
        assert_strict_hello(hello, "NoxTLS client")
        expect(rc == 0, "NoxTLS client failed against OpenSSL (exit %d)\n%s\n%s" % (rc, out, srv.output()))
        expect("HANDSHAKE_OK cnsa2=1 suite=0x1302 group=0x0202" in out,
               "NoxTLS client did not report strict CNSA2 result and negotiated IDs\n" + out)
        expect("HTTP/1." in out and "200" in out, "NoxTLS client got no HTTP response from OpenSSL\n" + out)
        print("PASS: NoxTLS client <-> OpenSSL server%s" % (" with mTLS" if require_mtls else ""))
    finally:
        if proxy is not None: proxy.stop()
        stop(srv)


def test_prefer_classification(a, work, pki, classic_fallback=False):
    """In migration builds, verify prefer accepts CNSA and reports classic fallback accurately."""
    server_port = free_port()
    server_log = os.path.join(work, "openssl_prefer_%d.log" % server_port)
    groups = "X25519" if classic_fallback else "MLKEM1024"
    suite = "TLS_AES_128_GCM_SHA256" if classic_fallback else "TLS_AES_256_GCM_SHA384"
    args = [a.openssl, "s_server", "-accept", str(server_port), "-www", "-tls1_3",
            "-groups", groups, "-sigalgs", "mldsa87", "-ciphersuites", suite,
            "-no_ticket", "-cert", pki["server_pem"], "-key", pki["server_key"],
            "-cert_chain", pki["intermediate_pem"]]
    srv = ProcessLog(args, work, server_log)
    proxy = None
    try:
        expect(wait_listening(server_port, srv.proc), "OpenSSL prefer peer did not listen\n" + srv.output())
        proxy = TcpProxy(server_port)
        peer_args = [a.peer, "client", "localhost", str(proxy.port), pki["ca_der"],
                     pki["intermediate_crl_der"], pki["root_crl_der"], "prefer"]
        rc, out = run(peer_args, work, timeout=120)
        proxy.stop()
        hello = client_hello_from(proxy, "NoxTLS PREFER client", rc, out)
        assert_prefer_hello(hello, "NoxTLS PREFER client")
        expected = ("HANDSHAKE_OK cnsa2=0 suite=0x1301 group=0x001D" if classic_fallback else
                    "HANDSHAKE_OK cnsa2=1 suite=0x1302 group=0x0202")
        expect(rc == 0, "NoxTLS PREFER client failed (exit %d)\n%s\n%s" % (rc, out, srv.output()))
        expect(expected in out, "NoxTLS PREFER classifier/negotiated IDs mismatch; expected %s\n%s" %
               (expected, out))
        expect("HTTP/1." in out and "200" in out, "NoxTLS PREFER client got no HTTP response\n" + out)
        print("PASS: NoxTLS PREFER -> %s; cnsa2=%d" %
              ("classical fallback" if classic_fallback else "CNSA 2.0", 0 if classic_fallback else 1))
    finally:
        if proxy is not None: proxy.stop()
        stop(srv)


def openssl_s_client_args(a, port, pki, mtls=False, classical=False):
    args = [a.openssl, "s_client", "-connect", "127.0.0.1:%d" % port, "-servername", "localhost",
            "-CAfile", pki["ca_pem"], "-verify_return_error", "-tls1_3"]
    if classical:
        args += ["-groups", "X25519", "-sigalgs", "ed25519", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]
    else:
        args += ["-groups", "MLKEM1024", "-sigalgs", "mldsa87", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]
    args += ["-no_ticket", "-ign_eof"]
    if mtls:
        args += ["-cert", pki["client_pem"], "-key", pki["client_key"],
                 "-cert_chain", pki["intermediate_pem"]]
    return args


def start_c_server(a, port, work, pki, mtls=False):
    log = os.path.join(work, "noxtls_server_%d.log" % port)
    args = [a.peer, "server", str(port), pki["server_der"], pki["server_key_der"],
            pki["intermediate_der"], pki["ca_der"], pki["intermediate_crl_der"], pki["root_crl_der"]]
    if mtls:
        args.append("require-client-cert")
    proc = ProcessLog(args, work, log)
    if not wait_for_c_endpoint(log, proc.proc):
        exit_code = proc.proc.poll()
        raise InteropError("NoxTLS server did not listen (exit code %s)\ncommand: %r\n%s" %
                           (exit_code, args, read_log(log)))
    return proc, log


def test_openssl_client_against_server(a, work, pki, mtls=False):
    server_port = free_port()
    srv, srv_log = start_c_server(a, server_port, work, pki, mtls)
    proxy = TcpProxy(server_port)
    try:
        # The test server sends its payload immediately and closes without reading.
        rc, out = run(openssl_s_client_args(a, proxy.port, pki, mtls), work,
                      timeout=90, input_data=b"")
        proxy.stop()
        hello = client_hello_from(proxy, "OpenSSL client mTLS" if mtls else "OpenSSL client", rc, out)
        assert_strict_hello(hello, "OpenSSL client", allow_psk_modes=True)
        server_rc = srv.proc.wait(timeout=10)
        endpoint_log = read_log(srv_log)
        expect(rc == 0, "OpenSSL s_client failed against NoxTLS (exit %d)\n%s\n%s" %
               (rc, out, endpoint_log))
        expect("Verify return code: 0 (ok)" in out, "OpenSSL did not verify the NoxTLS server cert\n" + out)
        expect("CNSA2-OK" in out, "OpenSSL did not receive NoxTLS application data\n" + out)
        expect(server_rc == 0, "NoxTLS server failed after sending application data\n" + endpoint_log)
        expect("HANDSHAKE_OK cnsa2=1 suite=0x1302 group=0x0202" in endpoint_log,
               "NoxTLS server did not report strict CNSA2 result / wire IDs\n" + endpoint_log)
        print("PASS: OpenSSL client <-> NoxTLS server%s" % (" with mTLS" if mtls else ""))
    finally:
        proxy.stop()
        stop(srv)


def make_classic_server_hello(ch):
    """A syntactically complete ServerHello that selects classical suite/group IDs."""
    session = ch["session_id"]
    extensions = (b"\x00\x2b\x00\x02\x03\x04" +  # supported_versions TLS 1.3
                  b"\x00\x33\x00\x24\x00\x1d\x00\x20" + bytes(range(1, 33)))
    body = (b"\x03\x03" + bytes(range(32)) + bytes([len(session)]) + session +
            b"\x13\x01\x00" + len(extensions).to_bytes(2, "big") + extensions)
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


def test_client_rejects_classic_server_hello(a, work, pki):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0)); listener.listen(1)
    port = listener.getsockname()[1]
    error = []
    captured = bytearray()
    def peer():
        try:
            listener.settimeout(60)
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(60)
                while len(captured) < 5:
                    data = conn.recv(65536)
                    if not data: return
                    captured.extend(data)
                record_end = 5 + int.from_bytes(captured[3:5], "big")
                while len(captured) < record_end:
                    data = conn.recv(65536)
                    if not data: return
                    captured.extend(data)
                ch = parse_client_hello(captured)
                assert_strict_hello(ch, "NoxTLS client")
                conn.sendall(make_classic_server_hello(ch))
        except Exception as exc:
            error.append(exc)
        finally:
            listener.close()
    thread = threading.Thread(target=peer, daemon=True); thread.start()
    log = os.path.join(work, "noxtls_downgrade_client.log")
    rc, out = run([a.peer, "client", "localhost", str(port), pki["ca_der"],
                   pki["intermediate_crl_der"], pki["root_crl_der"]], work, timeout=90)
    thread.join(95)
    expect(not error, "controlled peer error: %s" % (error[0] if error else ""))
    expect(rc != 0, "strict NoxTLS client accepted a classic TLS_AES_128_GCM_SHA256 / X25519 ServerHello\n" + out)
    expect("HANDSHAKE_FAILED" in out, "strict NoxTLS client failed for an unrelated reason\n" + out)
    print("PASS: strict NoxTLS client rejected controlled classical ServerHello downgrade")


def test_server_rejects_classic_client_hello(a, work, pki):
    server_port = free_port()
    srv, srv_log = start_c_server(a, server_port, work, pki)
    proxy = TcpProxy(server_port)
    try:
        args = openssl_s_client_args(a, proxy.port, pki, classical=True)
        rc, out = run(args, work, timeout=90, input_data=b"GET / HTTP/1.0\r\n\r\n")
        proxy.stop()
        hello = client_hello_from(proxy, "classical OpenSSL client", rc, out)
        expect(hello["groups"] == [0x001D] and hello["sigalgs"] == [0x0807] and hello["ciphers"] == [0x1301],
               "test peer did not send classical-only parameters: group=%s sigalg=%s cipher=%s" %
               (fmt_ids(hello["groups"]), fmt_ids(hello["sigalgs"]), fmt_ids(hello["ciphers"])))
        assert_no_early_data(hello, "classical OpenSSL client", allow_psk_modes=True)
        srv.proc.wait(timeout=10)
        log = read_log(srv_log)
        expect("HANDSHAKE_OK" not in log and "CNSA2-OK" not in out,
               "strict NoxTLS server accepted a classical-only OpenSSL ClientHello\n%s\n%s" % (out, log))
        expect("HANDSHAKE_FAILED" in log, "NoxTLS server did not report a rejected handshake\n" + log)
        print("PASS: strict NoxTLS server rejected classical-only OpenSSL ClientHello (s_client exit %d)" % rc)
    finally:
        proxy.stop(); stop(srv)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--build-profile", default="unspecified")
    parser.add_argument("--require-openssl", action="store_true")
    parser.add_argument("--generate-pki-only", action="store_true",
                        help="generate the shared two-tier ML-DSA-87 PKI and CRL fixtures, then exit")
    parser.add_argument("--pki-dir",
                        help="reuse an existing fixture directory instead of regenerating PKI")
    args = parser.parse_args()
    if args.generate_pki_only and args.pki_dir:
        parser.error("--generate-pki-only cannot be combined with --pki-dir")
    work = os.path.abspath(args.work_dir)
    os.makedirs(work, exist_ok=True)
    try:
        openssl_capability(args.openssl, work, args.require_openssl,
                           require_mlkem_tls=not args.generate_pki_only)
    except (UnsupportedOpenSSL, InteropError) as exc:
        print("SKIP: CNSA 2.0 independent peer tests unavailable: %s" % exc)
        return 1 if args.require_openssl else 77
    try:
        pki_dir = os.path.abspath(args.pki_dir) if args.pki_dir else os.path.join(work, "pki")
        if args.pki_dir:
            required_fixture_names = (
                "root.pem", "root.der", "root-crl.der", "intermediate.pem", "intermediate.der",
                "intermediate-crl.der", "server.pem", "server.key", "server.der", "server-key.der",
                "client.pem", "client.key", "client.der", "client-key.der")
            missing = [name for name in required_fixture_names
                       if not os.path.isfile(os.path.join(pki_dir, name))]
            if missing:
                raise InteropError("reused PKI directory is missing: %s" % ", ".join(missing))
            print("Reusing CNSA 2.0 fixtures from %s" % pki_dir)
        else:
            generate_pki(args.openssl, pki_dir)
        if args.generate_pki_only:
            print("PASS: generated CNSA 2.0 two-tier ML-DSA-87 fixtures under %s" % pki_dir)
            return 0
        pki = {name: os.path.join(pki_dir, filename) for name, filename in {
            "ca_pem": "root.pem", "ca_der": "root.der",
            "root_crl_der": "root-crl.der", "intermediate_crl_der": "intermediate-crl.der",
            "intermediate_pem": "intermediate.pem", "intermediate_der": "intermediate.der",
            "server_pem": "server.pem", "server_key": "server.key", "server_der": "server.der",
            "server_key_der": "server-key.der", "client_pem": "client.pem", "client_key": "client.key",
            "client_der": "client.der", "client_key_der": "client-key.der"}.items()}
        print("CNSA2 build mode: %s; runtime mode set STRICT; this covers migration builds when compiled "
              "as default plus ML_KEM/ML_DSA" % args.build_profile)
        test_client_against_openssl(args, work, pki)
        test_client_against_openssl(args, work, pki, require_mtls=True)
        test_openssl_client_against_server(args, work, pki)
        test_openssl_client_against_server(args, work, pki, mtls=True)
        test_client_rejects_classic_server_hello(args, work, pki)
        test_server_rejects_classic_client_hello(args, work, pki)
        if args.build_profile != "cnsa2_tls13":
            print("Migration profile detected: running CNSA PREFER success and fallback classification cases")
            test_prefer_classification(args, work, pki)
            test_prefer_classification(args, work, pki, classic_fallback=True)
    except UnsupportedOpenSSL as exc:
        if args.require_openssl:
            print("FAIL: required OpenSSL peer fixture capability failed: %s" % exc)
            return 1
        print("SKIP: CNSA 2.0 independent peer tests unavailable: %s" % exc)
        return 77
    except Exception as exc:
        print("FAIL: CNSA 2.0 independent peer regression: %s" % exc)
        return 1
    print("PASS: CNSA 2.0 independent peer regression (%s)" % args.build_profile)
    return 0


if __name__ == "__main__":
    sys.exit(main())
