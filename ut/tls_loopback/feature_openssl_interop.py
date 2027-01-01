#!/usr/bin/env python3
# Copyright (c) [2019] - [2026], Argenox Technologies LLC
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
#
# File:    feature_openssl_interop.py
# Summary: NoxTLS <-> OpenSSL interoperability of optional TLS features.
#
# Usage: feature_openssl_interop.py --openssl openssl --peer feature_interop_peer --case NAME
#
# NAME is <client|server>_<feature>, where client/server is the NoxTLS role.
# Exit code 77: the openssl CLI cannot run the case (test skipped).

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time

from psk_openssl_interop import OPENSSL_PORT, PEER_PORT, Skip, start, stop

# feature: (openssl arguments, NoxTLS output expected after the handshake)
FEATURES = {
    "secp256r1mlkem768": (["-groups", "SecP256r1MLKEM768", "-tls1_3"], "group=0x11EB"),
    "secp384r1mlkem1024": (["-groups", "SecP384r1MLKEM1024", "-tls1_3"], "group=0x11ED"),
    # Default groups: X25519MLKEM768 when both sides have ML-KEM, else X25519.
    "mfl": (["-tls1_3"], "mfl=512"),
    "ocsp": (["-tls1_3"], "group=0x"),
    # RSA client certificate; the server accepts one CertificateVerify scheme only.
    "cvsha384": (["-tls1_3", "-client_sigalgs", "rsa_pss_rsae_sha384"], "group=0x"),
    # Post-handshake client authentication; the peer's client certificate is under the EC root.
    "pha": (["-tls1_3"], "group=0x"),
    "cvnomatch": (["-tls1_3", "-client_sigalgs", "ed25519"], "handshake failed"),
    "bp13": (["-tls1_3", "-groups", "brainpoolP256r1tls13"], "group=0x001F"),
    "bp12": (["-tls1_2", "-groups", "brainpoolP384r1"], "tls12"),
}


def openssl_version(openssl):
    r = subprocess.run([openssl, "version"], capture_output=True)
    parts = r.stdout.decode("ascii", "replace").split()
    return tuple(int(x) for x in parts[1].split(".")[:2]) if len(parts) > 1 and parts[0] == "OpenSSL" else (0, 0)


def make_pki(a, work):
    subprocess.run([a.peer, "pki", work], check=True)
    for name in ("root", "int", "server", "froot", "fint", "fleaf"):
        subprocess.run([a.openssl, "x509", "-inform", "der", "-in", os.path.join(work, name + ".der"),
                        "-out", os.path.join(work, name + ".pem")], check=True, capture_output=True)
    for name in ("server", "fleaf"):
        subprocess.run([a.openssl, "pkey", "-inform", "der", "-in", os.path.join(work, name + ".key.der"),
                        "-out", os.path.join(work, name + ".key.pem")], check=True, capture_output=True)


def lines_received(cli_out):
    """Newlines the NoxTLS client has received from s_server while waiting for the reply."""
    found = re.findall(r"lines=(\d+)", cli_out.get())
    return int(found[-1]) if found else 0


class Waker:
    """Keep s_server servicing its socket, and know when its stdin pipe is empty.

    On Windows s_server blocks reading an idle stdin pipe, so it is woken with empty
    lines. It sends them to the peer as data. It takes a command such as "c" only at the
    start of what one read returns, so a command must not be written while a line is still
    in the pipe: the client counts the lines it receives.
    """

    def __init__(self, srv, cli_out):
        self.srv = srv
        self.cli_out = cli_out
        self.written = 0

    def wake(self):
        try:
            self.srv.stdin.write(b"\n")
            self.srv.stdin.flush()
            self.written += 1
        except OSError:
            pass

    def until(self, done, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            if done():
                return True
            self.wake()
            time.sleep(0.05)
        return done()

    def drained(self, timeout=20.0):
        """Wait, without writing, until every line written has reached the client."""
        end = time.time() + timeout
        while time.time() < end:
            if lines_received(self.cli_out) >= self.written:
                return True
            time.sleep(0.02)
        return False


def request_post_handshake_auth(srv, srv_out, cli_out):
    """Make s_server send a post-handshake CertificateRequest, and see the answer arrive."""
    def fail(what):
        raise AssertionError("%s\n--- s_server\n%s--- noxtls\n%s" % (what, srv_out.get(), cli_out.get()))

    waker = Waker(srv, cli_out)
    # -state reports each handshake step on stderr, which is not buffered. A request made
    # before the handshake ends would join the handshake itself.
    if not waker.until(lambda: "read finished" in srv_out.get() and lines_received(cli_out) > 0):
        fail("no handshake")
    if not waker.drained():
        fail("s_server did not read every line")
    srv.stdin.write(b"c\n")
    srv.stdin.flush()
    if not cli_out.wait_for("pha-answered"):
        fail("no answer to the CertificateRequest")
    # Before the reply: the client closes once it has that, and a write to a closed
    # connection would end s_server before it read the answer.
    if not waker.until(lambda: "depth=0" in srv_out.get()):
        fail("no post-handshake certificate")


def run_case(a, role, feature):
    extra, expect = FEATURES[feature]
    # ML-KEM groups need OpenSSL 3.5; the brainpool TLS 1.3 groups (RFC 8734) need 3.2.
    needs = (3, 5) if "mlkem" in feature else (3, 2) if feature == "bp13" else (3, 0)
    if openssl_version(a.openssl) < needs:
        raise Skip("openssl is older than %d.%d" % needs)
    procs = []
    work_dir = tempfile.TemporaryDirectory()
    work = work_dir.name
    path = lambda name: os.path.join(work, name)
    try:
        make_pki(a, work)
        leaf, inter, root = ("fleaf", "fint", "froot") if feature == "ocsp" else ("server", "int", "root")
        server_extra = ["-status", "-status_file", path("ocsp.der")] if feature == "ocsp" else []
        client_extra = ["-status"] if feature == "ocsp" else []
        if feature == "mfl":
            client_extra = ["-maxfraglen", "512"]
        client_expect = "ocsp=good" if feature == "ocsp" else expect
        if feature.startswith("cv"):
            subprocess.run([a.openssl, "x509", "-inform", "der", "-in", path("rsaroot.der"),
                            "-out", path("rsaroot.pem")], check=True, capture_output=True)
            server_extra = ["-Verify", "1", "-verify_return_error", "-CAfile", path("rsaroot.pem")]
        if feature == "bp12" and role == "server":
            # An RSA identity: with only a Brainpool group offered, an ECDSA P-256 one is unusable.
            subprocess.run([a.openssl, "x509", "-inform", "der", "-in", path("rsaroot.der"),
                            "-out", path("rsaroot.pem")], check=True, capture_output=True)
            root = "rsaroot"
        if feature == "pha":
            subprocess.run([a.openssl, "x509", "-inform", "der", "-in", path("client.der"),
                            "-out", path("client.pem")], check=True, capture_output=True)
            subprocess.run([a.openssl, "pkey", "-inform", "der", "-in", path("client.key.der"),
                            "-out", path("client.key.pem")], check=True, capture_output=True)
            if role == "client":
                server_extra = ["-CAfile", path("root.pem"), "-state"]
            else:
                # -state shows on stderr when s_client has answered the CertificateRequest.
                client_extra = ["-enable_pha", "-cert", path("client.pem"), "-key", path("client.key.pem"),
                                "-state"]
        if role == "client":
            srv, srv_out = start([a.openssl, "s_server", "-accept", "0", "-4", "-naccept", "1",
                                  "-cert", path(leaf + ".pem"), "-key", path(leaf + ".key.pem"),
                                  "-cert_chain", path(inter + ".pem")] + extra + server_extra)
            procs.append(srv)
            port = srv_out.wait_port(OPENSSL_PORT)
            if port is None:
                raise AssertionError("s_server did not start\n" + srv_out.get())
            if feature != "pha":
                srv.stdin.write(b"reply-from-openssl\n")
                srv.stdin.flush()
            cli, cli_out = start([a.peer, "client", str(port), feature])
            procs.append(cli)
            if feature == "pha":
                request_post_handshake_auth(srv, srv_out, cli_out)
                srv.stdin.write(b"reply-from-openssl\n")
                srv.stdin.flush()
            if feature == "cvnomatch":
                if not cli_out.wait_for(expect):
                    raise AssertionError("handshake did not fail\n--- s_server\n%s--- noxtls\n%s"
                                         % (srv_out.get(), cli_out.get()))
            elif not (cli_out.wait_for("received=reply-from-openssl") and cli_out.wait_for(client_expect)):
                raise AssertionError("failed\n--- s_server\n%s--- noxtls\n%s" % (srv_out.get(), cli_out.get()))
        else:
            srv, srv_out = start([a.peer, "server", "0", feature])
            procs.append(srv)
            port = srv_out.wait_port(PEER_PORT)
            if port is None:
                raise AssertionError("noxtls server did not start\n" + srv_out.get())
            cli, cli_out = start([a.openssl, "s_client", "-connect", "127.0.0.1:%d" % port,
                                  "-CAfile", path(root + ".pem"), "-verify_return_error"] + extra + client_extra)
            procs.append(cli)
            if not cli_out.wait_for("Verify return code"):
                raise AssertionError("handshake\n--- s_client\n%s--- noxtls\n%s" % (cli_out.get(), srv_out.get()))
            # The server sends its CertificateRequest right after the handshake. A line that
            # s_client writes before it has read that request reaches the server ahead of the
            # client's Certificate, and the server then reports the request as still pending.
            if feature == "pha" and not cli_out.wait_for("write certificate verify"):
                raise AssertionError("no answer to the CertificateRequest\n--- s_client\n%s--- noxtls\n%s"
                                     % (cli_out.get(), srv_out.get()))
            cli.stdin.write(b"hello\n")
            cli.stdin.flush()
            if feature == "pha" and not (cli_out.wait_for("pong:hello") and srv_out.wait_for("pha=2")):
                raise AssertionError("not authenticated\n--- s_client\n%s--- noxtls\n%s"
                                     % (cli_out.get(), srv_out.get()))
            stapled = (feature != "ocsp") or cli_out.wait_for("OCSP Response Status: successful")
            if not (cli_out.wait_for("pong:hello") and srv_out.wait_for(expect) and stapled):
                raise AssertionError("no data\n--- s_client\n%s--- noxtls\n%s" % (cli_out.get(), srv_out.get()))
    finally:
        for p in procs:
            stop(p)
        work_dir.cleanup()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--openssl", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--case", required=True)
    a = p.parse_args()
    role, feature = a.case.split("_", 1)
    try:
        run_case(a, role, feature)
    except Skip as e:
        print("SKIP %s: %s" % (a.case, e))
        return 77
    except Exception as e:  # pylint: disable=broad-except
        print("FAIL %s: %s" % (a.case, e))
        return 1
    print("PASS %s" % a.case)
    return 0


if __name__ == "__main__":
    sys.exit(main())
