#!/usr/bin/env python3
# Copyright (c) [2019] - [2026], Argenox Technologies LLC
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
#
# File:    psk_openssl_interop.py
# Summary: NoxTLS <-> OpenSSL PSK interoperability for TLS 1.2 and DTLS 1.2.
#
# Usage: psk_openssl_interop.py --openssl openssl --peer psk_interop_peer --case NAME
#        psk_openssl_interop.py ... --case all
#
# NAME is <client|server>_<tls|dtls>_<suite>, where client/server is the NoxTLS role.
# Exit code 77: the openssl CLI does not offer the suite (test skipped).

import argparse
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

KEY = "000102030405060708090a0b0c0d0e0f"
IDENTITY = "noxtls-client"

# name: (NoxTLS suite, OpenSSL cipher name)
SUITES = {
    "psk_aes128gcm": ("00A8", "PSK-AES128-GCM-SHA256"),
    "psk_aes256gcm": ("00A9", "PSK-AES256-GCM-SHA384"),
    "psk_aes128ccm": ("C0A4", "PSK-AES128-CCM"),
    "psk_aes128ccm8": ("C0A8", "PSK-AES128-CCM8"),
    "psk_aes256ccm8": ("C0A9", "PSK-AES256-CCM8"),
    "psk_chacha20": ("CCAB", "PSK-CHACHA20-POLY1305"),
    "dhe_psk_aes128gcm": ("00AA", "DHE-PSK-AES128-GCM-SHA256"),
    "dhe_psk_aes128ccm8": ("C0AA", "DHE-PSK-AES128-CCM8"),
    "ecdhe_psk_chacha20": ("CCAC", "ECDHE-PSK-CHACHA20-POLY1305"),
    # CBC suites need a build with NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES.
    "psk_aes128cbc": ("00AE", "PSK-AES128-CBC-SHA256"),
    "psk_aes256cbc": ("00AF", "PSK-AES256-CBC-SHA384"),
    "dhe_psk_aes128cbc": ("00B2", "DHE-PSK-AES128-CBC-SHA256"),
    "ecdhe_psk_aes128cbc": ("C037", "ECDHE-PSK-AES128-CBC-SHA256"),
    "ecdhe_psk_aes256cbc": ("C038", "ECDHE-PSK-AES256-CBC-SHA384"),
}


class Skip(Exception):
    pass


# Servers bind port 0 and print the port they got, so no port is ever picked in advance.
OPENSSL_PORT = r"ACCEPT \S*:(\d+)\r?\n"
PEER_PORT = r"listening (\d+)\r?\n"


class Reader:
    """Collect the output of a process without blocking on it."""

    def __init__(self, proc):
        self.text = ""
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._run, args=(proc.stdout,), daemon=True)
        self.thread.start()

    def _run(self, stream):
        while True:
            chunk = stream.read1(4096)
            if not chunk:
                return
            with self.lock:
                self.text += chunk.decode("utf-8", "replace")

    def get(self):
        with self.lock:
            return self.text

    def wait_for(self, needle, timeout=15.0):
        end = time.time() + timeout
        while time.time() < end:
            if needle in self.get():
                return True
            time.sleep(0.02)
        return False

    def wait_port(self, pattern, timeout=15.0):
        """Port a server reports, or None."""
        end = time.time() + timeout
        while time.time() < end:
            found = re.search(pattern, self.get())
            if found:
                return int(found.group(1))
            time.sleep(0.02)
        return None


def start(argv):
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return proc, Reader(proc)


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def require_cipher(openssl, name):
    r = subprocess.run([openssl, "ciphers", "-psk", name + ":@SECLEVEL=0"], capture_output=True)
    if r.returncode != 0 or name not in r.stdout.decode("ascii", "replace"):
        raise Skip("openssl has no %s" % name)


def openssl_args(proto, cipher):
    return ["-psk", KEY, "-psk_identity", IDENTITY, "-cipher", cipher + ":@SECLEVEL=0",
            "-dtls1_2" if proto == "dtls" else "-tls1_2"]


def ffdhe2048(openssl, work):
    """NoxTLS accepts only RFC 7919 groups; s_server would otherwise pick an RFC 3526 prime."""
    path = os.path.join(work, "ffdhe2048.pem")
    subprocess.run([openssl, "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048",
                    "-out", path], check=True, capture_output=True)
    return path


def run_case(a, role, proto, suite_name):
    suite, cipher = SUITES[suite_name]
    require_cipher(a.openssl, cipher)
    procs = []
    work_dir = tempfile.TemporaryDirectory()
    work = work_dir.name
    try:
        if role == "client":
            extra = ["-dhparam", ffdhe2048(a.openssl, work)] if suite_name.startswith("dhe_") else []
            srv, srv_out = start([a.openssl, "s_server", "-accept", "0", "-4", "-nocert", "-naccept", "1",
                                  "-psk_hint", "openssl-hint"] + extra + openssl_args(proto, cipher))
            procs.append(srv)
            port = srv_out.wait_port(OPENSSL_PORT)
            if port is None:
                raise AssertionError("s_server did not start\n" + srv_out.get())
            # Queue the reply before the client connects: on Windows s_server blocks reading
            # an idle stdin pipe and would not service the connection.
            srv.stdin.write(b"reply-from-openssl\n")
            srv.stdin.flush()
            cli, cli_out = start([a.peer, "client", proto, str(port), suite, IDENTITY, KEY])
            procs.append(cli)
            ok = cli_out.wait_for("received=reply-from-openssl")
            if ok:
                # Each line wakes s_server from its stdin read so that it reads the socket.
                for _ in range(100):
                    if srv_out.wait_for("ping", 0.1) or srv.poll() is not None:
                        break
                    try:
                        srv.stdin.write(b"\n")
                        srv.stdin.flush()
                    except OSError:
                        break
                ok = srv_out.wait_for("ping")
            if not ok:
                raise AssertionError("no data\n--- s_server\n%s--- noxtls\n%s" % (srv_out.get(), cli_out.get()))
        else:
            srv, srv_out = start([a.peer, "server", proto, "0", suite, IDENTITY, KEY, "noxtls-hint"])
            procs.append(srv)
            port = srv_out.wait_port(PEER_PORT)
            if port is None:
                raise AssertionError("noxtls server did not start\n" + srv_out.get())
            cli, cli_out = start([a.openssl, "s_client", "-connect", "127.0.0.1:%d" % port]
                                 + openssl_args(proto, cipher))
            procs.append(cli)
            if not cli_out.wait_for("Verify return code"):
                raise AssertionError("handshake\n--- s_client\n%s--- noxtls\n%s" % (cli_out.get(), srv_out.get()))
            cli.stdin.write(b"hello\n")
            cli.stdin.flush()
            if not cli_out.wait_for("pong:hello"):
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
    if a.case == "all":
        cases = ["%s_%s_%s" % (r, t, s) for r in ("client", "server") for t in ("tls", "dtls") for s in SUITES]
    else:
        cases = [a.case]
    failed = skipped = 0
    for name in cases:
        role, proto, suite_name = name.split("_", 2)
        try:
            run_case(a, role, proto, suite_name)
            print("PASS %s" % name)
        except Skip as e:
            skipped += 1
            print("SKIP %s: %s" % (name, e))
        except Exception as e:  # pylint: disable=broad-except
            failed += 1
            print("FAIL %s: %s" % (name, e))
    if failed:
        return 1
    return 77 if skipped == len(cases) else 0


if __name__ == "__main__":
    sys.exit(main())
