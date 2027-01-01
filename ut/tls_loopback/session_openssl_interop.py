#!/usr/bin/env python3
# Copyright (c) [2019] - [2026], Argenox Technologies LLC
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""Session resumption of a NoxTLS client against openssl s_server (tickets over 32 bytes)."""
import argparse
import os
import sys

import openssl_interop as interop


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--openssl", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--pki", required=True)
    p.add_argument("--work-dir", dest="work", required=True)
    p.add_argument("--case", required=True)
    a = p.parse_args()
    work = os.path.join(a.work, a.case)
    interop.extract_pki(a.pki, work, a.openssl)
    argv = [a.openssl, "s_server", "-accept", "127.0.0.1:0", "-4", "-www", "-cert", "ec_localhost.pem",
            "-key", "ec_server_key.pem", "-cert_chain", "ec_int.pem"]
    argv += ["-tls1_2"] if a.case.startswith("tls12") else ["-tls1_3"]
    if a.case.endswith("client_cert"):
        argv += ["-Verify", "2", "-CAfile", "ec_root.pem"]
    srv = interop.Server(argv, interop.OPENSSL_PORT, work)
    try:
        rc, out = interop.run_client([a.peer, a.case, str(srv.port)], work)
        print(out)
        if rc != 0:
            print(srv.output())
        return rc
    finally:
        srv.stop()


if __name__ == "__main__":
    sys.exit(main())
