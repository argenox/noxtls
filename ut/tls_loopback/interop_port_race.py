#!/usr/bin/env python3
# Copyright (c) [2019] - [2026], Argenox Technologies LLC
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""Run an interop script while another socket takes every port it picks in advance.

A socket that binds port 0 and is closed again without having listened or connected
is a port being picked for a server that does not run yet. This wrapper takes that port
at once and holds it, as an unrelated process could. An interop script passes only when
its servers bind port 0 themselves and report the port they got.

usage: interop_port_race.py SCRIPT [ARGS...]
"""
import os
import runpy
import socket
import sys

_Socket = socket.socket
_squatters = []


def _occupy(kind, port):
    # Both families: a server or a client may use either.
    for family, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        try:
            squatter = _Socket(family, kind)
            if family == socket.AF_INET6:
                squatter.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                squatter.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            squatter.bind((host, port))
            if kind == socket.SOCK_STREAM:
                squatter.listen(0)
        except OSError:
            if family == socket.AF_INET:
                raise
            continue
        _squatters.append(squatter)
    print("port race: holding port %d" % port)


class RacingSocket(_Socket):
    """socket.socket that records a pick-then-close of an ephemeral port."""

    _picked = False

    def bind(self, address):
        super().bind(address)
        self._picked = address[1] == 0

    def listen(self, *args):
        self._picked = False
        super().listen(*args)

    def close(self):
        port = self.getsockname()[1] if self._picked and self.fileno() >= 0 else 0
        kind = self.type
        self._picked = False
        super().close()
        if port:
            _occupy(kind, port)

    def __exit__(self, *args):
        self.close()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    script = os.path.abspath(sys.argv[1])
    sys.argv = [script] + sys.argv[2:]
    sys.path.insert(0, os.path.dirname(script))
    socket.socket = RacingSocket
    runpy.run_path(script, run_name="__main__")
    return 0


if __name__ == "__main__":
    sys.exit(main())
