#!/usr/bin/env python3
"""Verify local NIST ACVP inputs against the pinned public data lock."""

import argparse
import hashlib
import re
import sys
from pathlib import Path, PurePosixPath


UPSTREAM_COMMIT = "d98cad66639bf9d0822129c4bcae7a169fcf9ca6"
FILES = {
    "mlkem": (
        "ML-KEM-keyGen-FIPS203/internalProjection.json",
        "ML-KEM-encapDecap-FIPS203/internalProjection.json",
    ),
    "mldsa": (
        "ML-DSA-keyGen-FIPS204/internalProjection.json",
        "ML-DSA-sigGen-FIPS204/internalProjection.json",
        "ML-DSA-sigVer-FIPS204/internalProjection.json",
    ),
}
HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_manifest(path):
    hashes = {}
    pinned_commit = None
    with path.open("r", encoding="utf-8") as manifest:
        for lineno, raw in enumerate(manifest, 1):
            line = raw.strip()
            if not line:
                continue
            if line.startswith("#"):
                prefix = "# Upstream commit:"
                if line.startswith(prefix):
                    pinned_commit = line[len(prefix):].strip()
                continue
            fields = line.split()
            if len(fields) != 2 or not HASH_RE.fullmatch(fields[0]):
                raise ValueError("%s:%d: expected '<sha256>  <relative-path>'" % (path, lineno))
            rel = PurePosixPath(fields[1])
            if rel.is_absolute() or ".." in rel.parts or "\\" in fields[1]:
                raise ValueError("%s:%d: unsafe relative path" % (path, lineno))
            rel_text = rel.as_posix()
            if rel_text not in {p for paths in FILES.values() for p in paths}:
                raise ValueError("%s:%d: unrecognized ACVP path %s" % (path, lineno, rel_text))
            if rel_text in hashes:
                raise ValueError("%s:%d: duplicate path %s" % (path, lineno, rel_text))
            hashes[rel_text] = fields[0]
    if pinned_commit != UPSTREAM_COMMIT:
        raise ValueError("manifest upstream commit must be %s" % UPSTREAM_COMMIT)
    return hashes


def verify(root, manifest, algorithms):
    if not root.is_dir():
        raise ValueError("official vector directory does not exist: %s" % root)
    if not manifest.is_file():
        raise ValueError("official vector SHA-256 manifest does not exist: %s" % manifest)
    hashes = parse_manifest(manifest)
    expected = [rel for alg in algorithms for rel in FILES[alg]]
    errors = []
    for rel in expected:
        want = hashes.get(rel)
        if want is None:
            errors.append("manifest has no digest for %s" % rel)
            continue
        path = root.joinpath(*PurePosixPath(rel).parts)
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(root.resolve(strict=True))
        except (OSError, ValueError):
            errors.append("required official vector file is missing or outside the input directory: %s" % path)
            continue
        if not resolved.is_file():
            errors.append("required official vector input is not a regular file: %s" % path)
            continue
        digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
        if digest != want:
            errors.append("SHA-256 mismatch for %s: expected %s, got %s" % (rel, want, digest))
    if errors:
        raise ValueError("\n".join(errors))
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="local ACVP JSON root")
    parser.add_argument("--manifest", required=True, type=Path, help="pinned SHA-256 manifest")
    parser.add_argument("--require", action="append", choices=sorted(FILES), required=True,
                        help="algorithm corpus to verify (repeat as needed)")
    args = parser.parse_args()
    try:
        paths = verify(args.root, args.manifest, args.require)
    except (OSError, ValueError) as exc:
        print("official ACVP vector verification failed: %s" % exc, file=sys.stderr)
        return 1
    print("verified NIST ACVP-Server commit %s (%s inputs)" % (UPSTREAM_COMMIT, len(paths)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
