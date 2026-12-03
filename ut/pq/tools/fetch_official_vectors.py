#!/usr/bin/env python3
"""Fetch the pinned public NIST ACVP corpus used by strict PQ tests.

The checkout is sparse and pinned to the ACVP-Server v1.1.0.40 commit. The
checked-in SHA-256 lock is applied before any copied file is accepted. After
fetching, strict builds work offline and verify the same lock at configure and
build time.
"""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


REPOSITORY = "https://github.com/usnistgov/ACVP-Server.git"
REF = "v1.1.0.40"
COMMIT = "d98cad66639bf9d0822129c4bcae7a169fcf9ca6"
SOURCE_ROOT = Path("gen-val/json-files")
FILES = (
    "ML-KEM-keyGen-FIPS203/internalProjection.json",
    "ML-KEM-encapDecap-FIPS203/internalProjection.json",
    "ML-DSA-keyGen-FIPS204/internalProjection.json",
    "ML-DSA-sigGen-FIPS204/internalProjection.json",
    "ML-DSA-sigVer-FIPS204/internalProjection.json",
)


def run_git(args, cwd=None):
    result = subprocess.run(["git"] + args, cwd=cwd, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError("git %s failed: %s" % (" ".join(args), detail))
    return result.stdout.strip()


def fetch(destination, repo_root, source_dir=None):
    lock = repo_root / "ut/pq/vectors/acvp-nist-v1.1.0.40.sha256"
    verifier = repo_root / "ut/pq/tools/verify_official_vectors.py"
    if not lock.is_file() or not verifier.is_file():
        raise RuntimeError("run this helper from the NoxTLS repository checkout")
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    if source_dir is not None:
        checkout = source_dir.resolve()
    else:
        checkout = destination.parent / ".noxtls-acvp-v1.1.0.40"
        if not (checkout / ".git").is_dir():
            run_git(["clone", "--filter=blob:none", "--no-checkout", "--depth", "1",
                     "--branch", REF, "--single-branch", REPOSITORY, str(checkout)])
    revision = run_git(["rev-parse", "HEAD"], cwd=checkout)
    if revision != COMMIT:
        raise RuntimeError("ACVP-Server %s resolved to %s, expected %s" % (REF, revision, COMMIT))
    if source_dir is None:
        run_git(["sparse-checkout", "init", "--cone"], cwd=checkout)
        directories = sorted({(SOURCE_ROOT / rel).parent.as_posix() for rel in FILES})
        run_git(["sparse-checkout", "set"] + directories, cwd=checkout)
        run_git(["checkout", COMMIT], cwd=checkout)

    for rel in FILES:
        source = checkout / SOURCE_ROOT / rel
        output = destination / rel
        if not source.is_file():
            raise RuntimeError("pinned ACVP checkout is missing %s" % rel)
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, output)
    shutil.copyfile(lock, destination / "SHA256SUMS")
    verify = subprocess.run([
        sys.executable, "-I", str(verifier), "--root", str(destination),
        "--manifest", str(lock), "--require", "mlkem", "--require", "mldsa",
    ], text=True)
    if verify.returncode != 0:
        raise RuntimeError("downloaded ACVP corpus failed its pinned digest lock")
    print("Fetched official ACVP vectors for FIPS 203/204 from %s (%s)" % (REF, COMMIT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", required=True, type=Path,
                        help="directory for the five official JSON inputs")
    parser.add_argument("--repo-root", type=Path,
                        help="NoxTLS checkout (defaults to this script's repository)")
    parser.add_argument("--source-dir", type=Path,
                        help="existing ACVP-Server v1.1.0.40 checkout for offline extraction")
    args = parser.parse_args()
    repo_root = args.repo_root.resolve() if args.repo_root else Path(__file__).resolve().parents[3]
    try:
        fetch(args.dest, repo_root, args.source_dir)
    except (OSError, RuntimeError) as exc:
        print("official ACVP vector fetch failed: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
