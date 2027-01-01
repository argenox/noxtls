#!/usr/bin/env python3
"""Build, execute, and measure combined gcov/gcovr coverage for NoxTLS.

Runs the full-feature heap test suite, the static-memory test suite, and the
NOXTLS_CFG_FEATURE_DTLS=OFF stub test suite under MinGW GCC (or host GCC) with
`--coverage -fprofile-update=atomic -O0`, flattens nested `.gcno`/`.gcda` files
to avoid Windows MAX_PATH failures, unwraps 32-bit gcov JSON counters on Windows
(gcovr 8.x), excludes `.*_(api|macro)_refs\\.c$`, and prints per-module and
total Line / Branch / Function coverage tables.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HEAP_FULL_DEFS = [
    "-DBUILD_TESTS=ON",
    "-DBUILD_APPLICATIONS=OFF",
    "-DNOXTLS_BUILD_REGRESSION_TESTS=ON",
    "-DNOXTLS_BUILD_X509_CHAIN_MEMORY_TESTS=ON",
    "-DNOXTLS_CFG_FEATURE_TLS10=ON",
    "-DNOXTLS_CFG_FEATURE_TLS11=ON",
    "-DNOXTLS_CFG_FEATURE_TLS12=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13=ON",
    "-DNOXTLS_CFG_FEATURE_DTLS=ON",
    "-DNOXTLS_CFG_FEATURE_OCSP=ON",
    "-DNOXTLS_CFG_FEATURE_X509_CA=ON",
    "-DNOXTLS_CFG_FEATURE_CMS=ON",
    "-DNOXTLS_CFG_FEATURE_COSE=ON",
    "-DNOXTLS_CFG_FEATURE_PKCS12=ON",
    "-DNOXTLS_CFG_FEATURE_MD4=ON",
    "-DNOXTLS_CFG_FEATURE_HASH_DRBG=ON",
    "-DNOXTLS_CFG_FEATURE_ENTROPY_FRAMEWORK=ON",
    "-DNOXTLS_CFG_FEATURE_ECC_POINT_COMPRESSION=ON",
    "-DNOXTLS_CFG_FEATURE_ECC_RESTARTABLE=ON",
    "-DNOXTLS_CFG_FEATURE_AES_CBC_PKCS7=ON",
    "-DNOXTLS_CFG_FEATURE_AES_CFB_SEGMENT=ON",
    "-DNOXTLS_CFG_FEATURE_XCHACHA20_POLY1305=ON",
    "-DNOXTLS_CFG_FEATURE_SM4=ON",
    "-DNOXTLS_CFG_FEATURE_ARIA_CAMELLIA_AEAD=ON",
    "-DNOXTLS_CFG_FEATURE_AES_SIV=ON",
    "-DNOXTLS_CFG_FEATURE_AES_EAX=ON",
    "-DNOXTLS_CFG_FEATURE_AES_GCM_SIV=ON",
    "-DNOXTLS_CFG_FEATURE_AES_OCB=ON",
    "-DNOXTLS_CFG_FEATURE_AEAD_API=ON",
    "-DNOXTLS_CFG_FEATURE_ATECC608=ON",
    "-DNOXTLS_CFG_FEATURE_ATECC608_ENTROPY=ON",
    "-DNOXTLS_CFG_FEATURE_ED448=ON",
    "-DNOXTLS_CFG_FEATURE_ML_KEM=ON",
    "-DNOXTLS_CFG_FEATURE_HQC=ON",
    "-DNOXTLS_CFG_FEATURE_ML_DSA=ON",
    "-DNOXTLS_CFG_FEATURE_SLH_DSA=ON",
    "-DNOXTLS_CFG_FEATURE_FALCON=ON",
    "-DNOXTLS_CFG_FEATURE_LMS_HSS=ON",
    "-DNOXTLS_CFG_FEATURE_XMSS=ON",
    "-DNOXTLS_CFG_FEATURE_PBKDF2=ON",
    "-DNOXTLS_CFG_FEATURE_RSA_OAEP=ON",
    "-DNOXTLS_CFG_FEATURE_X509_RSASSA_PSS=ON",
    "-DNOXTLS_CFG_FEATURE_KEY_WRITE=ON",
    "-DNOXTLS_CFG_FEATURE_PEM_LEGACY_ENCRYPTION=ON",
    "-DNOXTLS_CFG_FEATURE_HMAC_SHA3=ON",
    "-DNOXTLS_CFG_FEATURE_SP800_108=ON",
    "-DNOXTLS_CFG_FEATURE_SP800_56C=ON",
    "-DNOXTLS_CFG_FEATURE_X963KDF=ON",
    "-DNOXTLS_CFG_FEATURE_SP800_185=ON",
    "-DNOXTLS_CFG_FEATURE_SIPHASH=ON",
    "-DNOXTLS_CFG_FEATURE_ASCON=ON",
    "-DNOXTLS_CFG_FEATURE_SCRYPT=ON",
    "-DNOXTLS_CFG_FEATURE_ARGON2=ON",
    "-DNOXTLS_CFG_FEATURE_HPKE=ON",
    "-DNOXTLS_CFG_FEATURE_ECIES=ON",
    "-DNOXTLS_CFG_FEATURE_CRYPTO_HOOKS=ON",
    "-DNOXTLS_CFG_FEATURE_ASYNC_PRIVATE_KEY=ON",
    "-DNOXTLS_CFG_FEATURE_SM3=ON",
    "-DNOXTLS_CFG_FEATURE_BLAKE3=ON",
    "-DNOXTLS_CFG_FEATURE_SPAKE2P=ON",
    "-DNOXTLS_CFG_FEATURE_SPAKE2P_MATTER=ON",
    "-DNOXTLS_CFG_FEATURE_MATTER_PASE=ON",
    "-DNOXTLS_CFG_FEATURE_ECJPAKE=ON",
    "-DNOXTLS_CFG_FEATURE_DTLS_ECJPAKE=ON",
    "-DNOXTLS_CFG_FEATURE_TLS_APP_CALLBACKS=ON",
    "-DNOXTLS_CFG_FEATURE_SELFTEST=ON",
    "-DNOXTLS_CFG_FEATURE_KEYGEN_PCT=ON",
    "-DNOXTLS_CFG_FEATURE_PSA_CRYPTO=ON",
    "-DNOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES=ON",
    "-DNOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES=ON",
    "-DNOXTLS_CFG_FEATURE_TLS12_PSK=ON",
    "-DNOXTLS_CFG_FEATURE_TLS12_RSA_PSK=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13_PSK_CALLBACK=ON",
    "-DNOXTLS_CFG_FEATURE_TLS_STATELESS_TICKETS=ON",
    "-DNOXTLS_CFG_FEATURE_TLS_SESSION_CACHE_CALLBACKS=ON",
    "-DNOXTLS_CFG_FEATURE_TLS_CONTEXT_SERIALIZATION=ON",
    "-DNOXTLS_CFG_FEATURE_DTLS12_CID=ON",
    "-DNOXTLS_CFG_FEATURE_DTLS_SRTP=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13_CERT_COMPRESSION=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13_POST_HANDSHAKE_AUTH=ON",
    "-DNOXTLS_CFG_FEATURE_TLS_CERTIFICATE_AUTHORITIES=ON",
    "-DNOXTLS_CFG_FEATURE_TLS_ECDHE_BRAINPOOL=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13_RAW_PUBLIC_KEY=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13_DUAL_IDENTITY=ON",
    "-DNOXTLS_CFG_FEATURE_TLS_UNIFIED_DTLS=ON",
    "-DNOXTLS_CFG_FEATURE_DTLS12_NONBLOCKING=ON",
    "-DNOXTLS_CFG_FEATURE_TLS12_RECORD_SIZE_LIMIT=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13_MAX_FRAGMENT_LENGTH=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13_OCSP_STAPLING=ON",
    "-DNOXTLS_CFG_FEATURE_TLS_PEEK=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13_ECDHE_MLKEM=ON",
    "-DNOXTLS_FEATURE_THREADING=ON",
]

STATIC_MEM_DEFS = [
    "-DBUILD_TESTS=ON",
    "-DBUILD_APPLICATIONS=OFF",
    "-DNOXTLS_CONFIG_STATIC_MEMORY=ON",
    "-DNOXTLS_STATIC_CONNECTION_POOL_COUNT=2",
    "-DNOXTLS_STATIC_MEMORY_PROFILE=profiles/static_memory/noxtls_static_profile_host_test.h",
    "-DNOXTLS_CFG_FEATURE_TLS12=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13=ON",
    "-DNOXTLS_CFG_FEATURE_DTLS=ON",
]

NODTLS_DEFS = [
    "-DBUILD_TESTS=ON",
    "-DBUILD_APPLICATIONS=OFF",
    "-DNOXTLS_CFG_FEATURE_DTLS=OFF",
    "-DNOXTLS_CFG_FEATURE_TLS12=ON",
    "-DNOXTLS_CFG_FEATURE_TLS13=ON",
]


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    if os.name == "nt":
        mingw = r"C:\msys64\mingw64\bin"
        if os.path.isdir(mingw):
            env["PATH"] = mingw + os.pathsep + env.get("PATH", "")
    return env


def long_path(p: Path | str) -> str:
    s = os.path.abspath(str(p))
    if os.name == "nt" and not s.startswith("\\\\?\\"):
        return "\\\\?\\" + s
    return s


def run_step(cmd: list[str], env: dict[str, str], log_file: Path, cwd: Path | None = None) -> int:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with open(log_file, "w", encoding="utf-8", errors="replace") as f:
        f.write(f"$ {' '.join(cmd)}\n\n")
        f.flush()
        proc = subprocess.run(cmd, env=env, cwd=str(cwd) if cwd else None, stdout=f, stderr=subprocess.STDOUT)
    return proc.returncode


def tail_file(path: Path, n: int = 40) -> str:
    if not path.exists():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(lines[-n:])


def configure_build_test(
    name: str,
    build_dir: Path,
    extra_defs: list[str],
    env: dict[str, str],
    jobs: int,
    no_build: bool,
    ctest_filter: str | None,
    ctest_exclude: str | None,
    targets: list[str] | None = None,
) -> tuple[bool, int, int]:
    t0 = time.time()
    print(f"\n=== [{name}] ({build_dir}) ===", flush=True)
    if not no_build:
        build_dir.mkdir(parents=True, exist_ok=True)
        c_flags = "--coverage -fprofile-update=atomic -O0"
        cmake_cmd = [
            "cmake",
            "-S",
            str(ROOT),
            "-B",
            str(build_dir),
            "-G",
            "Ninja",
            "-DCMAKE_C_COMPILER=gcc",
            "-DCMAKE_BUILD_TYPE=Debug",
            f"-DCMAKE_C_FLAGS={c_flags}",
            "-DCMAKE_EXE_LINKER_FLAGS=--coverage",
            f"-DPython3_EXECUTABLE={sys.executable}",
        ] + extra_defs
        if os.name == "nt":
            if "-DNOXTLS_FEATURE_THREADING=ON" in extra_defs:
                cmake_cmd.append("-DNOXTLS_THREADING_WIN32=ON")
        else:
            if "-DNOXTLS_FEATURE_THREADING=ON" in extra_defs:
                cmake_cmd.append("-DNOXTLS_THREADING_PTHREAD=ON")

        rc = run_step(cmake_cmd, env, build_dir / "configure.log")
        if rc != 0:
            print(f"[{name}] configure FAILED (rc={rc}):\n{tail_file(build_dir / 'configure.log')}", flush=True)
            return False, 0, 1

        build_cmd = ["cmake", "--build", str(build_dir), "-j", str(jobs)]
        if targets:
            build_cmd += ["--target"] + targets
        rc = run_step(build_cmd, env, build_dir / "build.log")
        if rc != 0:
            print(f"[{name}] build FAILED (rc={rc}):\n{tail_file(build_dir / 'build.log')}", flush=True)
            return False, 0, 1
        print(f"[{name}] configured & built in {time.time() - t0:.1f}s", flush=True)

    # Clear old .gcda before running tests so stale counts don't mix in
    if not no_build:
        for root_dir, _, files in os.walk(long_path(build_dir)):
            for fn in files:
                if fn.endswith(".gcda"):
                    try:
                        os.remove(os.path.join(root_dir, fn))
                    except OSError:
                        pass

    ctest_cmd = [
        "ctest",
        "--test-dir",
        str(build_dir),
        "-j",
        str(jobs),
        "--timeout",
        "600",
        "--output-on-failure",
    ]
    if ctest_filter:
        ctest_cmd += ["-R", ctest_filter]
    if ctest_exclude:
        ctest_cmd += ["-E", ctest_exclude]

    t1 = time.time()
    rc = run_step(ctest_cmd, env, build_dir / "ctest.log")
    log_text = (build_dir / "ctest.log").read_text(encoding="utf-8", errors="replace")
    passed = log_text.count("   Passed ")
    failed = log_text.count("***Failed") + log_text.count("***Timeout")
    summary_lines = [ln for ln in log_text.splitlines() if "tests passed" in ln or "Failed" in ln]
    print(f"[{name}] ctest rc={rc} in {time.time() - t1:.1f}s ({passed} passed, {failed} failed)", flush=True)
    for ln in summary_lines[-10:]:
        print(f"  {ln}", flush=True)
    if rc != 0:
        print(f"[{name}] ctest tail:\n{tail_file(build_dir / 'ctest.log', 30)}", flush=True)
    return rc == 0, passed, failed


def flatten_gcov(build_dirs: list[Path], flat_dir: Path) -> int:
    shutil.rmtree(long_path(flat_dir), ignore_errors=True)
    os.makedirs(long_path(flat_dir), exist_ok=True)
    idx = 0
    for bdir in build_dirs:
        if not bdir.exists():
            continue
        skip = os.path.join(long_path(bdir), "coverage")
        for root_dir, _, files in os.walk(long_path(bdir)):
            if root_dir.startswith(skip):
                continue
            for name in files:
                if not name.endswith(".gcno"):
                    continue
                idx += 1
                target = os.path.join(long_path(flat_dir), str(idx))
                os.mkdir(target)
                shutil.copy2(os.path.join(root_dir, name), target)
                gcda = os.path.join(root_dir, name[:-5] + ".gcda")
                if os.path.exists(gcda):
                    shutil.copy2(gcda, target)
    return idx


def find_gcovr_python() -> str:
    try:
        import gcovr  # noqa: F401
        return sys.executable
    except ImportError:
        pass
    gcovr_exe = shutil.which("gcovr")
    if gcovr_exe:
        cand = Path(gcovr_exe).parent.parent / "python.exe"
        if cand.exists():
            return str(cand)
    return sys.executable


def run_gcovr_wrapped(
    flat_dir: Path,
    json_out: Path,
    html_out: Path | None,
    jobs: int,
    env: dict[str, str],
) -> None:
    wrapper_code = r"""
import sys
from gcovr.__main__ import main
from gcovr.formats.gcov.parser import json as gcov_json

_orig = gcov_json._parse_file_node

def _unwrap(node):
    items = node.items() if isinstance(node, dict) else enumerate(node)
    for k, v in list(items):
        if isinstance(v, (dict, list)):
            _unwrap(v)
        elif isinstance(v, int) and not isinstance(v, bool) and v < 0:
            node[k] = v + (1 << 32)

def _patched(data_fname, **kwargs):
    _unwrap(kwargs["gcov_file_node"])
    return _orig(data_fname, **kwargs)

gcov_json._parse_file_node = _patched
sys.exit(main())
"""
    gcov_exe = (shutil.which("gcov", path=env.get("PATH")) or "gcov").replace("\\", "/")
    args = [
        find_gcovr_python(),
        "-c",
        wrapper_code,
        "--root",
        str(ROOT),
        "--gcov-executable",
        gcov_exe,
        "--filter",
        r"noxtls-lib/.*",
        "--exclude",
        r".*_(api|macro)_refs\.c$",
        "--merge-mode-functions",
        "merge-use-line-min",
        "--gcov-ignore-errors",
        "no_working_dir_found",
        "--gcov-ignore-parse-errors",
        "negative_hits.warn_once_per_file",
        "-j",
        str(jobs),
        "--json-summary",
        str(json_out),
        "--json-summary-pretty",
    ]
    if html_out:
        html_out.parent.mkdir(parents=True, exist_ok=True)
        args += ["--html-details", str(html_out)]
    args.append(str(flat_dir))

    print(f"\n=== Running gcovr on {flat_dir} ===", flush=True)
    t0 = time.time()
    proc = subprocess.run(args, env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        raise SystemExit(f"gcovr failed with rc={proc.returncode}")
    print(f"gcovr completed in {time.time() - t0:.1f}s -> {json_out}", flush=True)


def print_summary(json_path: Path, show_details: bool, top_uncovered: int) -> None:
    data = json.loads(json_path.read_text(encoding="utf-8"))
    files = data.get("files", [])

    mod_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0, 0, 0])
    # [lc, lt, bc, bt, fc, ft]
    file_rows = []
    for f in files:
        fn = f["filename"].replace("\\", "/")
        parts = fn.split("/")
        mod = parts[1] if len(parts) > 1 and parts[0] == "noxtls-lib" else parts[0]
        if mod == "pkc" and len(parts) > 2:
            mod = f"pkc/{parts[2]}"
        elif mod == "mdigest" and len(parts) > 2:
            mod = f"mdigest/{parts[2]}"
        elif mod == "encryption" and len(parts) > 2:
            mod = f"encryption/{parts[2]}"
        lc, lt = f["line_covered"], f["line_total"]
        bc, bt = f["branch_covered"], f["branch_total"]
        fc, ft = f["function_covered"], f["function_total"]
        s = mod_stats[mod]
        s[0] += lc
        s[1] += lt
        s[2] += bc
        s[3] += bt
        s[4] += fc
        s[5] += ft
        file_rows.append((lt - lc, bt - bc, fn, lc, lt, bc, bt, fc, ft))

    def pct(c: int, t: int) -> str:
        return f"{100.0 * c / t:5.1f}%" if t else "  N/A "

    print("\n=== Per-Module Coverage Summary ===")
    print(f"{'Module':<24} {'Lines':>14} {'Line%':>7} {'Branches':>14} {'Br%':>7} {'Funcs':>11} {'Fn%':>7}")
    print("-" * 88)
    for mod in sorted(mod_stats):
        lc, lt, bc, bt, fc, ft = mod_stats[mod]
        print(
            f"{mod:<24} {lc:>6}/{lt:<7} {pct(lc, lt):>7} "
            f"{bc:>6}/{bt:<7} {pct(bc, bt):>7} {fc:>5}/{ft:<5} {pct(fc, ft):>7}"
        )
    print("-" * 88)
    tlc, tlt = data["line_covered"], data["line_total"]
    tbc, tbt = data["branch_covered"], data["branch_total"]
    tfc, tft = data["function_covered"], data["function_total"]
    print(
        f"{'TOTAL':<24} {tlc:>6}/{tlt:<7} {pct(tlc, tlt):>7} "
        f"{tbc:>6}/{tbt:<7} {pct(tbc, tbt):>7} {tfc:>5}/{tft:<5} {pct(tfc, tft):>7}"
    )

    if top_uncovered > 0:
        print(f"\n=== Top {top_uncovered} Files by Uncovered Lines ===")
        print(f"{'UncovL':>7} {'UncovB':>7} {'Line%':>7} {'Br%':>7}  File")
        for ul, ub, fn, lc, lt, bc, bt, _fc, _ft in sorted(file_rows, reverse=True)[:top_uncovered]:
            print(f"{ul:>7} {ub:>7} {pct(lc, lt):>7} {pct(bc, bt):>7}  {fn}")

    if show_details:
        print("\n=== Per-File Coverage ===")
        for _ul, _ub, fn, lc, lt, bc, bt, fc, ft in sorted(file_rows, key=lambda r: r[2]):
            print(f"{fn:<56} L:{lc:>5}/{lt:<5} ({pct(lc, lt)})  B:{bc:>5}/{bt:<5} ({pct(bc, bt)})  F:{fc:>3}/{ft:<3}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run NoxTLS gcov/gcovr coverage suite")
    ap.add_argument("--build-dir", type=Path, default=ROOT / "build-cov")
    ap.add_argument("-j", "--jobs", type=int, default=min(os.cpu_count() or 8, 12))
    ap.add_argument("--skip-heap", action="store_true", help="Skip building/running heap-full (still include in gcovr)")
    ap.add_argument("--skip-static", action="store_true", help="Skip static-memory build")
    ap.add_argument("--skip-nodtls", action="store_true", help="Skip NOXTLS_CFG_FEATURE_DTLS=OFF build")
    ap.add_argument("--no-build", action="store_true", help="Skip build and only re-run ctest/gcovr")
    ap.add_argument("--report-only", action="store_true", help="Skip build & ctest; only flatten & run gcovr")
    ap.add_argument("-R", "--filter", default=None, help="ctest -R regex filter")
    ap.add_argument("-E", "--exclude", default=None, help="ctest -E regex exclude")
    ap.add_argument("--json", type=Path, default=None, help="Output gcovr JSON summary path")
    ap.add_argument("--html", type=Path, default=None, help="Optional gcovr HTML details path")
    ap.add_argument("--details", action="store_true", help="Print every file")
    ap.add_argument("--top", type=int, default=30, help="Show top N uncovered files (default 30)")
    args = ap.parse_args()

    env = build_env()
    broot = args.build_dir.resolve()
    cov_dir = broot / "coverage"
    cov_dir.mkdir(parents=True, exist_ok=True)
    json_out = args.json or (cov_dir / "summary.json")

    sub_builds: list[tuple[str, Path, list[str], str | None, list[str] | None]] = [
        ("heap-full", broot / "heap-full", HEAP_FULL_DEFS, args.filter, None),
    ]
    if not args.skip_static:
        sub_builds.append(("static-memory", broot / "static-memory", STATIC_MEM_DEFS, args.filter, None))
    if not args.skip_nodtls:
        sub_builds.append(
            (
                "nodtls",
                broot / "nodtls",
                NODTLS_DEFS,
                args.filter or "tls_nonblocking_io_test|tls13_x25519_aes128gcm|dtls_stub_test",
                ["tls_nonblocking_io_test", "tls13_loopback_test", "dtls_stub_test"],
            )
        )

    all_ok = True
    if not args.report_only:
        for name, bdir, defs, flt, tgts in sub_builds:
            if name == "heap-full" and args.skip_heap:
                continue
            ok, _, _ = configure_build_test(
                name, bdir, defs, env, args.jobs, args.no_build, flt, args.exclude, tgts
            )
            if not ok:
                all_ok = False

    flat_dir = cov_dir / "flat"
    count = flatten_gcov([b[1] for b in sub_builds], flat_dir)
    print(f"\nFlattened {count} .gcno units into {flat_dir}", flush=True)
    if count == 0:
        print("No .gcno files found!", file=sys.stderr)
        return 1

    run_gcovr_wrapped(flat_dir, json_out, args.html, args.jobs, env)
    print_summary(json_out, args.details, args.top)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
