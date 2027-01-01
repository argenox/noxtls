#!/usr/bin/env python3
# Copyright (c) [2019] - [2026], Argenox Technologies LLC
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""Configure and build NoxTLS in a matrix of configurations.

Every entry configures the tree with its CMake arguments and builds the library,
the unit tests and, for profiles and combinations, the applications.

  python scripts/check_config_matrix.py                 full matrix
  python scripts/check_config_matrix.py --subset fast   the CI / ctest subset
  python scripts/check_config_matrix.py --only minimal  entries matching a regex
  python scripts/check_config_matrix.py --list          print the entries
  python scripts/check_config_matrix.py --test --only "^(static_memory|no_time)"
  python scripts/check_config_matrix.py --test --utnox ../utnox/utnox --only "^utnox"

The utnox* entries exist only with --utnox (a UTNox checkout). --test runs ctest
in every entry that builds tests, and an entry without a single test fails.

The single-feature entries are derived from the noxtls_set_default() lines of
CMakeLists.txt, so a new feature macro is covered without editing this script.
A configuration that CMakeLists.txt or noxtls_check_config.h rejects on purpose
(a missing prerequisite) is reported as SKIP.

Exit code: 0 when nothing fails, 1 otherwise.
"""

import argparse
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Options that need hardware, a vendor SDK or a dedicated toolchain.
HARDWARE = re.compile(r"ACCEL|_HW_|ATECC608|CC13XX|CORTEXM7|PQC_STRICT")

# Features whose absence removes (nearly) the whole library; covered by the
# crypto_only profile and the combinations instead of a single-off entry.
SKIP_SINGLE_OFF = {"HASH", "SHA256", "BIGNUM", "ENCRYPTION", "SPAKE2P_RFC9383",
                   # Meaningless while its modes and key sizes stay on: see "no_aes".
                   "AES"}

BOTH = ("Debug", "Release")


def cmake_defaults():
    """NOXTLS_CFG_* defaults from CMakeLists.txt as {name: value}."""
    result = {}
    pattern = re.compile(r"^noxtls_set_default\((NOXTLS_CFG_\w+)\s+(\S+)\)")
    with open(os.path.join(ROOT, "CMakeLists.txt"), encoding="utf-8") as handle:
        for line in handle:
            match = pattern.match(line.strip())
            if match:
                name, value = match.groups()
                ref = re.match(r"\$\{(\w+)\}", value)
                if ref:
                    value = result.get(ref.group(1), "ON")
                result[name] = value
    return result


def on(*names):
    return ["-DNOXTLS_CFG_%s=ON" % name for name in names]


def off(*names):
    return ["-DNOXTLS_CFG_%s=OFF" % name for name in names]


def threading_args():
    adapter = "WIN32" if os.name == "nt" else "PTHREAD"
    return ["-DNOXTLS_FEATURE_THREADING=ON", "-DNOXTLS_THREADING_%s=ON" % adapter]


# UTNox suites that are projects of their own (ut/<name>).
UTNOX_STANDALONE = ("cc13xx_full", "ed25519_readonly", "efr32xg2x", "nrf54", "stm32wb")


# Entries whose --test run is limited to a ctest -R pattern: in a PSK-only build the
# rest of the suite expects certificates, so only the suite written for it runs.
TEST_FILTERS = {"utnox_no_peer_certificates": "^tls13_peer_cert_ut$"}


def matrix(utnox=None):
    """Entries as (name, cmake_args, build_types, build_applications, groups, source).

    utnox is a UTNox checkout, or None to leave out the entries that need one.
    source is the directory configured, relative to the tree.
    """
    entries = []
    defaults = cmake_defaults()

    def add(name, args, types=BOTH, apps=True, groups=(), source="."):
        entries.append((name, args, types, apps, set(groups), source))

    # Shipped profiles.
    add("default", [], groups=("fast-release",))
    add("oem_default",
        on("FEATURE_TLS10", "FEATURE_TLS11", "FEATURE_MD4", "HAVE_CERT_WRITE")
        + ["-DCMAKE_C_FLAGS=-DNOXTLS_TEST_ALLOCATOR_FAULT_INJECTION=1"])
    for profile in ("minimal_tls_client", "tls_server_pki", "crypto_only",
                    "fips_like_profile", "cnsa2_tls13"):
        groups = ("fast",) if profile in ("minimal_tls_client", "crypto_only") else ()
        add(profile, ["-DNOXTLS_PROFILE=%s" % profile], groups=groups)

    # Roles and protocol versions.
    add("server_only", off("FEATURE_TLS_CLIENT"), groups=("fast",))
    add("client_only", off("FEATURE_TLS_SERVER"), groups=("fast",))
    add("tls12_only_dtls", off("FEATURE_TLS13"), groups=("fast",))
    add("tls13_only_dtls", off("FEATURE_TLS12"), groups=("fast",))
    add("tls_no_dtls", off("FEATURE_DTLS"))
    add("tls12_only_no_dtls", off("FEATURE_TLS13", "FEATURE_DTLS"))
    add("server_only_tls12", off("FEATURE_TLS_CLIENT", "FEATURE_TLS13"), types=("Debug",))
    add("server_only_tls13", off("FEATURE_TLS_CLIENT", "FEATURE_TLS12"), types=("Debug",))
    add("client_only_tls12", off("FEATURE_TLS_SERVER", "FEATURE_TLS13"), types=("Debug",))
    add("client_only_tls13", off("FEATURE_TLS_SERVER", "FEATURE_TLS12"), types=("Debug",))

    # One role with an optional TLS feature: each of these has failed to compile before.
    for name, role_off, features in (
            ("client_only_tls12_psk", "FEATURE_TLS_SERVER",
             ("FEATURE_TLS12_PSK", "FEATURE_TLS12_RSA_PSK")),
            ("client_only_post_handshake_auth", "FEATURE_TLS_SERVER",
             ("FEATURE_TLS13_POST_HANDSHAKE_AUTH",)),
            ("server_only_certificate_authorities", "FEATURE_TLS_CLIENT",
             ("FEATURE_TLS_CERTIFICATE_AUTHORITIES",)),
            ("server_only_post_handshake_auth", "FEATURE_TLS_CLIENT",
             ("FEATURE_TLS13_POST_HANDSHAKE_AUTH",))):
        add(name, off(role_off) + on(*features), types=("Debug",), groups=("fast",))

    # Everything that is off by default, on.
    optional = [name[len("NOXTLS_CFG_"):] for name, value in defaults.items()
                if value == "OFF" and name.startswith("NOXTLS_CFG_FEATURE_")
                and not HARDWARE.search(name)]
    extras = on("TLS12_ENABLE_LEGACY_CIPHER_SUITES", "TLS12_ENABLE_SHA1_SIGNATURES")
    all_features = on(*optional) + extras
    # The PAKE tests need a UTNox checkout next to the tree.
    if os.path.isdir(os.path.join(ROOT, os.pardir, "utnox", "utnox")):
        all_features = all_features + ["-DNOXTLS_BUILD_PAKE_TESTS=ON"]
    add("all_features", all_features)
    add("all_features_threading", all_features + threading_args(), types=("Debug",))
    add("threading", threading_args())
    # The static memory test configuration of docs/static-memory.md: without a connection
    # pool the plain init functions the tests use return NOT_SUPPORTED.
    static_memory = [
        "-DNOXTLS_CONFIG_STATIC_MEMORY=ON",
        "-DNOXTLS_STATIC_CONNECTION_POOL_COUNT=2",
        "-DNOXTLS_STATIC_MEMORY_PROFILE=profiles/static_memory/noxtls_static_profile_host_test.h",
    ]
    add("static_memory", static_memory)
    add("static_memory_server_only", static_memory + off("FEATURE_TLS_CLIENT"), types=("Debug",))
    add("static_memory_client_only", static_memory + off("FEATURE_TLS_SERVER"), types=("Debug",))
    # The library default (no connection pool) is build-checked only.
    add("static_memory_no_pool", ["-DNOXTLS_CONFIG_STATIC_MEMORY=ON", "-DBUILD_TESTS=OFF"])

    # No clock in the library: current-clock checks are compiled out. The second entry
    # covers the protocols that need an explicit verification time, CNSA among them.
    no_time = ["-DCMAKE_C_FLAGS=-DNOXTLS_HAVE_TIME=0"]
    add("no_time", no_time, types=("Release",), apps=False)
    add("no_time_all_features", all_features + no_time, types=("Release",), apps=False)

    if utnox is not None:
        checkout = ["-DNOXTLS_ERROR_UTNOX=%s" % cmake_path(utnox)]
        documented_static = ["-DNOXTLS_BUILD_DTLS13_RECOVERY_TESTS=ON",
                             "-DNOXTLS_BUILD_TLS13_PEER_CERT_TESTS=ON"]
        suites = documented_static + ["-DNOXTLS_BUILD_ACCEL_ERROR_TESTS=ON",
                                      "-DNOXTLS_BUILD_PAKE_TESTS=ON",
                                      "-DNOXTLS_BUILD_CC13XX_PORT_TESTS=ON"]
        add("utnox", suites + checkout, apps=False)
        add("utnox_static_memory", static_memory + documented_static + checkout, apps=False)
        add("utnox_no_peer_certificates",
            ["-DNOXTLS_TLS13_PEER_CERTIFICATES=OFF", "-DNOXTLS_BUILD_TLS13_PEER_CERT_TESTS=ON"]
            + checkout, types=("Release",), apps=False)
        for suite in UTNOX_STANDALONE:
            add("utnox_%s" % suite, checkout + ["-DUTNOX_DIR=%s" % cmake_path(utnox)],
                types=("Release",), apps=False, source="ut/%s" % suite)

    add("no_aes", off(*["FEATURE_%s" % name for name in (
        "AES", "AES_128", "AES_192", "AES_256", "AES_ECB", "AES_CBC", "AES_CTR", "AES_CFB",
        "AES_OFB", "AES_XTS", "AES_GCM", "AES_CCM", "AES_CMAC", "AES_KWP", "CTR_DRBG")]),
        types=("Debug",), apps=False)

    # One default-on feature off at a time. Debug: without optimization the
    # compiler keeps every reference, so missing guards show up at link time.
    for name, value in defaults.items():
        short = name[len("NOXTLS_CFG_"):]
        if value != "ON" or HARDWARE.search(name):
            continue
        if not (short.startswith("FEATURE_") or short == "HAVE_CERT_WRITE"):
            continue
        feature = short.replace("FEATURE_", "")
        if feature in SKIP_SINGLE_OFF or feature in ("TLS12", "TLS13", "DTLS",
                                                     "TLS_CLIENT", "TLS_SERVER"):
            continue
        add("no_%s" % feature.lower(), off(short), types=("Debug",), apps=False)
    return entries


def jobs_for(entries, subset, only):
    jobs = []
    for name, args, types, apps, groups, source in entries:
        if subset == "fast":
            if "fast" in groups:
                types = ("Debug",)
            elif "fast-release" in groups:
                types = ("Release",)
            else:
                continue
        for build_type in types:
            label = "%s-%s" % (name, build_type)
            if only and not re.search(only, label):
                continue
            jobs.append((label, args, build_type, apps, source))
    return jobs


def first_errors(log_path, limit=12):
    """Distinct compiler and linker errors of a log."""
    seen = []
    pattern = re.compile(r"(error:|error C\d|undefined reference to|CMake Error|^FAILED:)")
    with open(log_path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if pattern.search(line):
                text = line.strip().replace(ROOT.replace("\\", "/") + "/", "")
                text = text.replace(ROOT + os.sep, "")[:220]
                if text not in seen:
                    seen.append(text)
    errors = [text for text in seen if not text.startswith("FAILED:")]
    return (errors or seen)[:limit]


def rejected_on_purpose(log_path, stage):
    with open(log_path, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    if stage == "configure":
        return re.search(r"CMake Error at \S*CMakeLists\.txt.*\(message\):\s*[^\n]*"
                         r"(requires|require|cannot be combined)", text) is not None
    errors = [line for line in text.splitlines() if re.search(r"\berror:", line)]
    return bool(errors) and all("#error" in line for line in errors)


def run_logged(command, log_path, timeout):
    with open(log_path, "w", encoding="utf-8", errors="replace") as log:
        log.write(" ".join(command) + "\n")
        log.flush()
        try:
            return subprocess.call(command, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired:
            log.write("error: timed out\n")
            return 124


def cmake_path(path):
    """CMake reads a backslash as an escape."""
    return path.replace("\\", "/")


def run_job(job, options):
    label, args, build_type, apps, source = job
    build_dir = os.path.join(options.build_root, label)
    start = time.time()
    shutil.rmtree(build_dir, ignore_errors=True)
    os.makedirs(build_dir)

    configure = ["cmake", "-S", os.path.normpath(os.path.join(ROOT, source)), "-B", build_dir,
                 "-DCMAKE_BUILD_TYPE=%s" % build_type,
                 "-DBUILD_TESTS=ON",
                 "-DBUILD_APPLICATIONS=%s" % ("ON" if apps else "OFF"),
                 # Applications write into the source tree by default.
                 "-DNOXTLS_APPLICATIONS_BINARY_DIR=%s" % cmake_path(os.path.join(build_dir, "binary"))]
    if options.generator:
        configure += ["-G", options.generator]
    if options.cc:
        configure += ["-DCMAKE_C_COMPILER=%s" % cmake_path(options.cc)]
    configure += args

    stages = [("configure", configure),
              ("build", ["cmake", "--build", build_dir, "--parallel", str(options.build_jobs)]
               + (["--", "-k", "0"] if options.generator == "Ninja" else []))]
    if options.test and ("-DBUILD_TESTS=OFF" not in args):
        stages.append(("test", ["ctest", "--test-dir", build_dir, "-C", build_type,
                                "-j", str(options.build_jobs), "--output-on-failure",
                                "--no-tests=error", "-LE", "misra|config-matrix"]))
        only_tests = TEST_FILTERS.get(label.rsplit("-", 1)[0])
        if only_tests:
            stages[-1][1].extend(["-R", only_tests])

    for stage, command in stages:
        log_path = os.path.join(build_dir, "%s.log" % stage)
        if run_logged(command, log_path, options.timeout) != 0:
            if stage != "test" and rejected_on_purpose(log_path, stage):
                return label, "SKIP", stage, [], time.time() - start
            details = first_errors(log_path)
            if stage == "test":
                with open(log_path, encoding="utf-8", errors="replace") as handle:
                    details = [line.strip() for line in handle
                               if re.search(r"\*\*\*|tests passed|tests failed| - ", line)][-20:]
            return label, "FAIL", stage, details, time.time() - start

    if not options.keep:
        shutil.rmtree(build_dir, ignore_errors=True)
    return label, "PASS", "", [], time.time() - start


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--subset", choices=("full", "fast"), default="full")
    parser.add_argument("--only", help="regex on <name>-<build type>")
    parser.add_argument("--list", action="store_true", help="list the entries and exit")
    parser.add_argument("--test", action="store_true", help="also run ctest in every entry")
    parser.add_argument("--utnox", help="UTNox checkout; adds the utnox* entries")
    parser.add_argument("--keep", action="store_true", help="keep passing build trees")
    parser.add_argument("--build-root", default=os.path.join(ROOT, "build-matrix"))
    parser.add_argument("--parallel", type=int, default=0, help="configurations built at once")
    parser.add_argument("--cc", default=os.environ.get("CC") or shutil.which("gcc"))
    parser.add_argument("--generator", default="Ninja" if shutil.which("ninja") else None)
    parser.add_argument("--timeout", type=int, default=1800, help="seconds per stage")
    options = parser.parse_args()

    if options.utnox is not None:
        options.utnox = os.path.abspath(options.utnox)
        if not os.path.isfile(os.path.join(options.utnox, "CMakeLists.txt")):
            print("no UTNox checkout at %s" % options.utnox)
            return 1
    jobs = jobs_for(matrix(options.utnox), options.subset, options.only)
    if options.list:
        for label, args, _, apps, _source in jobs:
            print("%-40s apps=%d %s" % (label, apps, " ".join(args)))
        print("%d configurations" % len(jobs))
        return 0
    if not jobs:
        print("no configuration selected")
        return 1

    cpus = os.cpu_count() or 4
    parallel = options.parallel or max(1, min(4, cpus // 4))
    options.build_jobs = max(2, cpus // parallel)
    options.build_root = os.path.abspath(options.build_root)

    results = []
    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
        futures = [pool.submit(run_job, job, options) for job in jobs]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results.append(result)
            label, status, stage, details, seconds = result
            print("[%3d/%d] %-4s %-40s %4.0fs %s"
                  % (len(results), len(jobs), status, label, seconds, stage), flush=True)
            for line in details:
                print("          %s" % line)

    failed = sorted(r[0] for r in results if r[1] == "FAIL")
    skipped = sorted(r[0] for r in results if r[1] == "SKIP")
    print("\n%d configurations: %d passed, %d failed, %d rejected as unsupported, %.0f s"
          % (len(results), len(results) - len(failed) - len(skipped), len(failed),
             len(skipped), time.time() - start))
    if skipped:
        print("unsupported: %s" % ", ".join(skipped))
    if failed:
        print("failed: %s" % ", ".join(failed))
        print("logs: %s" % options.build_root)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
