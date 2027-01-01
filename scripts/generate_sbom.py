#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON Software Bill of Materials (SBOM) for NoxTLS.

Uses only the Python 3 standard library.

Examples:
    python3 scripts/generate_sbom.py --output noxtls-v0.5.50.cdx.json
    python3 scripts/generate_sbom.py --hashes release-assets --output release-assets/noxtls-v0.5.50.cdx.json
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import uuid
from typing import Any


SPDX_LICENSE = "GPL-2.0-or-later OR LicenseRef-NoxTLS-Commercial"
SUPPLIER = {
    "name": "Argenox Technologies LLC",
    "url": ["https://argenox.com"],
}
REPO_URL = "https://github.com/argenox/noxtls"
DOCS_URL = "https://docs.noxtls.com"

# Core NoxTLS CMake library modules: (name, relative_dir, scope, description, deps)
LIBRARY_MODULES: list[tuple[str, str, str, str, list[str]]] = [
    ("noxtls_common", "noxtls-lib/common", "required", "Core utilities, constant-time helpers, memory hooks, threading, and ABI fingerprint", []),
    ("noxtls_utility", "utility", "required", "Base64, hex, and formatting utilities", ["noxtls_common"]),
    ("noxtls_hash", "noxtls-lib/mdigest", "required", "Cryptographic hash functions (SHA-2, SHA-1, MD5, BLAKE2, RIPEMD-160, SM3, BLAKE3)", ["noxtls_common"]),
    ("noxtls_sha3", "noxtls-lib/mdigest/sha3", "required", "SHA-3, Keccak, SHAKE, and NIST SP 800-185 functions", ["noxtls_hash", "noxtls_common"]),
    ("noxtls_mac", "noxtls-lib/mac", "required", "Message authentication codes (HMAC, SipHash)", ["noxtls_hash", "noxtls_common"]),
    ("noxtls_kdf", "noxtls-lib/kdf", "required", "Key derivation functions (HKDF, PBKDF2, SP 800-108, SP 800-56C, X9.63, scrypt, Argon2)", ["noxtls_mac", "noxtls_hash", "noxtls_common"]),
    ("noxtls_encryption", "noxtls-lib/encryption", "required", "Symmetric ciphers and AEAD modes (AES, ChaCha20-Poly1305, Camellia, ARIA, Ascon, SM4)", ["noxtls_common"]),
    ("noxtls_drbg", "noxtls-lib/drbg", "required", "NIST SP 800-90A DRBG (CTR_DRBG, HMAC_DRBG, Hash_DRBG) and entropy framework", ["noxtls_encryption", "noxtls_mac", "noxtls_hash", "noxtls_common"]),
    ("noxtls_pkc", "noxtls-lib/pkc", "required", "Classical and post-quantum public-key cryptography (RSA, ECC, X25519/Ed25519, ML-KEM, ML-DSA, SLH-DSA, Falcon, LMS/HSS, XMSS, HQC)", ["noxtls_drbg", "noxtls_sha3", "noxtls_hash", "noxtls_common"]),
    ("noxtls_pake", "noxtls-lib/pake", "optional", "Password-authenticated key exchange (SPAKE2+ RFC 9383/Matter, EC-JPAKE)", ["noxtls_pkc", "noxtls_kdf", "noxtls_mac", "noxtls_drbg", "noxtls_hash", "noxtls_common"]),
    ("noxtls_certificates", "noxtls-lib/certs", "required", "ASN.1 DER/PEM parsing and OID tables", ["noxtls_utility"]),
    ("noxtls_cert", "noxtls-lib/certs", "required", "X.509 certificate verification, generation, CRL/OCSP, PKCS#8/PKCS#12, CMS, and COSE", ["noxtls_certificates", "noxtls_utility", "noxtls_pkc", "noxtls_kdf", "noxtls_hash", "noxtls_encryption", "noxtls_common"]),
    ("noxtls_tls", "noxtls-lib/tls", "required", "TLS 1.2/1.3 and DTLS 1.2/1.3 protocol engine", ["noxtls_cert", "noxtls_pake", "noxtls_kdf", "noxtls_mac", "noxtls_pkc", "noxtls_encryption", "noxtls_drbg", "noxtls_hash", "noxtls_common"]),
    ("noxtls_selftest", "noxtls-lib/selftest", "optional", "Cryptographic Known-Answer Tests (KAT) and power-on self-test module", ["noxtls_common"]),
    ("noxtls_psa", "noxtls-lib/psa", "optional", "PSA Crypto API compatibility layer", ["noxtls_common"]),
]

# CLI and application executables: (installed_name, source_dir, description)
CLI_APPLICATIONS: list[tuple[str, str, str]] = [
    ("noxtls", "applications/noxtls", "Unified NoxTLS CLI utility"),
    ("noxtls_speed", "applications/benchmark", "Cryptographic and TLS benchmark utility"),
    ("tlscurl", "applications/tlscurl", "HTTPS/TLS client transfer utility"),
    ("certgen", "applications/certgen", "X.509 certificate and key pair generator"),
    ("pkc", "applications/pkc", "Public-key cryptography CLI utility"),
    ("https_client", "applications/https_client", "Example HTTPS/TLS client"),
    ("https_server", "applications/https_server", "Example HTTPS/TLS server"),
    ("certificate", "applications/certificate", "Certificate inspection demo utility"),
    ("dtls_psk_demo", "applications/dtls_psk_demo", "DTLS PSK demonstration utility"),
    ("noxtls-aes", "applications/aes", "AES encryption/decryption CLI utility"),
    ("noxtls-base64", "applications/base64", "Base64 encoding/decoding CLI utility"),
    ("noxtls-sha", "applications/sha", "Cryptographic hash CLI utility"),
    ("noxtls-cert", "applications/cert", "X.509 certificate parsing and verification CLI utility"),
    ("noxtls-prime", "applications/prime", "Prime number generation CLI utility"),
    ("noxtls-tls_test", "applications/tls_test", "Loopback TLS client/server test utility"),
    ("noxtls-dtls_psk_test", "applications/dtls_psk_test", "Loopback DTLS PSK test utility"),
]

# Platform & RTOS ports and hardware accelerator drivers: (name, relative_dir, description)
PORT_COMPONENTS: list[tuple[str, str, str]] = [
    ("noxtls-port-common", "ports/common", "Shared host/POSIX/Windows transport and platform port"),
    ("noxtls-port-esp-idf", "ports/esp-idf", "Espressif ESP-IDF platform and hardware accelerator port"),
    ("noxtls-port-freertos", "ports/freertos", "FreeRTOS operating system integration port"),
    ("noxtls-port-lwip", "ports/lwip", "lwIP TCP/IP stack transport port"),
    ("noxtls-port-zephyr", "ports/zephyr", "Zephyr RTOS integration port"),
    ("noxtls-hw-nrf54x", "noxtls-lib/vendor/nordic/nrf54x", "Nordic nRF54x CRACEN hardware cryptography driver"),
    ("noxtls-hw-cc31x", "noxtls-lib/vendor/nordic/cc31x", "Nordic CryptoCell-310/312 hardware cryptography driver"),
    ("noxtls-hw-efr32xg2x", "noxtls-lib/vendor/silabs/efr32xg2x", "Silicon Labs EFR32xG2x RADIOAES/Secure Engine driver"),
    ("noxtls-hw-stm32wb", "noxtls-lib/vendor/st/stm32wb", "STMicroelectronics STM32WB5x AES/PKA/RNG driver"),
    ("noxtls-hw-atecc608", "noxtls-lib/vendor/microchip/atecc608", "Microchip ATECC608B/C secure element driver"),
]


def read_version_from_header(repo_root: pathlib.Path) -> str:
    """Extract NOXTLS_VERSION_STRING from noxtls_version.h."""
    header_path = repo_root / "noxtls_version.h"
    if not header_path.is_file():
        raise FileNotFoundError(f"Could not find {header_path}")
    text = header_path.read_text(encoding="utf-8")
    match = re.search(r'#\s*define\s+NOXTLS_VERSION_STRING\s+"([^"]+)"', text)
    if not match:
        raise ValueError(f"Could not extract NOXTLS_VERSION_STRING from {header_path}")
    return match.group(1)


def detect_git_commit(repo_root: pathlib.Path, explicit_commit: str | None) -> str | None:
    """Return commit SHA from explicit flag, git rev-parse HEAD, or GITHUB_SHA."""
    if explicit_commit:
        return explicit_commit.strip()
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        sha = proc.stdout.strip()
        if re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            return sha.lower()
    except (OSError, subprocess.SubprocessError):
        pass
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if re.fullmatch(r"[0-9a-fA-F]{40}", env_sha):
        return env_sha.lower()
    return None


def resolve_timestamp(explicit_timestamp: str | None) -> str:
    """Return RFC 3339 UTC timestamp, honoring --timestamp or SOURCE_DATE_EPOCH."""
    if explicit_timestamp:
        return explicit_timestamp
    sde = os.environ.get("SOURCE_DATE_EPOCH")
    if sde and sde.isdigit():
        dt = datetime.datetime.fromtimestamp(int(sde), tz=datetime.timezone.utc)
    else:
        dt = datetime.datetime.now(tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: pathlib.Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_archive_components(
    hashes_dir: pathlib.Path, version: str
) -> list[dict[str, Any]]:
    """Build CycloneDX file components with SHA-256 hashes for release archives."""
    if not hashes_dir.is_dir():
        raise FileNotFoundError(f"--hashes directory does not exist: {hashes_dir}")

    entries = sorted(
        (
            p
            for p in hashes_dir.iterdir()
            if p.is_file()
            and p.name != "SHA256SUMS.txt"
            and not p.name.endswith(".cdx.json")
        ),
        key=lambda p: p.name,
    )

    archive_components: list[dict[str, Any]] = []
    for file_path in entries:
        digest = sha256_file(file_path)
        archive_components.append(
            {
                "type": "file",
                "bom-ref": f"file:{file_path.name}",
                "name": file_path.name,
                "version": version,
                "description": f"NoxTLS v{version} release archive ({file_path.name})",
                "supplier": SUPPLIER,
                "licenses": [{"expression": SPDX_LICENSE}],
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }
        )
    return archive_components


def build_sbom(
    repo_root: pathlib.Path,
    version: str,
    commit_sha: str | None,
    timestamp: str,
    hashes_dir: pathlib.Path | None,
) -> dict[str, Any]:
    """Assemble a CycloneDX 1.5 JSON SBOM document."""
    root_ref = f"pkg:generic/argenox/noxtls@{version}"

    seed = f"{REPO_URL}/sbom/{version}/{commit_sha or 'unknown'}"
    serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, seed)

    vcs_ref: dict[str, Any] = {"type": "vcs", "url": REPO_URL}
    if commit_sha:
        vcs_ref["comment"] = f"git commit {commit_sha}"

    root_properties: list[dict[str, str]] = [
        {"name": "noxtls:c-standard", "value": "C99"},
        {"name": "noxtls:third-party-runtime-dependencies", "value": "none"},
    ]
    if commit_sha:
        root_properties.insert(0, {"name": "noxtls:git-commit", "value": commit_sha})

    root_component: dict[str, Any] = {
        "type": "library",
        "bom-ref": root_ref,
        "name": "NoxTLS",
        "version": version,
        "description": (
            "Lightweight TLS 1.2/1.3, DTLS 1.2/1.3, X.509, and classical/post-quantum "
            "cryptography library for embedded and host systems."
        ),
        "supplier": SUPPLIER,
        "licenses": [{"expression": SPDX_LICENSE}],
        "purl": root_ref,
        "externalReferences": [
            {"type": "website", "url": DOCS_URL},
            vcs_ref,
        ],
        "properties": root_properties,
    }

    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    root_depends_on: list[str] = []

    present_libs: set[str] = set()
    for name, rel_dir, scope, description, _ in LIBRARY_MODULES:
        if (repo_root / rel_dir).exists():
            present_libs.add(name)
            ref = f"pkg:generic/argenox/{name}@{version}"
            root_depends_on.append(ref)
            components.append(
                {
                    "type": "library",
                    "bom-ref": ref,
                    "name": name,
                    "version": version,
                    "scope": scope,
                    "description": description,
                    "supplier": SUPPLIER,
                    "licenses": [{"expression": SPDX_LICENSE}],
                    "purl": ref,
                }
            )

    for name, rel_dir, _, _, lib_deps in LIBRARY_MODULES:
        if name in present_libs:
            ref = f"pkg:generic/argenox/{name}@{version}"
            dep_refs = [
                f"pkg:generic/argenox/{d}@{version}"
                for d in lib_deps
                if d in present_libs
            ]
            dependencies.append({"ref": ref, "dependsOn": dep_refs})

    for name, rel_dir, description in CLI_APPLICATIONS:
        if (repo_root / rel_dir).exists():
            ref = f"pkg:generic/argenox/{name}@{version}"
            root_depends_on.append(ref)
            components.append(
                {
                    "type": "application",
                    "bom-ref": ref,
                    "name": name,
                    "version": version,
                    "scope": "optional",
                    "description": description,
                    "supplier": SUPPLIER,
                    "licenses": [{"expression": SPDX_LICENSE}],
                    "purl": ref,
                }
            )
            dependencies.append({"ref": ref, "dependsOn": [f"pkg:generic/argenox/noxtls_common@{version}"]})

    for name, rel_dir, description in PORT_COMPONENTS:
        if (repo_root / rel_dir).exists():
            ref = f"pkg:generic/argenox/{name}@{version}"
            root_depends_on.append(ref)
            components.append(
                {
                    "type": "library",
                    "bom-ref": ref,
                    "name": name,
                    "version": version,
                    "scope": "optional",
                    "description": description,
                    "supplier": SUPPLIER,
                    "licenses": [{"expression": SPDX_LICENSE}],
                    "purl": ref,
                }
            )
            dependencies.append({"ref": ref, "dependsOn": []})

    if hashes_dir is not None:
        archive_components = collect_archive_components(hashes_dir, version)
        for comp in archive_components:
            components.append(comp)
            root_depends_on.append(comp["bom-ref"])
            dependencies.append({"ref": comp["bom-ref"], "dependsOn": []})

    dependencies.insert(0, {"ref": root_ref, "dependsOn": root_depends_on})

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "noxtls-generate-sbom",
                        "version": "1.0.0",
                        "supplier": SUPPLIER,
                    }
                ]
            },
            "supplier": SUPPLIER,
            "component": root_component,
        },
        "components": components,
        "dependencies": dependencies,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a CycloneDX 1.5 JSON SBOM for NoxTLS."
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Path to the NoxTLS repository root (default: parent of scripts/).",
    )
    parser.add_argument(
        "--version",
        default=None,
        help="Override NoxTLS version string (default: read from noxtls_version.h).",
    )
    parser.add_argument(
        "--commit",
        default=None,
        help="Override git commit SHA (default: git rev-parse HEAD or GITHUB_SHA).",
    )
    parser.add_argument(
        "--timestamp",
        default=None,
        help="Override UTC ISO-8601 timestamp (default: SOURCE_DATE_EPOCH or current UTC time).",
    )
    parser.add_argument(
        "--hashes",
        type=pathlib.Path,
        default=None,
        help="Optional directory containing release archives whose SHA-256 digests are recorded.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="-",
        help="Output JSON path, or '-' for stdout (default: '-').",
    )
    parser.add_argument(
        "--indent",
        type=int,
        default=2,
        help="JSON indentation spaces (default: 2).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    version = args.version or read_version_from_header(repo_root)
    commit_sha = detect_git_commit(repo_root, args.commit)
    timestamp = resolve_timestamp(args.timestamp)

    sbom = build_sbom(
        repo_root=repo_root,
        version=version,
        commit_sha=commit_sha,
        timestamp=timestamp,
        hashes_dir=args.hashes.resolve() if args.hashes is not None else None,
    )

    serialized = json.dumps(sbom, indent=args.indent) + "\n"
    if args.output == "-":
        sys.stdout.write(serialized)
    else:
        out_path = pathlib.Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
