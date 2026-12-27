"""Generate compact known-answer tests from the HQC v5.1.0 release .rsp files."""

import argparse
from hashlib import sha256, sha3_256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_falcon_vectors import NistKatDrbg, parse_rsp  # noqa: E402


INPUTS = (
    (1, 128, 2241, 4433, "c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e"),
    (3, 192, 4514, 8978, "7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff"),
    (5, 256, 7237, 14421, "e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb"),
)


def c_bytes(data):
    return "{ " + ", ".join(f"0x{byte:02x}" for byte in data) + " }"


def generate(root, count):
    yield "/* Public-domain HQC team KATs, v5.1.0 (06567ccbad10580d78dd7863b15d23f41076d57f). */"
    yield "static const hqc_vector_t hqc_vectors[] = {"
    for level, bits, pk_len, ct_len, digest in INPUTS:
        path = root / "kats" / "ref" / f"hqc-{level}" / "PQCkemKAT_32.rsp"
        if sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest() != digest:
            raise ValueError(f"Unexpected HQC v5.1.0 vector file digest for {path}")
        entries = parse_rsp(path)
        for entry in entries[:count]:
            rng = NistKatDrbg(bytes.fromhex(entry["seed"]))
            seed = rng.randombytes(32)
            message = rng.randombytes(bits // 8)
            salt = rng.randombytes(16)
            pk, sk, ct, ss = (bytes.fromhex(entry[key]) for key in ("pk", "sk", "ct", "ss"))
            if (len(pk), len(sk), len(ct), len(ss)) != (pk_len, 32, ct_len, 32) or seed != sk:
                raise ValueError(f"Unexpected HQC v5.1.0 vector layout in {path} case {entry['count']}")
            yield f"    {{NOXTLS_HQC_{bits}, {entry['count']}U,"
            for value in (seed, message, salt, sha3_256(pk).digest(), sha3_256(ct).digest(), ss):
                yield f"     {c_bytes(value)},"
            yield "    },"
    yield "};"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference_checkout", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--count", type=int, help="vectors per parameter set (default: all)")
    args = parser.parse_args()
    if args.count is not None and args.count <= 0:
        parser.error("--count must be positive")
    args.output.write_text("\n".join(generate(args.reference_checkout, args.count)) + "\n",
                           encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
