#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""Extract NIST CAVP (CAVS 14.3) HMAC_DRBG vectors into drbg_hmac_vectors.h.

The input directory is the tests/suites directory of a local Mbed TLS tree,
which carries the CAVP DRBGVS vectors as test_suite_hmac_drbg.*.data.

    python gen_hmac_drbg_vectors.py <mbedtls>/tests/suites > drbg_hmac_vectors.h
"""
import os
import re
import sys

HASHES = {"SHA256": "NOXTLS_HASH_SHA_256", "SHA384": "NOXTLS_HASH_SHA_384", "SHA512": "NOXTLS_HASH_SHA_512"}
# Per (file, hash): counts 0 of every [pers, additional input] combination, plus count 1 of the last.
KINDS = {"no_reseed": 0, "nopr": 1, "pr": 2}


def parse(path, kind):
    groups = {}
    for line in open(path, encoding="ascii"):
        m = re.match(r"hmac_drbg_%s:MBEDTLS_MD_(SHA\d+):(.*)$" % kind, line.strip())
        if not m or m.group(1) not in HASHES:
            continue
        fields = [bytes.fromhex(x.strip('"')) for x in m.group(2).split(":")]
        shape = (m.group(1),) + tuple(len(x) != 0 for x in fields[1:-1])
        groups.setdefault(shape, []).append(fields)
    return groups


def arr(data):
    if not data:
        return "{ 0U }"
    rows = [", ".join("0x%02XU" % b for b in data[i:i + 12]) for i in range(0, len(data), 12)]
    return "{\n        " + ",\n        ".join(rows) + " }"


def main():
    base = sys.argv[1]
    out = []
    for kind, mode in KINDS.items():
        groups = parse(os.path.join(base, "test_suite_hmac_drbg.%s.data" % kind), kind)
        for shape, vectors in groups.items():
            for f in vectors[:1]:
                if mode == 0:      # entropy, pers, add1, add2, output
                    ent, pers, add1, add2, expected = f
                    radd = b""
                elif mode == 1:    # entropy, pers, reseed add, add1, add2, output
                    ent, pers, radd, add1, add2, expected = f
                else:              # entropy, pers, add1, add2, output
                    ent, pers, add1, add2, expected = f
                    radd = b""
                out.append("    { %s, %dU,\n      %dU, %s,\n      %dU, %s,\n      %dU, %s,\n      %dU, %s,\n"
                           "      %dU, %s,\n      %dU, %s }," %
                           (HASHES[shape[0]], mode, len(ent), arr(ent), len(pers), arr(pers), len(radd), arr(radd),
                            len(add1), arr(add1), len(add2), arr(add2), len(expected), arr(expected)))
    print("""/*****************************************************************************
* File:    drbg_hmac_vectors.h
* Summary: NIST CAVP CAVS 14.3 HMAC_DRBG vectors (subset), extracted by
*          gen_hmac_drbg_vectors.py; do not edit.
*****************************************************************************/
#ifndef DRBG_HMAC_VECTORS_H_
#define DRBG_HMAC_VECTORS_H_

/* mode: 0 = no reseed, 1 = reseed, 2 = prediction resistance. The entropy field is
 * entropy_input || nonce (48 bytes) followed by the reseed entropy (32 bytes each). */
typedef struct
{
    noxtls_hash_algos_t hash;
    uint8_t mode;
    uint32_t ent_len;
    uint8_t ent[112];
    uint32_t pers_len;
    uint8_t pers[32];
    uint32_t radd_len;
    uint8_t radd[32];
    uint32_t add1_len;
    uint8_t add1[32];
    uint32_t add2_len;
    uint8_t add2[32];
    uint32_t out_len;
    uint8_t out[256];
} drbg_hmac_vector_t;

static const drbg_hmac_vector_t k_drbg_hmac_vectors[] = {""")
    print("\n".join(out))
    print("};\n\n#endif /* DRBG_HMAC_VECTORS_H_ */")


if __name__ == "__main__":
    main()
