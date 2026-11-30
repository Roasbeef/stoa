#!/usr/bin/env python3
"""Keep only what Stoa's tests read from a Wycheproof ECDSA file.

Usage: trim_wycheproof.py <input.json> <output.json>

The input is testvectors_v1/ecdsa_secp256k1_sha256_p1363_test.json from
C2SP/wycheproof. Each output group keeps its key and tests, and each test
keeps its id, comment, message, signature and expected result. No test is
removed. Run it with `python3 -I`.
"""

import json
import sys


def main() -> None:
    with open(sys.argv[1]) as handle:
        source = json.load(handle)
    groups = [
        {
            "key": group["publicKey"]["uncompressed"],
            "tests": [
                {
                    "id": test["tcId"],
                    "comment": test["comment"],
                    "msg": test["msg"],
                    "sig": test["sig"],
                    "result": test["result"],
                }
                for test in group["tests"]
            ],
        }
        for group in source["testGroups"]
    ]
    count = sum(len(group["tests"]) for group in groups)
    if count != source["numberOfTests"]:
        raise SystemExit(f"{count} tests, expected {source['numberOfTests']}")
    with open(sys.argv[2], "w") as handle:
        json.dump({"tests": count, "groups": groups}, handle, indent=1)
        handle.write("\n")


if __name__ == "__main__":
    main()
