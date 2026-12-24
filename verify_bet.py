#!/usr/bin/env python3
"""Check a settled bet from its seeds: the commitment and the result.

Standard library only. Example layout, adjust it to the published formula:

    commitment = SHA-256(server_seed)
    tag        = HMAC-SHA256(key=server_seed, message="client_seed:nonce")
    roll       = first 4 bytes of tag as a big-endian integer / 2**32, as 0.00-99.99

Usage:
    python verify_bet.py --server-seed S --client-seed C --nonce 7 \
        [--commitment HEX] [--roll 12.34] [--layout "{client}:{nonce}"]

Exit code 0 when every given check matches, 1 when one fails, 2 on bad input.
"""
import argparse
import hashlib
import hmac
import re
import sys

DEFAULT_LAYOUT = "{client}:{nonce}"
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def commitment(server_seed: str) -> str:
    """SHA-256 of the server seed, the hash published before the bet."""
    return hashlib.sha256(server_seed.encode("utf-8")).hexdigest()


def message(client_seed: str, nonce: int, layout: str = DEFAULT_LAYOUT) -> bytes:
    return layout.format(client=client_seed, nonce=nonce).encode("utf-8")


def tag(server_seed: str, client_seed: str, nonce: int, layout: str = DEFAULT_LAYOUT) -> str:
    key = server_seed.encode("utf-8")
    return hmac.new(key, message(client_seed, nonce, layout), hashlib.sha256).hexdigest()


def roll(tag_hex: str) -> float:
    """First 4 bytes of the tag as a number from 0.00 to 99.99."""
    n = int(tag_hex[:8], 16)
    return int(n / 2**32 * 10000) / 100


def same_hex(a: str, b: str) -> bool:
    """Case-insensitive, timing-safe comparison of two hex strings."""
    return hmac.compare_digest(a.strip().lower().encode(), b.strip().lower().encode())


def verify(server_seed, client_seed, nonce, expected_commitment=None, expected_roll=None,
           layout=DEFAULT_LAYOUT):
    """Return (checks, computed): checks maps a name to True or False."""
    t = tag(server_seed, client_seed, nonce, layout)
    computed = {"commitment": commitment(server_seed), "tag": t, "roll": roll(t)}
    checks = {}
    if expected_commitment is not None:
        checks["commitment"] = same_hex(computed["commitment"], expected_commitment)
    if expected_roll is not None:
        checks["roll"] = abs(computed["roll"] - expected_roll) < 0.005
    return checks, computed


def main(argv=None):
    p = argparse.ArgumentParser(description="Verify a bet from server seed, client seed and nonce.")
    p.add_argument("--server-seed", required=True, help="the revealed server seed")
    p.add_argument("--client-seed", required=True)
    p.add_argument("--nonce", required=True, type=int)
    p.add_argument("--commitment", help="SHA-256 hash published before the bet (64 hex characters)")
    p.add_argument("--roll", type=float, help="the result shown in the bet history")
    p.add_argument("--layout", default=DEFAULT_LAYOUT,
                   help='message template with {client} and {nonce}, default "%s"' % DEFAULT_LAYOUT)
    a = p.parse_args(argv)

    if a.nonce < 0:
        p.error("nonce must be 0 or greater")
    if a.commitment and not HEX64.match(a.commitment.strip()):
        p.error("commitment must be 64 hex characters")
    try:
        checks, c = verify(a.server_seed, a.client_seed, a.nonce, a.commitment, a.roll, a.layout)
    except (KeyError, IndexError):
        p.error('layout may only use {client} and {nonce}')

    print("commitment :", c["commitment"])
    print("hmac-sha256:", c["tag"])
    print("roll       : %.2f" % c["roll"])
    for name, ok in checks.items():
        print("%-11s: %s" % (name, "MATCH" if ok else "MISMATCH"))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
