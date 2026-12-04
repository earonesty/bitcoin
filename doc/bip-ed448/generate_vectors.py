#!/usr/bin/env python3
# SPDX-License-Identifier: MIT

"""Generate the public Ed448 draft test vectors. Requires OpenSSL with Ed448."""

import hashlib
import hmac
import json
import struct
import subprocess
import tempfile
from pathlib import Path

VERSION = 16
ROOT_LABEL = b"Bitcoin Ed448 wallet root"
CHILD_LABEL = b"Bitcoin Ed448 hardened child"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def sha256(value):
    return hashlib.sha256(value).digest()


def hkdf_pair(ikm, salt, info):
    prk = hmac.digest(salt, ikm, "sha512")
    first = hmac.digest(prk, info + b"\x01", "sha512")
    second = hmac.digest(prk, first + info + b"\x02", "sha512")
    material = (first + second)[:89]
    return material[:57], material[57:]


def child(node, index):
    if not 0 <= index < 2**31:
        raise ValueError("index outside the hardened derivation range")
    private_key, chain_code = node
    return hkdf_pair(private_key, chain_code, CHILD_LABEL + struct.pack(">I", index | 2**31))


def openssl(*args):
    return subprocess.check_output(["openssl", *args])


def ed448(seed, message=None):
    with tempfile.TemporaryDirectory() as name:
        directory = Path(name)
        private = directory / "private.der"
        private.write_bytes(bytes.fromhex("3047020100300506032b6571043b0439") + seed)
        spki = openssl("pkey", "-inform", "DER", "-in", str(private), "-pubout", "-outform", "DER")
        prefix = bytes.fromhex("3043300506032b6571033a00")
        if len(spki) != len(prefix) + 57 or not spki.startswith(prefix):
            raise ValueError("unexpected Ed448 public key encoding")
        public = spki[len(prefix):]
        if message is None:
            return public
        preimage = directory / "message"
        preimage.write_bytes(message)
        signature = openssl("pkeyutl", "-sign", "-rawin", "-keyform", "DER",
                            "-inkey", str(private), "-in", str(preimage))
        return public, signature


def address(hrp, program):
    bits = "".join(f"{byte:08b}" for byte in program)
    bits += "0" * (-len(bits) % 5)
    data = [VERSION] + [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    hrp_values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    checksum = 1
    for value in hrp_values + data + [0] * 6:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for i, generator in enumerate(BECH32_GENERATORS):
            if top & (1 << i):
                checksum ^= generator
    checksum ^= 0x2BC830A3
    data += [(checksum >> shift) & 31 for shift in range(25, -1, -5)]
    return hrp + "1" + "".join(BECH32_CHARSET[value] for value in data)


def key_vector(node, path):
    public = ed448(node[0])
    program = sha256(public)
    return {
        "path": path,
        "ed448_private_seed": node[0].hex(),
        "chain_code": node[1].hex(),
        "public_key": public.hex(),
        "witness_program": program.hex(),
        "script_pubkey": (b"\x60\x20" + program).hex(),
        "addresses": {network: address(hrp, program) for network, hrp in (
            ("mainnet", "bc"), ("testnet_or_signet", "tb"), ("regtest", "bcrt"))},
    }


def varbytes(data):
    # Every variable-length byte string in these vectors fits in one CompactSize byte.
    if len(data) >= 253:
        raise ValueError("vector byte string too large")
    return bytes([len(data)]) + data


def spend_vector(receive, change):
    version = struct.pack("<I", 2)
    locktime = bytes(4)
    outpoint = bytes.fromhex("11" * 32) + bytes(4)
    sequence = struct.pack("<I", 0xFFFFFFFD)
    amount = struct.pack("<Q", 50_000)
    script_pubkey = bytes.fromhex(receive["script_pubkey"])
    txout = struct.pack("<Q", 49_000) + varbytes(bytes.fromhex(change["script_pubkey"]))
    body = b"\x01" + outpoint + b"\x00" + sequence + b"\x01" + txout
    tag = sha256(b"Ed448SigHash")
    message = b"".join([
        b"\x00", version, locktime, sha256(outpoint), sha256(amount),
        sha256(varbytes(script_pubkey)), sha256(sequence), sha256(txout), bytes(4),
    ])
    digest = sha256(tag + tag + message)
    public, signature = ed448(bytes.fromhex(receive["ed448_private_seed"]), digest)
    assert public.hex() == receive["public_key"] and len(signature) == 114
    return {
        "spent_output": {"value_sats": 50_000, "script_pubkey": script_pubkey.hex()},
        "input_index": 0,
        "unsigned_tx": (version + body + locktime).hex(),
        "digest": digest.hex(),
        "witness": [signature.hex(), public.hex()],
        "signed_tx": (version + b"\x00\x01" + body + b"\x02" + varbytes(signature)
                      + varbytes(public) + locktime).hex(),
    }


def main():
    seed = bytes(range(32))
    root = hkdf_pair(seed, ROOT_LABEL, b"")
    account = child(root, 0)
    receiving = child(account, 0)
    change = child(account, 1)
    keys = [
        key_vector(child(receiving, 0), "m/0'/0'/0'"),
        key_vector(child(change, 0), "m/0'/1'/0'"),
        key_vector(child(receiving, 2**31 - 1), "m/0'/0'/2147483647'"),
    ]
    print(json.dumps({
        "wallet_seed": seed.hex(),
        "root_private_seed": root[0].hex(),
        "root_chain_code": root[1].hex(),
        "keys": keys,
        "spend": spend_vector(keys[0], keys[1]),
    }, indent=2))


if __name__ == "__main__":
    main()
