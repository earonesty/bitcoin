<pre>
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Ed448 witness spends
  Authors: Erik Aronesty
  Status: Draft
  Type: Specification
  Assigned: ?
  License: MIT
  Version: 0.1.0
  Requires: 141, 350
</pre>

## Abstract

This BIP defines a native SegWit output that commits to an Ed448 public key. Spending it requires revealing the key and supplying an Ed448 signature. It also defines Bech32m addresses and hardened seed derivation so wallets can generate and recover the same outputs.

## Motivation

If a classical attack makes secp256k1 private key recovery practical between broadcasting a spend and getting it confirmed, revealing the public key at spend time may leave too much time for an attacker. A move to a larger curve could help if the same attack still leaves that curve with enough margin. I think it is worth working out the witness format, wallet derivation, and address encoding while there is time to review them.

The December 2 joint statement prompted this work. It leaves the underlying results unspecified, including whether anything affects secp256k1. The scenario for this draft is a classical improvement in solving elliptic-curve discrete logs. The attack would have to matter for deployed secp256k1 keys at realistic costs and leave Ed448 with an adequate margin. An asymptotic improvement by itself does not establish either condition. [Joint agency statement][joint-statement]

The output gives people a place to move coins before an attack is fast enough to take them during that move. Spending an existing output still requires satisfying its original rules. Coins under already exposed keys remain at risk until they are moved. The scope is classical cryptanalysis. Ed448 is also subject to quantum attacks against elliptic curves.

## Specification

### Notation

- Concatenation is written as `||`. Hex strings are bytes in the order shown.
- `u32le` and `u64le` serialize integers in four and eight little-endian bytes. `u32be` serializes an integer in four big-endian bytes.
- A serialized script is its CompactSize byte length followed by its bytes. A serialized transaction output is its eight-byte amount in satoshis followed by its serialized script.
- A serialized outpoint is the 32-byte transaction hash in Bitcoin wire order followed by its four-byte little-endian output index.
- `SHA256` means a single SHA-256 invocation. Tags and labels are ASCII with no terminator.

### Witness program

This draft proposes native witness version 16 with a 32-byte witness program. The version is provisional. The program is `SHA256(A)`, where `A` is the 57-byte compressed RFC 8032 Ed448 public key.

The output script is `OP_16 OP_PUSHBYTES_32 <program>`. The first two bytes are `60 20`. As for other native witness programs, the spending input's `scriptSig` must be empty.

After activation, nodes must enforce the following for each spend of this native version-and-length combination.

1. The witness stack must contain exactly two items in order, a 114-byte signature and a 57-byte public key.
2. The SHA-256 hash of the public key bytes must equal the 32-byte witness program.
3. The signature must pass verification against that key and the signature message below.

This output has one spending rule. It runs no script and has no secp256k1 spending path. Other version-16 program lengths and P2SH-wrapped version-16 programs continue to follow the rules for unassigned witness programs.

### Signature message

Let `TaggedHash(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)`. Sign the 32-byte value `TaggedHash("Ed448SigHash", msg)`, where `msg` is the concatenation of the following fields in order.

| Field | Encoding |
| --- | --- |
| Epoch | One zero byte |
| Transaction version | `u32le` |
| Transaction locktime | `u32le` |
| Previous outpoints | SHA-256 of the concatenated serialized outpoints of every input, in input order |
| Previous output amounts | SHA-256 of the concatenated `u64le` amounts of all spent outputs, in input order |
| Previous output scripts | SHA-256 of the concatenated serialized scripts of all spent outputs, in input order |
| Input sequences | SHA-256 of the concatenated `u32le` sequences of all inputs, in input order |
| Outputs | SHA-256 of the concatenated serialized transaction outputs, in output order |
| Input index | Zero-based index of the signing input, encoded as `u32le` |

The signature covers the other inputs' amounts and scripts even if those inputs use a different output type. The transaction-wide component hashes use the same serialization as BIP 341. The Ed448 tag and message layout are distinct. There is no appended sighash byte, annex, or script-path extension.

### Signature verification

Use pure Ed448 with the empty context from [RFC 8032][rfc8032]. Treat the transaction digest above as the message.

1. Decode the public key `A` and the first 57 signature bytes `R` with the canonical point decoder from RFC 8032 §5.2.3. Reject noncanonical encodings and points that fail decoding.
2. Interpret the last 57 signature bytes as the unsigned little-endian integer `S`. Reject `S >= L`, where `L` is the Ed448 base-point order.
3. Reject `A` if `[4]A` is the identity.
4. Compute the Ed448 challenge `k` using RFC 8032 §5.2.7 with the original encodings of `R` and `A`, the specified message, and the empty context.
5. Accept if and only if `[4][S]B = [4]R + [4][k]A`, where `B` is the Ed448 base point.

The cofactored equation is part of these rules. Implementers must preserve its acceptance behavior, including cases where it differs from the alternative equation in RFC 8032. A library's default validation rules are not a substitute for these checks.

### Validation cost

After activation, charge 1,000 units against the existing 80,000-unit block sigop limit for each native Ed448 input. Count the input based on its spent output before attempting signature verification. This puts at most 80 such inputs into a block with no other sigop charges. The charge is provisional. It needs review against worst-case cold-cache validation costs on more hardware before activation.

### Addresses

Encode the witness version and 32-byte witness program as a native Bech32m SegWit address under [BIP 350][bip350]. Use the network's existing human-readable part.

| Network | Human-readable part | Address begins with |
| --- | --- | --- |
| Mainnet | `bc` | `bc1s` |
| Testnet and signet | `tb` | `tb1s` |
| Regtest | `bcrt` | `bcrt1s` |

The `s` is the Bech32 character for data value 16. Convert the program from eight-bit bytes to five-bit groups with zero padding as specified by BIP 350. To interpret an address under this proposal, recipients must check that the network matches, the checksum is Bech32m, padding is canonical, the witness version is 16, and the program is exactly 32 bytes. Use the normal BIP 350 case rules.

Address decoding does not establish that the spending rules are active. Wallets should create and advertise these receive addresses only on a network where the rules are enforced.

### Wallet key derivation

Wallets can generate standalone RFC 8032 keys. For wallets that need seed recovery, this draft defines hardened derivation using HKDF-SHA512 [RFC 5869][rfc5869]. It uses ordinary 57-byte RFC 8032 private seeds at every node so a signer can use the Ed448 signing API directly.

The master seed `seed` is 32 to 64 bytes. Wallets generating a seed for this scheme should use at least 256 bits of entropy. Expanding an older, lower-entropy seed cannot add security. This matters if the point of using the larger curve is to get an additional security margin.

Define a wallet node as a 57-byte Ed448 private seed `k` and a 32-byte chain code `c`. In the following expressions, split the 89 output bytes into `k` (first 57) and `c` (remaining 32).

```text
root = HKDF-SHA512(
    IKM  = seed,
    salt = "Bitcoin Ed448 wallet root",
    info = empty,
    L    = 89
)

child(k, c, i) = HKDF-SHA512(
    IKM  = k,
    salt = c,
    info = "Bitcoin Ed448 hardened child" || u32be(i + 2^31),
    L    = 89
)
```

Use a logical index `i` from 0 through `2^31 - 1`. Apostrophes in a path mark the hardened step and the formula adds the hardened bit exactly once. An implementation must reject out-of-range indexes. The private seed is passed directly to RFC 8032 §5.2.5 to obtain the public key. Do not interpret the seed as a scalar or prune it before passing it to the signer.

The wallet path is `m/account'/change'/index'` inside this Ed448 tree. Use change branch `0'` for receiving and `1'` for change. Account and address indexes start at zero. The root label separates this tree from BIP 32. The tree itself is network-independent, so the same seed and path produce the same key on every network. Use separate seeds or disjoint account indexes across networks to avoid reusing a key.

This version specifies hardened private derivation only. A Bitcoin [BIP 32][bip32] xpub encodes a secp256k1 key and cannot derive these Ed448 keys. There is no Ed448 xpub serialization or public child derivation in this draft. A watch-only wallet can import the derived addresses or output scripts. It needs additional exports to extend that set. Wallets are expected to back up the seed and any account or scan-range information needed to recover the wallet.

## Worked example

This seed is public test data. Use the addresses only as test vectors.

| Item | Value |
| --- | --- |
| Wallet seed | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| Path | `m/0'/0'/0'` |
| Ed448 public key | `f76b5812ed082b3eb76299aaf4e305eea8e100d9a86bc70bcfa9a69e6f1c65dd7fc0ef28acf6191b4e8e70e5e28726068398796c1e01fb8500` |
| Witness program | `d2651fca306a32aa3841c0b35bfd213fe9f62a28cdcae197ab84527c02af799d` |
| Output script | `6020d2651fca306a32aa3841c0b35bfd213fe9f62a28cdcae197ab84527c02af799d` |
| Mainnet encoding (illustration) | `bc1s6fj3lj3sdge25wzpcze4hlfp8l5lv23geh9wr9ats3f8cq400xwst48zw6` |
| Testnet or signet encoding (illustration) | `tb1s6fj3lj3sdge25wzpcze4hlfp8l5lv23geh9wr9ats3f8cq400xwsua3d54` |
| Regtest encoding | `bcrt1s6fj3lj3sdge25wzpcze4hlfp8l5lv23geh9wr9ats3f8cq400xws3ymtp0` |

## Rationale

**Why a larger curve?** If the same classical attack leaves a usable gap between secp256k1 and Ed448, increasing the curve size is one way to make use of that gap. It still requires a new verifier, new test vectors, and wallet work. The choice only makes sense once the expected cost of the attack has been worked out for both curves. A curve-specific break or a broad enough improvement could lead to a different choice.

**Why a separate witness version?** Existing Taproot outputs keep their key path. Putting an Ed448 rule in one of their script leaves still leaves a secp256k1 output key that authorizes a key-path spend. A native Ed448-only output avoids that spending path without changing existing Taproot outputs. Draft BIP 360 describes a script-tree output without a key path. That approach is relevant if there is a use case for Tapscript as well. This draft starts with one signature rule. [BIP 341][bip341] · [BIP 360][bip360]

**Why commit to the public key?** The 57-byte Ed448 key does not fit in [BIP 141][bip141]’s witness program, which is limited to 40 bytes. A 32-byte hash fits and keeps the key out of the output. It also leaves the key undisclosed until spend if the wallet has kept it undisclosed. Broadcasting the witness reveals the key. An adequate Ed448 security margin at that point is the reason for the new signature rule.

**Why reject small-order keys?** The cofactored equation erases the public-key term when `[4]A` is the identity. Rejecting those keys keeps them from authorizing spends without a signing secret. The draft fixes the verification equation so different verifiers agree on which signatures pass.

**Why start with hardened derivation?** This lets a wallet restore all the keys from a seed using standard Ed448 key generation. Public derivation would require more design work around the Ed448 secret scalar, nonce generation, extended key encoding, and what happens if a child secret leaks. The trade-off is that a watch-only wallet cannot generate a new range of addresses from an xpub.

## Backward compatibility

Nodes that treat this program as unassigned already accept the spends that meet the new rules. Enforcement removes some otherwise accepted spends, which makes this a soft fork. Existing output types keep their spending rules. Older wallets that implement BIP 350 can encode and decode the address even if they cannot sign or recover an Ed448 output.

## Deployment

The reference implementation enables the rules on regtest at the height selected by `-ed448activationheight=<height>`. This draft proposes no mainnet schedule. A deployment proposal would need independently reviewable evidence that the identified classical attack materially reduces the cost of attacking secp256k1 on spend-time scales and still leaves Ed448 with an adequate margin. It would also need to specify the activation mechanism, the first enforcing block, and the wallet and relay changes needed to use it.

## Reference implementation and vectors

The [regtest implementation][reference] exercises the witness rules and activation boundary. The hardened derivation and address examples are specified here for wallet implementations.

[Machine-readable vectors](bip-ed448/vectors.json) include root and child derivation outputs, receiving and change addresses, the largest permitted hardened index, and a signed transaction with the previous output, signature digest, and full witness. Run `python3 doc/bip-ed448/generate_vectors.py` from the repository root to reproduce them with OpenSSL. OpenSSL is used to generate test fixtures. It is not a consensus dependency.

## Copyright

This draft and the accompanying vector generator are available under the [MIT License](https://opensource.org/license/mit). The test vectors are also available under [CC0-1.0](https://creativecommons.org/publicdomain/zero/1.0/).

## Changelog

- 0.1.0 — Initial standalone draft with witness validation, addresses, hardened wallet derivation, and test vectors.

[bip32]: https://bips.dev/32/
[bip141]: https://bips.dev/141/
[bip341]: https://bips.dev/341/
[bip350]: https://bips.dev/350/
[bip360]: https://bips.dev/360/
[joint-statement]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
[reference]: https://github.com/earonesty/bitcoin/tree/907471c63271d39d2b232f799e8956a0eca34408
[rfc5869]: https://www.rfc-editor.org/rfc/rfc5869
[rfc8032]: https://www.rfc-editor.org/rfc/rfc8032
