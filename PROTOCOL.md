# Signed ICMP echo data

IPv4 / ICMP echo header (8 bytes) / MDPX packet.

## MDPX v1
All multibyte MDPX integers are unsigned big endian. Offsets below are relative
to the first echo-data byte, not the ICMP header. No padding or trailing bytes.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | ASCII `MDPX` |
| 4 | 1 | Version 1 |
| 5 | 1 | Flags 0 |
| 6 | 2 | Header length = 115 + L |
| 8 | 1 | ID length L, 1..63 |
| 9 | 2 | Payload length P = 12 |
| 11 | 8 | First 8 bytes of SHA-256(raw Ed25519 public key) |
| 19 | 8 | Unix timestamp in milliseconds |
| 27 | 16 | Cryptographically random session ID per invocation |
| 43 | 8 | Sequence, starting at 0, no wrap |
| 51 | L | Cleartext ID, `[A-Za-z0-9._-]`, no NUL |
| 51+L | 64 | Detached Pure Ed25519 signature |
| 115+L | 12 | `APNG`, intended destination IPv4 (4 bytes), random invocation nonce (4 bytes) |

Signed message, exactly compatible with metadata-proxy v1:

```
"metadata-proxy/v1" (17 bytes, no NUL) || echo_data[0:51+L] || payload
```

No prehash and no signature bytes in the signed message. No public key travels
on the wire. The key ID is a lookup hint; observers configure full trusted keys.
Maximum generated IP size is 28 + 115 + 63 + 12 = 218 bytes without IP options.

The signed destination is a sender assertion. The generic MDPX dissector shows
it in `mdpx.payload`; it does not compare it with outer addresses. The outer
ICMP type changes from 8 to 0 on reply and the checksum changes accordingly;
these mutable transport headers are deliberately excluded from the signature.
Echo sequence is the low 16 bits of the signed 64-bit MDPX sequence. The local
client accepts a reply only if the full MDPX data matches the outstanding signed
request exactly and its signature verifies with the local public key.

## MDPX v2

Version 2 supports only ECDSA P-256 with SHA-256. All multibyte integers are
unsigned big endian. Offsets are relative to the first echo-data byte.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | ASCII `MDPX` |
| 4 | 1 | Version 2 |
| 5 | 1 | Flags, must be zero |
| 6 | 2 | Header length = 117 + L |
| 8 | 1 | ID length L, 1..63 |
| 9 | 2 | Payload length, must be 12 |
| 11 | 8 | First eight bytes of SHA-256 of the 65-byte uncompressed SEC1 public point |
| 19 | 8 | Unix timestamp in milliseconds |
| 27 | 16 | Random session ID per invocation |
| 43 | 8 | Sequence starting at 0, no wrap |
| 51 | 1 | Algorithm 1 = ECDSA P-256/SHA-256 |
| 52 | 1 | Reserved, must be zero |
| 53 | L | Cleartext ID, ASCII `[A-Za-z0-9._-]`, no NUL |
| 53+L | 64 | ECDSA signature, `r[32] || s[32]` |
| 117+L | 12 | `APNG`, destination IPv4 (4 bytes), random invocation nonce (4 bytes) |

The signed message is the 15 ASCII bytes `authping/mdpx/v2` without a NUL,
followed by echo data `[0:53+L]`, followed by all 12 payload bytes. It excludes
the signature slot. Hash this message once with SHA-256 and sign the 32-byte
digest. Both scalars are unsigned big endian and must satisfy `1 <= r,s < n`
for the P-256 group order n. Either S representative is accepted.

The public point is `04 || X[32] || Y[32]` on P-256, checked for validity.
Only that exact encoding is accepted in v2 trust entries. No public key is
transmitted and the fingerprint is a lookup hint. Use
`ecdsa-p256 PUBLIC_KEY_HEX LABEL` for v2 and retain `PUBLIC_KEY_HEX LABEL` for v1.
A known key can verify a signature even if the label is unauthorized.
Unknown versions or v2 algorithm IDs are unsupported. Reject invalid lengths,
nonzero reserved fields and any trailing bytes. The maximum IPv4 packet size
without IP options is 220 bytes.

Both versions exclude outer IP and ICMP fields from the signature. Verification
authenticates the original signer and signed contents. Echo responders and
freshness require separate mechanisms. Valid signed packets can be replayed.

The OpenSSL-generated v2 test vector is in `tests/fixture-v2.hex`. Its
public key is in `tests/p256-public.pem` and its canonical SEC1 trust entry
is in `tests/trust-fixture.txt`. The fixture uses label `HOST-A`, timestamp
1700000000000 and sequence `0x0102030405060708`. ECDSA signatures from other
runs are compared by verification.
