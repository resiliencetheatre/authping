# Signed ICMP echo data

IPv4 / ICMP echo header (8 bytes) / MDPX v1 packet.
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
