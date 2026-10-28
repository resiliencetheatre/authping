# authping

Small Linux IPv4 ping in C11 with cleartext ID metadata and one Pure Ed25519
signature per echo request. Runtime dependencies: libc, libm and libsodium.
The reference-only `metadata-proxy/` checkout is unchanged; builds do not use it.

Build and run (Debian packages: `build-essential pkg-config libsodium-dev`):

```sh
make
./authping keygen authping.key authping.pub
./authping 192.0.2.1 HOST-A
./authping -c 5 -i 1 -W 2 192.0.2.1 HOST-A
```

Publish `authping.pub` through a trusted channel to observers. Keep
`authping.key` private (32-byte seed as 64 lowercase hex digits plus newline).
Keygen creates files exclusively, private mode 0600, and never overwrites them.
If public-file creation fails, the already created private file remains.
Use `-k FILE` to select a different seed. No private keys are generated implicitly.

`authping IP ID` sends once per second until Ctrl-C. Options: `-c COUNT`,
`-i INTERVAL_SECONDS`, `-W REPLY_TIMEOUT_SECONDS`, `-k SEED_FILE`, `-h`.
IDs are 1..63 bytes from `[A-Za-z0-9._-]`. Output includes RTT, TTL, sequence,
signature status, loss and final min/avg/max RTT. Exit status: 0 if any verified
reply arrived, 1 if none did, 2 for setup/argument errors. There is one outstanding
probe; intervals shorter than the timeout stretch when replies are missing.
Duplicates, late replies and altered payloads are ignored. Numeric IPv4 only;
no DNS, IPv6, adaptive pacing, selectable payload size or full iputils option set.

Uses Linux datagram ICMP ping sockets, with kernel-managed echo identifiers.
No raw socket or setuid binary is needed. The user's group must be allowed by
`net.ipv4.ping_group_range`; containers/sandboxes must also permit ICMP sockets.
Inspect with `sysctl net.ipv4.ping_group_range`. Administrators can allow an
appropriate group via that sysctl. No system settings are changed by this tool.

The signature authenticates the MDPX metadata and echo data. IP and ICMP
headers (including source address, TTL and echo identifier) are outside it.
Normal remote ping implementations echo the signed data unchanged: a valid reply
proves integrity of your returned probe, **not the identity of the responder**.
Authenticating both hosts requires a signing responder on the target.
Relaying or replaying a valid packet does not invalidate its signature.
Observers must establish public-key/ID trust independently. The dissector is
stateless and makes no freshness or replay-protection claim.

## Wireshark

See [wireshark/README.md](wireshark/README.md) for the native plugin, which
actually verifies signatures with libsodium rather than only displaying them.
The payload is exactly MDPX v1; the original UDP-only plugin needs the included
ICMP heuristic addition. Do not load both plugin copies at the same time.

## Checks

```sh
make test
make sanitize
# Under a tracer that prevents LeakSanitizer:
ASAN_OPTIONS=detect_leaks=0 make sanitize
```

Tests check the reference's deterministic wire fixture, every-byte tampering,
truncation, trailing bytes, empty payloads, key creation/permissions, invalid
arguments, and three real signed loopback probes when ICMP is permitted.
The loopback check explicitly skips when socket creation is prohibited.
In the implementation environment, normal tests and ASan/UBSan passed with
leak detection disabled; live ICMP was skipped because socket creation was
prohibited. Wireshark development headers/tshark were absent, so plugin build
and capture verification could not be run here.
