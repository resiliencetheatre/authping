# authping

IPv4 ping for Linux and FreeBSD with signed cleartext ID metadata. Each
platform builds one `authping` binary supporting Ed25519 (MDPX v1, the default)
and file-backed ECDSA P-256/SHA-256 (MDPX v2). Runtime dependencies include
libsodium and OpenSSL 3 libcrypto.

Build and run (Debian packages: `build-essential pkg-config libsodium-dev libssl-dev openssl`):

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

`authping IP ID` sends once per second until Ctrl-C. Options include `-a ALGORITHM`, `-p PUBLIC.pem`, `-c COUNT`,
`-i INTERVAL_SECONDS`, `-W REPLY_TIMEOUT_SECONDS`, `-k PRIVATE_FILE`, `-h`.
IDs are 1..63 bytes from `[A-Za-z0-9._-]`. Output includes RTT, TTL, sequence,
signature status, loss and final min/avg/max RTT. Exit status: 0 if any verified
reply arrived, 1 if none did, 2 for setup/argument errors. There is one outstanding
probe; intervals shorter than the timeout stretch when replies are missing.
Duplicates, late replies and altered payloads are ignored. Numeric IPv4 only;
no DNS, IPv6, adaptive pacing, selectable payload size or full iputils option set.

On Linux, authping uses datagram ICMP ping sockets with kernel-managed echo identifiers.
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

## File-based ECDSA

```sh
./authping keygen-ecdsa authping-private.pem authping-public.pem
./authping --algorithm ecdsa-p256 -k authping-private.pem -p authping-public.pem \
  -c 5 192.0.2.1 HOST-A
printf 'ecdsa-p256 %s HOST-A\n' "$(./authping public-ecdsa authping-public.pem)" >> trust.txt
```

The private file is unencrypted PKCS#8 PEM and created with mode 0600.
The public file is PEM SubjectPublicKeyInfo. Key generation exclusively
creates each output. If the public output fails, the private file remains.
The private file must be a regular file, accessed directly and owned by the effective user with no
group or other access. Use `-p` to check the public PEM against the private key,
or omit it to use the private key's public point. Imported unencrypted P-256
PEM keys can be used with the same ownership and permission rules.
The startup line reports the version, algorithm and key ID.
The trust entry contains the canonical SEC1 point in hex. Publish only the
public key via an authenticated channel. See [PROTOCOL.md](PROTOCOL.md).

For Linux systemd, place the private file at
`/etc/authping/private.pem` with mode 0600 and ownership `authping:authping`.
Give the service account access to the containing directory and include its
group in the kernel's ICMP ping-group range. Example service settings:

```ini
[Service]
User=authping
Group=authping
ExecStart=/usr/local/bin/authping -a ecdsa-p256 -k /etc/authping/private.pem 192.0.2.1 HOST-A
```

## Wireshark

One [native plugin](wireshark/README.md) verifies both versions in the same
capture. It keeps the ICMP echo-data heuristic and UDP decoding and uses the
version and algorithm to look up keys in a shared public trust file.
Install only one MDPX plugin per Wireshark profile.

## Checks

```sh
make test
make sanitize
# Under a tracer that prevents LeakSanitizer:
ASAN_OPTIONS=detect_leaks=0 make sanitize
```

The suite checks the original deterministic v1 fixture, an OpenSSL-signed
v2 fixture, bytewise tampering, key generation and loading, and independent
verification of generated v2 packets using the OpenSSL CLI.
Linux loopback tests skip when ICMP sockets are unavailable. With
matching Wireshark headers and tshark installed, run
`make wireshark && python3 tests/test_dissector.py` for mixed-version capture
and trust checks.

The self-contained [FreeBSD / OPNsense port](freebsd/README.md) has its own
Makefile, raw ICMP transport and tests. Copy the `freebsd/` directory alone.

PKCS#11 and SmartCard-HSM integration are deferred to Phase 2.
