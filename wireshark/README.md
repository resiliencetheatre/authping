# MDPX over ICMP Wireshark plugin

Adapted from the reference native MDPX dissector (GPL-2.0-or-later header
preserved). The enabled `icmp` echo-data heuristic handles both MDPX v1
Ed25519 and MDPX v2 OpenSSL ECDSA P-256 verification. Existing `mdpx.*` filter
fields remain available. The UDP port preference defaults to 0.
Wireshark's [ICMP source](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/packet-icmp.c)
provides the echo-payload heuristic hook.

Build with Wireshark development packages matching your installed version
(Debian: `libwireshark-dev libwiretap-dev libwsutil-dev`, plus `libsodium-dev libssl-dev pkg-config`):

```sh
make wireshark
```

Copy `wireshark/mdpx.so` into the **Personal Plugins / version / epan** directory
shown in Wireshark's About → Folders. Find plugin paths with `tshark -G folders`.
Restart Wireshark. Remove any other mdpx plugin first (same registered protocol).
Build and install against the same Wireshark major/minor version.

Create a public trust file:

```sh
printf '%s HOST-A\n' "$(cat authping.pub)" > trust.txt
printf 'ecdsa-p256 %s HOST-A\n' "$(./authping public-ecdsa authping-public.pem)" >> trust.txt
```

In Preferences → Protocols → MDPX set **Public-key trust file** to its absolute
path. If your version offers **Never interpret ICMP echo data bytes as timestamp**,
enable it under Protocols → ICMP. If needed enable
`mdpx_icmp` under Analyze → Enabled Protocols → heuristic dissectors.
Capture `icmp` traffic; filter `mdpx` and expand Metadata Proxy. The ID appears
as `mdpx.label` and in the Info column. Add `mdpx.signature_valid` and
`mdpx.authorized` as columns, or filter:

```
mdpx.signature_valid == 1 && mdpx.authorized == 1
```

CLI inspection (after plugin installation):

```sh
tshark -r capture.pcapng \
  -o mdpx.trust_file:/absolute/path/trust.txt -Y mdpx \
  -T fields -e frame.number -e mdpx.label -e mdpx.sequence \
  -e mdpx.version -e mdpx.algorithm -e mdpx.key_id \
  -e mdpx.signature_valid -e mdpx.authorized -e mdpx.status
```

Trust files can mix legacy `PUBLIC_KEY_HEX LABEL` entries for Ed25519 and
`ecdsa-p256 PUBLIC_KEY_HEX LABEL` entries for P-256. Use one authorization per
line. Blank lines and whole-line `#` comments are allowed. The P-256 hex field
is the validated 65-byte uncompressed SEC1 point. Reload by applying
preferences or reopening the capture. The dissector matches the algorithm
and key ID, then verifies with the matching public key. It reports label
authorization separately.

`mdpx.algorithm` is 0 for v1 Ed25519 and 1 for v2 ECDSA P-256/SHA-256
on supported packets. `mdpx.signature_valid` appears when verification was
attempted. Status values are 0 valid/authorized, 1 invalid signature, 2 unknown
key, 3 valid/unauthorized, 4 malformed, 5 incomplete capture, 6 no trust file,
7 trust configuration error, 8 crypto initialization error and 9 unsupported
version or algorithm. Use full packet capture length. A valid signature
authenticates the original signer and signed data. Echo responder identity and
replay protection are outside the verification.

On FreeBSD use the matching Wireshark development files, `pkgconf`, libsodium
and OpenSSL 3. Build from the repository root with GNU make
(`gmake wireshark`) and set `PKG_CONFIG`, `WS_CFLAGS` or `WS_LIBS` on the
command line if the matching SDK uses custom paths.

Run `make wireshark && python3 tests/test_dissector.py` on Linux to exercise
the plugin with a synthetic mixed-version ICMP capture in a temporary profile.
