# MDPX over ICMP Wireshark plugin

Adapted from the reference native MDPX dissector (GPL-2.0-or-later header
preserved). Adds an enabled `icmp` echo-data heuristic, retaining MDPX v1
verification and `mdpx.*` filter fields. The UDP port preference defaults to 0.
Wireshark's [ICMP source](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/packet-icmp.c)
provides the echo-payload heuristic hook.

Build with Wireshark development packages matching your installed version
(Debian: `libwireshark-dev libwiretap-dev libwsutil-dev`, plus libsodium-dev):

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
```

In Preferences → Protocols → MDPX set **Public-key trust file** to its absolute
path. In Protocols → ICMP enable **Never interpret ICMP echo data bytes as
timestamp** to ensure echo data reaches the heuristic. If needed enable
`mdpx_icmp` under Analyze → Enabled Protocols → heuristic dissectors.
Capture `icmp` traffic; filter `mdpx` and expand Metadata Proxy. The ID appears
as `mdpx.label` and in the Info column. Add `mdpx.signature_valid` and
`mdpx.authorized` as columns, or filter:

```
mdpx.signature_valid == 1 && mdpx.authorized == 1
```

CLI inspection (after plugin installation):

```sh
tshark -r capture.pcapng -o icmp.never_timestamp:TRUE \
  -o mdpx.trust_file:/absolute/path/trust.txt -Y mdpx \
  -T fields -e frame.number -e mdpx.label -e mdpx.sequence \
  -e mdpx.signature_valid -e mdpx.authorized -e mdpx.status
```

Trust file syntax: `PUBLIC_KEY_HEX LABEL`, one authorization per line; blank
lines and whole-line `#` comments allowed. Reload via preference application or
capture reopen. No trust file/unknown key means **not checked**, never valid.
Known keys with unauthorized IDs still get cryptographic verification, with a
separate authorization result. Malformed or incomplete captures are flagged.
Use full packet capture length. A valid echoed payload authenticates the
request's signer, not the remote reply host or outer source address. There is
no replay/freshness check. Plugin compilation and Wireshark runtime behavior
remain untested in the development sandbox because headers/tshark are absent.
