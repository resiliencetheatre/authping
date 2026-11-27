# authping for FreeBSD / OPNsense

Self-contained C11 port. Copy this directory alone to the VM. No Wireshark,
Python, GNU make or pkg-config dependency. Build dependencies: base-system
C compiler/make, libsodium headers/library and OpenSSL 3 headers/libcrypto.
The binary supports the same MDPX v1 and v2 wire formats and key files as Linux.

## Transfer and compile

From the Linux workstation, at the authping repository root:

```sh
# Exclude local build outputs; send sources only.
tar --exclude=freebsd/authping --exclude=freebsd/tests/test_protocol \
    --exclude=freebsd/tests/test_p256 --exclude=freebsd/tests/test_icmp -czf /tmp/authping-freebsd.tar.gz freebsd
scp /tmp/authping-freebsd.tar.gz YOUR_USER@VM_IP:/tmp/
```

On the FreeBSD VM, install libsodium as root:

```sh
su -
pkg install libsodium
exit
```

Then as your regular user:

```sh
mkdir -p ~/authping
cd ~/authping
tar -xzf /tmp/authping-freebsd.tar.gz
cd freebsd
make CC=cc
make test
```

`make` uses `/usr/local/include` and `/usr/local/lib`, the standard FreeBSD
package locations. It builds only `authping`. Use base OpenSSL 3 when
available. For OpenSSL 3 installed in a separate prefix, pass its include and
library paths ahead of the defaults through `CPPFLAGS` and `LDFLAGS` and
ensure its libcrypto is available at runtime. If you already use a root shell,
omit `su`/`exit` and run the same build commands in your chosen working directory.
The default Makefile is intended for both FreeBSD make and GNU make.
Package installation reference: [FreeBSD Handbook](https://docs.freebsd.org/en/books/handbook/ports/).

## Run

Raw ICMP sockets require root (or equivalent raw-socket privileges).
Use a root shell in the build directory:

```sh
su
make test-live
./authping keygen authping.key authping.pub
./authping -c 5 127.0.0.1 FREEBSD-VM
./authping -c 5 192.0.2.1 FREEBSD-VM
exit
```

Replace `192.0.2.1` with the real target IP. `make test-live` creates temporary
keys, requires all three loopback replies per algorithm to verify, and removes its keys.
It fails rather than skipping when raw sockets are unavailable.
Do not install the binary setuid. In a jail, the host must also allow raw sockets.

Normal invocation: `authping IP ID`, indefinitely until Ctrl-C. Optional flags:
`-c COUNT`, `-i INTERVAL_SECONDS`, `-W TIMEOUT_SECONDS`, `-k SEED_FILE`, `-h`.
IPv4 numeric addresses only. IDs: 1..63 ASCII characters `[A-Za-z0-9._-]`.
Default seed is `authping.key` in the current working directory.
Use an absolute `-k` path when running from elsewhere. Keygen never overwrites
existing files. Private seeds are mode 0600; distribute only the public key.

## File-based ECDSA

```sh
./authping keygen-ecdsa private.pem public.pem
./authping -c 5 -a ecdsa-p256 -k private.pem -p public.pem 127.0.0.1 FREEBSD-VM
printf 'ecdsa-p256 %s FREEBSD-VM\n' "$(./authping public-ecdsa public.pem)"
```

Key generation writes unencrypted PKCS#8 private PEM with mode 0600 and
SubjectPublicKeyInfo public PEM. Each output is created exclusively. If public
output creation fails, the private file remains. Use `-p` for an optional
public/private consistency check. The `public-ecdsa` command prints the
canonical SEC1 point for the Wireshark trust file.

For a local rc.d service that uses `load_rc_config` and reads
`${authping_flags}` as its command arguments, example `/etc/rc.conf` settings are:

```sh
authping_enable="YES"
authping_flags="-a ecdsa-p256 -k /usr/local/etc/authping/private.pem 192.0.2.1 FIREWALL"
```

Run the wrapper with inherited raw-socket privileges. For the usual root
service, place the private file in a root-owned 0700 directory and keep the
file root-owned with mode 0600.

## Moving the binary to OPNsense

Build for the firewall's architecture and compatible FreeBSD userland ABI.
Check `uname -m` and `freebsd-version -ku` on each machine, plus
`opnsense-version -a` on the firewall. A matching release build environment is
preferred; a binary built against a newer FreeBSD userland may not run on an
older one. Do not compile with `-march=native` for a different CPU.

Default dynamic build:

```sh
ldd ./authping
```

The firewall needs a compatible libsodium shared library (check its configured
OPNsense package repository). Do not copy arbitrary FreeBSD system libraries
onto OPNsense or add ordinary FreeBSD repositories to it.

To remove the separate libsodium runtime dependency, if the VM has the static
archive:

```sh
ls /usr/local/lib/libsodium.a
make clean
make CC=cc LDLIBS='/usr/local/lib/libsodium.a -lcrypto -lm'
ldd ./authping
make test
```

This statically links libsodium only. FreeBSD libc/libm and libcrypto remain dynamic; target
ABI compatibility still matters. If the archive is missing, build libsodium
with static-library support in the build VM. No full OPNsense image build is
required for this standalone utility.

Copy the resulting `authping` to the firewall, then as root:

```sh
install -m 755 /tmp/authping /usr/local/sbin/authping
mkdir -p /root/authping
cd /root/authping
/usr/local/sbin/authping keygen authping.key authping.pub
/usr/local/sbin/authping -c 3 127.0.0.1 FIREWALL
```

Generate a separate key on the firewall rather than shipping your VM's key.
Your workstation's authping MDPX dissector can verify captures using this public
key and an authorized ID. Signatures authenticate metadata and echo data, not
IP/ICMP headers or the identity of the remote host echoing the data.

## Implementation and validation

`src/main.c` is the FreeBSD transport implementation; `src/icmp.h` checks raw
IPv4/ICMP replies bytewise, including source address, identifier, sequence and
ICMP checksum. IPv4 headers are skipped using their actual IHL; TTL comes from
that header. Exact signed payload matching and verification with the selected algorithm follow.
The kernel constructs outgoing IPv4 headers; IP_HDRINCL is not enabled.
See [FreeBSD's ping implementation](https://github.com/freebsd/freebsd-src/blob/releng/14.3/sbin/ping/ping.c)
for the platform's raw-socket/header handling.

`src/{protocol,keys,p256,p256_keys}.c`, `src/mdpx.h` and the protocol fixtures are
copies of the shared implementation, kept here so this directory transfers
alone. Protocol/security fixes should be applied to both copies.

Development-host checks: warning-clean compilation, reference fixture match,
every-byte tampering/truncation tests, raw IPv4 options/TTL/odd-length checksum
and malformed-reply tests. These execute on Linux using the same byte parser;
they do not establish FreeBSD runtime compatibility. Native FreeBSD compilation
and live ICMP must be confirmed on your VM with the commands above.
