#!/bin/sh
set -eu
if [ "$(id -u)" != 0 ]; then
    echo 'Run make test-live as root (raw ICMP socket required).' >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
./authping keygen "$work/seed" "$work/public"
./authping keygen-ecdsa "$work/private.pem" "$work/public.pem"

loopback() {
    ./authping "$@" -c 3 -i 0.1 -W 1 127.0.0.1 FREEBSD-TEST > "$work/output"
    cat "$work/output"
    grep -q '3 packets transmitted, 3 received' "$work/output"
    [ "$(grep -c 'signature=valid' "$work/output")" -eq 3 ]
}

loopback -k "$work/seed"
loopback -a ecdsa-p256 -k "$work/private.pem" -p "$work/public.pem"
echo 'Three signed loopback requests/replies verified for each algorithm.'
