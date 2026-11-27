"""Independent fixture and sender verification using the OpenSSL CLI."""
import hashlib
from pathlib import Path
import subprocess
import tempfile


def integer(raw):
    raw = raw.lstrip(b"\0") or b"\0"
    if raw[0] & 128:
        raw = b"\0" + raw
    return bytes((2, len(raw))) + raw


def verify(packet, public, signature):
    assert packet[:6] == b"MDPX\x02\x00"
    end = 53 + packet[8]
    assert packet[51:53] == b"\x01\x00"
    assert int.from_bytes(packet[6:8], "big") == end + 64
    assert packet[9:11] == b"\x00\x0c" and len(packet) == end + 76
    spki = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", public, "-outform", "DER"])
    assert spki[-65] == 4
    assert packet[11:19] == hashlib.sha256(spki[-65:]).digest()[:8]
    scalars = integer(packet[end:end + 32]) + integer(packet[end + 32:end + 64])
    signature.write_bytes(bytes((48, len(scalars))) + scalars)
    subprocess.run(["openssl", "dgst", "-sha256", "-verify", public, "-signature", signature],
                   input=b"authping/mdpx/v2" + packet[:end] + packet[end + 64:], check=True)


with tempfile.TemporaryDirectory() as directory:
    base = Path(directory)
    signature = base / "signature.der"
    verify(bytes.fromhex(Path("tests/fixture-v2.hex").read_text()), "tests/p256-public.pem", signature)
    packet, public = base / "packet", base / "public.pem"
    subprocess.run(["tests/test_p256", packet, public], check=True)
    verify(packet.read_bytes(), public, signature)
