"""Exercise the native plugin in an isolated tshark profile with synthetic ICMP captures."""
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return struct.pack('!H', total ^ 0xffff)


def ipv4(data, protocol):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(data), 0, 0, 64, protocol, 0,
                     b'\xc0\0\x02\x02', b'\xc0\0\x02\x01')
    return ip[:10] + checksum(ip) + ip[12:] + data


def echo(data, reply=False):
    icmp = bytes((0 if reply else 8, 0)) + b'\0\0\x01\x02\x07\x08' + data
    return ipv4(icmp[:2] + checksum(icmp) + icmp[4:], 1)


def udp(data):
    return ipv4(struct.pack('!HHHH', 40000, 40001, 8 + len(data), 0) + data, 17)


def flip(data, offset):
    return data[:offset] + bytes((data[offset] ^ 1,)) + data[offset + 1:]


v1 = bytes.fromhex(Path('tests/fixture.hex').read_text())
v2 = bytes.fromhex(Path('tests/fixture-v2.hex').read_text())
with tempfile.TemporaryDirectory() as directory:
    base = Path(directory)
    version = subprocess.check_output(['tshark', '--version'], text=True)
    series = re.search(r'TShark.*? (\d+\.\d+)\.', version).group(1)
    plugins = base / '.local/lib/wireshark/plugins' / series / 'epan'
    plugins.mkdir(parents=True)
    shutil.copyfile('wireshark/mdpx.so', plugins / 'mdpx.so')
    env = dict(os.environ, HOME=str(base), XDG_CONFIG_HOME=str(base / '.config'))
    pcap = base / 'mixed.pcap'
    with pcap.open('wb') as f:
        f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        frames = [echo(v1), echo(v2), echo(v2, True), udp(v1), udp(v2), echo(flip(v2, 59)),
                  echo(flip(v2, 11)), echo(v2 + b'\0'), echo(flip(v2, 51)),
                  echo(flip(v2, 4)), echo(v2)]
        for i, frame in enumerate(frames):
            captured = frame if i != len(frames) - 1 else frame[:-8]
            f.write(struct.pack('<IIII', i, 0, len(captured), len(frame)) + captured)

    def rows(trust=None):
        args = ['tshark', '-r', str(pcap), '-o', 'mdpx.udp_port:40001',
                '-Y', 'mdpx', '-T', 'fields']
        for field in ('version', 'algorithm', 'signature_valid', 'authorized', 'status'):
            args += ['-e', 'mdpx.' + field]
        if trust is not None:
            args += ['-o', f'mdpx.trust_file:{trust}']
        return [line.split('\t') for line in subprocess.check_output(args, env=env, text=True).splitlines()]

    trust = Path('tests/trust-fixture.txt').resolve()
    observed = rows(trust)
    valid_v1 = ['1', '0', 'True', 'True', '0']
    valid_v2 = ['2', '1', 'True', 'True', '0']
    assert observed[:5] == [valid_v1, valid_v2, valid_v2, valid_v1, valid_v2], observed
    assert [row[-1] for row in observed[5:]] == ['1', '2', '4', '9', '9', '5'], observed
    assert observed[5][2] == 'False' and all(not row[2] for row in observed[6:]), observed
    assert rows()[1][2:] == ['', '', '6']
    other = base / 'other.txt'
    other.write_text(trust.read_text().replace('HOST-A', 'OTHER'))
    assert rows(other)[1][2:] == ['True', 'False', '3']
    other.write_text('ecdsa-p256 04' + '00' * 64 + ' HOST-A\n')
    assert rows(other)[1][2:] == ['', '', '7']
    print('tshark: v1/v2 and all expected trust, signature and parser states passed')
