import os
import pathlib
import subprocess
import tempfile

binary = str(pathlib.Path('authping').resolve())
def run(*args):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=10)
with tempfile.TemporaryDirectory() as d:
    secret, public = d + '/seed', d + '/public'
    assert run('keygen', secret, public).returncode == 0
    assert os.stat(secret).st_mode & 0o777 == 0o600
    assert run('keygen', secret, public).returncode != 0
    assert len(pathlib.Path(secret).read_text()) == 65
    assert run('-k', secret, '127.0.0.1', 'bad label').returncode == 2
    assert run('-k', secret, 'not-an-ip', 'HOST-A').returncode == 2
    result = run('-c', '3', '-i', '0.02', '-W', '0.2', '-k', secret, '127.0.0.1', 'HOST-A')
    if 'ping_group_range' in result.stderr:
        print('SKIP loopback: ICMP ping sockets unavailable:', result.stderr.strip())
    else:
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert result.stdout.count('signature=valid') == 3, result.stdout
        assert '3 packets transmitted, 3 received' in result.stdout
        print('Loopback: three signed requests/replies verified, zero loss')

with tempfile.TemporaryDirectory() as d:
    secret, public = d + '/private.pem', d + '/public.pem'
    assert run('keygen-ecdsa', secret, public).returncode == 0
    assert run('keygen-ecdsa', d + '/other.pem', public).returncode == 2
    assert run('public-ecdsa', public).stdout.startswith('04')
    mode = ('--algorithm', 'ecdsa-p256')
    endpoint = ('127.0.0.1', 'HOST-A')
    assert run(*mode, *endpoint).returncode == 2
    assert run(*mode, '-k', 'pkcs11:object=example', *endpoint).returncode == 2
    invalid = pathlib.Path(d) / 'invalid.pem'
    invalid.write_text('invalid PEM\n')
    invalid.chmod(0o600)
    wrong = pathlib.Path(d) / 'wrong.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
                    'ec_paramgen_curve:secp384r1', '-out', wrong], check=True)
    wrong.chmod(0o600)
    for path in (invalid, wrong):
        result = run(*mode, '-k', str(path), *endpoint)
        assert result.returncode == 2 and 'Cannot load P-256' in result.stderr
    result = run(*mode, '-k', secret, '-p', public, '-c', '3', '-i', '0.02', '-W', '0.2', *endpoint)
    if 'ping_group_range' in result.stderr:
        print('SKIP ECDSA loopback: ICMP ping sockets unavailable:', result.stderr.strip())
    else:
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert result.stdout.count('signature=valid') == 3, result.stdout
        assert 'MDPX v2 ecdsa-p256 key_id=' in result.stdout
        print('ECDSA loopback: three signed requests/replies verified')
