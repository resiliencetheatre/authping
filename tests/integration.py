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
