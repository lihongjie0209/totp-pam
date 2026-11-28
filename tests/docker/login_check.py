import base64
import hmac
import hashlib
import os
import pty
import re
import select
import subprocess
import time

SECRET = base64.b32decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')

def run_admin(*args, input_text=None):
    master, slave = pty.openpty()
    proc = subprocess.Popen(['tpm-totp-admin', *args], stdin=subprocess.PIPE,
                            stdout=slave, stderr=slave)
    os.close(slave)
    proc.communicate(input=None if input_text is None else input_text.encode(), timeout=20)
    output = bytearray()
    while True:
        try:
            part = os.read(master, 4096)
            if not part: break
            output.extend(part)
        except OSError:
            break
    os.close(master)
    assert proc.returncode == 0, output.decode(errors='replace')
    assert b'Shown once only' in output
    match = re.search(rb'Recovery code: ([A-Z2-7]{26})', output)
    assert match, output.decode(errors='replace')
    return output.decode(), match.group(1).decode()

def otp(secret=SECRET):
    step = int(time.time()) // 30
    digest = hmac.new(secret, step.to_bytes(8, 'big'), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f'{(int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff) % 1000000:06}'

def invalid_otp():
    step = int(time.time()) // 30
    valid = set()
    for candidate in (step - 1, step, step + 1):
        digest = hmac.new(SECRET, candidate.to_bytes(8, 'big'), hashlib.sha1).digest()
        offset = digest[-1] & 15
        valid.add(f'{(int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff) % 1000000:06}')
    return next(f'{n:06}' for n in range(1000000) if f'{n:06}' not in valid)

def login(user, password, token, expected, expect_token_prompt=True):
    master, slave = pty.openpty()
    proc = subprocess.Popen(['runuser', '-u', 'actor', '--', 'su', '-', user, '-c', 'echo LOGIN_OK'], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
    os.close(slave)
    output = b''
    sent_password = sent_token = False
    deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline and proc.poll() is None:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try: output += os.read(master, 4096)
                except OSError: break
            if b'Password:' in output and not sent_password:
                os.write(master, password.encode() + b'\n'); sent_password = True
            if b'TOTP code:' in output and not sent_token:
                os.write(master, token.encode() + b'\n'); sent_token = True
        proc.wait(timeout=2)
    finally:
        if proc.poll() is None: proc.kill(); proc.wait()
        os.close(master)
    success = proc.returncode == 0 and b'LOGIN_OK' in output
    assert success == expected, (user, expected, proc.returncode, output.decode(errors='replace'))
    print(f'PASS user={user} expected_success={expected} password_prompt={sent_password} totp_prompt={sent_token}')
    assert sent_password
    if user == 'testuser' and password == 'correct-password': assert sent_token == expect_token_prompt

def root_login(service, tty, rhost, password, factor, expected):
    proc = subprocess.run(['/tmp/recovery_check', service, tty, rhost, password,
                           'success' if expected else 'failure'], input=factor + '\n',
                          universal_newlines=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    print(proc.stdout.strip())

_, testuser_recovery = run_admin('import', 'testuser', input_text='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n')
root_output, root_recovery = run_admin('generate', 'root')
root_secret = base64.b32decode(re.search(r'Secret: ([A-Z2-7]+)', root_output).group(1))
assert len(testuser_recovery) == len(root_recovery) == 26
redirected = subprocess.run(['tpm-totp-admin', 'recovery-generate', 'root'],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
assert redirected.returncode != 0 and b'Recovery code:' not in redirected.stdout

login('testuser', 'correct-password', otp(), True)
login('testuser', 'wrong-password', otp(), False)
login('testuser', 'correct-password', invalid_otp(), False)
login('unenrolled', 'correct-password', otp(), False)
root_login('login', '/dev/tty1', '', 'recovery-password', otp(root_secret), True)
root_login('login', '/dev/pts/1', '', 'recovery-password', root_recovery, False)
root_login('login', '/dev/tty1', '192.0.2.1', 'recovery-password', root_recovery, False)
root_login('sshd-recovery-test', '/dev/tty1', '', 'recovery-password', root_recovery, False)
os.environ['TPM2TOOLS_TCTI'] = 'swtpm:host=127.0.0.1,port=29999'
root_login('login', '/dev/tty1', '', 'wrong-password', root_recovery, False)
root_login('login', '/dev/tty1', '', 'recovery-password', root_recovery, True)
root_login('login', '/dev/tty1', '', 'recovery-password', root_recovery, False)
login('testuser', 'correct-password', otp(), False, expect_token_prompt=False)
