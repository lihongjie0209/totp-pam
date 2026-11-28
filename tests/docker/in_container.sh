#!/bin/sh
set -eu
install -d -m 0700 /var/lib/pam-tpm-totp /tmp/tpm-state
if [ -d /opt/openssl111/lib ]; then
  printf "/opt/openssl111/lib\n/usr/local/lib\n" > /etc/ld.so.conf.d/pam-tpm-totp-test.conf
  ldconfig
fi
module_dir=$(find /lib /usr/lib /lib64 /usr/lib64 -type d -name security 2>/dev/null | head -n 1)
[ -n "$module_dir" ]
install -m 0755 /work/target/release/libpam_tpm_totp.so "$module_dir/pam_tpm_totp.so"
install -m 0755 /work/target/release/tpm-totp-admin /usr/local/bin/tpm-totp-admin
if [ -z "${TPM2TOOLS_TCTI:-}" ]; then
  swtpm socket --tpm2 --tpmstate dir=/tmp/tpm-state --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear --daemon --pid file=/tmp/tpm.pid
  export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321
fi
useradd -m actor
useradd -m testuser
useradd -m unenrolled
printf 'testuser:correct-password\nunenrolled:correct-password\n' | chpasswd
cat > /etc/pam.d/su <<'PAM'
auth requisite pam_unix.so
auth required pam_tpm_totp.so
account required pam_unix.so
session required pam_unix.so
PAM
cat > /etc/pam.d/login <<'PAM'
auth requisite pam_unix.so
auth required pam_tpm_totp.so local_recovery_codes
account required pam_unix.so
PAM
cat > /etc/pam.d/sshd-recovery-test <<'PAM'
auth requisite pam_unix.so
auth required pam_tpm_totp.so local_recovery_codes
account required pam_unix.so
PAM
printf 'root:recovery-password\n' | chpasswd
cc -std=gnu99 -o /tmp/recovery_check /work/tests/docker/recovery_check.c -lpam
python3 /work/tests/docker/login_check.py
