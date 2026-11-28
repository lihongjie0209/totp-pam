# v0.1.0

Initial public release of the Rust PAM TOTP module backed by TPM 2.0 sealed secrets.

- Password plus TOTP authentication through PAM.
- Administrator enrollment, import, rotation, deletion, and one-time recovery code issuance.
- Local console recovery requires the account password and a single-use code. SSH never accepts recovery codes.
- Docker login integration tests for Debian 12, Ubuntu 24.04, and CentOS 7.
- Binary archives for x86_64 Linux. Install the PAM module and CLI as described in `README.md` inside each archive. CentOS 7 requires a compatible tpm2-tss 3.2.3 and OpenSSL 1.1 runtime.
