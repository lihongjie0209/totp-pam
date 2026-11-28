# v0.1.1

This release expands the Docker PAM login integration matrix and the distribution-specific x86_64 archives.

- Regular CI and release archives: Debian 12 and 13, Ubuntu 22.04, 24.04, and 26.04, and CentOS Stream 9 and 10.
- Legacy compatibility archives: Ubuntu 20.04 and CentOS 7. Their PAM login tests run weekly and before tagged releases.
- Ubuntu 20.04 and CentOS 7 build a compatible tpm2-tss 3.2.3 stack in the test image. CentOS 7 also builds OpenSSL 1.1.
- Each archive contains `tpm-totp-admin`, `libpam_tpm_totp.so`, and installation guidance. Verify the published `SHA256SUMS` file before installation.

No authentication or recovery-code behavior changes are included in this release. The archives do not bundle TPM runtime libraries; consult the included README and check dynamic library dependencies on the target host.
