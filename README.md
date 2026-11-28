# pam-tpm-totp

A Linux PAM second-factor module backed by TPM 2.0 sealed TOTP secrets. The local files contain TPM-sealed objects, not plaintext TOTP keys. Requires TPM 2.0, Linux-PAM, tpm2-tss ESAPI, and an x86_64 Linux host. TOTP uses RFC 6238 SHA-1, six digits, 30-second steps, and a ±1-step acceptance window. A code may be reused while its step remains valid.

## Build and install

Install the distribution's PAM and tpm2-tss development packages, Rust, Cargo, and pkg-config. Build with `cargo build --release --locked`. Install `target/release/libpam_tpm_totp.so` in the system PAM module directory and `target/release/tpm-totp-admin` in a root-owned executable directory. Use `ldd` to confirm the module resolves `libpam` and `libtss2-esys` on the target machine.

For CentOS 7, build and link in a glibc 2.17 environment (or against an equivalent sysroot), with a compatible tpm2-tss stack. Building on a newer distribution and copying its `.so` is insufficient. The Docker integration matrix targets Debian 12/13, Ubuntu 22.04/24.04/26.04, and CentOS Stream 9/10. Ubuntu 20.04 and CentOS 7 are legacy targets tested weekly and before tagged releases. Production hosts should still be tested with their actual PAM stacks and TPM devices.

## Release archives and CI

Tagged releases build separate x86_64 binary archives for each tested distribution and publish `SHA256SUMS`. Each archive contains `bin/tpm-totp-admin`, `lib/libpam_tpm_totp.so`, and this README. Verify the checksum, then install the binary and shared library into the distribution's executable and PAM module directories. The archives do not bundle the TPM runtime libraries; check `ldd` before enabling the PAM stack. CentOS 7 needs OpenSSL 1.1 and tpm2-tss 3.2.3 (or compatible builds), as demonstrated by the Docker test image. The original `v0.1.0` release contains only Debian 12, Ubuntu 24.04, and CentOS 7 archives; expanding CI does not retroactively change those assets.

GitHub Actions runs formatting, Clippy, unit tests, and actual PAM login integration tests for the supported distributions on pushes and pull requests. Ubuntu 20.04 and CentOS 7 run on a weekly schedule, manual dispatch, and tagged releases. A `v*` tag publishes the archives after all checks pass. Run `KEEP_TEST_IMAGES=1 ./tests/docker/run.sh` followed by `./scripts/package-release.sh` to produce local archives. Set `TEST_DISTRO` and `PACKAGE_DISTRO` to a single matrix name to select one target.

## Enrollment

Run as root:

```sh
install -d -m 0700 -o root -g root /var/lib/pam-tpm-totp
tpm-totp-admin generate alice
tpm-totp-admin status alice
tpm-totp-admin rotate alice
tpm-totp-admin remove alice
```

`generate` and `rotate` print the Base32 secret, an `otpauth` URI, and one high-entropy recovery code to the controlling terminal. `import` prints a new recovery code. These values are shown only on successful enrollment or rotation; save them offline immediately. The code cannot be viewed again and works only once. Regenerating it invalidates the previous code. Code-producing commands refuse redirected standard output. Protect terminal output and session logs. To import an existing Base32 secret, pass it on standard input rather than as a command argument:

```sh
printf '%s\n' "$SECRET" | tpm-totp-admin import alice
```

The command stores the sealed TOTP object in `/var/lib/pam-tpm-totp/<username>.json` and only a SHA-256 hash of the recovery code in a separate root-only file. The directory must be root-owned with mode 0700; objects are root-owned with mode 0600. Backing up these files alone does not make them usable on another TPM. After TPM replacement or clear, re-enroll the users.

## PAM configuration

Enroll users before enabling the module. Add the following **after** successful password authentication in each desired service's PAM `auth` stack:

```pam
# Existing password-authentication line must not use a successful `sufficient`
# control that skips the second factor.
auth required pam_tpm_totp.so
```

PAM stacks differ across Debian, Ubuntu, and CentOS. Inspect the full stack and any included files before editing. The calling PAM service must support a second interactive, no-echo prompt and run with access to the root-owned blob directory and TPM device. For SSH, enable PAM and keyboard-interactive authentication in sshd configuration. Keep an independent administrator recovery path while rolling out the change.

No enrollment, TPM failure, damaged blob, or incorrect code causes authentication failure except when a valid local-console recovery code is used. An unprivileged PAM caller without access to the blob directory cannot authenticate through this module. Without PCR binding, sufficiently privileged local software can ask the TPM to unseal the secret; the TPM primarily prevents using a copied sealed object on another machine.

## Tests

`cargo test --locked` runs TOTP vector and input tests. To run the TPM round-trip test against a simulator, start `swtpm` with TCP server and control ports, then set `TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=<server-port>` before running `cargo test --locked tpm_round_trip_when_configured`. Test the final PAM stack in a disposable machine before rollout.

## Docker login integration matrix

On an x86_64 Linux Docker host with `docker`, `swtpm`, and `python3` installed, run:

```sh
./tests/docker/run.sh
```

The script builds separately in Debian 12/13, Ubuntu 20.04/22.04/24.04/26.04, CentOS 7, and CentOS Stream 9/10 containers. Each image installs the release PAM module, enrolls a test user against a disposable software TPM, and invokes `su` from an unprivileged account through the real PAM stack. It asserts successful password plus TOTP login, rejection of an incorrect password, incorrect TOTP, unenrolled account, and unavailable TPM. It also verifies console TOTP, one-time recovery with the TPM unavailable, wrong-password protection, replay rejection, and rejection of recovery codes on remote or pseudo-terminal sessions. Any failed assertion or image build exits nonzero. It does not change the host PAM stack. Ubuntu 20.04 and CentOS 7 connect to a disposable host-side `swtpm` over Docker host networking because their test images do not supply a usable `swtpm` package. Both build tpm2-tss 3.2.3 in the image; CentOS 7 also uses archived package repositories and builds OpenSSL 1.1. The compiled TPM libraries are registered with `ldconfig` for PAM processes started without the build environment.

## Local recovery code

A local console login still requires two credentials: the account password and either TOTP or its one-time recovery code. During `generate`, `import`, and `rotate`, the administrator sees the recovery code once on the terminal. Save it offline before enabling the PAM module. The stored hash cannot be used to view the code later. `tpm-totp-admin recovery-generate <user>` issues a replacement code at a terminal and invalidates the prior one. Removing a user's TOTP binding also removes its recovery code.

For physical console login, place the module only in the `login` PAM stack and use:

```pam
auth requisite pam_unix.so
auth required pam_tpm_totp.so local_recovery_codes
```

`requisite` is essential here: a wrong password stops the stack before a one-time recovery code could be consumed. The code is accepted only when the PAM service is exactly `login`, `PAM_TTY` is `tty1`–`tty63` (or `/dev/tty1`–`/dev/tty63`), and `PAM_RHOST` is empty. `su`, SSH, `sudo`, pseudo-terminals, and all other services continue accepting TOTP only. Keep the flag out of shared `common-auth` / `system-auth` stacks. This policy relies on the trusted `login` program supplying accurate PAM service and TTY values.

To recover from a lost authenticator or cleared TPM, log in at the physical console with the account password and saved recovery code, then run `tpm-totp-admin rotate <user>` or `import <user>` to enroll a new TOTP secret and obtain a new recovery code. Root can perform this for other users if root has an enabled password and a saved recovery code. A host without an enabled console account and saved code still needs a separately prepared operating-system rescue path; the plugin cannot recreate an unrecorded code.

## SSH client automation

The server can prompt for TOTP through PAM `keyboard-interactive`. A custom SSH client can compute the current code from a locally held TOTP seed and answer that prompt automatically; standard `ssh_config` has no TOTP-seed option or generic response plugin. Configure the server's required authentication methods explicitly and test the complete flow. This convenience means compromise of a client holding both login credentials and the TOTP seed can expose both factors. See the [OpenSSH server manual](https://man.openbsd.org/sshd_config) and [client manual](https://man.openbsd.org/ssh_config).
