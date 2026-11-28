#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
version="v$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
for distro in debian12 ubuntu24 centos7; do
  if [ -n "${PACKAGE_DISTRO:-}" ] && [ "$PACKAGE_DISTRO" != "$distro" ]; then continue; fi
  image="pam-tpm-totp-test:$distro"
  stage=$(mktemp -d)
  mkdir -p "$stage/bin" "$stage/lib"
  container=$(docker create "$image")
  docker cp "$container:/work/target/release/tpm-totp-admin" "$stage/bin/tpm-totp-admin"
  docker cp "$container:/work/target/release/libpam_tpm_totp.so" "$stage/lib/libpam_tpm_totp.so"
  docker rm "$container" >/dev/null
  cp README.md "$stage/README.md"
  tar -C "$stage" -czf "dist/pam-tpm-totp-$version-$distro-x86_64.tar.gz" .
  rm -r "$stage"
done
