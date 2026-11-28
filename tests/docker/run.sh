#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
for pair in 'debian12 debian:12' 'ubuntu24 ubuntu:24.04' 'centos7 centos:7'; do
  set -- $pair
  name=$1
  base=$2
  if [ -n "${TEST_DISTRO:-}" ] && [ "$TEST_DISTRO" != "$name" ]; then continue; fi
  echo "=== $name ($base) ==="
  docker build --progress=plain -f tests/docker/Dockerfile --build-arg BASE="$base" --build-arg DISTRO="$name" -t "pam-tpm-totp-test:$name" .
  if [ "$name" = centos7 ]; then
    command -v swtpm >/dev/null
    state=$(mktemp -d)
    swtpm socket --tpm2 --tpmstate "dir=$state" --server type=tcp,port=25231 --ctrl type=tcp,port=25232 --flags not-need-init,startup-clear --daemon --pid "file=$state/pid"
    trap 'kill "$(cat "$state/pid")"' EXIT
    docker run --rm --network host -e TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=25231 "pam-tpm-totp-test:$name"
    kill "$(cat "$state/pid")"
    trap - EXIT
  else
    docker run --rm "pam-tpm-totp-test:$name"
  fi
  if [ "${KEEP_TEST_IMAGES:-0}" != 1 ]; then
    docker image rm "pam-tpm-totp-test:$name" >/dev/null
  fi
done
