#!/usr/bin/env bash
# Builds a weak and a hardened fake root tree and checks the audit result.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

build() { # dir, root_login, shadow_mode, extra_user
  mkdir -p "$1/etc/ssh/sshd_config.d" "$1/proc/sys/net/ipv4/conf/all" "$1/proc/sys/kernel"
  echo "Include /etc/ssh/sshd_config.d/*.conf" > "$1/etc/ssh/sshd_config"
  printf 'PermitRootLogin %s\nPasswordAuthentication no\n' "$2" > "$1/etc/ssh/sshd_config.d/10.conf"
  printf 'root:x:0:0::/root:/bin/bash\n%s' "$4" > "$1/etc/passwd"
  echo 'root:!:1::::::' > "$1/etc/shadow"
  chmod 644 "$1/etc/passwd" "$1/etc/ssh/sshd_config"
  chmod "$3" "$1/etc/shadow"
  echo 1 > "$1/proc/sys/net/ipv4/tcp_syncookies"
  echo 0 > "$1/proc/sys/net/ipv4/conf/all/accept_redirects"
  echo 2 > "$1/proc/sys/kernel/randomize_va_space"
}

build "$tmp/good" no 640 ''
build "$tmp/weak" yes 644 $'backup:x:0:0::/tmp:/bin/sh\n'

bash "$here/../audit.sh" --root "$tmp/good" > "$tmp/good.out" || { cat "$tmp/good.out"; echo "FAIL: hardened tree rejected"; exit 1; }
if bash "$here/../audit.sh" --root "$tmp/weak" > "$tmp/weak.out"; then echo "FAIL: weak tree accepted"; exit 1; fi
for expected in "root login allowed" "extra UID 0 user(s): backup" "/etc/shadow is 644"; do
  grep -qF "$expected" "$tmp/weak.out" || { echo "FAIL: missing finding: $expected"; exit 1; }
done
echo "All tests passed"
