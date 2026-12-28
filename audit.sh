#!/usr/bin/env bash
# Read-only Linux hardening audit. It changes nothing on the system.
# Usage: audit.sh [--root DIR]   (DIR lets you audit a mounted image or a test tree)
set -u

ROOT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --root) [ $# -ge 2 ] || { echo "--root needs a directory" >&2; exit 2; }; ROOT="${2%/}"; shift 2 ;;
    -h|--help) sed -n '2,3p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

PASS=0; WARN=0; FAIL=0
report() { # status, message
  printf '[%s] %s\n' "$1" "$2"
  case "$1" in PASS) PASS=$((PASS+1)) ;; WARN) WARN=$((WARN+1)) ;; FAIL) FAIL=$((FAIL+1)) ;; esac
}

# First value of an sshd option wins. Include files are read where they appear.
sshd_value() { # option, file
  local key value rest pattern inc found
  [ -r "$2" ] || return 1
  while read -r key value rest || [ -n "$key" ]; do
    case "${key,,}" in
      match) break ;;
      include)
        for pattern in $value $rest; do
          case "$pattern" in /*) ;; *) pattern="/etc/ssh/$pattern" ;; esac
          for inc in $ROOT$pattern; do
            found=$(sshd_value "$1" "$inc") && { echo "$found"; return 0; }
          done
        done ;;
      "$1") echo "${value,,}"; return 0 ;;
    esac
  done < "$2"
  return 1
}

check_sshd() {
  local cfg="$ROOT/etc/ssh/sshd_config" v
  if [ ! -r "$cfg" ]; then report WARN "SSH: cannot read sshd_config"; return; fi

  v=$(sshd_value permitrootlogin "$cfg") || v="prohibit-password"
  case "$v" in
    no) report PASS "SSH: root login disabled" ;;
    yes) report FAIL "SSH: root login allowed (set PermitRootLogin no)" ;;
    *) report WARN "SSH: PermitRootLogin is $v" ;;
  esac

  v=$(sshd_value passwordauthentication "$cfg") || v="yes"
  if [ "$v" = no ]; then report PASS "SSH: password login disabled"
  else report WARN "SSH: password login enabled (prefer keys)"; fi

  v=$(sshd_value permitemptypasswords "$cfg") || v="no"
  if [ "$v" = no ]; then report PASS "SSH: empty passwords refused"
  else report FAIL "SSH: empty passwords allowed"; fi
}

check_accounts() {
  local passwd="$ROOT/etc/passwd" shadow="$ROOT/etc/shadow" extra empty
  if [ -r "$passwd" ]; then
    extra=$(awk -F: '$3==0 && $1!="root"{print $1}' "$passwd" | paste -sd, -)
    if [ -z "$extra" ]; then report PASS "Accounts: only root has UID 0"
    else report FAIL "Accounts: extra UID 0 user(s): $extra"; fi
  else report WARN "Accounts: cannot read passwd"; fi

  if [ -r "$shadow" ]; then
    empty=$(awk -F: '$2==""{print $1}' "$shadow" | paste -sd, -)
    if [ -z "$empty" ]; then report PASS "Accounts: no empty password hashes"
    else report FAIL "Accounts: empty password for: $empty"; fi
  else report WARN "Accounts: cannot read shadow (run as root)"; fi
}

check_mode() { # file, maximum octal mode
  local path="$ROOT$1" mode
  [ -e "$path" ] || { report WARN "Permissions: $1 not found"; return; }
  mode=$(stat -c '%a' "$path")
  if (( (8#$mode & ~8#$2) == 0 )); then report PASS "Permissions: $1 is $mode"
  else report FAIL "Permissions: $1 is $mode (should be $2 or stricter)"; fi
}

check_sysctl() { # key, expected
  local file="$ROOT/proc/sys/${1//.//}" v
  [ -r "$file" ] || { report WARN "Kernel: $1 not available"; return; }
  v=$(<"$file")
  if [ "$v" = "$2" ]; then report PASS "Kernel: $1 = $v"
  else report FAIL "Kernel: $1 = $v (expected $2)"; fi
}

check_sshd
check_accounts
check_mode /etc/passwd 644
check_mode /etc/shadow 640
check_mode /etc/ssh/sshd_config 644
check_sysctl net.ipv4.tcp_syncookies 1
check_sysctl net.ipv4.conf.all.accept_redirects 0
check_sysctl kernel.randomize_va_space 2

echo
echo "Summary: $PASS passed, $WARN warnings, $FAIL failed"
[ "$FAIL" -eq 0 ]
