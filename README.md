# Linux Hardening Audit

A small, read-only Bash script that checks a Linux server for common weak settings.
It changes nothing. It prints PASS, WARN or FAIL for each check and exits with status 1 if anything fails.

## What it checks
- SSH: root login, password login, empty passwords
- Accounts: extra UID 0 users, empty password hashes
- Permissions: `/etc/passwd`, `/etc/shadow`, `sshd_config`
- Kernel: SYN cookies, ICMP redirects, address space randomisation

## Use
```bash
sudo bash audit.sh
bash audit.sh --root /mnt/image   # audit a mounted image
bash tests/test.sh                # run the tests
```

## Limits
This is a learning and first-look tool, not a compliance scanner. It does not replace CIS benchmarks,
OpenSCAP or Lynis. `Match` blocks in SSH configuration are not evaluated.

Run it only on systems you own or are authorised to check.

## Testing status
Passes its automated tests on sample directory trees. Not yet tried on a range of production distributions.
