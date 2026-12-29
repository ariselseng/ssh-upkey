# Security Policy

## Reporting a vulnerability

Please report security issues privately through GitHub's
[private vulnerability reporting](https://github.com/ariselseng/ssh-upkey/security/advisories/new)
instead of opening a public issue.

Include the affected version, a description of the issue, and a minimal
reproduction if possible. You should receive an acknowledgement within a few
days.

## Scope

`ssh-upkey` changes SSH keys and SSH configuration. Reports about key handling,
host-key verification, command injection, file permissions, rollback safety,
or accidental disclosure of private key material are especially relevant.

The tool deliberately uses the system's OpenSSH binaries. Vulnerabilities in
OpenSSH itself should be reported to the OpenSSH project.
