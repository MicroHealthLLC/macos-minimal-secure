# Security policy

`harden-and-audit.sh` runs as root and modifies firewall, Gatekeeper, sharing
services, system defaults and audit settings. A flaw in it can lock an
administrator out or weaken a Mac, so reports are taken seriously.

## Reporting a vulnerability

**Do not open a public issue.** Report it privately through GitHub:
**Security → Report a vulnerability** on this repository (private
vulnerability reporting). Include the macOS version, architecture, script
version, what you ran, and what happened.

We acknowledge a report within 3 business days and keep you informed until it
is fixed and released.

## Supported versions

Only the newest release on the `main` release line (`releases/latest`)
receives fixes. Always verify downloads against `SHA256SUMS` before running.

## What this repository never contains

- Credentials, keys, tokens, FileVault recovery keys, or host-specific values.
- Anything that blocks outbound traffic (the application firewall filters
  inbound connections only, so the Mac always reaches Tueri Core).

Security scanning (secrets, workflows, dependencies) is done by Tueri Core,
which scans every MicroHealth repository; CI runs no scanners.
