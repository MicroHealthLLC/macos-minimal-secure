# macOS security guide

Tueri Core's security guide for macOS 14 and later on Apple silicon. Fleet's
**Harden** runs it on a Mac as root with macOS's own `/bin/bash`, restarts the
Mac and runs the benchmark again. It uses only tools macOS ships with.

| File | What it is |
|---|---|
| `harden-and-audit.sh` | The guide. It applies what `checks.json` sets and prints one line per check. |
| `checks.json` | Tueri Core's CIS-aligned check set for macOS, aligned with the CIS Apple macOS Benchmark Level 1. It is not the CIS benchmark itself and is not certified by CIS. The agent's benchmark reads its own copy of this file. |
| `local.json` | Your changes: `skip` lists check ids the guide leaves alone, and `set` gives a check another value (for example your own login window message). |

Change the guide here, in Code, like any repository. Hosts run the commit
merged on `main`, and each hardening records the commit it ran. Prefer
`local.json` over editing `checks.json`: the benchmark keeps measuring the
shipped values.

The guide never blocks outbound traffic (the application firewall filters
inbound connections only, so the Mac always reaches Tueri Core). It never
changes a Tueri Core launchd job, never turns off Remote Login (SSH), and never
turns on FileVault or changes SIP. Those need a person at the Mac, or MDM.
