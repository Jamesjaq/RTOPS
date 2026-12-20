---
name: privesc
description: Local privilege escalation on Linux and Windows after a foothold - enumeration, ranking candidates, minimal proof.
---

# Privilege Escalation

You have a foothold; you want the highest privilege with the least noise.

## Linux
Enumerate first (manual or `linpeas.sh`, `pspy`):
- `id`, `sudo -l`, SUID/SGID (`find / -perm -4000 2>/dev/null`), capabilities
  (`getcap -r / 2>/dev/null`), cron/systemd timers, writable services,
  group memberships (docker, lxd, adm, disk), kernel version, SSH keys,
  history files, DB creds in config files, NFS exports.
- Rank by likelihood and impact, then verify the exploit path manually.

## Windows
- `whoami /priv`, `whoami /groups`, `systeminfo`, `net users`, `net group`.
- Services (unquoted paths, weak ACLs with `accesschk`), scheduled tasks,
  AlwaysInstallElevated, token impersonation (SeImpersonate -> PrintSpoofer,
  GodPotato), credential files (Unattend.xml, GPP, registry autologon, vault).
- `winpeas.exe`, `PowerUp.ps1` for coverage, then verify manually.

## Rules
- Escalate to the minimum level that proves the objective.
- Never spam exploit binaries: read the vulnerable version, confirm, then run.
- Record every step: command + output into `record_fact`, the weakness into
  `report_finding` (vulnclass like "PrivEsc" / "Kernel" / "SudoMisconfig").
- Keep a session open (`session_open`) so you do not lose the shell between steps.
