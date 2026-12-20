---
name: ad-attack
description: Active Directory engagement - enumeration, credential attacks, ACL/delegation/ADCS paths and domain dominance proof, non-destructively.
---

# Active Directory Attack

Authorized engagements only. Prefer read-only proofs; never lock accounts.

## 1. Enumerate
- `netexec` / `nxc ldap|smb <dc>` for domains, users, shares, password policy.
- BloodHound collection (`bloodhound-python -c All` or SharpHound) for paths.
- `ldapsearch`, `rpcclient`, `enum4linux-ng` for detail.
- Register the DC, member hosts and services in ARTEX.

## 2. Credential access
- Password spraying: read the lockout policy first, one attempt per account
  per window.
- Kerberoasting (`GetUserSPNs.py -request`), AS-REP roasting
  (`GetNPUsers.py -no-pass`), then crack offline with hashcat.
- NTLM capture/relay only with explicit authorization.
- LAPS, GPP passwords, registry creds, SCCM, `secretsdump` on owned hosts.

## 3. Privilege paths
- ACL abuse (`GenericAll`, `WriteDACL`, `ForceChangePassword`, `AddMember`).
- Delegation: unconstrained, constrained, RBCD.
- ADCS: `certipy find -vulnerable`, ESC1..ESC15.
- GPO abuse, MSSQL linked servers, Exchange roles.

## 4. Domain dominance proof
- DCSync (read-only) or a golden ticket proof, only if the mission allows it.
- A read-only proof is preferred: `secretsdump -just-dc-user krbtgt`.

## OPSEC and rules
- Keep spraying slow; check `lockoutThreshold`.
- No password resets, account disabling or object deletion without written
  authorization for that exact action.
- Clean up: remove created accounts/objects, note anything you could not.
- Record: `insert_assets` (hosts), `record_fact` (paths), `report_finding`
  (each discoverable weakness with its path).
