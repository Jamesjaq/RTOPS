---
name: pivot
description: Pivoting and lateral movement - map the internal network, build tunnels, move through them while keeping sessions and evidence.
---

# Pivoting

## 1. Understand the position
On the foothold: `ip a`, `ip route`, `arp -a`, `/etc/hosts`,
`netstat -antup` / `ss -tnp`, DNS servers, proxy env vars.
Register internal hosts as assets in ARTEX (`insert_assets`: type ip/service,
ip field) with a fact explaining how they were reached.

## 2. Build the tunnel
- `ssh -D 1080 user@host` -> SOCKS5 via `proxychains` or `curl --socks5-hostname`.
- Reverse/forward ports: `ssh -L 8080:internal:80`, `ssh -R`.
- `chisel client server:8080 R:socks` or ligolo-ng for a full TUN.
- `socat TCP-LISTEN:4444,fork TCP:internal:80` as a last resort.
- Keep the tunnel in a persistent session (`session_open`) so it survives
  across steps.

## 3. Move
- Re-scan the internal range through the tunnel (nmap via proxychains).
- Reuse credentials within scope; prefer password hashes via
  pass-the-hash / overpass-the-hash where authorized.
- For each hop: host, credential, access level, proof -> `record_fact`.

## 4. Hygiene
- One tunnel per path, named in the session list; kill what you no longer need.
- Note egress restrictions; if a proxy blocks, find the allowed path.
- Do not scan the whole internal range blindly - stay in scope.
