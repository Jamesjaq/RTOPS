# ADR-0012 · Node-side revocation

Status: proposed (needs a deployment-model decision before code)

## Problem

Revocation is currently single-process: a session epoch (JWT `ep`) invalidates
every token issued before an emergency stop, release signing keys can be
rotated, and a release package can be rolled back. In a fleet - several ARTEX
nodes sharing one PostgreSQL, or edge nodes verifying signed policy/release
bundles offline - there is no way to say "node N or key K is compromised, stop
trusting it everywhere, now". There is no node identity to revoke against.

## Current state (grounded)

- Sessions: `session_epoch` setting + JWT `ep` claim; changing the epoch
  invalidates existing tokens (checked per request).
- Release trust: `release-signing.key` / `.next.key`, rotation promotes the
  announced successor, packages are Ed25519-signed and hash-verified.
- Policy bundles are signed and versioned; rollback appends history.
- There is no `nodes` table, no node token, no revocation list, no fleet
  coordination.

## Options

1. **Shared revocation table only.** Nodes read a `revocations` table from
   PostgreSQL on each request (with a short cache). Simple, but an offline or
   compromised node can ignore it.
2. **Signed revocation list (recommended).** A monotonic, signed list that
   nodes must verify and enforce; works offline and cannot be silently edited
   by one node.
3. **Full fleet control plane.** Node enrollment, heartbeats, per-node epochs,
   remote quarantine. Powerful but a deployment platform of its own.

## Proposed design (option 2)

Identity
- `nodes(id, name, public_key, enrolled_at, revoked_at)`; each node holds its
  Ed25519 private key (file, 0600) and presents a node token
  (`node_id` + signature) on internal calls.

Revocation list
- A signed artifact `{version, issued_at, revocations:[{kind:"node"|"key"|
  "session", id, reason, revoked_at}]}`, signed by the platform release key.
- Stored in PostgreSQL and exposed at `GET /api/v1/security/revocations`
  (public, signed).
- Monotonic version: a node refuses a list older than the one it has.

Enforcement
- Every node verifies the list before: accepting a session, verifying a release
  package, or serving a node-to-node call. Cache with a TTL (e.g. 60s) plus an
  immediate refresh on failure.
- A revoked node's sessions are also invalidated (per-node epoch bump).
- An offline node enforces the last list it saw; it never trusts a newer
  unknown key without the signed list.

Admin API/UI
- `POST /api/v1/security/revocations` (admin) to revoke a node/key/session.
- The threat-intel/security page shows the current list version and entries.

Tests
- A revoked node token is refused everywhere; a stale list is refused; an
  edited (unsigned) list is refused; an offline node keeps enforcing its last
  list.

## Migration phases

1. Node identity: key generation, `nodes` table, enrollment command.
2. Signed revocation list + endpoint + verification helper.
3. Enforce in session auth, release verification and node-to-node calls.
4. Admin API + UI.
5. Per-node session epochs and quarantine.

## Open questions

- Is a fleet actually planned (multiple nodes sharing one database), or is
  this for offline edge nodes verifying release packages?
- Who holds the platform signing key in a fleet, and how is it rotated?
- Should a revoked node be quarantined automatically (its writes rejected) or
  only lose trust for new decisions?

These determine whether the work is a small signed list or a full control
plane, so the design should be agreed before code.
