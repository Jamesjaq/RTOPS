---
name: web-methodology
description: Systematic web application testing - mapping, auth/session, access control, injection, XSS, SSRF, file handling, business logic - with evidence rules.
---

# Web Methodology

Test one asset at a time and record each conclusion in ARTEX as you go.

## 1. Map
- Crawl every reachable page; read robots.txt, sitemap.xml, /.well-known/.
- Pull API definitions: /openapi.json, /swagger*, GraphQL introspection.
- Read JS bundles for hidden routes, parameters and feature flags.
- Note every endpoint + method + parameter into `insert_assets` (type endpoint).

## 2. Auth and session
- Default/weak credentials, registration and password-reset flows.
- JWT: `alg:none`, weak secret, `kid` injection, missing signature check,
  expired-token acceptance; decode with jwt.io or `jwt_tool`.
- Session fixation, cookie flags, logout invalidation.

## 3. Access control
- Build the role matrix (anon/user/admin/other tenant) and test each endpoint
  per role.
- IDOR: swap every id (numeric, uuid, encoded) between accounts.
- Forced browsing to admin routes; HTTP method tampering (GET -> POST/PUT/DELETE).

## 4. Injection
- SQLi: `'`, `1 OR 1=1`, UNION with matching column count, time-based.
  Confirm with the error or the row difference, never just the quote.
- NoSQL, command, template (SSTI `{{7*7}}`), LDAP, XPATH, header injection.
- Test every parameter, including JSON bodies, headers and cookies.

## 5. XSS
Reflected / stored / DOM. Context decides the payload (`<div>` vs attribute vs
`<script>` vs JS string). Prove execution in the browser, not just reflection.

## 6. SSRF
URL-like parameters, webhooks, image importers, PDF generators.
Test 127.0.0.1, internal ranges, cloud metadata (169.254.169.254), and
`gopher://` / redirect bypasses.

## 7. File handling
LFI/RFI and traversal (`../../etc/passwd`, PHP wrappers), upload bypass
(extension, MIME, magic bytes, archive), insecure deserialization.

## 8. Business logic
Race conditions, price/quantity tampering, coupon abuse, workflow step skipping,
multi-tenant leakage.

## Evidence
Each finding: exact request (curl or raw), observed response, why it proves
the claim. `report_finding` with the asset ids and evidence, then
`update_finding_report` for the write-up.
