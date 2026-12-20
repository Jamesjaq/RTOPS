---
name: phishing-sim
description: Authorized social-engineering simulation - pretext design, infrastructure, payload delivery, metrics and debrief, with strict consent boundaries.
---

# Phishing Simulation

Only with explicit written authorization that names the target population, the
time window and what may be sent. Never target real third parties.

## 1. Plan
- Define objectives (credential harvest? awareness metric? payload delivery?).
- Agree the allowlist of recipients and the forbidden content (no real malware,
  no personal data collection beyond the agreed fields).
- Check local law and company policy; keep the approval document with the task.

## 2. Pretext
- Relevant to the target's role and current events; one clear call to action.
- Sender name/domain that is clearly part of the simulation (or the agreed
  lookalike registered by you, never a hijacked third-party domain).
- Keep the landing page minimal: it must collect only what the plan allows
  (username/password fields are hashed and discarded unless authorized to test
  credential reuse).

## 3. Infrastructure
- Domain + TLS for the landing page, mail server with SPF/DKIM/DMARC for the
  authorized sending domain.
- `gophish` (campaign, template, landing page, metrics) or Evilginx (reverse
  proxy MFA phishing - only if explicitly authorized; it handles real sessions).
- Log everything: who was targeted, when, what was captured, what was deleted.

## 4. Execute and measure
- Send in waves; stop immediately if anyone reports it or asks to stop.
- Metrics: delivery, open, click, submit, report rate, time-to-report.
- Never reuse harvested credentials outside the agreed scope; delete captured
  data at the end and say so.

## 5. Debrief
- Per-participant feedback is opt-in and aggregate-only in the report.
- `record_fact` per campaign wave, `report_finding` for real weaknesses
  (e.g., "users submit credentials on a lookalike domain without MFA challenge").
- Deliver: what worked, what defenders detected, what to train.
