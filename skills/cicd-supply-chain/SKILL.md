---
name: cicd-supply-chain
description: CI/CD and software-supply-chain engagement - pipeline recon, workflow injection, runner and secret abuse, dependency/artifact attacks, proof and guardrails.
---

# CI/CD and Supply Chain

Authorized repositories and pipelines only. Never publish malicious packages
to a real registry; prove the path in a lab or with a private index.

## 1. Recon
- Pipeline definitions: `.github/workflows`, `.gitlab-ci.yml`, `Jenkinsfile`,
  `azure-pipelines.yml`, `circleci`, `buildkite`.
- Triggers that run on untrusted input: `pull_request_target`,
  `workflow_run`, issue titles, branch names, commit messages.
- Secrets: env in workflows, OIDC trust (`id-token: write`), cloud roles
  assumed by CI, self-hosted runners, artifact retention.
- Dependencies: lockfiles, registries, `postinstall` scripts, container images.

## 2. Attack the pipeline
- Workflow injection: an untrusted value interpolated into `run:` -> command
  execution in a privileged context.
- `pull_request_target` + checkout of the PR head -> code with secrets.
- Cache poisoning: a cache key writable from a lower-trust workflow.
- Artifact poisoning: overwrite a published artifact consumed downstream.
- Runner takeover: self-hosted runner persistence -> next job's secrets.
- OIDC abuse: assume the cloud role the pipeline trusts, then `sts
  get-caller-identity` / `az account show`.

## 3. Supply chain
- Dependency confusion (authorized private feed), typosquat awareness,
  compromised maintainer accounts, unpinned actions (`@main`), unsigned artifacts.
- Compare what the build claims (SBOM, provenance) with what shipped.

## 4. Proof and record
- Demonstrate access with the smallest read: `env` names, role identity, one
  metadata line - never exfiltrate real secrets.
- `record_fact` for each path, `report_finding` for each weakness with the
  workflow line and the observed effect.
- Clean up branches, caches and artifacts you created; note what remains.
