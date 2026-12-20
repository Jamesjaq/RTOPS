---
name: cloud-attack
description: Cloud engagement for AWS/Azure/GCP - credential discovery, enumeration, IAM privilege paths and data exposure proof, read-only by default.
---

# Cloud Attack

Read-only by default. Prove exposure with a listing, never by downloading
customer data.

## 1. Identify and get credentials
- From the target: env files, CI/CD configs, container images, metadata
  endpoints (169.254.169.254 for AWS/GCP, 169.254.169.254 + Metadata header for
  Azure), SSRF from the web app.
- Fingerprint the provider from keys (`AKIA`, `ASIA`, `AZURE_`, `{ "type": "service_account" }`).

## 2. Enumerate
- AWS: `aws sts get-caller-identity`, `aws iam list-*`, `aws s3 ls`,
  `aws ec2 describe-*`, `enumerate-iam`, `pmapper`.
- Azure: `az login`, `az account list`, `az graph query`, `az keyvault`,
  `az storage`, `AzureHound`, managed identity via IMDS.
- GCP: `gcloud auth list`, `gcloud projects list`, `gcloud iam`,
  `gcloud storage ls`, `gcp_enum`.
- Register the cloud endpoints/identities in ARTEX as facts/assets.

## 3. IAM privilege paths
- Map each identity's permissions to escalation primitives:
  AWS `iam:CreatePolicyVersion`, `iam:PassRole` + `lambda:CreateFunction`,
  `sts:AssumeRole` chains; Azure role assignments + managed identity;
  GCP `iam.serviceAccounts.actAs` + `setIamPolicy`.
- Prove with the smallest documented action, then revert if authorized.

## 4. Data exposure proof
- List the bucket/blob/secret, print the first key or metadata only.
- For secrets, read the name/metadata; only read the value if the engagement
  authorizes it.

## Evidence and cleanup
- Record each credential source and path as a fact, each weakness as a finding.
- Do not create resources, change policies or exfiltrate data unless
  explicitly authorized; note what was touched.
