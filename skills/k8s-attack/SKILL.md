---
name: k8s-attack
description: Kubernetes and container engagement - recon, pod escape, RBAC escalation, cloud identity takeover, evidence and cleanup.
---

# Kubernetes / Container Attack

Authorized clusters only.

## 1. Recon
- Files: `~/.kube/config`, in-cluster `KUBERNETES_SERVICE_HOST`, env vars,
  mounted secrets, Helm values, GitOps repos.
- Network: `kubectl cluster-info`, API 6443, kubelet 10250/10255, etcd 2379,
  dashboard, NodePorts (`nmap` the node CIDRs).
- From a pod: `/var/run/secrets/kubernetes.io/serviceaccount/{token,ca.crt,namespace}`.

## 2. Enumerate
```
kubectl auth can-i --list
kubectl get pods,svc,secrets,configmaps,sa,roles,rolebindings -A
kubectl get nodes -o wide
```
Look for secrets in env/configmaps, images with embedded creds, and the
service account's own permissions (`can-i`).

## 3. Escalate
- Privileged pod / `hostPath: /` / `hostNetwork` + `hostPID` -> mount or
  `nsenter -t 1 -m -u -i -n sh` to the node.
- Docker/containerd socket mounted -> `docker run -v /:/host` style escape.
- Dangerous RBAC: `create pods`, `create rolebindings`, `get secrets`,
  `impersonate`, `*` on cluster-admin bindings.
- Default SA may be cluster-admin in badly configured clusters.
- Cloud: node metadata (IMDS) often gives the node role -> cloud takeover
  (see the `cloud-attack` skill).

## 4. Prove and record
- Minimal proof: node hostname, cloud role name, or a secret's metadata (never
  dump real customer secrets).
- `insert_assets` for cluster endpoints/nodes, `record_fact` for paths,
  `report_finding` for each weakness with the exact command and output.

## 5. Cleanup
Delete pods/rolebindings you created, remove uploaded files, note anything
left behind.
