---
layout: default
title: Upgrade Guide
---

# Upgrade Guide

## General process

1. Pull the latest chart:
   ```bash
   git pull origin main
   ```

2. Update chart dependencies:
   ```bash
   helm dependency update
   ```

3. Upgrade the release:
   ```bash
   helm upgrade sib-k8s . -f values-<your-environment>.yaml -n sib-k8s
   ```

4. Verify all pods are healthy:
   ```bash
   kubectl get pods -n sib-k8s
   ```

---

The analyzer image tag defaults to `latest`, so restart the analyzer to pick up a new image:

```bash
kubectl rollout restart deploy/sib-k8s-analysis -n sib-k8s
```

Version-specific notes will be added here from the first published release. Until then, check the
[commit history](https://github.com/matijazezelj/sib-k8s/commits/main) before upgrading.

---

## Rolling back

```bash
helm rollback sib-k8s -n sib-k8s
```

To roll back to a specific revision:
```bash
helm history sib-k8s -n sib-k8s       # list revisions
helm rollback sib-k8s <revision> -n sib-k8s
```

## Getting help

- Run `kubectl get events -n sib-k8s` to diagnose pod failures
- See [Audit Setup troubleshooting](cloud-agnostic-scenarios.md#troubleshooting) if audit events don't arrive
- Open an issue at [github.com/matijazezelj/sib-k8s](https://github.com/matijazezelj/sib-k8s/issues)
