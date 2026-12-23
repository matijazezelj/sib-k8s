---
layout: default
title: Upgrade Guide
---

# Upgrade Guide

## General process

1. Check out the [release](https://github.com/matijazezelj/sib-k8s/releases) you want:
   ```bash
   git fetch --tags
   git checkout v<version>
   ```

2. Update chart dependencies:
   ```bash
   helm dependency build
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

Each chart version uses the analyzer image with the same version.

## Version notes

0.1.0 is the first release. If you installed from `main` before it, uninstall and install again:
upgrading from those versions is not tested.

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
