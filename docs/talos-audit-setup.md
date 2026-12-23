---
layout: default
title: Talos Audit Setup
---

# Talos Audit Setup

Talos already writes an audit log, using a policy that records every request at the `Metadata` level. This page adds a webhook so the API server also sends those events to SIB-K8s.

> **Check your config format first.** This needs a control plane config that uses the `cluster.apiServer` section. Configs generated for Talos 1.14 or later use a separate `KubeAPIServerConfig` document, which has no setting for mounting the webhook file, so these steps don't work there. Configs that still use `cluster.apiServer` remain valid after upgrading Talos.

Install the chart first, as described in [Audit Setup](cloud-agnostic-scenarios.md#1-install-the-chart).

---

## 1. Create the patch

Save this as `talos-audit-patch.yaml`, replacing `<NODE_IP>` with the IP of a cluster node:

```yaml
machine:
  files:
    - path: /var/lib/k8s-audit/audit-webhook.yaml
      op: create
      permissions: 0o644
      content: |
        apiVersion: v1
        kind: Config
        clusters:
          - name: falco
            cluster:
              server: http://<NODE_IP>:30007/k8s-audit
        contexts:
          - name: default
            context:
              cluster: falco
        current-context: default
cluster:
  apiServer:
    extraArgs:
      audit-webhook-config-file: /var/lib/k8s-audit/audit-webhook.yaml
      audit-webhook-batch-max-wait: 5s
    extraVolumes:
      - hostPath: /var/lib/k8s-audit
        mountPath: /var/lib/k8s-audit
        readonly: true
```

Use a node IP, not the service's DNS name: the API server runs on the host network and normally can't resolve cluster DNS names.

## 2. Apply it

Run this for each control plane node:

```bash
talosctl patch mc -n <CONTROL_PLANE_IP> --patch @talos-audit-patch.yaml
```

Newer Talos versions warn that `machine.files` is deprecated. It still works. Talos may need to reboot the node to write the file.

## 3. Verify

```bash
kubectl logs -n sib-k8s deploy/sib-k8s-falcosidekick -f
```

The receiver forwards alerts to Falcosidekick and doesn't print them in its own logs. Events also appear in Grafana, on the **SIB-K8s Kubernetes Audit** dashboard. Only events that match a Falco rule show up.

If nothing arrives, see [troubleshooting](cloud-agnostic-scenarios.md#troubleshooting).

---

## Optional: log request bodies

Some Falco rules, such as the one for privileged pods, need the request body, which the default `Metadata` policy leaves out. To include it for pods, services and RBAC, add this under `cluster.apiServer` in the patch:

```yaml
    auditPolicy:
      apiVersion: audit.k8s.io/v1
      kind: Policy
      rules:
        # Metadata only: higher levels would copy secret values into the audit log
        - level: Metadata
          resources:
            - group: ""
              resources: ["secrets", "configmaps"]
        - level: RequestResponse
          resources:
            - group: ""
              resources: ["pods", "services"]
            - group: "rbac.authorization.k8s.io"
              resources: ["*"]
        - level: Metadata
```
