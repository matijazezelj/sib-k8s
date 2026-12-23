---
layout: default
title: Audit Setup
---

# Kubernetes Audit Setup

SIB-K8s collects Kubernetes audit events through a webhook: the API server posts events to a Falco receiver that runs in the cluster.

| Platform | Status |
|----------|--------|
| Self-managed (kubeadm, kubespray, k3s, k0s, RKE2) | Supported, follow this page |
| Talos Linux | See [Talos Audit Setup](talos-audit-setup.md) |
| AWS EKS, Google GKE, Azure AKS | [Not supported yet](#eks-gke-and-aks) |

```
┌─────────────────┐   HTTP POST    ┌──────────────────┐      ┌───────────────┐
│  Kubernetes     │ ─────────────▶ │  Falco k8saudit  │ ───▶ │ Falcosidekick │
│  API server     │  audit events  │  receiver        │      │               │
└─────────────────┘                └──────────────────┘      └───────────────┘
```

---

## Requirements

- Access to the control plane, to add files and API server flags
- The API server can reach a node on port 30007 (NodePort), or the receiver's node on port 9765 (host network)

The receiver uses plain HTTP and does not authenticate senders. Restrict both ports to your control plane nodes.

## 1. Install the chart

```bash
helm dependency update
helm install sib-k8s . -f values-k8saudit.yaml -n sib-k8s --create-namespace
```

This collects audit events only. To add syscall monitoring, which runs a privileged Falco DaemonSet on every node, add `--set falco.enabled=true`.

## 2. Create an audit policy

Save this as `/etc/kubernetes/audit-policy.yaml` on every control plane node:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
  - RequestReceived
rules:
  # Metadata only: higher levels would copy secret values into the audit log
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
  # Falco's pod, service and RBAC rules need the request body
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods", "services"]
      - group: "rbac.authorization.k8s.io"
        resources: ["*"]
  - level: Metadata
```

## 3. Create the webhook config

Save this as `/etc/kubernetes/audit-webhook.yaml` on every control plane node:

```yaml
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
```

Use a node IP, not the service's DNS name: the API server runs on the host network and normally can't resolve cluster DNS names.

## 4. Configure the API server

```
--audit-policy-file=/etc/kubernetes/audit-policy.yaml
--audit-webhook-config-file=/etc/kubernetes/audit-webhook.yaml
--audit-webhook-batch-max-wait=5s
```

- **kubeadm**: edit `/etc/kubernetes/manifests/kube-apiserver.yaml`. Add the flags, and mount both files into the pod with `hostPath` volumes.
- **k3s**: add the flags without the leading `--` under `kube-apiserver-arg` in `/etc/rancher/k3s/config.yaml`, then restart k3s.

## 5. Verify

```bash
kubectl logs -n sib-k8s deploy/sib-k8s-falcosidekick -f
```

The receiver forwards alerts to Falcosidekick and doesn't print them in its own logs. Events also appear in Grafana, on the **SIB-K8s Kubernetes Audit** dashboard. Only events that match a Falco rule show up; creating a pod as a regular user should trigger one.

---

## EKS, GKE and AKS

Managed control planes don't let you set the API server's webhook flags, so audit events can't reach the receiver. Falco has plugins that read audit logs from CloudWatch, Cloud Logging and Event Hub, but this chart does not deploy them. Support is on the [roadmap](https://github.com/matijazezelj/sib-k8s/blob/main/ROADMAP.md).

`values-eks.yaml`, `values-gke.yaml` and `values-aks.yaml` are placeholders for that work. Today they deploy the same webhook receiver as `values-k8saudit.yaml`, and their cloud settings are ignored.

Syscall monitoring, alert routing, dashboards and AI analysis don't depend on audit events. To run without the receiver:

```bash
helm install sib-k8s . -n sib-k8s --create-namespace --set auditPlugin.k8saudit.enabled=false
```

Syscall monitoring needs nodes that allow privileged pods, so it won't run on EKS Fargate.

---

## Troubleshooting

```bash
# Is the receiver running, and on which node?
kubectl get pods -n sib-k8s -l app.kubernetes.io/component=k8saudit -o wide

# Did the receiver fail to start?
kubectl logs -n sib-k8s deploy/sib-k8s-k8saudit

# From a control plane node: is the receiver healthy? Use the IP of the node it runs on.
curl http://<RECEIVER_NODE_IP>:8765/healthz

# From a control plane node: is the webhook port open?
nc -zv <NODE_IP> 30007

# Is the API server failing to deliver events?
kubectl logs -n kube-system -l component=kube-apiserver | grep -i audit
```
