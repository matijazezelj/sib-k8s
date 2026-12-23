# SIB-K8s

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Helm](https://img.shields.io/badge/Helm-3.x-blue.svg)](https://helm.sh)

SIEM in a Box for Kubernetes — an umbrella Helm chart that combines [Falco](https://falco.org/) runtime detection with AI-powered alert analysis. Collects Kubernetes audit events through a webhook, so it needs a cluster where you can configure the API server.

## Architecture

```
     K8s API server (audit webhook)
                    ↓
              Falco (detection)
                    ↓
           Falcosidekick (routing)
             ↙            ↘
          Loki           Analyzer
         (logs)       (AI + obfuscation)
           ↘              ↓
            ↘        LLM Provider
             ↘     (Ollama/OpenAI/Anthropic)
              ↘         ↙
            Grafana (dashboards)
```

## Features

- **K8s audit log collection** — webhook receiver for clusters where you control the API server; EKS, GKE and AKS are on the [roadmap](ROADMAP.md)
- **Runtime detection** — syscall monitoring with Falco (eBPF)
- **AI analysis** — LLM analysis of alerts, with MITRE ATT&CK techniques looked up by rule name
- **Obfuscation** — three levels (minimal / standard / paranoid) applied before LLM calls; see [what each one covers](#obfuscation-levels)
- **Dashboards** — pre-built Grafana dashboards for security events and audit logs
- **Alert routing** — Falcosidekick integration (Slack, Teams, PagerDuty, etc.)

## Why SIB-K8s?

There are several tools in the Kubernetes security space. Here's how SIB-K8s compares:

| | SIB-K8s | Falco + Falcosidekick | Sysdig Secure | Aqua / StackRox | Wazuh |
|---|---|---|---|---|---|
| Deployment | Single Helm chart | Manual wiring | SaaS / agent | SaaS / operator | Server + agents |
| AI analysis | Built-in (Ollama, OpenAI, Anthropic) | None | Proprietary | None | None |
| Privacy obfuscation | Yes (3 levels) | N/A | No (data sent to vendor) | No | No |
| Kubernetes audit | Webhook only | Plugin per cloud | EKS, GKE | EKS, GKE, AKS | Manual config |
| MITRE ATT&CK mapping | Built-in rule mapping | Manual rules | Yes | Yes | Yes |
| Dashboards | Included (Grafana) | BYO | Proprietary | Proprietary | Included |
| Cost | Free / open source | Free / open source | Commercial | Commercial | Free / commercial |
| Self-hosted LLM | Yes (Ollama) | N/A | No | No | No |

**Key differentiators:**

- **One `helm install`** — Falco, Falcosidekick, Loki, Grafana, and the AI analyzer are deployed and wired together automatically. No manual plumbing.
- **Privacy-first AI** — known secret formats are redacted at every level before an alert reaches the LLM, and IPs, emails and AWS ARNs are hashed from `standard` up. Some fields are not covered, so check the [obfuscation levels](#obfuscation-levels) before using a hosted LLM.
- **Bring your own LLM** — point it at your own Ollama to keep alerts in-house, or use OpenAI/Anthropic when that's acceptable. The chart does not deploy Ollama.

## Prerequisites

- Kubernetes 1.25+, with access to the API server's flags (for audit events)
- Helm 3.x
- Linux kernel 5.8+ for syscall monitoring (`modern_ebpf` driver)
- LLM provider access (Ollama, OpenAI, or Anthropic)

## Quick Start

```bash
# Audit events only. Add --set falco.enabled=true for syscall monitoring too.
helm install sib-k8s https://github.com/matijazezelj/sib-k8s/releases/download/v0.1.0/sib-k8s-0.1.0.tgz \
  -f https://raw.githubusercontent.com/matijazezelj/sib-k8s/v0.1.0/values-k8saudit.yaml \
  -n sib-k8s --create-namespace
```

Or from a clone, which the other guides assume:

```bash
git clone --branch v0.1.0 https://github.com/matijazezelj/sib-k8s.git
cd sib-k8s
helm dependency build
helm install sib-k8s . -f values-k8saudit.yaml -n sib-k8s --create-namespace
```

Then configure your API server to send audit events to the webhook — see [Audit Setup](docs/cloud-agnostic-scenarios.md), or [Talos Audit Setup](docs/talos-audit-setup.md) for Talos Linux.

The chart assumes the release is named `sib-k8s`. With another name, also set `falco.falco.http_output.url`, `falcosidekick.config.loki.hostport` and `falcosidekick.config.webhook.address`.

## Configuration

### Audit Plugin

Audit events arrive through the `k8saudit` webhook: the API server posts them to the in-cluster receiver.

| Cluster | Audit events |
|---------|--------------|
| Self-managed (kubeadm, k3s, RKE2, ...) | Supported, see [Audit Setup](docs/cloud-agnostic-scenarios.md) |
| Talos Linux | Supported with some config formats, see [Talos Audit Setup](docs/talos-audit-setup.md) |
| EKS, GKE, AKS | Not supported yet: you can't set the API server's webhook flags there |

`auditPlugin.type`, `auditPlugin.version`, `auditPlugin.rulesVersion` and the `k8sauditEks` / `k8sauditGke` / `k8sauditAks` settings have no effect on what is deployed. Plugin and rule versions are fixed in the chart.

### Syscall Monitoring

`falco.enabled` controls the Falco DaemonSet, which watches syscalls and runs privileged on every node. It is on in `values.yaml` and off in `values-k8saudit.yaml`; add `--set falco.enabled=true` to use both.

### Analysis Service

```yaml
analysis:
  enabled: true
  obfuscation:
    level: standard        # minimal, standard, paranoid
  llm:
    provider: ollama       # ollama, openai, anthropic
    ollama:
      url: http://ollama:11434
      model: llama3.1:8b
```

For OpenAI/Anthropic, provide an API key via a Kubernetes secret:

```bash
kubectl create secret generic openai-secret -n sib-k8s --from-literal=api-key=sk-xxx
```

```yaml
analysis:
  llm:
    provider: openai
    openai:
      existingSecret: openai-secret
      secretKey: api-key
      model: gpt-4o-mini
```

### Obfuscation Levels

| Level | What it changes |
|-------|-----------------|
| `minimal` | Redacts secrets: cloud, Git hosting and SaaS keys, JWTs, bearer and basic auth, private keys, database URIs with credentials, `password=`, `token=` and `api_key=` style fields |
| `standard` | + hashes IPv4 and full-length IPv6 addresses, email addresses and AWS ARNs |
| `paranoid` | + hashes URLs, and the names of users, service accounts, namespaces, pods, containers, nodes and other Kubernetes objects, wherever they appear in the alert. Built-in names such as `kube-system`, `system:anonymous` and `root` are kept |

Not covered at any level:

- File paths, command lines, image names and high-entropy strings
- Names that appear only in free text, outside structured fields, request URLs, `label=name` pairs and authorization reasons

Below `paranoid`, all names are sent as they are, including Kubernetes Secret names. Hashes use a random salt that changes when the analyzer restarts, so the same value hashes differently afterwards.

If any of that is sensitive in your environment, use a self-hosted LLM.

### Accessing Services

```bash
# Grafana
kubectl port-forward -n sib-k8s svc/sib-k8s-grafana 3000:80
kubectl get secret -n sib-k8s sib-k8s-grafana -o jsonpath="{.data.admin-password}" | base64 -d

# Analysis service health
kubectl port-forward -n sib-k8s svc/sib-k8s-analysis 8080:8080
curl http://localhost:8080/health
```

## Chart Dependencies

| Chart | Version | Repository |
|-------|---------|------------|
| Falco | 9.2.2 | falcosecurity |
| Falcosidekick | 0.9.5 | falcosecurity |
| Loki | 6.24.0 | grafana |
| Grafana | 8.8.2 | grafana |

## Values Files

| File | Purpose |
|------|---------|
| `values.yaml` | Defaults — all options documented |
| `values-k8saudit.yaml` | Kubernetes audit webhook — start here |
| `values-eks.yaml`, `values-gke.yaml`, `values-aks.yaml` | Placeholders for planned cloud support; they currently deploy the webhook receiver |

## Security

The analyzer and the audit webhook receiver run with a hardened security context (`runAsNonRoot`, `readOnlyRootFilesystem`, `drop ALL` capabilities, `seccompProfile: RuntimeDefault`). The webhook receiver also uses `hostNetwork` so the API server can reach it, and it accepts unauthenticated requests: restrict ports 9765 and 30007 to your control plane nodes.

Pods from the dependency charts use those charts' settings. In particular, the Falco DaemonSet runs privileged, which syscall monitoring needs. See `.trivyignore` for documented scan exceptions.

```bash
# Scan for vulnerabilities
trivy fs --scanners vuln,secret,misconfig .
```

## Documentation

- [Audit Setup](docs/cloud-agnostic-scenarios.md) — API server webhook setup, and the status of EKS, GKE and AKS
- [Talos Audit Setup](docs/talos-audit-setup.md) — configuring audit webhooks on Talos Linux
- [Upgrade Guide](docs/upgrade.md) — upgrading and rolling back
- [Changelog](CHANGELOG.md) — what's in each version

## License

MIT — see [LICENSE](LICENSE). The Falco rules in `rules/` remain Apache 2.0 — see [LICENSING.md](LICENSING.md).

## Acknowledgments

- [Falco](https://falco.org/) — runtime security
- [Falcosidekick](https://github.com/falcosecurity/falcosidekick) — alert routing
- [Grafana](https://grafana.com/) & [Loki](https://grafana.com/oss/loki/) — observability
- [SIB](https://github.com/matijazezelj/sib) — original SIEM in a Box project
