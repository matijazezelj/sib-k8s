---
layout: default
title: SIB-K8s
---

# SIB-K8s

**SIEM in a Box for Kubernetes** — a single Helm chart that deploys Falco runtime detection, Loki log aggregation, Grafana dashboards, and an AI-powered alert analyzer wired together and ready to use.

[View on GitHub](https://github.com/matijazezelj/sib-k8s) | [Quick Start](https://github.com/matijazezelj/sib-k8s#quick-start)

---

## Documentation

| Guide | Description |
|-------|-------------|
| [Audit Setup](cloud-agnostic-scenarios.md) | API server webhook setup, and the status of EKS, GKE and AKS |
| [Talos Audit Setup](talos-audit-setup.md) | Configuring audit webhooks on Talos Linux |
| [Upgrade Guide](upgrade.md) | Version-specific upgrade instructions |

## Architecture

```
K8s API server (audit webhook)
        ↓
  Falco (detection)
        ↓
 Falcosidekick (routing)
   ↙            ↘
 Loki         Analyzer
(logs)     (AI + obfuscation)
  ↘              ↓
   ↘        LLM Provider
    ↘    (Ollama/OpenAI/Anthropic)
     ↘        ↙
    Grafana (dashboards)
```

## Related

- **[SIB](https://github.com/matijazezelj/sib)** — the Docker Compose version for Linux hosts and VMs
