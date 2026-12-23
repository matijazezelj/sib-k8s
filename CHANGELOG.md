# Changelog

All notable changes to SIB-K8s are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [0.1.0] - Unreleased

First version. The chart has not been released yet; the analyzer image is published as `latest`.

### Added
- Umbrella Helm chart that wires together Falco, Falcosidekick, Loki and Grafana
- Kubernetes audit events through the k8saudit webhook, with setup guides for self-managed clusters and Talos Linux
- Syscall monitoring with the Falco DaemonSet, switched by `falco.enabled`
- Analyzer service: LLM analysis of alerts with Ollama, OpenAI or Anthropic, MITRE ATT&CK lookup, and results stored in Loki
- Three obfuscation levels (minimal / standard / paranoid), with secrets redacted at every level
- Grafana dashboards for security events and audit events
- Analyzer image on GHCR (`ghcr.io/matijazezelj/sib-k8s-analyzer`), published only when its tests pass, with an SBOM

### Known limitations
- EKS, GKE and AKS audit logs are not supported yet
