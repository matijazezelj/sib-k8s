# Changelog

All notable changes to SIB-K8s are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [0.1.0] - 2026-12-23

First release.

### Added

**Detection**
- Kubernetes audit events through a k8saudit webhook receiver, with setup guides for self-managed clusters and Talos Linux
- Syscall monitoring with the Falco 0.45.2 DaemonSet (`modern_ebpf`), switched by `falco.enabled`
- Exact versions for the Falco plugins and audit rules, so a new upstream release can't break a running install

**AI analysis**
- LLM analysis of alerts with Ollama, OpenAI or Anthropic, stored in Loki next to the original alert
- MITRE ATT&CK techniques looked up by rule name
- Prometheus metrics and a health endpoint on the analyzer

**Privacy**
- Three obfuscation levels, applied before anything is sent to the LLM. Known secret formats are redacted at every level
- `standard` also hashes IP addresses, emails and AWS ARNs
- `paranoid` also hashes URLs and the names of users, namespaces, pods, nodes and other Kubernetes objects. The same name gets the same hash in audit and syscall alerts, so they can still be matched

**Dashboards and routing**
- Grafana dashboards for security events and audit events
- Falcosidekick routing to Loki, the analyzer, and other outputs such as Slack, Teams and PagerDuty

**Packaging**
- One Helm chart that installs and connects Falco, Falcosidekick, Loki, Grafana and the analyzer
- Analyzer image for amd64 and arm64 at `ghcr.io/matijazezelj/sib-k8s-analyzer`, published only when its tests pass

### Known limitations
- EKS, GKE and AKS audit logs are not supported yet
- File paths, command lines and image names are not obfuscated at any level; see [Obfuscation Levels](https://github.com/matijazezelj/sib-k8s/blob/v0.1.0/README.md#obfuscation-levels)
- The audit webhook accepts unauthenticated requests: restrict ports 9765 and 30007 to your control plane nodes
- Tested on a single-node arm64 cluster with Kubernetes 1.36 and a stand-in LLM. Multi-node clusters, amd64 nodes and Talos have not been tested
