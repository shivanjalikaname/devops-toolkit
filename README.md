# DevOps Toolkit

Battle-tested automation I keep reaching for across projects: backups, cleanup jobs,
health checks, certificate monitoring, Kubernetes triage and CI pipelines.

Every tool here is:

- **Self-contained** – one file, copy it where you need it
- **Documented** – usage and examples live in the file header (`-h` / `Get-Help`)
- **Automation-friendly** – meaningful exit codes, safe defaults, dry-run modes where it matters

## Tools

| Tool | Area | What it does |
|------|------|--------------|
| [http-healthcheck.sh](bash/http-healthcheck.sh) | Bash | Check HTTP endpoints with retries and timeouts; non-zero exit for CI smoke tests and readiness gates |
| [pg-backup.sh](bash/pg-backup.sh) | Bash / PostgreSQL | Compressed `pg_dump` backups with integrity check, retention and optional S3 upload |
| [mongo-backup.sh](bash/mongo-backup.sh) | Bash / MongoDB | Streamed `mongodump` encrypted with `age` (host holds only the public key), SHA-256 sidecars, size sanity check, count-based retention and verified off-site copy via rclone |
| [mysql-backup.sh](bash/mysql-backup.sh) | Bash / MySQL | Per-database `mysqldump --single-transaction` for MySQL and MariaDB, credentials from an option file only, gzip/zstd, rejects truncated dumps by checking the completion trailer, SHA-256 sidecars, flags non-InnoDB tables, age-based retention that always keeps the newest N, optional S3 copy, dry run |
| [docker-cleanup.sh](bash/docker-cleanup.sh) | Bash / Docker | Reclaim disk on Docker hosts and CI runners by age, with dry run; volumes untouched unless asked |
| [log-cleanup.sh](bash/log-cleanup.sh) | Bash | Compress and expire application logs that logrotate doesn't cover; skips files still open |
| [cron-wrap.sh](bash/cron-wrap.sh) | Bash | Wrap any cron job with an overlap lock, timeout, per-job log and webhook alert on failure |
| [git-branch-cleanup.sh](bash/git-branch-cleanup.sh) | Bash / Git | Report and prune merged branches locally or on a remote, including squash merges; protected patterns, stale-branch report, dry run by default |
| [semver-bump.sh](bash/semver-bump.sh) | Bash / Git | Next semantic version from Conventional Commits since the last tag, grouped changelog, pre-release counters (`-rc.N`), prefixed monorepo tags; optional annotated tag and push |
| [redis-memory-report.sh](bash/redis-memory-report.sh) | Bash / Redis | Memory health of a Redis/Valkey instance: usage vs maxmemory, eviction-policy risk (noeviction, volatile-* with few TTLs), evictions, fragmentation; optional SCAN-sampled breakdown by key prefix; password via env only |
| [systemd-unit-gen.sh](bash/systemd-unit-gen.sh) | Bash / systemd | Generate a service (and optional timer) with restart rate limiting, DynamicUser or a named user, basic/strict sandboxing and systemd-correct quoting of `%` and `$`; runs `systemd-analyze verify` when present, idempotent install with daemon-reload and enable |
| [pod-triage.sh](kubernetes/pod-triage.sh) | Kubernetes | One-shot view of crashing, pending and flapping pods with last termination reason and previous logs |
| [kube-switch.sh](kubernetes/kube-switch.sh) | Kubernetes | Switch context/namespace by unique substring, jump back with `-`, verify the namespace exists, prod banner with typed confirmation; per-shell mode via a minified kubeconfig |
| [helm-lint.sh](kubernetes/helm-lint.sh) | Kubernetes / Helm | CI chart check: `helm lint --strict` and render per `ci/*-values.yaml`, kubeconform schema validation, dependency repos added automatically; with `-b origin/main` only changed charts, and each must bump its Chart.yaml version (pre-release to release aware); GitHub annotations |
| [cert-manager](kubernetes/cert-manager) | Kubernetes / cert-manager | Let's Encrypt staging and prod ClusterIssuers: HTTP-01 by default, DNS-01 (Route53, IRSA, TXT-only IAM policy) opt-in per Certificate by label; alerts on overdue renewals keyed off cert-manager's own renewal timestamp, ACME 429s and expiry |
| [k8s_resource_audit.py](python/k8s_resource_audit.py) | Python / Kubernetes | Audit CPU/memory requests and limits on workload templates: missing requests, no memory limit, inverted or oversized limits; LimitRange-aware, JSON output |
| [ssl_expiry_check.py](python/ssl_expiry_check.py) | Python | Parallel TLS certificate expiry check with warn/crit thresholds and JSON output |
| [aws_orphan_finder.py](python/aws_orphan_finder.py) | Python / AWS | Multi-region report of unattached EBS volumes, idle Elastic IPs and orphaned snapshots with a monthly cost estimate; read-only, keep-tag aware, can emit a reviewable cleanup script |
| [s3_public_audit.py](python/s3_public_audit.py) | Python / AWS | Read-only S3 exposure audit: effective (account OR bucket) Block Public Access, public policies, AllUsers/AuthenticatedUsers ACL grants, ACLs still enabled, optional TLS-only check; allowlist for intentionally public buckets, region-aware, JSON output |
| [ecr_cleanup.py](python/ecr_cleanup.py) | Python / AWS | Prune old ECR images from a computed keep set: newest N, protected tags, images in use (fed from kubectl), recently pulled, multi-arch index children and signatures of kept images; dry run by default, per-repo max-delete breaker, JSON plan |
| [port_check.py](python/port_check.py) | Python | TCP reachability matrix for firewall/security group changes: assert ports open or `/closed`, classifies dns/refused/timeout, tests every resolved address, latency warning, JSON output |
| [latency_report.py](python/latency_report.py) | Python | HTTP latency percentiles split into DNS, connect, TLS and TTFB so "it's slow" points at a layer; bypasses proxies, p95 and failure-rate thresholds, `--cafile` for internal PKI, JSON output |
| [env_check.py](python/env_check.py) | Python | Validate `.env` against `.env.example`: missing/empty keys, typed values, placeholders, duplicates; never prints values |
| [tf_plan_guard.py](python/tf_plan_guard.py) | Python / Terraform | Gate `terraform apply` on what the plan destroys: blocks destroy/replace of stateful resources (databases, buckets, KMS keys, zones) and names the attribute forcing it, warns when `deletion_protection` and similar are switched off; address allowlist, max-destroy limit, never prints values |
| [webhook_notify.py](python/webhook_notify.py) | Python | Stdlib-only notifier for Slack, Teams (Adaptive Card), Discord or generic JSON webhooks; detects the flavour from the URL, tail-truncates piped logs, retries 429/5xx with Retry-After, never prints the webhook URL |
| [Get-DiskSpaceReport.ps1](powershell/Get-DiskSpaceReport.ps1) | PowerShell | Free-space report for local or remote Windows servers, pipeline-friendly objects and exit codes |
| [Invoke-ServiceWatchdog.ps1](powershell/Invoke-ServiceWatchdog.ps1) | PowerShell | Restart stopped Windows services with a stability check, webhook alerts and a circuit breaker that stops chasing crash loops |
| [Get-StaleADAccount.ps1](powershell/Get-StaleADAccount.ps1) | PowerShell / Active Directory | Report inactive and never-used AD users and computers; skips built-ins, service and managed accounts, honours exemption groups; optional disable with -WhatIf and a max-accounts circuit breaker |
| [Invoke-IISLogCleanup.ps1](powershell/Invoke-IISLogCleanup.ps1) | PowerShell / IIS | Zip and expire IIS and HTTPERR logs; discovers log folders from applicationHost.config, verifies each zip before deleting the source, skips logs IIS still holds open, -WhatIf |
| [Get-AzTagCompliance.ps1](powershell/Get-AzTagCompliance.ps1) | PowerShell / Azure | Required-tag audit across subscriptions: missing, empty, placeholder, regex-invalid and case-mismatched keys that split cost reports; optional Merge-only backfill from the resource group with -WhatIf and a max-changes breaker; CSV/JSON export |
| [Get-CertStoreExpiry.ps1](powershell/Get-CertStoreExpiry.ps1) | PowerShell / PKI | Expiry report for LocalMachine certificate stores, local or over WinRM; renewed-and-unbound certs marked Superseded instead of alerting, HTTP.sys and RDP bindings matched by thumbprint so a renewal whose binding was never swapped stays critical |
| [docker-build-push.yml](.github/workflows/docker-build-push.yml) | GitHub Actions | Reusable workflow: multi-arch build, Trivy scan, smart tagging and push to GHCR |
| [terraform-plan.yml](.github/workflows/terraform-plan.yml) | GitHub Actions / Terraform | Reusable workflow: fmt, validate and plan on PRs with one sticky comment per stack, destroy/replace callout, optional AWS OIDC and fail-on-destroy gate |
| [ssh_users](ansible/roles/ssh_users) | Ansible | Manage admin users from inventory: exclusive authorized_keys, visudo-validated sudo drop-ins, lock or remove leavers, drift report; refuses to offboard its own connection user |
| [hardening.yml](ansible/hardening.yml) | Ansible | Baseline hardening for Debian and RHEL families via owned drop-ins: sshd policy validated with `sshd -t` and rolled back if invalid, sysctls, unused kernel modules, core dumps, security auto-updates, persistent journald, opt-in firewall; refuses to disable password auth when that would lock you out |
| [remote-state-bootstrap](terraform/remote-state-bootstrap) | Terraform / AWS | Versioned, encrypted, TLS-only S3 state bucket with optional DynamoDB locking; emits a ready-to-paste backend block |
| [vpc](terraform/vpc) | Terraform / AWS | Two-tier VPC across AZs: auto-carved public/private subnets, NAT per AZ, single or none, locked-down default SG, S3/DynamoDB gateway endpoints, CloudWatch flow logs; `terraform test` suite with a mocked provider |
| [node-alerts.rules.yml](monitoring/prometheus/node-alerts.rules.yml) | Monitoring / Prometheus | node_exporter alert rules: availability, CPU steal, memory/OOM, disk fill prediction, inodes, read-only FS, clock skew, conntrack |
| [kubernetes-alerts.rules.yml](monitoring/prometheus/kubernetes-alerts.rules.yml) | Monitoring / Kubernetes | kube-state-metrics and cAdvisor alert rules: crash loops, OOMKills, image pulls, stuck rollouts, failed Jobs and missed CronJobs, memory-near-limit, PVC fill prediction, node conditions, API server 5xx; Job pods and in-progress rollouts excluded to cut noise |
| [compose_audit.py](docker/compose_audit.py) | Docker / Python | Audit a compose project as it will actually run (overrides, profiles and `.env` resolved, no daemon needed): runtime socket and host mounts, databases published past ufw, privileged and capabilities, credentials written in the file, floating tags, missing memory limits; exceptions live in the compose file and need a reason; JSON output |
| [monitoring-stack](docker/monitoring-stack) | Docker / Prometheus | Hardened single-host Prometheus + Alertmanager + node_exporter compose stack; loads this repo's alert rules, file-based target discovery, dead man's switch heartbeat |

## Quick start

```bash
git clone https://github.com/shivanjalikaname/devops-toolkit.git
cd devops-toolkit

./bash/http-healthcheck.sh https://example.com
python3 python/ssl_expiry_check.py github.com example.com --warn 21
./kubernetes/pod-triage.sh -n production -l
```

```powershell
.\powershell\Get-DiskSpaceReport.ps1 -ComputerName web01, web02 -WarningPercent 15
```

## Exit code convention

Monitoring-style tools follow the Nagios convention so they slot into cron, CI and alerting:

| Code | Meaning |
|------|---------|
| 0 | OK |
| 1 | Warning / at least one check failed |
| 2 | Critical, unreachable, or bad usage |

## Layout

```
bash/                Linux hosts and CI runners
kubernetes/          Cluster operations helpers and manifests
python/              Cross-platform automation
powershell/          Windows server automation
terraform/           Small, reusable Terraform modules
ansible/             Playbooks and roles for fleet configuration
docker/              Compose stacks and container checks
monitoring/          Prometheus alert rules and monitoring config
.github/workflows/   Reusable GitHub Actions workflows
```

## License

[MIT](LICENSE)
