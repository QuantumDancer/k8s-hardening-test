# Falco on EKS Auto Mode

Research for issue #21. Question: does **Falco** run on **EKS Auto Mode** nodes (Bottlerocket, no
SSH/SSM, SELinux enforcing, read-only root), which driver works, what the DaemonSet needs from the
host, how that fits Pod Security Admission and Kyverno **policy exemptions** (ADR 0005), what it
costs on the `platform` and `product` pools (ADR 0003), and which rules and outputs make good
**evidence**?

Researched 2026-12-05 against Falco 0.45.2 (latest release, 2026-10-29) [S1] and Helm chart
`falco-9.2.2` [S2], rendered locally with `helm template` (no cluster involved). Sources are
falco.org, the `falcosecurity` repositories, the EKS User Guide and the EKS Auto Mode security
whitepaper, Bottlerocket's own repositories, and GitHub issues. Every claim carries a source tag
`[S#]` that resolves in [Sources](#sources). Statements marked **(inference)** are my reasoning from
the sources. Statements marked **(unverified)** need a live-cluster check.

## TL;DR

| Question | Answer |
|---|---|
| Does Falco run on Auto Mode? | **Very likely yes, with `modern_ebpf`, but nobody has published it.** No AWS or Falco page and no issue shows Falco on *Auto Mode* specifically. The evidence is indirect but consistent: AWS tells Auto Mode users to add node monitoring as DaemonSets [S7]; Sysdig runs its eBPF agent, whose detection engine is Falco, on Auto Mode [S15]; GuardDuty's eBPF runtime agent supports Auto Mode [S14]; and Falco's `modern_ebpf` runs on EKS Bottlerocket nodes [S16]. **(unverified on Auto Mode)** |
| Which driver? | **`modern_ebpf`, set explicitly.** The legacy eBPF probe was **removed in Falco 0.44.0** [S3]. The kernel module needs a module built for the exact kernel and loaded at runtime [S6], which Bottlerocket's lockdown (`integrity` mode) blocks for unsigned modules [S11] and Auto Mode does not allow [S15]. `modern_ebpf` is CO-RE, bundled in the binary, and needs only BTF and the BPF ring buffer (usually kernel ≥ 5.8) [S4]. Bottlerocket's SELinux policy lets every subject use `bpf` [S13]. |
| Host requirements | Chart 9.2.2 with `driver.kind=modern_ebpf` renders: `privileged: true`, no `hostPID`/`hostNetwork`, hostPath `/proc`, `/etc`, `/sys/kernel`, `/boot`, `/lib/modules`, `/usr` and one directory per container-runtime socket [S2]. A "least privileged" mode replaces `privileged` with `BPF`, `PERFMON`, `SYS_RESOURCE`, `SYS_PTRACE` [S2][S5]. |
| PSA / Kyverno | The `falco` namespace must be **`privileged`**: hostPath volumes and those capabilities are forbidden by Baseline in either mode [S19]. That matches the `istio-system` precedent. In Kyverno, the DaemonSet needs a **policy exemption** for every policy that duplicates CIS 4.2.1/4.2.5 (privileged, privilege escalation). Falco images are cosign-signed (keyless, GitHub OIDC), so image verification needs no exemption [S5]. |
| Least privileged on Bottlerocket? | **Probably loses container metadata.** AWS says a non-privileged pod on Auto Mode, even as root with host-filesystem access, cannot "access the container runtime" because of its SELinux MCS label [S8][S10]. The container plugin needs the CRI socket for container and pod names. Use full `privileged` (SELinux `control_t` [S11]). **(inference; unverified)** |
| containerd socket | Kubernetes containerd on Bottlerocket listens on **`/run/containerd/containerd.sock`** [S12]. The chart's `cri` engine includes it by default. The chart's `containerd` engine default `/run/host-containerd/containerd.sock` is Bottlerocket's *host-container* runtime [S12], which Auto Mode disables [S8]. |
| Chart defaults risk | The defaults mount host **`/var/run` read-write** into the privileged container (for `docker.sock`), plus `/dev`, `/sys/module`, and a privileged driver-loader init container (`driver.kind: auto`) [S2]. On Bottlerocket, `/run` holds the API socket, which privileged (`control_t`) processes may write to [S11]. **Trim the engines to `cri` only.** |
| Footprint | Falco requests **100m CPU / 512 MiB** per node (limits 1 CPU / 1 GiB) [S2]. On three nodes that is 0.3 vCPU / 1.5 GiB, about a fifth of one m6a.large. Worst case one extra node, **≈ $0.46 per 4-hour session** **(inference)**. Falcosidekick adds 2 replicas with no default requests [S21]. |
| Evidence | Set `json_output: true`, keep stdout, and export `kubectl logs` per Falco pod before teardown. Trigger known stable rules in-session (shell in container, sensitive file read, K8s API contact, AWS credential search) [S20]. Falcosidekick is optional: it is for routing alerts, not needed for evidence. |
| OWASP / CIS | OWASP K8s Top 10 (2025) **K10** and **K08** name runtime detection (Falco) explicitly [S25]. **Neither CIS EKS v2.1.0 nor CIS EKS Auto Mode v1.1.0 has a runtime-detection recommendation** (checked against both tables of contents). Falco gives *supporting* evidence for CIS 4.2.x and 4.1.x, never the primary one. |
| Version / Flux | Falco **0.45.2**, chart **9.2.2**, published to `oci://ghcr.io/falcosecurity/charts` and cosign-signed in the release workflow [S23]. Flux installs it with stock charts, but **not without overrides**. See §6 for the minimum set. |

**Bottom line (inference):** Falco fits Auto Mode with `driver.kind: modern_ebpf`, full
`privileged`, the CRI socket at `/run/containerd`, a `privileged` PSA namespace, and Kyverno
exemptions, the same posture as `istio-system`. It is the in-cluster runtime detector, since
GuardDuty Runtime Monitoring is out of scope (issue #12). The price is a second privileged
DaemonSet on every node, about 512 MiB per node, and a first-session check that nobody has
published yet.

---

## 1. Does Falco run on Auto Mode? Which driver?

### What AWS says about agents on Auto Mode

- The EKS User Guide tells Auto Mode users to use **DaemonSets** to "add special services for
  monitoring or otherwise watching over your nodes", rather than modify node services [S7].
- The Auto Mode security whitepaper: runtime monitoring systems "compatible with Kubernetes nodes
  should work with Auto Mode nodes". AWS recommends GuardDuty "or a third-party solution that is
  validated to work with Auto Mode" [S9]. AWS publishes no list of validated third-party tools.
  Falco is not named.
- GuardDuty Runtime Monitoring (an eBPF agent) supports Auto Mode [S14]. **(inference)** BPF
  programs can be loaded on Auto Mode nodes by a privileged DaemonSet. That rules out Bottlerocket's
  `confidentiality` lockdown mode, which "will break BPF" [S11].
- AWS's own troubleshooting guide runs a **privileged** `kubectl debug node … --profile=sysadmin`
  pod on Auto Mode nodes and `nsenter`s into PID 1 [S10]. Privileged pods are therefore admitted
  and run on Auto Mode nodes.

### Third-party reports

- **Sysdig** (vendor blog, 2026-11-19): "Auto Mode nodes don't allow kernel module loading for
  security reasons", so its agent uses eBPF on Auto Mode. Its "detection rules are built on the …
  Falco engine" [S15]. This is the closest published demonstration. It is vendor marketing, and the
  agent is not upstream Falco.
- **Falco on EKS Bottlerocket (not Auto Mode)**: falcosecurity/falco#3643 is a long thread about
  memory growth with `modern-bpf` on "AWS Bottlerocket OS 1.42.0, kernel 6.1" on EKS. It
  incidentally confirms the driver loads and runs there [S16]. bottlerocket-os/bottlerocket#862
  (2020) confirms eBPF-based Falco on early Bottlerocket [S26].
- No Falco issue, discussion or doc mentions "Auto Mode" (GitHub search, 2026-12-05).
  **(unverified on Auto Mode)**

### Drivers

| Driver | Status in 0.45 | On Auto Mode |
|---|---|---|
| `modern_ebpf` | Default since 0.38; bundled in the binary, CO-RE; needs BTF and the BPF ring buffer, "usually all versions >= 5.8" [S4][S6] | **Use this.** Bottlerocket's SELinux policy allows `bpf` for every subject ("All subjects are allowed to use most systems-level functionality, such as bpf") [S13]. |
| Legacy eBPF probe | **Removed in 0.44.0** ("chore!: drop legacy BPF probe", falco#3796); deprecated in 0.43 [S3] | Gone. Ruled out. |
| `kmod` | Needs a `.ko` for the exact `uname -r`, downloaded or built on the fly, plus host `/dev` [S6] | **Ruled out.** Bottlerocket `integrity` lockdown "will prevent unsigned kernel modules from being loaded" [S11]. Sysdig reports Auto Mode forbids module loading [S15]. Auto Mode's lockdown setting itself is not documented **(unverified)**. |

AWS does not document the Auto Mode kernel version. **(inference)** Any Bottlerocket k8s variant
since 1.2x ships kernel 6.1 or later (falco#3643 shows 6.1 on EKS Bottlerocket [S16]), well above
5.8. Falco checks BTF and ring-buffer support at startup and logs what is missing [S4].

## 2. What the DaemonSet needs from the host

Rendered with `helm template` from chart `falco-9.2.2` [S2]:

| Values | Container securityContext | hostPath volumes (Falco container) | Init containers |
|---|---|---|---|
| **Chart defaults** (`driver.kind: auto`) | `privileged: true` | `/var/run` (rw), `/run/podman`, `/run/host-containerd`, `/run/containerd`, `/run/crio`, `/run/k3s/containerd` (all rw), `/proc` (rw), `/etc` (ro), `/dev` (ro), `/sys/module` (rw), `/sys/kernel` (ro) | `falco-driver-loader` (**privileged**), `falcoctl-artifact-install` |
| `driver.kind: modern_ebpf` + engines trimmed to `cri` | `privileged: true` | `/run/containerd` (rw), `/proc` (ro), `/etc` (ro), `/sys/kernel` (ro); `/boot`, `/lib/modules`, `/usr` declared as volumes but not mounted | `falcoctl-artifact-install` only |
| … + `driver.modernEbpf.leastPrivileged: true` | `capabilities.add: [BPF, SYS_RESOURCE, PERFMON, SYS_PTRACE]` and pod annotation `container.apparmor.security.beta.kubernetes.io/falco: unconfined` | same as above | same |

Notes:

- The chart sets **no `hostPID`, `hostNetwork` or `hostIPC`** in any mode [S2]. Falco reads host
  processes through `/host/proc`. The chart notes that BPF iterators are disabled automatically when
  Falco is not in the host PID namespace, so it falls back to procfs [S2]. CIS 4.2.2–4.2.4 are not
  affected.
- Each container-runtime socket is mounted as its **directory**, not the socket file, so a runtime
  restart does not leave a dead inode [S2]. With the default `docker` engine
  (`/var/run/docker.sock`), that directory is all of **`/var/run`**, read-write, in a privileged
  container. Bottlerocket's guidance warns that `/run` "contains … Unix domain sockets used by the
  API server and the container runtime. If the contents of this directory are mounted into a
  privileged container, they can be used to bypass security protections" [S11], and `control_t`
  (the default label for privileged containers) may write to the API socket [S11]. **Trim the
  engines** so only `/run/containerd` is mounted.
- The least-privileged capability set matches falco.org's "minimal set" for modern eBPF [S4][S5].
  falco.org adds that `CAP_SYS_ADMIN` is needed on some systems [S4].

### Least privileged vs privileged on Bottlerocket

Bottlerocket starts privileged containers as `control_t` and others as `container_t` with a
per-pod MCS label [S11][S13]. AWS states for Auto Mode nodes: "Even if a labeled Pod runs as root
and has access to the host filesystem, it will be unable to manipulate files, make sensitive system
calls on the host, access the container runtime, or obtain kubelet's secret key material"
[S8][S10]. The container plugin gets container and pod names (`k8s.pod.name`, `k8s.ns.name`) from
the CRI socket's container labels. A Falco maintainer confirms that disabling the `cri` engine loses
them [S18]. **(inference)** In least-privileged mode the syscall driver probably works (`bpf` is
allowed for all subjects [S13]), but events lose their Kubernetes context. Context is what makes an
alert usable as evidence. **Use full `privileged`.** Both modes need a `privileged` PSA namespace
anyway (§3), so least privileged gains nothing at the admission layer. **(unverified: whether
`container_t` can connect to the CRI socket; a first-session check)**

## 3. Pod Security Admission and Kyverno

- **PSA**: Baseline forbids `privileged: true`, all hostPath volumes, and any added capability
  outside its short allow-list (which has no `BPF`, `PERFMON`, `SYS_RESOURCE` or `SYS_PTRACE`)
  [S19]. Falco's namespace therefore needs `pod-security.kubernetes.io/enforce: privileged` in
  either mode. Product-team namespaces stay `restricted`: Falco touches nothing in them.
- **Kyverno (ADR 0005)**: policies cover every namespace except `kube-system`, `flux-system` and
  Kyverno's own. The Falco DaemonSet needs a `PolicyException` for each policy that the privileged
  pod fails. Likely candidates are those that restate CIS 4.2.1 (privileged) and 4.2.5
  (`allowPrivilegeEscalation`, implied by `privileged`), hostPath, and any resource-limits policy:
  the `falcoctl` init container ships with `resources: {}` [S2], which can be set in values
  instead. The exact list depends on the policies written. **(inference)**
- **Image verification**: Falco and `falco-driver-loader` images from 0.35.0 on are cosign-signed
  (keyless; issuer `https://token.actions.githubusercontent.com`, identity
  `https://github.com/falcosecurity/falco/`) [S5]. The chart is cosign-signed when pushed to
  `ghcr.io` [S23]. Whether `falcoctl` and `falcosidekick` images are signed was not checked
  **(unverified)**.
- **Falcosidekick** (if used) installs into the same namespace as a subchart. Its default
  `securityContext` is empty (`runAsUser: 1234` only at pod level) [S21]. It does not meet
  `restricted`, and the namespace is `privileged` anyway. **(inference)** Set a `restricted`-style
  context in values so it doesn't need Kyverno exemptions.

## 4. Container metadata on Bottlerocket

- Kubernetes containerd on Bottlerocket: `address = "/run/containerd/containerd.sock"` [S12].
- Host-container runtime: `/run/host-containerd/containerd.sock` [S12]. Auto Mode disables host
  containers [S8], so the chart's `containerd` engine default points at a socket that runs nothing
  relevant to pods. **(inference)**
- The chart's `cri` engine lists `/run/containerd/containerd.sock` first [S2]. No path override is
  needed, only disabling the others.
- Recent breakage to know about: container plugin ≤ 0.6.3 crashed in `criEngine.ctrToInfo` on
  containerd 2.3, which stopped populating `runtimeSpec`. This was fixed in container plugin 0.7.1,
  bundled with Falco ≥ 0.44.0 [S18]. Chart 9.2.2 pins container plugin 0.7.6 [S2]. Bottlerocket
  already ships containerd 2.3 packages [S12].
- Kubernetes metadata beyond pod name and namespace (deployment, labels from the API) needs the
  `k8s-metacollector` plus `k8smeta` plugin, which are disabled by default [S2]. Pod name, namespace
  and container image suffice for evidence. **(inference)**

## 5. Footprint on the `platform` and `product` pools

| Component | Requests | Limits | Count |
|---|---|---|---|
| `falco` container | 100m / 512 MiB | 1 CPU / 1 GiB | 1 per node [S2] |
| `falcoctl-artifact-install` (init) | none set | none set | 1 per node [S2] |
| `falcoctl-artifact-follow` (sidecar, default on) | none set | none set | 1 per node, **disable it** (§6) [S2] |
| Falcosidekick (optional) | none set | none set | 2 replicas by default [S21] |

- **Tolerations**: the chart only tolerates `node-role.kubernetes.io/master` and `/control-plane`
  [S2]. Falco would therefore *not* schedule onto the tainted `platform` pool or the built-in
  `system` pool (`CriticalAddonsOnly` taint [S8]). Use `tolerations: [{operator: Exists}]` for
  full coverage.
- **Cost (inference)**: three nodes (system + platform + product) take 0.3 vCPU / 1.5 GiB of
  requests, about 19 % of one m6a.large's memory. Best case it fits in existing headroom. Worst case
  Karpenter adds one m6a.large, ≈ $0.12/h with the Auto Mode fee (the Istio research uses the same
  figure), **≈ $0.46 per 4-hour session**. Together with Istio ambient (ztunnel 512 MiB +
  istio-cni 100 MiB per node), the per-node DaemonSet overhead is ~1.1 GiB, so the overhead adds up.
- **Memory growth**: falco#3643 reported memory leaks with `modern-bpf` on Bottlerocket that took
  pods to the 1 GiB limit within hours to days. Maintainers shipped fixes in 0.42.1, and the issue
  was closed in 2026-03 [S16]. In a 4-hour session the risk is low. Watch `kubectl top` in the first
  session **(unverified on 0.45)**.
- **Spot**: a DaemonSet pod lands on every Spot node in the `product` pool. Interruptions only
  restart it with the node. Events from a node lost to an interruption are gone unless already
  exported (see §7). **(inference)**
- **New-node race**: workloads that start on a new node before Falco is ready are not watched until
  it is. The procfs scan at startup picks up running processes but not what they did before.
  **(inference)** Auto Mode's frequent node churn makes this window real. It does not matter much
  for evidence generated deliberately after startup.

## 6. Version, chart and Flux

- **Falco 0.45.2** (2026-10-29) [S1]; **chart `falco-9.2.2`** (2026-10-30, `appVersion: 0.45.2`)
  [S2]. Default rules artifact `falco-rules:5` (stable rules; `falco-rules-5.2.0`, 2026-09-07)
  [S2][S20].
- Charts are released to the classic Helm repo `https://falcosecurity.github.io/charts` and pushed
  to **`oci://ghcr.io/falcosecurity/charts/falco`**, then cosign-signed [S23]. Flux can use
  `OCIRepository` + `HelmRelease` with cosign verification. The exact certificate identity for the
  chart signature was not checked **(unverified)**.
- **Runtime downloads**: `falcoctl-artifact-install` fetches the rules *and* the container plugin
  (`ghcr.io/falcosecurity/plugins/plugin/container:0.7.6`) at every pod start, using the index at
  `falcosecurity.github.io` [S2]. That needs egress to `ghcr.io` (and its blob host) and
  `falcosecurity.github.io` under the FQDN egress policy. The `follow` sidecar re-downloads rules
  every 168 h [S2], so it changes the running rules outside Git. Disable `follow`. Optionally pin
  rules by shipping them through `customRules` instead. **(inference)**
- **Overrides needed** (minimum, tested only by `helm template`):

  ```yaml
  driver:
    kind: modern_ebpf            # no privileged loader, no /dev or /sys/module mounts
  collectors:
    containerEngine:
      engines:                   # mount only /run/containerd, not /var/run et al.
        docker: {enabled: false}
        podman: {enabled: false}
        containerd: {enabled: false}
        cri: {enabled: true, sockets: ["/run/containerd/containerd.sock"]}
        lxc: {enabled: false}
        libvirt_lxc: {enabled: false}
        bpm: {enabled: false}
  tolerations:
    - operator: Exists           # platform pool taint and system pool CriticalAddonsOnly
  falcoctl:
    artifact:
      follow: {enabled: false}   # rules change only through Git
  falco:
    json_output: true            # machine-readable evidence
  ```

  Plus resource requests for the `falcoctl` init container if a Kyverno policy requires them, and
  possibly a `podPriorityClassName` so that pending pods never preempt Falco.

## 7. Evidence: rules and outputs

### Output path

- Falco writes alerts to **stdout** by default. `json_output` defaults to `false` and switches to
  `true` automatically only when Falcosidekick is enabled [S2]. With `json_output: true` each line
  carries `rule`, `priority`, `tags`, `output_fields` and the hostname [S2][S17].
- **Recommended (inference)**: before teardown, run `kubectl logs` per Falco pod (stdout, JSON),
  filter to the session window, redact hostnames and IPs if needed, and commit to the evidence
  directory. That needs no extra component, no IAM, and no bucket that has to outlive the session.
- **Falcosidekick** fans alerts out to ~60 outputs, including S3, CloudWatch Logs and webhooks
  [S21]. Its `aws.useirsa` default assumes IRSA; Pod Identity compatibility was not checked
  **(unverified)**. Its UI needs Redis. It adds two pods and an outbound credential for little
  evidence value in an ephemeral cluster. **(inference)** Defer it to the audit/log-pipeline
  decision.
- Events from a node that disappears (Spot interruption, consolidation) before export are lost.
  Generate evidence on the On-Demand `platform` pool or export promptly. **(inference)**

### Rules that make good in-session evidence

Default ruleset: **stable** rules only (`falco_rules.yaml`, 25 rules) [S20]. Incubating and sandbox
rules need extra `falcoctl` refs and are noisier by design [S20].

| Trigger in session | Rule (maturity) | OWASP K8s 2025 |
|---|---|---|
| `kubectl exec -it … sh` into a product pod | Terminal shell in container (stable) | K10, K01 |
| `cat /etc/shadow` in a pod | Read sensitive file untrusted (stable) | K03, K10 |
| `grep -r aws_secret_access_key` / reading `~/.aws` | Find AWS Credentials (stable) | **K08**, K03 |
| `curl https://$KUBERNETES_SERVICE_HOST` from a pod | Contact K8S API Server From Container (stable) | K02, K10 |
| `curl 169.254.169.254` from a pod | Contact EC2 Instance Metadata Service From Container (**incubating**) | **K08** |
| Write and run a new binary in a container | Drop and execute new binary in container (stable) | K10 |
| `nc -e` / reverse shell | Redirect STDOUT/STDIN to Network Connection in Container, Netcat Remote Code Execution in Container (stable) | K10 |
| A privileged pod in a platform namespace | Launch Privileged Container (**incubating**) | K01 |

- The IMDS rule fires on an outbound connect to `169.254.169.254` from a container [S20]. Auto
  Mode's IMDSv2 hop limit 1 blocks the pod from *getting a token* [S8], but the connect attempt is
  still a syscall Falco sees. **(inference; unverified)** That pairs a preventive K08 control (hop
  limit, NetworkPolicy) with a detective one.
- `falcosecurity/event-generator` (v0.13.0, 2026-05) can trigger many rules on demand [S24]. Several
  of its actions need privileges, so it would need its own exemption. Hand-scripted `kubectl exec`
  triggers inside a product namespace exercise the real tenancy constraints instead. **(inference)**
- Known Bottlerocket false positive: runc ≥ 1.1.15 uses `memfd` cloning, which fired "Fileless
  execution via memfd_create". This was fixed in falcosecurity/rules#268 [S17]. Expect a few more
  such cases on first run.

### Which controls Falco serves

- **OWASP K8s Top 10 (2025)**: K10 (Inadequate Logging and Monitoring) and K08 (Cluster to Cloud
  Lateral Movement) both name runtime detection (Falco) as a mitigation (see
  `docs/research/benchmarks.md` on branch `research/benchmarks`) [S25]. Falco adds *detective*
  evidence for K01 and K03 next to the preventive controls (PSA, Kyverno, secrets handling).
- **CIS EKS v2.1.0 and CIS EKS Auto Mode v1.1.0**: **no recommendation covers runtime threat
  detection** (both tables of contents checked against the local copies). Falco can show detective
  evidence alongside CIS 4.2.1–4.2.5 (pod security) and 4.1.x (RBAC, via audit rules). The primary
  evidence for those stays admission rejections and RBAC scans. Falco itself is a **policy
  exemption** against CIS 4.2.1 (privileged) and 4.2.5 (privilege escalation). It does not touch
  4.2.2–4.2.4 (no host namespaces).
- **EKS audit logs**: the `k8saudit-eks` plugin reads the cluster's audit log from CloudWatch Logs
  and evaluates the same `k8s_audit` rules as the upstream `k8saudit` plugin [S22]. Control plane
  logging is already in scope (issue #12), so this would add K02/K10 detections (e.g.
  cluster-admin bindings, exec into pods). It runs as a single extra instance with a CloudWatch read
  role. **(unverified: credential chain with Pod Identity)** This belongs to the audit/log-pipeline
  decision.

## Open questions for the grilling session

1. Is Falco the runtime detector (GuardDuty Runtime Monitoring is out, issue #12), or is runtime
   detection itself an **exception**? Falco costs a second privileged DaemonSet and ~512 MiB/node.
2. Accept full `privileged` (keeps pod metadata), or try `leastPrivileged` first and accept
   unlabelled events if the CRI socket is unreachable?
3. Rules: stable only, or add the incubating `falco-incubating-rules` artifact for the K08 IMDS
   rule and "Launch Privileged Container"? Pin rules in Git (`customRules`) or let
   `falcoctl install` fetch `falco-rules:5` at pod start?
4. Evidence path: `kubectl logs` export script (recommended) vs Falcosidekick → S3/CloudWatch.
   Decide together with the audit/log pipeline, including whether `k8saudit-eks` joins it.
5. First-cluster-session checks (unverified today):
   - `modern_ebpf` loads on Auto Mode (startup log, no "BTF"/"ringbuf" errors), and Auto Mode's
     lockdown mode
   - pod/namespace fields populated through `/run/containerd/containerd.sock`; repeat with
     `leastPrivileged: true` to settle question 2
   - Falco memory over a full session on 0.45.2
   - the IMDS rule fires despite the hop-limit-1 block
   - falcoctl downloads pass the FQDN egress policy

## Sources

- [S1] Falco releases (0.45.2, 2026-10-29) — https://github.com/falcosecurity/falco/releases/tag/0.45.2
- [S2] falcosecurity/charts, tag `falco-9.2.2`: `charts/falco/values.yaml`, `templates/pod-template.tpl`,
  `templates/_helpers.tpl`, `Chart.yaml`; rendered with `helm template` (defaults, `modern_ebpf`
  + trimmed engines, and `leastPrivileged`) — https://github.com/falcosecurity/charts/tree/falco-9.2.2/charts/falco
- [S3] Falco CHANGELOG (0.43.0 deprecation of legacy eBPF, gVisor, gRPC; 0.44.0 "drop legacy BPF
  probe", falco#3796) — https://github.com/falcosecurity/falco/blob/0.45.2/CHANGELOG.md
- [S4] falco.org, "Kernel Events" (drivers, modern eBPF requirements, least-privileged capabilities) —
  https://falco.org/docs/concepts/event-sources/kernel/
- [S5] falco.org, "Deploy as a container" (privileged and least-privileged modern eBPF, image
  signature verification) — https://falco.org/docs/setup/container/
- [S6] falco.org, "Start-up errors" (legacy eBPF removed in 0.44.0; kmod needs per-kernel object) —
  https://falco.org/docs/troubleshooting/start-up-error/
- [S7] EKS User Guide, "Automate cluster infrastructure with EKS Auto Mode" (DaemonSets for
  monitoring; SELinux, read-only root, no SSH/SSM) — https://docs.aws.amazon.com/eks/latest/userguide/automode.html
- [S8] AWS whitepaper, Security Overview of Amazon EKS Auto Mode, "EKS Auto Mode data plane" (MCS
  labels, container-runtime access, host containers disabled, IMDS hop limit, built-in pools) —
  https://docs.aws.amazon.com/whitepapers/latest/security-overview-amazon-eks-auto-mode/eks-auto-mode-data-plane.html
- [S9] Same whitepaper, "Workloads" (runtime monitoring) —
  https://docs.aws.amazon.com/whitepapers/latest/security-overview-amazon-eks-auto-mode/workloads.html
- [S10] EKS User Guide, "Troubleshoot EKS Auto Mode" (privileged debug pod; SELinux MCS note) —
  https://docs.aws.amazon.com/eks/latest/userguide/auto-troubleshoot.html
- [S11] Bottlerocket, `SECURITY_GUIDANCE.md` (lockdown modes, SELinux labels `container_t` /
  `control_t` / `super_t`, `/run` mounts) — https://github.com/bottlerocket-os/bottlerocket/blob/develop/SECURITY_GUIDANCE.md
- [S12] bottlerocket-core-kit: `packages/containerd-2.3/containerd-config-toml_k8s_containerd_sock`
  (`/run/containerd/containerd.sock`), `packages/host-ctr/host-containerd-config.toml`
  (`/run/host-containerd/containerd.sock`) — https://github.com/bottlerocket-os/bottlerocket-core-kit/tree/develop/packages
- [S13] bottlerocket-core-kit, `packages/selinux-policy/rules.cil` (privileged transition to
  `control_t`; `bpf` allowed for all subjects) —
  https://github.com/bottlerocket-os/bottlerocket-core-kit/blob/develop/packages/selinux-policy/rules.cil
- [S14] GuardDuty User Guide, "Prerequisites for Amazon EKS cluster support" (Auto Mode supported) —
  https://docs.aws.amazon.com/guardduty/latest/ug/prereq-runtime-monitoring-eks-support.html
- [S15] Sysdig blog, "Runtime security for Amazon EKS Auto Mode" (2026-11-19; vendor source) —
  https://www.sysdig.com/blog/runtime-security-for-amazon-eks-auto-mode
- [S16] falcosecurity/falco#3643, "Memory leak in modern-bpf driver on Bottlerocket OS" —
  https://github.com/falcosecurity/falco/issues/3643
- [S17] falcosecurity/falco#3444, runc memfd false positive on Bottlerocket (fixed by
  falcosecurity/rules#268) — https://github.com/falcosecurity/falco/issues/3444
- [S18] falcosecurity/falco#3960, container plugin CRI panic with containerd 2.3 (fixed in plugin
  0.7.1, Falco ≥ 0.44.0; maintainer comment on pod fields coming from the CRI engine) —
  https://github.com/falcosecurity/falco/issues/3960
- [S19] Kubernetes, "Pod Security Standards" (Baseline: privileged, hostPath, capabilities) —
  https://kubernetes.io/docs/concepts/security/pod-security-standards/
- [S20] falcosecurity/rules: `rules/falco_rules.yaml`, `falco-incubating_rules.yaml`,
  `falco-sandbox_rules.yaml` (releases `falco-rules-5.2.0`, `falco-sandbox-rules-6.2.0`) —
  https://github.com/falcosecurity/rules/tree/main/rules
- [S21] falcosecurity/charts, tag `falcosidekick-0.14.3`, `values.yaml` (replicas, security
  context, AWS outputs, UI) — https://github.com/falcosecurity/charts/tree/falcosidekick-0.14.3/charts
- [S22] falcosecurity/plugins, `k8saudit-eks` README —
  https://github.com/falcosecurity/plugins/tree/main/plugins/k8saudit-eks
- [S23] falcosecurity/charts, `.github/workflows/release.yml` (chart-releaser, `helm push` to
  `ghcr.io`, `cosign sign`) — https://github.com/falcosecurity/charts/blob/master/.github/workflows/release.yml
- [S24] falcosecurity/event-generator (v0.13.0) — https://github.com/falcosecurity/event-generator
- [S25] This repo, `docs/research/benchmarks.md` on branch `research/benchmarks` (OWASP K8s Top 10
  2025 mitigations, K08 and K10 naming Falco) —
  https://github.com/QuantumDancer/k8s-hardening-test/blob/research/benchmarks/docs/research/benchmarks.md
- [S26] bottlerocket-os/bottlerocket#862, "Falco support" (2020) —
  https://github.com/bottlerocket-os/bottlerocket/issues/862

CIS EKS v2.1.0 and CIS EKS Auto Mode v1.1.0 were checked against the owner's licensed local copies.
Controls are cited by ID and title only.
