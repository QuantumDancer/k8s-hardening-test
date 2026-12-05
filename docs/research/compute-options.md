# EKS compute options and their security posture

Research for issue #4. Question: how do **EKS Auto Mode** and **managed node groups (MNG), optionally
with self-managed Karpenter**, compare on security and on this experiment's constraints (ephemeral
per-session cluster, cost-sensitive, single sandbox account)?

Researched 2026-12-05 against AWS EKS User Guide, EKS Best Practices Guide, AWS Price List API,
Bottlerocket docs, Karpenter docs (v1.15) and kube-bench (`main`, latest release v0.17.0). Every claim
carries a source tag `[S#]` that resolves in [Sources](#sources). Statements marked **(inference)**
are my reasoning from the sources, not something a source states; statements marked **(unverified)**
need a live-cluster experiment.

## TL;DR

| Dimension | EKS Auto Mode | MNG (AL2023) | MNG (Bottlerocket) | + self-managed Karpenter |
|---|---|---|---|---|
| Node OS | AWS-chosen Bottlerocket variant; no custom AMI [S1][S6] | AL2023, you pick/patch AMI version [S4][S9] | Bottlerocket, you pick/patch AMI version [S8][S9] | `amiFamily` AL2023 or Bottlerocket; `alias: family@version` [S13] |
| Shell / SSH / SSM | None; SSH and SSM disallowed; debug via `NodeDiagnostic`, `kubectl debug node`, console output [S1][S11] | SSH optional (remote access), SSM if agent + role [S9] | No SSH server; SSM via default control container; admin container only if SSH key given [S8] | Same as chosen AMI family |
| IMDS | IMDSv2, hop limit 1, **not changeable**; only `hostNetwork` pods reach IMDS [S2] | IMDSv2 required; hop 1 without launch template, **2 with custom-AMI launch template** [S4] | Set in launch template (best practice: required + hop 1) [S5] | `EC2NodeClass` defaults: `httpTokens: required`, hop limit 1 [S13] |
| Node IAM role | Minimal: `AmazonEKSWorkerNodeMinimalPolicy` + `AmazonEC2ContainerRegistryPullOnly` [S3] | You attach; VPC CNI `aws-node` uses node role unless moved to IRSA/Pod Identity [S5] | same as AL2023 | same, plus Karpenter controller role + node role [S14] |
| AWS-managed components | CNI, kube-proxy, CoreDNS (per-node), EBS CSI, LB controller, Pod Identity Agent, node monitoring agent, Karpenter — run off-cluster [S6][S16] | You install/update EKS add-ons (AWS builds/patches them) [S16] | same | + you run Karpenter (Helm), SQS interruption queue [S14] |
| CNI | Built-in "networking capability"; **no Cilium/Calico**, no VPC CNI custom networking [S7] | VPC CNI (replaceable) [S16] | same | same |
| Network policy | Opt-in ConfigMap; `NetworkPolicy`, `ClusterNetworkPolicy`, **FQDN `ApplicationNetworkPolicy` (Auto-only)**; NodeClass `DefaultDeny` [S7][S17] | VPC CNI ≥1.21: `NetworkPolicy` + `ClusterNetworkPolicy`; `strict` mode; no FQDN [S15][S18] | same | same |
| Pod Identity / IRSA | Pod Identity agent built-in [S6]; IRSA not documented as unsupported **(inference: works, API-server side)** | Both; Pod Identity agent add-on [S12] | Both | Karpenter itself via Pod Identity (MNG) or IRSA (Fargate) [S14] |
| Patching / upgrades | AWS: weekly AMI with CVE fixes, 21-day max node lifetime (reducible), PDB-aware [S1][S2] | AWS builds AMIs; **you** roll them out [S9] | same (plus in-place Bottlerocket updates possible) [S8] | Drift replaces nodes on new AMI when alias is `@latest` (not recommended for prod) [S13] |
| CIS EKS §3 worker node | kubelet config AWS-owned (only a whitelist of fields settable) → largely **AWS-managed** [S10] | Customer-owned, kube-bench well-trodden [S19][S20] | Customer-owned; also Bottlerocket's own `apiclient report cis-k8s` [S21] | Same as chosen AMI |
| kube-bench | Plausible as privileged Job/DaemonSet (privileged `kubectl debug` is documented) — **(unverified)** | Yes, `job-eks.yaml` [S20] | Probably (paths in kube-bench config) — **(unverified)** | Same as AMI |
| Price premium | **+12 % of EC2 on-demand** per managed instance [S22][S23] | $0 [S9] | $0 | $0, but ≥1–2 always-on MNG nodes for the controller [S14] |

**Bottom line for this experiment (inference):** Auto Mode is the better fit. It is a few cents per
session more, removes the most infrastructure to write and tear down, and gives the strongest default
node posture (immutable SELinux-enforcing Bottlerocket, hop-1 IMDS that cannot be loosened, no shell,
21-day rotation, minimal node role). The cost is *visibility and control*: CIS §3 worker-node controls
become "AWS-managed" claims that need evidence from a privileged scan instead of customer-owned
configuration, and the CNI cannot be swapped for Cilium/Calico. The sibling `grafana-cloud-test`
skeleton this repo reuses already runs Auto Mode in `eu-central-1` (`infra/20-cluster/main.tf`,
`compute_config.node_pools = ["general-purpose", "system"]`), so no skeleton change is needed.

---

## 1. Node OS

- **Auto Mode** nodes use "variants of Bottlerocket AMIs"; AWS owns instance *and* guest OS ("both the
  instance itself and the guest operating system running on it are the responsibility of AWS") [S1].
  AMI customization is not supported: "the only supported AMIs are for Amazon-provided Bottlerocket"
  [S6]. AMIs "enforce locked-down software, enable SELinux mandatory access controls, and provide
  read-only root file systems" [S1]. SELinux runs enforcing with per-pod MCS labels; "even if a
  labeled Pod runs as root and has access to the host filesystem, it will be unable to manipulate
  files … or obtain kubelet's secret key material" [S11]. FIPS AMIs via
  `advancedSecurity.fips: true` are **US regions only** [S10].
- **MNG** offers AL2023 and Bottlerocket AMI types; AL2 AMIs stopped being published
  2025-11-26 [S4]. AL2023 uses `nodeadm`, cgroup v2, requires IMDSv2 by default [S4].
- **Bottlerocket on MNG**: no SSH server or shell; default control container runs the SSM agent;
  admin container is enabled only when an SSH key is given ("We don't recommend using it for
  production") [S8]. Default config "has most of the controls required by CIS Level 1"; Level 2
  achievable [S21b]. Bottlerocket docs: "Bottlerocket's default settings are compliant with level 1"
  of the Bottlerocket CIS benchmark [S21].
- **Karpenter** supports `amiFamily` AL2023 and Bottlerocket (plus AL2, Windows, Custom) with
  `alias: bottlerocket@vX` pinning; with Bottlerocket only 12 kubelet fields are mappable, AL2023 gets
  a full `KubeletConfiguration` [S13].

## 2. Node access (SSH / SSM)

- **Auto Mode**: "Prevents direct access to the nodes by disallowing SSH or SSM access" [S1]; "You
  cannot directly access EC2 managed instances, including by SSH" [S11]. Troubleshooting is via
  `NodeDiagnostic` (logs and tcpdump to S3), `aws ec2 get-console-output`, and
  `kubectl debug node/<id> --profile=sysadmin` followed by `nsenter -t 1 -m` [S11]. So a privileged
  pod *can* reach the host namespaces — the "no access" guarantee is about AWS-side channels, not
  Kubernetes-level privilege, which stays the platform's job (PSA/admission) **(inference)**.
- **MNG**: optional SSH via remote-access config or launch template; SSM if agent and IAM permissions
  are present [S9]. Bottlerocket: SSM through control container by default, SSH only via admin
  container [S8].
- Host-level tooling on Auto Mode must be a DaemonSet ("if you have a need for host-level software
  for things like security scanning you should be deploying the workload as a Kubernetes DaemonSet")
  [S6].

## 3. IMDS hardening

- **Auto Mode**: "enforces IMDSv2 with a hop limit of 1 by default … This default configuration
  cannot be modified." Pods needing IMDS must use `hostNetwork: true` [S2].
- **MNG AL2023**: IMDSv2 required; hop limit default 1 *without* a launch template, but "when using a
  custom AMI in a launch template, the default `HttpPutResponseHopLimit` is set to `2`" [S4].
  Best-practice guide: require IMDSv2 and hop limit 1 in the launch template; "Do not disable
  instance metadata" [S5]. The same guide notes "EKS adds support IMDSv2 by enabling both v1 and v2
  and changing the hop limit to 2 on nodes provisioned by eksctl or with the official CloudFormation
  templates" [S5] — so MNG hardening is a configuration you must own and test.
- **Karpenter** `EC2NodeClass` defaults to `httpTokens: required`, `httpPutResponseHopLimit: 1` [S13].
- Both IRSA and Pod Identity docs: if IMDS is not restricted, pods "may be able to gain access to
  credentials of IAM roles of other Pods on the same node"; `hostNetwork` pods always reach IMDS
  [S12][S12b].

## 4. Add-ons AWS manages

- **Auto Mode** core components: Karpenter, AWS Load Balancer Controller, VPC CNI (replaced by the
  built-in networking capability), cluster DNS (CoreDNS as a per-node system service, no `kube-dns`
  Service), kube-proxy, EBS CSI, Pod Identity Agent, Node Monitoring Agent [S6][S7][S17]. "The
  other components … are all running and managed off-cluster"; only metrics-server pods remain
  in-cluster on an eksctl/console cluster [S6]. Trade-off: no logs for those controllers — "create
  an AWS Support Ticket" [S6].
- **MNG**: VPC CNI, kube-proxy, CoreDNS are installed by EKS (self-managed or as EKS add-ons); EKS
  add-ons are "built … patched by AWS" but you choose when to update them [S16]. Load balancer
  controller, EBS CSI, Pod Identity Agent are separate installs.
- Node IAM role: Auto Mode node role "has limited permissions. The key permissions include assuming
  a Pod Identity Role, and pulling images from ECR" [S3]. On MNG, the `aws-node` DaemonSet uses the
  node role's `AmazonEKS_CNI_Policy`, which "effectively allow[s] all pods running on a node to
  attach/detach ENIs …"; best practice is to move it to IRSA [S5]. Auto Mode removes that class of
  over-privilege by construction **(inference from [S3][S5])**.

## 5. CNI and network policy

- **Auto Mode** does **not** support "alternate CNI plugins (such as Cilium or Calico) and alternate
  network policy plugins", custom networking via `ENIConfig`, or most VPC CNI knobs; it supports
  security groups for pods only on Kubernetes ≥ 1.36 [S7].
- Network policy on Auto Mode is **opt-in**: apply ConfigMap `kube-system/amazon-vpc-cni` with
  `enable-network-policy-controller: "true"` [S17]. Then `NetworkPolicy`, `ClusterNetworkPolicy`
  (Admin/Baseline tiers) and **`ApplicationNetworkPolicy` with FQDN egress rules — "only applicable
  to workloads running in EKS Auto Mode-launched EC2 instances"** [S17]. NodeClass
  `networkPolicy: DefaultDeny` makes unselected pods deny-all (DNS included; allow DNS with a
  `ClusterNetworkPolicy` first) [S10][S17]. FQDN rules do not block DNS queries themselves (DNS
  exfiltration remains; pair with Route 53 Resolver DNS Firewall) [S17]. Event logs go to a node-local
  file; export to CloudWatch is not supported [S7][S10].
- **MNG with VPC CNI ≥ 1.21**: `NetworkPolicy` and `ClusterNetworkPolicy`; enable with
  `{"enableNetworkPolicy": "true"}`; `NETWORK_POLICY_ENFORCING_MODE=strict` gives default-deny at pod
  start [S15][S18]. No FQDN policy (would need Cilium/Calico, which MNG allows) **(inference)**.
- Implication for the map's "Pod-to-pod network segmentation" area: on Auto Mode the CNI question
  is decided (AWS networking + eBPF policy agent); Cilium-based L7/identity policy is off the table.

## 6. Pod Identity and IRSA

- Auto Mode: "You do not have to install the EKS Pod Identity Agent" [S1]; Pod Identity is the
  documented path for workload credentials, and the node role exists mainly to assume Pod Identity
  roles [S3].
- IRSA: no source says it is unsupported on Auto Mode; IRSA is implemented by the API server's
  token projection + IAM OIDC provider + SDK `AssumeRoleWithWebIdentity`, with no node agent [S12b],
  so it should work identically **(inference, unverified)**.
- Best-practice guide: "Unless you have specific usecases for IRSA, we recommend you use EKS Pod
  Identities" [S5]. Both are supported on MNG (Linux EC2) [S12].

## 7. Upgrade and patching responsibility

- **Auto Mode**: "EKS releases a new AMI each week containing CVE and security fixes" [S2]; nodes
  have "a maximum lifetime of 21 days (which you can reduce)" [S1]; upgrades respect PDBs and
  NodePool disruption budgets [S1]. Customer still owns the control-plane Kubernetes version
  upgrade, which then rolls nodes [S6].
- **MNG**: "Amazon EKS is responsible for building patched versions of the AMI … However, you're
  responsible for deploying these patched AMI versions" [S9]. Add-on versions likewise [S16].
- **Karpenter**: drift replaces nodes when a new AMI matches the selector; `@latest` is "not
  recommended for production" [S13].
- **For an ephemeral cluster this mostly evaporates** (inference): every session launches fresh nodes
  from the newest AMI (Auto Mode always; MNG if the release version is not pinned), so node lifetime
  ≪ 21 days and patch rollout is "recreate". The difference that remains is *evidence*: on MNG the
  repo can show which AMI version it pinned; on Auto Mode it can only observe the version AWS chose.

## 8. CIS Amazon EKS Benchmark — worker-node controls

kube-bench ships `eks-1.8.0` (newest EKS config; also 1.7.0, 1.5.0, …) [S19]. Its worker-node section
(§3) contains [S19]:

- 3.1.1–3.1.4 kubelet kubeconfig / config file permissions and ownership.
- 3.2.1–3.2.9 kubelet: anonymous auth, authorization mode, client CA, read-only port,
  streaming-connection idle timeout, `make-iptables-util-chains`, `eventRecordQPS`, certificate
  rotation, `RotateKubeletServerCertificate`.

How they land per option **(inference from [S1][S10][S19])**:

| CIS §3 | Auto Mode | MNG AL2023 / Bottlerocket / Karpenter |
|---|---|---|
| 3.1.x file perms/owner | AWS-managed (read-only root fs, SELinux, no shell) — scan for evidence | Customer-owned; EKS AMI defaults, scan for evidence |
| 3.2.x kubelet flags | AWS-managed: NodeClass `advancedCompute.kubelet` exposes only `maxPods`, `podPidsLimit`, eviction, logging, CPU/topology manager, `allowedUnsafeSysctls`, etc. — none of the 3.2.x knobs [S10] | Customer-owned: `nodeadm` `NodeConfig` (AL2023) [S4], Bottlerocket settings, Karpenter `spec.kubelet` [S13] |

Other CIS EKS sections (control-plane logging, RBAC/policies, managed services such as ECR scanning,
KMS secrets encryption, private endpoint) are compute-agnostic and are not decided by this choice.
Bottlerocket additionally has the separate **CIS Bottlerocket Benchmark** (Level 1 default-compliant)
[S21][S21b] — on Auto Mode that becomes an AWS-managed claim.

## 9. Can kube-bench run?

- kube-bench docs: on managed services "it is impossible to inspect the master nodes … it is still
  possible to use kube-bench to check worker node configuration" [S20]. `job-eks.yaml` runs with
  `hostPID: true`, read-only hostPath mounts of `/var/lib/kubelet`, `/etc/systemd`,
  `/etc/kubernetes`, and still defaults to `--benchmark eks-1.5.0` [S20b] (override to `eks-1.8.0`).
- kube-bench's node config already lists kubelet paths `/etc/kubernetes/kubelet/config` and
  `/etc/kubernetes/kubelet/kubeconfig` among its candidates [S19c], which is where I believe
  Bottlerocket keeps them **(unverified)**.
- **MNG AL2023**: the standard path; expected to work.
- **Bottlerocket (MNG and Auto Mode)**: SELinux MCS labelling may block a *non-privileged*
  hostPath reader from host files [S11], so the job probably needs `privileged: true` (or an
  `spc_t`-type SELinux option) **(unverified)**. Auto Mode permits privileged pods — AWS's own
  `kubectl debug --profile=sysadmin` + `nsenter` procedure relies on it [S11].
- **Alternative on Bottlerocket MNG**: `apiclient report cis-k8s` (Kubernetes CIS worker-node checks)
  and `apiclient report cis -l 2`, run from the control container or a container with the API socket
  mounted and "appropriate SELinux permissions" [S21][S21c]. On Auto Mode there is no control
  container and whether the API socket is reachable is unknown **(unverified)**.
- **Suggested experiment** (first cluster session): run `job-eks.yaml` with `--benchmark eks-1.8.0`
  as-is, then with `privileged: true`, on an Auto Mode node; record which §3 checks PASS / FAIL /
  WARN-because-file-missing. That result decides whether §3 is "evidence" or "exception: AWS-managed,
  not observable".

## 10. Cost

Region `eu-central-1` (the sibling skeleton's region). Sources: AWS Price List API, EKS offer
published 2026-11-11 [S23]; EC2 on-demand Linux price map [S24]; EKS pricing page [S22].

- Control plane: $0.10/cluster-hour standard support; $0.60 in extended support [S22][S23] — same for
  both options.
- Auto Mode fee: per managed instance, per second (1-minute minimum), on top of EC2 [S22]; works out
  to exactly **12 %** of on-demand price for every type checked:

| Instance | vCPU / GiB | EC2 $/h | Auto Mode fee $/h |
|---|---|---|---|
| t4g.medium | 2 / 4 | 0.0384 | 0.00461 |
| t3.medium | 2 / 4 | 0.0480 | 0.00576 |
| t4g.large | 2 / 8 | 0.0768 | 0.00922 |
| c6g.large | 2 / 4 | 0.0776 | 0.00931 |
| m6g.large | 2 / 8 | 0.0920 | 0.01104 |
| m6a.large | 2 / 8 | 0.1035 | 0.01242 |
| m6i.large / m5.large | 2 / 8 | 0.1150 | 0.01380 |

- Auto Mode only launches instances with >1 vCPU and not nano/micro/small; burstable t2/t3/t3a/t4g
  are supported [S2] — but the built-in `general-purpose` NodePool only picks C/M/R, generation > 4,
  amd64 [S6], so cheap t-family or Graviton nodes need a custom NodePool.
- **Worked example (inference):** 3 × m6a.large for a 4-hour session: EC2 $1.24, Auto Mode fee
  $0.15. Over ~20 sessions (80 h) the premium is ≈ **$3** — inside the map's $5–10/month budget for
  extras, and dwarfed by shared costs (control plane $8, NAT gateway, load balancers).
- **MNG + Karpenter** has no fee, but the Karpenter controller must run on non-Karpenter capacity
  (the getting-started guide uses an MNG of two m5.large, or Fargate) [S14]; two m5.large cost
  $0.23/h, which is the Auto Mode fee on ~$1.90/h of EC2. At this experiment's scale the always-on
  controller nodes cost more than the 12 % premium they avoid **(inference)**. Plain MNG without
  Karpenter has no such overhead but no bin-packing.

## 11. Operational fit for an ephemeral, single-account experiment (inference)

- **Infrastructure to own in OpenTofu**: Auto Mode = cluster with `compute_config` + two IAM roles
  [S3]. MNG = node group(s), launch template (IMDS, EBS encryption [S9]), node role, add-ons
  (VPC CNI with network policy, CoreDNS, kube-proxy, Pod Identity Agent, EBS CSI, LB controller).
  Karpenter adds controller IAM role, node role, SQS interruption queue + EventBridge rules, Helm
  release, `EC2NodeClass`/`NodePool` [S14].
- **Teardown hazard**: Karpenter- and Auto Mode-launched instances are not in tofu state; teardown
  ordering matters for both. Auto Mode instances are additionally hidden from `DescribeInstances` by
  default since 2026-04-22 (managed resource visibility) [S2][S11] — relevant for any "nothing left
  running" check in the stop script, which must pass `include-managed-resources` or flip the account
  setting.
- **Transferable learning**: MNG + Karpenter is closer to what most workplaces run today and exposes
  every CIS §3 knob; Auto Mode teaches the "appliance node" model where the benchmark story is mostly
  "AWS-managed, here is the scan evidence".
- **Mixed mode** is allowed (Auto Mode + MNG in one cluster) [S6], e.g. a single small AL2023 MNG
  node purely to demonstrate customer-owned CIS §3 controls — but then CoreDNS/VPC CNI add-ons are
  needed again [S7][S16].

## Open questions for the grilling session

1. Is "AWS-managed, evidenced by scan" acceptable for CIS §3, or does the coverage matrix need at least
   one customer-configured node (mixed mode)?
2. Does the network-segmentation area need Cilium (L7, identity-based policy)? If yes, Auto Mode is
   excluded. If FQDN egress is enough, Auto Mode's `ApplicationNetworkPolicy` is a bonus.
3. Custom NodePool allowing Graviton / t-family to cut EC2 cost, or keep defaults for simplicity?
4. Run the kube-bench experiment in §9 before finalizing the coverage-matrix wording.

## Sources

- [S1] Automate cluster infrastructure with EKS Auto Mode — https://docs.aws.amazon.com/eks/latest/userguide/automode.html
- [S2] Learn about Amazon EKS Auto Mode Managed instances — https://docs.aws.amazon.com/eks/latest/userguide/automode-learn-instances.html
- [S3] Learn about identity and access in EKS Auto Mode — https://docs.aws.amazon.com/eks/latest/userguide/auto-learn-iam.html
- [S4] Upgrade from Amazon Linux 2 to Amazon Linux 2023 — https://docs.aws.amazon.com/eks/latest/userguide/al2023.html
- [S5] EKS Best Practices: Identity and Access Management — https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html
- [S6] EKS Best Practices: EKS Auto Mode — https://docs.aws.amazon.com/eks/latest/best-practices/automode.html
- [S7] Learn about VPC Networking and Load Balancing in EKS Auto Mode — https://docs.aws.amazon.com/eks/latest/userguide/auto-networking.html
- [S8] Create nodes with optimized Bottlerocket AMIs — https://docs.aws.amazon.com/eks/latest/userguide/eks-optimized-ami-bottlerocket.html
- [S9] Simplify node lifecycle with managed node groups — https://docs.aws.amazon.com/eks/latest/userguide/managed-node-groups.html
- [S10] Create a Node Class for Amazon EKS — https://docs.aws.amazon.com/eks/latest/userguide/create-node-class.html
- [S11] Troubleshoot EKS Auto Mode — https://docs.aws.amazon.com/eks/latest/userguide/auto-troubleshoot.html
- [S12] EKS Pod Identity — https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html
- [S12b] IAM roles for service accounts — https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html
- [S13] Karpenter NodeClasses — https://karpenter.sh/docs/concepts/nodeclasses/
- [S14] Karpenter Getting Started — https://karpenter.sh/docs/getting-started/getting-started-with-karpenter/
- [S15] Limit Pod traffic with Kubernetes network policies — https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html
- [S16] Amazon EKS add-ons — https://docs.aws.amazon.com/eks/latest/userguide/eks-add-ons.html
- [S17] Use Network Policies with EKS Auto Mode — https://docs.aws.amazon.com/eks/latest/userguide/auto-net-pol.html
- [S18] Restrict Pod network traffic with Kubernetes network policies (configure) — https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html
- [S19] kube-bench `cfg/eks-1.8.0/node.yaml` — https://github.com/aquasecurity/kube-bench/blob/main/cfg/eks-1.8.0/node.yaml (config list: https://github.com/aquasecurity/kube-bench/tree/main/cfg)
- [S19c] kube-bench `cfg/config.yaml` (kubelet path candidates) — https://github.com/aquasecurity/kube-bench/blob/main/cfg/config.yaml
- [S20] kube-bench Running docs — https://github.com/aquasecurity/kube-bench/blob/main/docs/running.md
- [S20b] kube-bench `job-eks.yaml` — https://github.com/aquasecurity/kube-bench/blob/main/job-eks.yaml
- [S21] Bottlerocket CIS report — https://bottlerocket.dev/en/os/1.68.x/api/reporting/cis/
- [S21b] Meet compliance requirements with Bottlerocket — https://docs.aws.amazon.com/eks/latest/userguide/bottlerocket-compliance-support.html
- [S21c] Bottlerocket reporting / K8s CIS report — https://bottlerocket.dev/en/os/1.68.x/api/reporting/ and https://bottlerocket.dev/en/os/1.68.x/api/reporting/cis-k8s/
- [S22] Amazon EKS pricing — https://aws.amazon.com/eks/pricing/
- [S23] AWS Price List API, AmazonEKS eu-central-1 (publicationDate 2026-11-11) — https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonEKS/current/eu-central-1/index.json
- [S24] EC2 on-demand Linux price map, EU (Frankfurt) — https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/ec2-ondemand-without-sec-sel/EU%20(Frankfurt)/Linux/index.json
