# Istio ambient on EKS Auto Mode

Research for issue #19. Question: does **Istio ambient mode** (istio-cni node agent + ztunnel, optional
waypoints) run on **EKS Auto Mode** nodes (Bottlerocket, built-in networking, Auto Mode network policy
enabled), with what prerequisites, and what does it add over the built-in network policy for
network segmentation: L7 `AuthorizationPolicy`, pod-to-pod mTLS, and their cost per session?

Researched 2026-12-05 against istio.io (docs for Istio 1.32.1, the latest release [S1]), the Istio
1.32.1 Helm charts in `istio/istio` [S2], the EKS User Guide, the AWS blog and its sample repository
[S3][S4], and Istio/AWS GitHub issues. Every claim carries a source tag `[S#]` that resolves in
[Sources](#sources). Statements marked **(inference)** are my reasoning from the sources, not
something a source states; statements marked **(unverified)** need a live-cluster experiment.

## TL;DR

| Question | Answer |
|---|---|
| Does istio-cni + ztunnel run on Auto Mode nodes? | **Yes, demonstrated by AWS, not formally "supported".** The AWS blog (June 2026) deploys Istio 1.28.1 ambient on Auto Mode with stock Helm charts and shows mTLS, L4 and L7 policy working [S3][S4]. AWS's own agents guide uses ambient as its reference mesh on Auto Mode [S5]. A community report confirms Istio 1.32.0 on Auto Mode 1.37 captures ordinary pods [S6]. But the EKS docs also say Auto Mode "does not support alternate CNI plugins" [S7][S8]; istio-cni is a *chained* plugin, which those pages neither allow nor forbid. |
| Platform-specific Helm values? | **None needed.** The sample uses `profile=ambient` and chart defaults (`cniConfDir: /etc/cni/net.d`, `cniBinDir: /opt/cni/bin`) [S4][S2]. There is no EKS platform profile in the chart [S2]. The istio.io EKS prerequisite only concerns VPC CNI pod security groups in `strict` mode, which Auto Mode does not use [S9]. |
| Security-group ports | AWS's sample opens **15017** (webhook) and **15012** (xDS/CA) from the cluster SG to nodes [S4]. Inter-node pod traffic additionally uses **15008** (HBONE) [S10][S11]. With the default cluster SG (self: all traffic) these are already open **(inference)** [S12]; they matter only with a custom node SG. |
| Pod Security level | `istio-system` must be **`privileged`**: istio-cni and ztunnel add `NET_ADMIN`, `SYS_ADMIN`, `NET_RAW` (istio-cni also `SYS_PTRACE`, `DAC_OVERRIDE`) and mount `hostPath` volumes [S2], which the Baseline profile forbids [S13]. Application namespaces stay **`restricted`**: ambient needs no init container or capabilities in app pods [S5][S14]. |
| Auto Mode network policy | Works alongside; ambient never bypasses `NetworkPolicy` [S10]. Under `DefaultDeny`, policies must allow **TCP 15008** and the kubelet-probe SNAT source **169.254.7.127/32** [S10]. A VPC-CNI network-policy-agent user did exactly that [S15]. Not tested on Auto Mode's agent **(unverified)**. |
| Pod Identity | The "ambient unsupported" note applies only to **IAM for agents** (preview: AWS-issued SPIFFE X.509-SVIDs as the mesh identity), not to ordinary Pod Identity AWS credentials [S16][S17]. With ambient, istiod stays the mesh CA. Ordinary Pod Identity credential fetches from an ambient pod: no source says either way **(unverified)**. |
| What it adds | Automatic **mTLS** for all enrolled pods (ztunnel, L4), **identity-based** `AuthorizationPolicy` (principal, namespace, port) at L4, and **L7** policy (path, method, header, JWT) only with a **waypoint** per namespace or service [S18][S3]. Auto Mode network policy is IP/port/label at L3/L4 plus FQDN egress, no encryption and no caller identity [S8]. |
| Cost per session | Requests: ztunnel 200m/512Mi + istio-cni 100m/100Mi **per node**; istiod 500m/2Gi once; waypoint 100m/128Mi each [S2]. On 3 × m6a.large that is about one extra node, roughly **$0.45–0.50 per 4-hour session** **(inference)**. |
| Managed option | **No AWS-managed EKS add-on.** Solo.io sells a Marketplace EKS add-on that installs upstream Istio, with ambient variants (e.g. `v1.27.0-ambient-mode-v0`) [S19]; it does not mention Auto Mode, and it lags upstream. |

**Bottom line (inference):** ambient is viable on Auto Mode and AWS demonstrates it, but nobody
contractually supports the combination: AWS's docs say no alternate CNIs, and Istio has no Auto Mode
platform profile. It is the only route to pod-to-pod mTLS and caller-identity authorization in this
cluster. It complements the built-in network policy and does not replace it: network policy stays
the fail-closed L3/L4 layer and the FQDN egress control. The known operational trap is a new
Bottlerocket node racing istio-cni (see §5), which Auto Mode's frequent node churn makes more likely.

---

## 1. Does it run on Auto Mode nodes?

- **AWS blog, 9 June 2026**, "Better Together: Amazon EKS Auto Mode and Istio Ambient Mesh": Istio
  1.28.1 deployed by Terraform on an Auto Mode cluster. The `istio-cni-node`, `ztunnel` and `istiod`
  pods are shown `Running`. The walkthrough then exercises mTLS, an L4 `AuthorizationPolicy`, and an
  L7 header check through a waypoint [S3]. The blog says istio-cni "runs as a chained CNI plugin, so
  it coexists with whatever CNI your cluster already uses (in EKS Auto Mode, that's the AWS VPC CNI)"
  [S3].
- **The sample repository** (`aws-samples/sample-istio-ambient-eks-automode`, commit `03382bf`,
  2026-05-13) uses EKS 1.34 and `compute_config.enabled = true` with the built-in `general-purpose` and
  `system` pools. It installs the stock `base`, `cni`, `istiod` and `ztunnel` charts at 1.28.1, and
  `cni` and `istiod` get only `profile=ambient`. No CNI path, platform or SELinux overrides. istiod is
  pinned to the `system` pool with a `CriticalAddonsOnly` toleration [S4].
- **EKS User Guide, "Choose a service mesh mode for agents"**: AWS's reference sample for agent
  workloads "uses Istio in ambient mode", installs the Istio CNI node agent, istiod and ztunnel, and
  notes that "EKS Auto Mode can add a node while it runs, and ztunnel on that node isn't ready yet"
  [S5]. That is first-party AWS documentation running ambient on Auto Mode.
- **Community report** (aws/containers-roadmap#2932, 2026-12-01): "Tested on EKS Auto Mode 1.37 with
  Istio 1.32.0. Ordinary pods on the same nodes were captured and encrypted correctly" [S6].
- **Counter-signal:** "EKS Auto Mode does not support alternate CNI plugins or network policy
  plugins" [S7], and the Auto Mode networking page lists "Alternate CNI plugins (such as Cilium or
  Calico)" as unsupported [S8]. istio-cni does not replace the primary CNI. It adds a plugin to the
  existing chain whose only job is to notify the node agent when a pod starts [S20]. **(inference)** It
  falls outside the letter of that exclusion, but AWS Support could still treat it as unsupported.
- **Bottlerocket specifics** found in Istio issues:
  - On Bottlerocket's read-only root, istio-cni logged "failed to remount /: permission denied". The
    maintainers called it harmless and made it a warning "specifically for bottlerocket" [S21].
  - Bottlerocket keeps `/etc/cni` on **tmpfs**, so the chained config is lost on reboot. That feeds the
    node-startup race in §5 [S22].
- **Nitro Sandbox pods are not captured.** A sandboxed pod still carries the ambient annotation, but
  its traffic is plaintext and unenforced [S5][S6]. Irrelevant unless sandboxes are adopted.

## 2. Prerequisites

### Security-group ports

| Port | Direction | Purpose | Source |
|---|---|---|---|
| 15017/TCP | control plane → node (istiod pod) | webhook container port, forwarded from 443 | [S11][S4] |
| 15012/TCP | node/pod → istiod | xDS and CA (TLS/mTLS) | [S11][S4] |
| 15008/TCP | pod ↔ pod, across nodes | HBONE mTLS tunnel (ztunnel ↔ ztunnel/waypoint) | [S11][S10] |

- The sample adds 15017 and 15012 as `node_security_group_additional_rules` from the cluster SG [S4].
  The istio.io EKS setup page itself lists no ports [S23].
- The default cluster SG allows all inbound traffic from itself and is attached to the control-plane
  ENIs [S12]. If Auto Mode nodes use the cluster SG (the NodeClass examples select `eks-cluster-sg`
  [S24]), no extra rules are needed **(inference)**. A custom NodeClass SG must allow the three ports.
- With `podSecurityGroupSelectorTerms` or a `SecurityGroupPolicy`, pod SGs also need **15008** between
  meshed pods **(inference)**. SGP's node-local exemption covers kubelet probes "from the node's own IP
  address" [S25], but ambient rewrites probes to 169.254.7.127 [S10]. Whether SGP then drops probes
  is **unverified**, so avoid per-pod SGs for meshed workloads.

### CNI configuration paths

- Chart defaults: `cniBinDir: /opt/cni/bin`, `cniConfDir: /etc/cni/net.d`, `cniNetnsDir:
  /var/run/netns`. Platform overrides exist only for GKE, k3d, k3s, microk8s, minikube and OpenShift.
  There is no EKS or Bottlerocket profile [S2].
- The AWS sample works with these defaults on Auto Mode [S4]. The istio.io platform-prerequisites
  page has no Auto Mode or Bottlerocket entry [S9].
- `istioOwnedCNIConfig` (default `false`) writes Istio's own `02-istio-cni.conflist` instead of editing
  the primary CNI's file. A maintainer recommends it against the primary CNI rewriting the chain on
  reboot [S2][S26].

### Pod Security level of the DaemonSets

Rendered from the 1.32.1 charts [S2]:

| Component | Security context | Host access |
|---|---|---|
| `istio-cni-node` | root, `privileged: false`, drop ALL, add `NET_ADMIN`, `NET_RAW`, `SYS_PTRACE`, `SYS_ADMIN`, `DAC_OVERRIDE`; AppArmor `unconfined` | `hostPath` `/opt/cni/bin`, `/etc/cni/net.d`, `/proc`, `/var/run/netns`, `/var/run/istio-cni`, `/var/run/ztunnel`; `system-node-critical` |
| `ztunnel` | root, `allowPrivilegeEscalation: true`, drop ALL, add `NET_ADMIN`, `SYS_ADMIN`, `NET_RAW`; `readOnlyRootFilesystem: true` | `hostPath` `/var/run/ztunnel`; `system-node-critical` |

- The Pod Security Baseline profile forbids `hostPath` volumes and adding capabilities beyond a fixed
  set that excludes `NET_ADMIN`/`SYS_ADMIN` [S13]. So `istio-system` must be labeled
  `pod-security.kubernetes.io/enforce: privileged` **(inference from the two sources)**.
- istio.io describes the agent as running "with elevated privileges" in `system-node-critical`, and
  the namespace must permit that priority class [S14].
- In exchange, application pods need no `istio-init` container and no `NET_ADMIN`/`NET_RAW` [S14]. AWS
  runs ambient alongside namespaces that enforce `restricted` [S5].
- The istio-cni chart exposes `seLinuxOptions` ("You may need to set this to `type: spc_t` for some
  platforms") [S2]. The AWS sample did not set it on SELinux-enforcing Bottlerocket and still ran [S4].
  Whether Auto Mode labels it `spc_t` implicitly is **unverified**.

### Interaction with Auto Mode network policy

- Ambient "does not and will never bypass Kubernetes `NetworkPolicy` enforcement". Policy is enforced
  on the host, outside the pod [S10].
- Required allowances once workloads are enrolled [S10]:
  - **Ingress TCP 15008** on every meshed pod.
  - **Kubelet probe source `169.254.7.127/32`** (IPv6 `fd16:9254:7127:1337:ffff:ffff:ffff:ffff`).
    Ambient SNATs probes to this link-local address, and "depending on the CNI" they may be blocked.
- **(inference)** Egress rules also see the HBONE hop: a meshed client's packets go to the
  destination pod IP on 15008, not on the app port. So egress allow rules between meshed pods must
  include 15008. AWS's agents guide says the same about its egress policy: "allow the gateway's
  pods on the tunnel port, 15008" [S5].
- Under `networkPolicy: DefaultDeny` both must be in place **before** enrollment. A natural home is
  an Admin-tier `ClusterNetworkPolicy` `Accept` for 169.254.7.127/32 and a Baseline or namespace rule
  for 15008 [S8] **(inference)**.
- Evidence for the VPC-CNI-family agent: a user's policy with `169.254.7.127/32` and port 15008 was
  processed by `aws-network-policy-agent` (their bug was IPv6 parsing only) [S15]. Auto Mode's
  built-in agent is a managed variant. Behaviour there is **unverified**.
- `ApplicationNetworkPolicy` FQDN rules rely on a node DNS proxy [S8]. Ambient's ztunnel also
  captures DNS by default (`dnsCapture: true`) [S2]. How the two interact is **unverified**.

### Interaction with Pod Identity

- The EKS page the ticket cites is about **IAM for agents** (preview). There, Envoy sidecars take
  AWS-issued SPIFFE X.509-SVIDs from the Pod Identity agent instead of istiod. Ambient is unsupported
  *for that feature* because ztunnel, not a per-pod Envoy, holds the identities [S16][S17].
- The same page states the feature is "additive": a Pod Identity association "keeps providing AWS
  credentials exactly as before" [S17]. Plain Pod Identity is therefore unaffected by that limitation
  **(inference)**. Ambient keeps istiod as the mesh CA, so mesh identity and AWS credentials stay
  separate systems.
- Whether an ambient pod's link-local call to the Pod Identity agent passes ztunnel cleanly is not
  documented anywhere I found **(unverified)**. Note that the AWS agents reference uses ambient.

## 3. What ambient adds over the built-in network policy

| Capability | Auto Mode network policy [S8] | Ambient ztunnel (L4) [S18] | Ambient + waypoint (L7) [S18][S3] |
|---|---|---|---|
| Match on | pod/namespace labels, IP blocks, ports; FQDN egress (`ApplicationNetworkPolicy`) | SPIFFE principal, namespace, IP block, port | + HTTP path, method, headers, JWT claims |
| Cluster-wide precedence | `ClusterNetworkPolicy` Admin/Baseline tiers | root-namespace `AuthorizationPolicy` (istio-system) | same |
| Encryption in transit | none | **mTLS** for all enrolled pods | mTLS |
| Caller identity | none (address-based) | cryptographic workload identity | same, plus request-level |
| Enforcement point | eBPF on host veth | destination ztunnel | waypoint (Envoy Deployment) |
| Fails closed on mesh bypass | yes (host-level) | only for traffic that enters the mesh | same |

- An `ALLOW` policy with L7 attributes bound to ztunnel denies everything. A `DENY` policy with only
  L7 attributes blocks nothing. L7 must be enforced at a waypoint [S18][S5].
- Gotchas from the AWS agents guide [S5]:
  - Write principals without `spiffe://`.
  - Scope TCP `DENY` rules to a port.
  - Default-deny is an `ALLOW` policy with no rules.
  - Once a waypoint sits in the path, the destination ztunnel sees the *waypoint's* identity, so attach
    the policy to the waypoint with `targetRefs` [S3].
- Security trade-off: ztunnel holds certificates for every pod on its node, so a compromised node
  exposes those identities. The CA refuses to issue identities for other nodes, which keeps the
  exposure to one node [S5].

## 4. Resource cost per session

Default requests in the 1.32.1 charts [S2]:

| Component | Count | CPU request | Memory request |
|---|---|---|---|
| ztunnel | per node | 200m | 512Mi |
| istio-cni-node | per node | 100m | 100Mi |
| istiod | 1 (HPA 1–5) | 500m | 2048Mi |
| waypoint | per namespace/service that needs L7 | 100m | 128Mi |

- Measured usage (Istio 1.24 summary, 1,000 rps, 1 KB payload): ztunnel ≈ 0.06 vCPU / 12 MB per proxy,
  waypoint ≈ 0.25 vCPU / 60 MB [S27]. Requests, not usage, drive Auto Mode's bin-packing.
- **Worked example (inference):** 3 nodes plus istiod plus one waypoint request ≈ 1.5 vCPU and
  ≈ 4 GiB. That fits roughly one extra m6a.large (2 vCPU / 8 GiB): $0.1035/h EC2 + $0.0124/h Auto
  Mode fee in eu-central-1 (prices from the compute-options research, issue #4). About **$0.12/h,
  ≈ $0.46 per 4-hour session**, ≈ $9 over 20 sessions. Lowering istiod's request (it idles far below
  2 GiB in a small mesh) shrinks this.
- The `system` NodePool is where the sample pins istiod [S4]. The DaemonSets tolerate all
  `NoSchedule`/`NoExecute` taints [S2], so they land on the tainted `platform` pool too, adding the
  per-node cost there.

## 5. Operational risks on Auto Mode

- **New-node race.** Pods scheduled before istio-cni is ready on a fresh node start without redirection
  and bypass ztunnel. On Bottlerocket the chained config lives on tmpfs, so a reboot also loses it
  [S22][S26]. Two mitigations exist:
  - The repair controller (`repairPods: true` by default) fixes pods afterwards [S2][S14].
  - The `cni.istio.io/not-ready` taint plus istiod's untaint controller
    (`pilot.taint.enabled=true`, `PILOT_ENABLE_NODE_UNTAINT_CONTROLLERS=true`) keeps pods off until
    the agent is ready. The operator must put the taint on new nodes [S14].
- **Taint mechanics on Auto Mode.** Auto Mode reconciles regular NodePool `taints` back onto nodes
  [S28], so the untaint controller would fight it. Karpenter's `startupTaints` are the designed fit:
  "expected to be temporary", removed by "some other entity (e.g. a DaemonSet)" [S29]. Auto Mode uses
  the `karpenter.sh/v1` NodePool API [S28], but no AWS page confirms Auto Mode honours `startupTaints`
  **(unverified)**.
- **Node churn amplifies the race (inference).** Auto Mode replaces nodes on weekly AMI drift and at
  most every 21 days, and consolidates continuously [S30]. For an ephemeral cluster this mostly means
  first-boot races. Repair handles Deployments, but `Job` pods with `restartPolicy: Never` can fail
  permanently [S14].
- **Default-deny ordering.** Enabling `DefaultDeny` without the 15008/169.254.7.127 allowances breaks
  probes and meshed traffic the moment a namespace is enrolled [S10]. The same ordering trap AWS
  documents for CoreDNS [S8].

## 6. Managed options

- **No AWS-managed add-on** for Istio in the EKS add-on catalog. Auto Mode's managed components are
  CNI, kube-proxy, CoreDNS, EBS CSI, the LB controller and the Pod Identity agent [S3]. None of them is
  a mesh.
- **Solo.io Istio EKS add-on** (AWS Marketplace): installs the open source distribution. Ambient
  versions are suffixed `-ambient-mode-v0` (e.g. `v1.27.0-ambient-mode-v0`). It may "require
  subscription". Its docs do not mention Auto Mode or Fargate support (Fargate explicitly not) [S19].
  It lags upstream (1.27 vs 1.32.1).
- **Upstream Helm charts via Flux** (inference: the natural fit for this GitOps repo) give the
  current version, and pinning matches how the AWS sample and the agents guide deploy it [S4][S5].

## Open questions for the grilling session

1. **In scope at all?** Is pod-to-pod mTLS and identity/L7 authorization a demo goal, or is
   L3/L4 + FQDN network policy enough for the OWASP segmentation control? Ambient costs one node and
   one privileged namespace.
2. **L4 only, or one waypoint?** One waypoint on a single product service would demonstrate L7
   `AuthorizationPolicy` without meshing everything at L7.
3. **Default-deny allowances:** Admin-tier `ClusterNetworkPolicy` for 169.254.7.127/32 and 15008, or
   per-namespace rules? Must be decided together with the segmentation decision.
4. **Node-race mitigation:** rely on repair, or verify `startupTaints` on an Auto Mode NodePool plus
   the untaint controller? Needs a first-session experiment.
5. **Verification facts for the first cluster session (unverified today):**
   - Probes work under `DefaultDeny` with the allowance.
   - Pod Identity credentials work from an ambient pod.
   - FQDN `ApplicationNetworkPolicy` works with ztunnel DNS capture.
   - No SELinux denials on Bottlerocket with chart defaults.
6. **Support posture:** accept "demonstrated by AWS, not supported by AWS" (alternate-CNI wording) as
   a documented exception?

## Sources

- [S1] Istio releases (1.32.1, 2026-12-02) — https://github.com/istio/istio/releases/tag/1.32.1
- [S2] Istio 1.32.1 Helm charts: `manifests/charts/istio-cni` (values.yaml, rendered DaemonSet),
  `manifests/charts/ztunnel`, `manifests/charts/istio-control/istio-discovery/values.yaml` —
  https://github.com/istio/istio/tree/1.32.1/manifests/charts
- [S3] AWS Containers blog, "Better Together: Amazon EKS Auto Mode and Istio Ambient Mesh"
  (2026-06-09) — https://aws.amazon.com/blogs/containers/better-together-amazon-eks-auto-mode-and-istio-ambient-mesh/
- [S4] aws-samples/sample-istio-ambient-eks-automode, `terraform-blueprint/ambient/main.tf`
  (commit 03382bf) — https://github.com/aws-samples/sample-istio-ambient-eks-automode
- [S5] EKS User Guide, "Choose a service mesh mode for agents" —
  https://docs.aws.amazon.com/eks/latest/userguide/agents-mesh.html
- [S6] aws/containers-roadmap#2932, "Istio ambient mode support for Nitro Sandbox pods" —
  https://github.com/aws/containers-roadmap/issues/2932
- [S7] EKS User Guide, "Alternate CNI plugins" —
  https://docs.aws.amazon.com/eks/latest/userguide/alternate-cni-plugins.html
- [S8] EKS User Guide, "Use Network Policies with EKS Auto Mode" and "VPC Networking in EKS Auto
  Mode" — https://docs.aws.amazon.com/eks/latest/userguide/auto-net-pol.html,
  https://docs.aws.amazon.com/eks/latest/userguide/auto-networking.html
- [S9] Istio, "Platform-Specific Prerequisites" (ambient) —
  https://istio.io/latest/docs/ambient/install/platform-prerequisites/
- [S10] Istio, "Ambient and Kubernetes NetworkPolicy" —
  https://istio.io/latest/docs/ambient/usage/networkpolicy/
- [S11] Istio, "Application Requirements" (ports used by Istio) —
  https://istio.io/latest/docs/ops/deployment/application-requirements/
- [S12] EKS User Guide, "Security group requirements" —
  https://docs.aws.amazon.com/eks/latest/userguide/sec-group-reqs.html
- [S13] Kubernetes, "Pod Security Standards" (Baseline: HostPath volumes, capabilities) —
  https://kubernetes.io/docs/concepts/security/pod-security-standards/
- [S14] Istio, "Install the Istio CNI node agent" (privileges, repair, untaint controller) —
  https://istio.io/latest/docs/setup/additional-setup/cni/
- [S15] aws/aws-network-policy-agent#509 (policy with 169.254.7.127/32 and port 15008) —
  https://github.com/aws/aws-network-policy-agent/issues/509
- [S16] EKS User Guide, "Use IAM for agents with Istio in Amazon EKS" —
  https://docs.aws.amazon.com/eks/latest/userguide/pod-id-wi-istio.html
- [S17] EKS User Guide, "Give agents and workloads in EKS a verifiable identity with IAM for agents"
  (Considerations) — https://docs.aws.amazon.com/eks/latest/userguide/pod-identity-workload-identity.html
- [S18] Istio, "Use Layer 4 security policy" (ambient) —
  https://istio.io/latest/docs/ambient/usage/l4-policy/
- [S19] Solo.io, "Istio EKS add-on" — https://docs.solo.io/gloo-mesh-enterprise/latest/istio/eks_addon/
- [S20] Istio, "Ambient traffic redirection" —
  https://istio.io/latest/docs/ambient/architecture/traffic-redirection/
- [S21] istio/istio#56569, "failed to remount /: permission denied" on Bottlerocket —
  https://github.com/istio/istio/issues/56569
- [S22] istio/istio#55968, "Ambient: iptables inconsistently missing for pod(s) upon node reboot"
  (Bottlerocket tmpfs comment) — https://github.com/istio/istio/issues/55968
- [S23] Istio, "Amazon Elastic Kubernetes Service" platform setup —
  https://istio.io/latest/docs/setup/platform-setup/amazon-eks/
- [S24] EKS User Guide, "Create a Node Class" —
  https://docs.aws.amazon.com/eks/latest/userguide/create-node-class.html
- [S25] EKS User Guide, "Assign security groups to individual Pods in EKS Auto Mode" —
  https://docs.aws.amazon.com/eks/latest/userguide/auto-sgp.html
- [S26] istio/istio#60882, "Traffic bypasses ztunnel for existing pods after node reboot without
  drain" (`istioOwnedCNIConfig`) — https://github.com/istio/istio/issues/60882
- [S27] Istio, "Performance and Scalability" —
  https://istio.io/latest/docs/ops/deployment/performance-and-scalability/
- [S28] EKS User Guide, "Prevent Pods from being scheduled on accelerated nodes" (NodePool taint
  reconciliation) — https://docs.aws.amazon.com/eks/latest/userguide/ml-workload-taints.html
- [S29] Karpenter, "NodePools" (`startupTaints`) — https://karpenter.sh/docs/concepts/nodepools/
- [S30] EKS User Guide, "Create a Node Pool for EKS Auto Mode" (disruption defaults) —
  https://docs.aws.amazon.com/eks/latest/userguide/create-node-pool.html
