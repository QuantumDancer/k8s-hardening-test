# Coverage matrix

Every control the blueprint is measured against, in three sections. A control ends up either
implemented and cited by ID in a `# Controls:` comment, or recorded as an exception with a reason
(see `CLAUDE.md`). This document is parsed by the control-token cross-check, so the table format
below is a contract: keep the columns, and keep each Control cell exactly the citation token.

## Header

| Field | Value |
| --- | --- |
| OWASP Kubernetes Top 10, 2025 edition | [`0c37b0cc638ee0471481a4a736ebeb32d2640788`](https://github.com/OWASP/www-project-kubernetes-top-ten/tree/0c37b0cc638ee0471481a4a736ebeb32d2640788/2025/en/src) of `OWASP/www-project-kubernetes-top-ten` |
| CIS Amazon EKS Auto Mode Benchmark | v1.1.0, the target benchmark (ADR 0009) |
| CIS Amazon EKS Benchmark | v2.1.0, the benchmark delta only (ADR 0009) |
| Evidence date: | 2026-12-08 |
| Commit SHA: | `af93eb9e6f94094e34eed0f40f5ae0ef9d26039aef29708e891e5624f6833ca6` |

### v1.8.0 crosswalk

Kubescape's `cis-eks-t1.8.0` framework checks CIS Amazon EKS Benchmark v1.8.0, and its evidence
keeps that edition's IDs (ADR 0010). Each control's name starts with its v1.8.0 ID, as in
`C-0172` `CIS-3.2.1 ...`. A v1.8.0 ID maps to the row with the same ID: the `CIS-EKS-2.1.0` delta
row where one exists, otherwise the `CIS-EKSAM-1.1.0` row. Only the IDs where that rule does not
hold are listed. Sources: the control names in kubescape/regolibrary
`frameworks/cis-eks-t1.8.0.json` at the release pinned in `scripts/evidence.sh` (`v2.0.39`), and
kube-bench's `cfg/eks-1.8.0`, which numbers §3 the same way, compared by title with the rows below.

| v1.8.0 ID | Kubescape control | Target row | Why |
| --- | --- | --- | --- |
| 3.2.5 | `C-0176` | none | Streaming connection idle timeout; v2.1.0 has no such control, and the Auto Mode benchmark has no kubelet section. |
| 3.2.6 | `C-0178` | `CIS-EKS-2.1.0 3.2.5` | iptables utility chains; renumbered. |
| 3.2.7 | `C-0180` | `CIS-EKS-2.1.0 3.2.6` | Event recording QPS; renumbered. |
| 3.2.8 | `C-0181` | `CIS-EKS-2.1.0 3.2.7` | Client certificate rotation; renumbered. |
| 3.2.9 | `C-0183` | `CIS-EKS-2.1.0 3.2.8` | Kubelet server certificate rotation; renumbered, and v2.1.0 adds serverTLSBootstrap to it. |
| 5.4.4 | `C-0230` | `CIS-EKSAM-1.1.0 4.3.1` | Network policy enforcement moved to section 4; 5.4.4 is now the load balancer TLS control. |
| 5.4.5 | `C-0231` | `CIS-EKSAM-1.1.0 5.4.4` | TLS on load balancer listeners; renumbered. |

Statuses:

- `planned`: not yet built or assessed.
- `implemented`: built, cited by ID in code, and backed by evidence.
- `partial`: built for part of the control, with the gap named in Notes.
- `AWS-managed`: AWS operates the control; the claim is defended with evidence.
- `not applicable`: the control does not apply to this blueprint, with the reason in Notes.
- `exception`: deliberately not implemented, with the reason and the production-grade alternative
  in Notes.

Where holds zero or more repo-relative Markdown links separated by `<br>`. The cross-check reads
only the path, not any `#anchor`. Evidence links evidence files or pull request comments; an
`implemented` or `AWS-managed` row needs at least one, and each repo-relative target must exist.

Control titles are the benchmarks' own. CIS text beyond IDs and titles is licensed for private use
only and is not reproduced here.

## OWASP Kubernetes Top 10 2025

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| `OWASP-K8S-2025 K01` | Insecure Workload Configurations | planned | | | |
| `OWASP-K8S-2025 K02` | Overly Permissive Authorization Configurations | planned | | | Aspects: <br>AWS provisioner and personas, applied and checked live ([evidence](https://github.com/QuantumDancer/k8s-hardening-test/pull/56#issuecomment-7456234417)): the `k8sht-provisioner` role (ADR 0002) trusts only the sandbox's SSO `AdministratorAccess` role, so nothing else assumes it, and a persona signed in as the platform engineer can list EKS clusters but is denied `s3:ListAllMyBuckets`. Exception: it carries the `AdministratorAccess` managed policy, because the cluster units that set its real needs do not exist yet. Production alternative: a least-privilege policy scoped to what each unit creates. <br>EKS access entries, done (increment 2): only the provisioner's entry carries an access policy (`AmazonEKSClusterAdminPolicy`); each persona role has its own entry mapped to one RBAC group, and a persona's `kubectl` was refused (`Forbidden`, [checked live](https://github.com/QuantumDancer/k8s-hardening-test/pull/73#issuecomment-7461320489)) before RBAC grants anything ([eks-access-entries.json](evidence/aws/eks-access-entries.json), `CIS-EKSAM-1.1.0 4.1.1`, 5.5.1). <br>Kubernetes RBAC for the platform personas, built (increment 3, #85; live evidence at #90): the platform engineering group reads everything except Secrets and elevates by impersonating `platform-elevated` (`cluster-admin`), and the IT security group only reads ([platform/access](platform/access), `CIS-EKSAM-1.1.0 4.1.2`, 4.1.8). The `can-i` evidence is `evidence/kubectl/can-i-<group>.json`. Team roles are bound in increment 6, and the Argo CD capability's RBAC is open. |
| `OWASP-K8S-2025 K03` | Secrets Management Failures | planned | | | |
| `OWASP-K8S-2025 K04` | Lack Of Cluster Level Policy Enforcement | planned | | | Aspects: <br>CI supply chain, done: SHA-pinned actions, checksum-locked tools, gitleaks, Scorecard and the `main` ruleset, verified by the [`check` job on `main`](https://github.com/QuantumDancer/k8s-hardening-test/actions/workflows/check.yml?query=branch%3Amain) (ADR 0008, #41, #44, #47). Renovate open: waits on SHA-256 support upstream (#45). <br>Image attestation, open: ADR 0012, increment 7 (#36). <br>Platform delivery, open: ADR 0007 and ADR 0008 (`main` ruleset, #47), partial by design. |
| `OWASP-K8S-2025 K05` | Missing Network Segmentation Controls | planned | | | |
| `OWASP-K8S-2025 K06` | Overly Exposed Kubernetes Components | planned | | | Aspects: <br>API endpoint, done (increment 2): private access on and the public endpoint limited to the workstation's `/32` ([eks-cluster.json](evidence/aws/eks-cluster.json), `CIS-EKSAM-1.1.0 5.4.1`); private-only is an exception (5.4.2, ADR 0004). Nodes have no public IP ([nodes.json](evidence/node-probe/nodes.json), 5.4.3). <br>Workload exposure (ingress, services), open: later increments. |
| `OWASP-K8S-2025 K07` | Misconfigured And Vulnerable Cluster Components | planned | | | |
| `OWASP-K8S-2025 K08` | Cluster-To-Cloud Lateral Movement | planned | | | |
| `OWASP-K8S-2025 K09` | Broken Authentication Mechanisms | planned | | | Aspects: <br>Human sign-in, applied and checked live ([evidence](https://github.com/QuantumDancer/k8s-hardening-test/pull/56#issuecomment-7456234417)): the six permission sets, one per Identity Center group so that each persona and team has its own role, cap sessions at 1 hour (`PT1H`), and Identity Center prompts for MFA at every sign-in (always-on), a console setting the API does not expose (ADR 0002, `docs/account-bootstrap.md` steps 9 and 10). The live check found it context-aware and the owner switched it; one persona signed in end to end with MFA. <br>Workload and cluster authentication, open: later increments. |
| `OWASP-K8S-2025 K10` | Inadequate Logging And Monitoring | planned | | | Aspects: <br>Provisioner alert, applied and proven live ([evidence](https://github.com/QuantumDancer/k8s-hardening-test/pull/56#issuecomment-7456234417)): an EventBridge rule in eu-central-1 and in us-east-1 publishes every assumption of the provisioner to an SNS topic that emails the owner (ADR 0014). The organization trail does feed the sandbox's EventBridge: one assumption through eu-central-1 gave `MatchedEvents` 1, `Invocations` 1, no `FailedInvocations`, and the email. The us-east-1 rule is applied but has not been exercised. <br>Control plane logs, done (increment 2): all five log types, `audit` included, go to CloudWatch ([eks-cluster.json](evidence/aws/eks-cluster.json), `CIS-EKS-2.1.0 2.1.1`), and VPC flow logs deliver ([vpc-flow-logs.json](evidence/aws/vpc-flow-logs.json)). <br>Detections on those logs, open: increment 9. |

## CIS-EKSAM-1.1.0 (target benchmark)

CIS Amazon Elastic Kubernetes Service (EKS) Auto Mode Benchmark v1.1.0.

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| `CIS-EKSAM-1.1.0 4.1.1` | Grant AmazonEKSClusterAdminPolicy only where full cluster administration is required | implemented | [infra/modules/cluster/main.tf](infra/modules/cluster/main.tf)<br>[infra/modules/provisioner/main.tf](infra/modules/provisioner/main.tf) | [eks-access-entries.json](evidence/aws/eks-access-entries.json) | Of the seven access entries the cluster unit creates, only the provisioner's carries `AmazonEKSClusterAdminPolicy` (cluster scope); the six persona entries carry no access policy and get their rights from RBAC groups. The node role's and the EKS service-linked role's entries are EKS's own, with the policies EKS associates. [Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0185` (v1.8.0 4.1.1) fails on two built-in ClusterRoleBindings, `cluster-admin` to `system:masters` and EKS's `eks:addon-cluster-admin`; it reads RBAC, not access entries, and neither binding is the repo's. |
| `CIS-EKSAM-1.1.0 4.1.2` | Ensure access to Secrets is minimized and granted only where required | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | Increment 3 (#85): no persona role names `secrets`; `k8sht:read-no-secrets` aggregates `view`, which leaves them out, and is the most the IT security and (everyday) platform engineering groups hold. Only `platform-elevated` (`cluster-admin`, reached by impersonation) reads Secrets. Offline proof: `test/access-rbac.bats`. Staged `partial` until the live `can-i` files exist (#90): `mise run evidence` writes `evidence/kubectl/can-i-<group>.json`. |
| `CIS-EKSAM-1.1.0 4.1.3` | Minimize wildcard use in Roles and ClusterRoles | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | No wildcard in any role this repo defines (`test/access-rbac.bats`). The built-in `cluster-admin` is the one wildcard role, bound only to `platform-elevated`. Staged `partial` until the live evidence exists (#90); a Kubescape check of this control may still flag the built-in roles. |
| `CIS-EKSAM-1.1.0 4.1.4` | Minimize access to create pods | partial | [platform/access/team-roles.yaml](platform/access/team-roles.yaml) | | No persona or team role holds `create` on pods; the team lead may `delete` a pod. Elevation (`cluster-admin`) can create them. Team namespaces and their bindings come with increment 6. Staged `partial` until the live evidence exists (#90). |
| `CIS-EKSAM-1.1.0 4.1.5` | Ensure that default service accounts are not actively used | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.6` | Ensure that Service Account Tokens are only mounted where necessary | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.7` | Standardize EKS cluster access by using access entries, policies, and permissions | implemented | [infra/modules/cluster/main.tf](infra/modules/cluster/main.tf) | [eks-cluster.json](evidence/aws/eks-cluster.json)<br>[eks-access-entries.json](evidence/aws/eks-access-entries.json)<br>[Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0285` | Authentication mode `API`: access entries are the only way in, with no `aws-auth` ConfigMap. One entry per persona role and one for the provisioner; Kubescape `C-0285` passes. |
| `CIS-EKSAM-1.1.0 4.1.8` | Limit use of the Bind, Impersonate and Escalate permissions in the Kubernetes cluster | partial | [platform/access/bindings.yaml](platform/access/bindings.yaml) | | No role holds `bind` or `escalate`. `impersonate` is held once, by `k8sht:platform-engineer`, limited by `resourceNames` to the user and group `platform-elevated` (elevation, ADR 0002); the audit log records the person with the impersonated identity beside it. Staged `partial` until the live evidence exists (#90): `can-i-k8sht-platform-engineer.json`, and a rollout restart through elevation with the audit entry. |
| `CIS-EKSAM-1.1.0 4.1.9` | Grant persistent storage provisioning access only where StorageClasses and PersistentVolumeClaims are required | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | Personas read PersistentVolumes and StorageClasses and write neither. Staged `partial` until the live evidence exists (#90). |
| `CIS-EKSAM-1.1.0 4.1.10` | Grant nodes/proxy access only to approved identities that require node-level access | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | No persona role names `nodes/proxy`; only elevation reaches it. Staged `partial` until the live evidence exists (#90). |
| `CIS-EKSAM-1.1.0 4.1.11` | Restrict webhook configuration access to approved identities | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | Personas can `get`, `list` and `watch` webhook configurations, so that IT security can audit the admission setup, and cannot change them; only elevation writes. The ticket's wording ("holds ... webhook configurations") and spec story 15 disagree on read access; this follows story 15. Staged `partial` until the live evidence exists (#90). |
| `CIS-EKSAM-1.1.0 4.1.12` | Minimize access to the service account token creation | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | No persona role names `serviceaccounts/token`; only elevation can create tokens. Staged `partial` until the live evidence exists (#90). |
| `CIS-EKSAM-1.1.0 4.2.1` | Prevent workloads from running privileged containers | planned | | | |
| `CIS-EKSAM-1.1.0 4.2.2` | Prevent pods from sharing the host process ID namespace | planned | | | |
| `CIS-EKSAM-1.1.0 4.2.3` | Require workload pods to run with hostIPC set to false | planned | | | |
| `CIS-EKSAM-1.1.0 4.2.4` | Require workload pods to run with hostNetwork set to false | planned | | | |
| `CIS-EKSAM-1.1.0 4.2.5` | Require workload containers to set allowPrivilegeEscalation to false | planned | | | |
| `CIS-EKSAM-1.1.0 4.3.1` | Enable Network Policy enforcement for EKS Auto Mode | planned | | | |
| `CIS-EKSAM-1.1.0 4.3.2` | Restrict workload traffic with Kubernetes Network Policies | planned | | | |
| `CIS-EKSAM-1.1.0 4.4.1` | Mount secrets as files instead of environment variables | planned | | | |
| `CIS-EKSAM-1.1.0 4.4.2` | Use external secret storage for sensitive values | planned | | | |
| `CIS-EKSAM-1.1.0 4.5.1` | Use dedicated namespaces to separate workload boundaries | planned | | | |
| `CIS-EKSAM-1.1.0 4.5.2` | Avoid deploying workloads in the default namespace | planned | | | |
| `CIS-EKSAM-1.1.0 5.1.1` | Enable ECR enhanced scanning for EKS Auto Mode workload images | planned | | | |
| `CIS-EKSAM-1.1.0 5.1.2` | Enforce least privilege for ECR repositories storing EKS Auto Mode workload images | not applicable | | [Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0222` | Not applicable: no ECR repository stores workload images, since team images live outside ECR: AWS is torn down every session and CI never touches it (ADR 0012, "Considered Options"). [Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0222` (v1.8.0 5.1.2) still fails, but its result says nothing about ECR access: its rule (`ensure-aws-policies-are-present`, regolibrary v2.0.39) fails whenever Kubescape can read the account's IAM policy versions, without looking at any policy. Its single failed resource is the aggregate of every policy document in the account, with no failed path (verified 2026-12-08 from the untrimmed report). |
| `CIS-EKSAM-1.1.0 5.1.3` | Restrict EKS Auto Mode Node IAM role to ECR pull-only permissions | implemented | [infra/modules/cluster/main.tf](infra/modules/cluster/main.tf) | [eks-node-role-policies.json](evidence/aws/eks-node-role-policies.json)<br>[Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0223` | The node role carries `AmazonEKSWorkerNodeMinimalPolicy` and `AmazonEC2ContainerRegistryPullOnly` and no inline policy; Kubescape `C-0223` passes. |
| `CIS-EKSAM-1.1.0 5.1.4` | Restrict EKS Auto Mode workload images to approved registries | planned | | | |
| `CIS-EKSAM-1.1.0 5.2.1` | Use dedicated service accounts for EKS Auto Mode workload identities | planned | | | |
| `CIS-EKSAM-1.1.0 5.3.1` | Encrypt EKS API data with customer managed KMS keys | implemented | [infra/modules/cluster/main.tf](infra/modules/cluster/main.tf) | [eks-cluster.json](evidence/aws/eks-cluster.json)<br>[Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0066` | Envelope encryption of Secrets with the per-session customer-managed `eks-secrets` key (ADR 0013); Kubescape `C-0066` passes. The orphan check accepts the key while it is in `PendingDeletion` after a stop, as #62 proved the tagging API keeps listing it. |
| `CIS-EKSAM-1.1.0 5.4.1` | Enable private EKS API access and restrict public access to approved CIDRs | implemented | [infra/modules/cluster/main.tf](infra/modules/cluster/main.tf) | [eks-cluster.json](evidence/aws/eks-cluster.json)<br>[Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0227` | Private access on; public access limited to the workstation's `/32` (ADR 0004), checked against `confidential-values` at apply time. Kubescape `C-0227` passes. |
| `CIS-EKSAM-1.1.0 5.4.2` | Enable private only EKS API access and disable public endpoint access | exception | [infra/modules/cluster/main.tf](infra/modules/cluster/main.tf) | [eks-cluster.json](evidence/aws/eks-cluster.json)<br>[Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0228` | The public endpoint stays on, restricted to the workstation (5.4.1), because the workstation has no network path into the VPC; Kubescape `C-0228` fails accordingly. Production alternative: a private-only endpoint reached over a client VPN or Direct Connect (ADR 0004). |
| `CIS-EKSAM-1.1.0 5.4.3` | Deploy EKS Auto Mode nodes only in private subnets | implemented | [infra/modules/network/main.tf](infra/modules/network/main.tf)<br>[infra/modules/node-pools/main.tf](infra/modules/node-pools/main.tf) | [nodes.json](evidence/node-probe/nodes.json)<br>[nodeclasses.json](evidence/kubectl/nodeclasses.json)<br>[Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0229` | The NodeClass pins nodes to the two private subnets; the node probe found a node of each pool in a private subnet, with no public IP on the instance or its interfaces. Kubescape `C-0229` passes. |
| `CIS-EKSAM-1.1.0 5.4.4` | Use TLS certificates for EKS Auto Mode load balancer listeners | planned | | | |
| `CIS-EKSAM-1.1.0 5.5.1` | Use EKS access entries for IAM principal Kubernetes access | implemented | [infra/modules/cluster/main.tf](infra/modules/cluster/main.tf) | [eks-access-entries.json](evidence/aws/eks-access-entries.json)<br>[eks-cluster.json](evidence/aws/eks-cluster.json) | Every IAM principal reaches Kubernetes through an access entry (authentication mode `API`); each persona entry maps one role to one RBAC group with the default username. [Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0232` (v1.8.0 5.5.1, the IAM Authenticator wording) fails on 16 Kubernetes and EKS built-in Roles in `kube-system` and `kube-public`; that verdict does not apply to the v1.1.0 control, which is about access entries. |

## CIS-EKS-2.1.0 benchmark delta

CIS Amazon Elastic Kubernetes Service (EKS) Benchmark v2.1.0, only the rows where it asks for
something the Auto Mode benchmark does not (ADR 0009).

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| `CIS-EKS-2.1.0 2.1.1` | Enable EKS control plane logging | implemented | [infra/modules/cluster/main.tf](infra/modules/cluster/main.tf) | [eks-cluster.json](evidence/aws/eks-cluster.json)<br>[Kubescape](evidence/kubescape/cis-eks-t1.8.0.json) `C-0067` | All five control plane log types (`api`, `audit`, `authenticator`, `controllerManager`, `scheduler`) go to CloudWatch; Kubescape `C-0067` passes. Detections on them: increment 9. |
| `CIS-EKS-2.1.0 3.1.1` | Ensure that the kubeconfig file permissions are set to 644 or more restrictive | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | AWS-managed for all of §3: Auto Mode nodes run Bottlerocket images that AWS builds and configures, with no access to the node or its kubelet config. Evidence: kube-bench `eks-1.8.0` 3.1.1, run on a node of each session. Kubescape skips §3 from the CLI (`missing: KubeletInfo`). TODO: reconsider the Kubescape operator (ADR 0010), so that Kubescape assesses §3 itself. |
| `CIS-EKS-2.1.0 3.1.2` | Ensure that the kubeconfig file ownership is set to root:root | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.1.2. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.1.3` | Ensure that the kubelet configuration file has permissions set to 644 or more restrictive | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.1.3. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.1.4` | Ensure that the kubelet configuration file ownership is set to root:root | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.1.4. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.1` | Ensure kubelet anonymous authentication is disabled | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.2.1 and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.2` | Ensure kubelet authorization mode is set to Webhook | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.2.2 and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.3` | Ensure the kubelet X.509 client CA file is configured | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.2.3 and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.4` | Ensure the kubelet read-only port is disabled | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.2.4 and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.5` | Ensure the kubelet iptables utility chains are enabled | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.2.6 (crosswalk) and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.6` | Ensure the kubelet event recording QPS is set to an appropriate value | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.2.7 (crosswalk) and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.7` | Ensure the kubelet client certificate rotation is enabled when client certificates are used | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: kube-bench `eks-1.8.0` 3.2.8 (crosswalk). TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.8` | Ensure serverTLSBootstrap and RotateKubeletServerCertificate are enabled | AWS-managed | [scripts/evidence.sh](scripts/evidence.sh) | [eks-1.8.0-node.json](evidence/kube-bench/eks-1.8.0-node.json)<br>[kubelet-config.json](evidence/kube-bench/kubelet-config.json) | Evidence: the kubelet config, `serverTLSBootstrap: true` with no feature gate turning RotateKubeletServerCertificate off, which is on by default. kube-bench `eks-1.8.0` 3.2.9 (crosswalk) reports FAIL, a false positive: it expects the feature gate set explicitly. Cross-check only: Bottlerocket's `apiclient report cis-k8s`, run by hand through `kubectl debug node`, passes the same check. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 4.1.1` | Ensure that the cluster-admin role is only used where required | partial | [platform/access/bindings.yaml](platform/access/bindings.yaml) | | The only binding this repo makes to `cluster-admin` is the group `platform-elevated`, reached only by impersonation; the provisioner's rights come from its access entry (`CIS-EKSAM-1.1.0 4.1.1`). Staged `partial` until the live evidence exists (#90). |
| `CIS-EKS-2.1.0 4.1.9` | Minimize access to create persistent volumes | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | As `CIS-EKSAM-1.1.0 4.1.9`: personas only read PersistentVolumes. Staged `partial` (#90). |
| `CIS-EKS-2.1.0 4.1.10` | Minimize access to the proxy sub-resource of nodes | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | As `CIS-EKSAM-1.1.0 4.1.10`. Staged `partial` (#90). |
| `CIS-EKS-2.1.0 4.1.11` | Minimize access to webhook configuration objects | partial | [platform/access/read-no-secrets.yaml](platform/access/read-no-secrets.yaml) | | As `CIS-EKSAM-1.1.0 4.1.11`: read-only for personas. Staged `partial` (#90). |
| `CIS-EKS-2.1.0 4.3.1` | Ensure VPC CNI network policy support is enabled | planned | | | |
