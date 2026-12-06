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
| Evidence date: | 2026-12-06 |
| Commit SHA: | `bd6dc9a9b87ee25ccf225e2d75496d512470798d9d93ec71ae330120d93f3f3d` |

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
only the path, not any `#anchor`.

Control titles are the benchmarks' own. CIS text beyond IDs and titles is licensed for private use
only and is not reproduced here.

## OWASP Kubernetes Top 10 2025

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| `OWASP-K8S-2025 K01` | Insecure Workload Configurations | planned | | | |
| `OWASP-K8S-2025 K02` | Overly Permissive Authorization Configurations | planned | | | Aspects: <br>AWS provisioner and personas, applied and checked live ([evidence](https://github.com/QuantumDancer/k8s-hardening-test/pull/56#issuecomment-7456234417)): the `k8sht-provisioner` role (ADR 0002) trusts only the sandbox's SSO `AdministratorAccess` role, so nothing else assumes it, and a persona signed in as the platform engineer can list EKS clusters but is denied `s3:ListAllMyBuckets`. Exception: it carries the `AdministratorAccess` managed policy, because the cluster units that set its real needs do not exist yet. Production alternative: a least-privilege policy scoped to what each unit creates. <br>Kubernetes RBAC, open: later increments. |
| `OWASP-K8S-2025 K03` | Secrets Management Failures | planned | | | |
| `OWASP-K8S-2025 K04` | Lack Of Cluster Level Policy Enforcement | planned | | | Aspects: <br>CI supply chain, done: SHA-pinned actions, checksum-locked tools, gitleaks, Scorecard and the `main` ruleset, verified by the [`check` job on `main`](https://github.com/QuantumDancer/k8s-hardening-test/actions/workflows/check.yml?query=branch%3Amain) (ADR 0008, #41, #44, #47). Renovate open: waits on SHA-256 support upstream (#45). <br>Image attestation, open: ADR 0012, increment 7 (#36). <br>Platform delivery, open: ADR 0007 and ADR 0008 (`main` ruleset, #47), partial by design. |
| `OWASP-K8S-2025 K05` | Missing Network Segmentation Controls | planned | | | |
| `OWASP-K8S-2025 K06` | Overly Exposed Kubernetes Components | planned | | | |
| `OWASP-K8S-2025 K07` | Misconfigured And Vulnerable Cluster Components | planned | | | |
| `OWASP-K8S-2025 K08` | Cluster-To-Cloud Lateral Movement | planned | | | |
| `OWASP-K8S-2025 K09` | Broken Authentication Mechanisms | planned | | | Aspects: <br>Human sign-in, applied and checked live ([evidence](https://github.com/QuantumDancer/k8s-hardening-test/pull/56#issuecomment-7456234417)): the six permission sets, one per Identity Center group so that each persona and team has its own role, cap sessions at 1 hour (`PT1H`), and Identity Center prompts for MFA at every sign-in (always-on), a console setting the API does not expose (ADR 0002, `docs/account-bootstrap.md` steps 9 and 10). The live check found it context-aware and the owner switched it; one persona signed in end to end with MFA. <br>Workload and cluster authentication, open: later increments. |
| `OWASP-K8S-2025 K10` | Inadequate Logging And Monitoring | planned | | | Aspects: <br>Provisioner alert, applied and proven live ([evidence](https://github.com/QuantumDancer/k8s-hardening-test/pull/56#issuecomment-7456234417)): an EventBridge rule in eu-central-1 and in us-east-1 publishes every assumption of the provisioner to an SNS topic that emails the owner (ADR 0014). The organization trail does feed the sandbox's EventBridge: one assumption through eu-central-1 gave `MatchedEvents` 1, `Invocations` 1, no `FailedInvocations`, and the email. The us-east-1 rule is applied but has not been exercised. <br>Cluster audit logging, open: later increments. |

## CIS-EKSAM-1.1.0 (target benchmark)

CIS Amazon Elastic Kubernetes Service (EKS) Auto Mode Benchmark v1.1.0.

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| `CIS-EKSAM-1.1.0 4.1.1` | Grant AmazonEKSClusterAdminPolicy only where full cluster administration is required | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.2` | Ensure access to Secrets is minimized and granted only where required | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.3` | Minimize wildcard use in Roles and ClusterRoles | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.4` | Minimize access to create pods | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.5` | Ensure that default service accounts are not actively used | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.6` | Ensure that Service Account Tokens are only mounted where necessary | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.7` | Standardize EKS cluster access by using access entries, policies, and permissions | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.8` | Limit use of the Bind, Impersonate and Escalate permissions in the Kubernetes cluster | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.9` | Grant persistent storage provisioning access only where StorageClasses and PersistentVolumeClaims are required | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.10` | Grant nodes/proxy access only to approved identities that require node-level access | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.11` | Restrict webhook configuration access to approved identities | planned | | | |
| `CIS-EKSAM-1.1.0 4.1.12` | Minimize access to the service account token creation | planned | | | |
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
| `CIS-EKSAM-1.1.0 5.1.2` | Enforce least privilege for ECR repositories storing EKS Auto Mode workload images | planned | | | |
| `CIS-EKSAM-1.1.0 5.1.3` | Restrict EKS Auto Mode Node IAM role to ECR pull-only permissions | planned | | | |
| `CIS-EKSAM-1.1.0 5.1.4` | Restrict EKS Auto Mode workload images to approved registries | planned | | | |
| `CIS-EKSAM-1.1.0 5.2.1` | Use dedicated service accounts for EKS Auto Mode workload identities | planned | | | |
| `CIS-EKSAM-1.1.0 5.3.1` | Encrypt EKS API data with customer managed KMS keys | planned | | | |
| `CIS-EKSAM-1.1.0 5.4.1` | Enable private EKS API access and restrict public access to approved CIDRs | planned | | | |
| `CIS-EKSAM-1.1.0 5.4.2` | Enable private only EKS API access and disable public endpoint access | planned | | | |
| `CIS-EKSAM-1.1.0 5.4.3` | Deploy EKS Auto Mode nodes only in private subnets | planned | | | |
| `CIS-EKSAM-1.1.0 5.4.4` | Use TLS certificates for EKS Auto Mode load balancer listeners | planned | | | |
| `CIS-EKSAM-1.1.0 5.5.1` | Use EKS access entries for IAM principal Kubernetes access | planned | | | |

## CIS-EKS-2.1.0 benchmark delta

CIS Amazon Elastic Kubernetes Service (EKS) Benchmark v2.1.0, only the rows where it asks for
something the Auto Mode benchmark does not (ADR 0009).

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| `CIS-EKS-2.1.0 2.1.1` | Enable EKS control plane logging | planned | | | |
| `CIS-EKS-2.1.0 3.1.1` | Ensure that the kubeconfig file permissions are set to 644 or more restrictive | planned | | | Evidence: kube-bench `eks-1.8.0` 3.1.1. Kubescape skips §3 from the CLI (`missing: KubeletInfo`). TODO: reconsider the Kubescape operator (ADR 0010), so that Kubescape assesses §3 itself. |
| `CIS-EKS-2.1.0 3.1.2` | Ensure that the kubeconfig file ownership is set to root:root | planned | | | Evidence: kube-bench `eks-1.8.0` 3.1.2. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.1.3` | Ensure that the kubelet configuration file has permissions set to 644 or more restrictive | planned | | | Evidence: kube-bench `eks-1.8.0` 3.1.3. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.1.4` | Ensure that the kubelet configuration file ownership is set to root:root | planned | | | Evidence: kube-bench `eks-1.8.0` 3.1.4. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.1` | Ensure kubelet anonymous authentication is disabled | planned | | | Evidence: kube-bench `eks-1.8.0` 3.2.1 and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.2` | Ensure kubelet authorization mode is set to Webhook | planned | | | Evidence: kube-bench `eks-1.8.0` 3.2.2 and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.3` | Ensure the kubelet X.509 client CA file is configured | planned | | | Evidence: kube-bench `eks-1.8.0` 3.2.3 and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.4` | Ensure the kubelet read-only port is disabled | planned | | | Evidence: kube-bench `eks-1.8.0` 3.2.4 and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.5` | Ensure the kubelet iptables utility chains are enabled | planned | | | Evidence: kube-bench `eks-1.8.0` 3.2.6 (crosswalk) and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.6` | Ensure the kubelet event recording QPS is set to an appropriate value | planned | | | Evidence: kube-bench `eks-1.8.0` 3.2.7 (crosswalk) and the kubelet config. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.7` | Ensure the kubelet client certificate rotation is enabled when client certificates are used | planned | | | Evidence: kube-bench `eks-1.8.0` 3.2.8 (crosswalk). TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 3.2.8` | Ensure serverTLSBootstrap and RotateKubeletServerCertificate are enabled | planned | | | Evidence: the kubelet config, `serverTLSBootstrap: true` with no feature gate turning RotateKubeletServerCertificate off, which is on by default. kube-bench `eks-1.8.0` 3.2.9 (crosswalk) reports FAIL, a false positive: it expects the feature gate set explicitly. Cross-check only: Bottlerocket's `apiclient report cis-k8s`, run by hand through `kubectl debug node`, passes the same check. TODO: Kubescape operator, as in 3.1.1. |
| `CIS-EKS-2.1.0 4.1.1` | Ensure that the cluster-admin role is only used where required | planned | | | |
| `CIS-EKS-2.1.0 4.1.9` | Minimize access to create persistent volumes | planned | | | |
| `CIS-EKS-2.1.0 4.1.10` | Minimize access to the proxy sub-resource of nodes | planned | | | |
| `CIS-EKS-2.1.0 4.1.11` | Minimize access to webhook configuration objects | planned | | | |
| `CIS-EKS-2.1.0 4.3.1` | Ensure VPC CNI network policy support is enabled | planned | | | |
