# Benchmark editions and control catalogs

Research for issue #2 ("Pin benchmark editions and control catalogs"), done 2026-12-05.

**Question.** Which editions of the OWASP Kubernetes Top 10 and the CIS Amazon EKS Benchmark are current,
what are their control IDs and titles, who is responsible for each CIS recommendation, which are automated
or manual, which tools produce evidence for that exact version, and how each OWASP item maps to concrete
mechanisms and tooling?

## Answer in brief

- **OWASP Kubernetes Top 10: the 2025 edition is the latest.** The official repo has only `2022/` and
  `2025/`. It has no releases or tags, so the 2025 edition is a living document. Its draft landed on
  2026-03-05 and content PRs were still merging on 2026-11-18. Cite items as `OWASP-K8s-2025-K0n` and pin
  the repo commit when evidence is committed.
- **CIS Amazon EKS Benchmark: v2.1.0 is the latest.** CIS lists it on its Kubernetes benchmark page, and
  CIS-CAT Assessor v4.68.0 added it on 2026-11-02. CIS also publishes a separate **CIS Amazon EKS Auto Mode
  Benchmark**: v1.0.0 came out in May 2026 and v1.1.0 is current. The recommendation lists for v2.1.0 and
  for Auto Mode are not publicly readable. They sit behind CIS WorkBench registration, and no open-source
  tool implements either yet.
- **No tool produces evidence for the current CIS version.** Tool support stops at **v1.8.0**
  (k8s 1.32–1.34): kube-bench `eks-1.8.0` and Kubescape `cis-eks-t1.8.0`. A kube-bench PR for **v2.0.0**
  (k8s 1.34–1.35) is open and unmerged (aquasecurity/kube-bench#2158). Prowler and Security Hub CSPM have
  no CIS EKS framework at all. Meanwhile EKS standard support is **1.35, 1.36 and 1.37**, so the newest
  benchmark with tool support (1.8.0) covers only extended-support Kubernetes versions.
- **Control IDs are not stable across versions.** From v1.8.0 to v2.0.0, 2.1.2 and 3.2.5 are dropped,
  3.2.6–3.2.9 shift down by one, and 5.4.4/5.4.5 merge into a single 5.4.4. A code comment must therefore
  carry the version, for example `CIS-EKS-1.8.0 4.2.1`.
- **Responsibility split.** CIS EKS Section 1 (control plane components) is empty because AWS manages it.
  Section 2 (control plane logging) is the customer's to switch on. Section 3 (worker nodes) is the
  customer's on EC2 managed or self-managed nodes. On Auto Mode and Fargate, AWS manages the nodes, which
  is why CIS publishes the separate Auto Mode benchmark. Section 4 (in-cluster policies) and Section 5
  (AWS managed-service configuration) are the customer's.
- **No tool maps findings to the OWASP K8s Top 10.** Kubescape, Prowler, kube-bench and Security Hub all
  lack an OWASP framework. The OWASP→control mapping has to be authored by us, in the coverage matrix.
  OWASP's own pages point to CIS sections, so an OWASP item can be evidenced through the CIS controls
  mapped to it.

## Sources and trust levels

| Source | What it establishes | Trust |
|---|---|---|
| [OWASP/www-project-kubernetes-top-ten](https://github.com/OWASP/www-project-kubernetes-top-ten), `index.md`, `2025/en/src/*.md` (HEAD 2026-11-18) and [kubernetes-top10.owasp.org](https://kubernetes-top10.owasp.org/) | OWASP editions, item IDs and titles, prevention guidance | Primary |
| [CIS Benchmarks June 2026 update](https://www.cisecurity.org/insights/blog/cis-benchmarks-june-2026-update) | EKS v2.0.0 (k8s 1.34 & 1.35) and EKS Auto Mode v1.0.0 published | Primary (CIS) |
| [CIS Kubernetes benchmark page](https://www.cisecurity.org/benchmark/kubernetes) | Current versions: EKS **2.1.0** and EKS Auto Mode **1.1.0** | Primary (CIS) |
| [CIS-CAT Pro Assessor change log](https://ciscat-assessor.docs.cisecurity.org/en/latest/Change%20Log/) | Release history: EKS 1.0.1 (2020-10) … 1.8.0 (2025-11-20), 2.0.0 (2026-05-28), 2.1.0 (2026-11-02), Auto Mode 1.0.0 / 1.1.0 | Primary (CIS) |
| kube-bench [`cfg/eks-1.8.0/*.yaml`](https://github.com/aquasecurity/kube-bench/tree/main/cfg/eks-1.8.0), `cmd/util.go`, `job-eks.yaml`, `docs/asff.md` (main @ `acf34ec`, 2026-11-30) | v1.8.0 IDs, titles and Automated/Manual status (the titles carry the CIS suffix); what kube-bench actually automates | **Secondary**: a transcription of the CIS PDF, which is behind registration |
| kube-bench PR [#2158](https://github.com/aquasecurity/kube-bench/pull/2158) `cfg/eks-2.0.0/*.yaml` (open, community author, reviewer asked whether checks were validated) | v2.0.0 IDs and titles | **Secondary, unmerged**: titles may be paraphrased |
| Kubescape [`regolibrary/frameworks/cis-eks-t1.8.0.json`](https://github.com/kubescape/regolibrary/tree/master/frameworks) | Cross-check of v1.8.0 IDs and titles; Kubescape coverage | Secondary |
| Prowler [`prowler/compliance/{kubernetes,aws}`](https://github.com/prowler-cloud/prowler/tree/master/prowler/compliance) and `providers/aws/services/eks` | Which frameworks Prowler ships | Primary for Prowler |
| AWS docs: [vulnerability analysis](https://docs.aws.amazon.com/eks/latest/userguide/configuration-vulnerability-analysis.html), [Auto Mode CIS report](https://docs.aws.amazon.com/eks/latest/userguide/auto-cis.html), [envelope encryption](https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html), [k8s versions](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html), [Security Hub EKS controls](https://docs.aws.amazon.com/securityhub/latest/userguide/eks-controls.html), [Security Hub standards](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-reference.html) | Responsibility, EKS defaults, Security Hub coverage | Primary (AWS) |

I did not read the CIS PDFs. Every CIS ID and title below comes from the kube-bench and Kubescape
transcriptions. Before an ID goes into code, check it against the PDF from CIS WorkBench (free
registration).

---

## 1. OWASP Kubernetes Top 10

### Editions

| Edition | Status | Source |
|---|---|---|
| **2025** | Current. The site says "2025 Top 10 Risks now available. Feedback welcome." The draft was created 2026-03-05 and is still being edited (K01, K04, K06 and K10 PRs merged 2026-11-18). No release tag exists. | `index.md`, repo commits |
| 2022 | Previous edition, still published. | `index.md` |

Because there are no release tags, the 2025 text can still change under the same item IDs. A coverage
matrix should record the OWASP repo commit it was written against.

### 2025 items, mechanisms, and CIS cross-references

The "mechanisms" column lists what the OWASP page's *How to prevent* section names (quoted or closely
paraphrased). The CIS EKS column is our mapping, with IDs taken from v1.8.0.

| ID | Title (verbatim) | Mechanisms OWASP names | CIS EKS 1.8.0 cross-ref |
|---|---|---|---|
| K01 | Insecure Workload Configurations | `securityContext`: `runAsUser`/`runAsGroup` (non-root), `hostUsers: false` (user namespaces), `capabilities.drop: [ALL]`, `allowPrivilegeEscalation: false`, `privileged: false`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken: false`, `seccompProfile: RuntimeDefault` (or kubelet `seccompDefault: true`), resource requests/limits plus `LimitRange`/`ResourceQuota`; no host namespaces | 4.2.1–4.2.5, 4.1.6 |
| K02 | Overly Permissive Authorization Configurations | Least-privilege RBAC: avoid `cluster-admin` and broad built-in roles, no LIST/WATCH on secrets, restrict `nodes/proxy`, `escalate`/`bind`/`impersonate`, PATCH on namespaces; audit third-party "shadow RBAC" and ClusterRole aggregation; use a single authorizer; JIT/time-bound elevation recorded via GitOps | 4.1.1–4.1.4, 4.1.7–4.1.12, 5.5.1 |
| K03 | Secrets Management Failures | No secrets in images, ConfigMaps, env vars, repos or logs; strict RBAC on Secrets; etcd encryption at rest; prefer external stores (External Secrets Operator) and workload identity federation; automate rotation; TokenRequest API for SA tokens | 4.1.2, 4.4.1, 4.4.2, 5.3.1 |
| K04 | Lack Of Cluster Level Policy Enforcement | Pod Security Admission namespace labels (enforce/audit/warn), ValidatingAdmissionPolicy (CEL), admission webhooks (OPA Gatekeeper, Kyverno, Kubewarden), e.g. registry allow-lists; admission logs to SIEM; roll out in audit/warn first | 4.2.x (PSS), 5.1.4, 4.1.11 |
| K05 | Missing Network Segmentation Controls | NetworkPolicy default-deny (ingress and egress) in every namespace, then allow-lists; a CNI that enforces policy; avoid `hostNetwork`; host-level policies where the CNI supports them | 4.3.1, 4.3.2, 5.4.4 |
| K06 | Overly Exposed Kubernetes Components | Restrict API server access to trusted networks (managed-provider endpoint controls); kubelet not internet-exposed; kubelet `anonymous.enabled: false`, `authorization.mode: Webhook`, `readOnlyPort: 0`; limit API server anonymous access (`AuthenticationConfiguration`); etcd behind mTLS | 5.4.1, 5.4.2, 5.4.3, 3.2.1, 3.2.2, 3.2.4 |
| K07 | Misconfigured And Vulnerable Cluster Components | Harden per the CIS benchmark (tooling such as Kubescape); hardened container-optimized node OS (Bottlerocket named); patch within the support lifecycle | Section 3 (all); EKS version currency (Security Hub EKS.2/EKS.9) |
| K08 | Cluster To Cloud Lateral Movement | Workload-scoped cloud identity (**EKS Pod Identity or IRSA**); block pods from IMDS (169.254.169.254) with NetworkPolicy; IMDSv2; no static cloud credentials; runtime detection (Falco, Tetragon) | 5.2.1, 5.1.3 |
| K09 | Broken Authentication Mechanisms | External IdP/OIDC/structured authentication; no client certificates for humans (break-glass only); MFA via the IdP; short-lived tokens (TokenRequest, `kubectl create token --duration`); no RBAC grants to `system:unauthenticated`; no default SA tokens | 4.1.5, 4.1.6, 4.1.7, 5.5.1, 3.2.1, 3.2.3 |
| K10 | Inadequate Logging And Monitoring | Enable and retain API audit logs (on managed services, enable and export them explicitly); log secrets/tokens at `Metadata` only; record CSR and token creation, exec/attach/portforward, `nodes/proxy`, RBAC and webhook changes; ship logs off the control plane; alert on cluster-admin bindings, `system:anonymous`, etc.; node and workload logs; runtime detection (Falco) | 2.1.1, 2.1.2 |

The 2022 edition, for reference: K01 Insecure Workload Configurations, K02 Supply Chain Vulnerabilities,
K03 Overly Permissive RBAC Configurations, K04 Lack of Centralized Policy Enforcement, K05 Inadequate
Logging and Monitoring, K06 Broken Authentication Mechanisms, K07 Missing Network Segmentation Controls,
K08 Secrets Management Failures, K09 Misconfigured Cluster Components, K10 Outdated and Vulnerable
Kubernetes Components.

**Changes from 2022 to 2025 that matter here:**

- *Supply Chain Vulnerabilities* (2022 K02) has no 2025 item of its own. Image provenance is now mentioned
  only in passing under K04 ("restricting which container registry images can be pulled from"). The map's
  image-provenance area therefore has no direct OWASP 2025 anchor. It can cite K04 or CIS 5.1.x, or record
  supply chain as a project addition.
- 2022 K09 and K10 merged into 2025 K07.
- K06 (exposed components) and K08 (cluster-to-cloud lateral movement) are new. K08 names EKS Pod
  Identity/IRSA and IMDS blocking explicitly.

### Tool mappings to OWASP

**None found.** The evidence:

- Kubescape's regolibrary frameworks are `cis-eks-t1.7.0`, `cis-eks-t1.8.0`, `cis-v1.10.0`,
  `cis-v1.12.0`, `nsaframework`, `mitre`, `soc2`, `armobest`, `devopsbest`, `security` and others. There is
  no OWASP framework, and a code search for "OWASP" in the kubescape org found only unrelated docs.
- Prowler's compliance files contain no OWASP Kubernetes framework; its "owasp" hits are WAF checks.
- kube-bench and Security Hub CSPM have none either.
- The only mapping found is an informal 2022 community gist mapping the 2022 edition to Trivy checks. It is
  outdated and not authoritative.

Evidence for an OWASP item must therefore be composed: our coverage matrix maps each Kxx to CIS
IDs, policy-engine rules, and AWS-side checks, and those produce the evidence.

---

## 2. CIS Amazon EKS Benchmark

### Versions

| Version | Released (CIS-CAT) | k8s versions | Tool support |
|---|---|---|---|
| **2.1.0** (current) | 2026-11-02 | not verified (presumably 1.35+) | **none** |
| 2.0.0 | 2026-05-28 | 1.34, 1.35 | kube-bench PR #2158 (open, unmerged) |
| **1.8.0** | 2025-11-20 | 1.32, 1.33, 1.34 | kube-bench `eks-1.8.0`; Kubescape `cis-eks-t1.8.0` |
| 1.7.0 | 2025-05-29 | (kube-bench maps 1.29–1.31) | kube-bench `eks-1.7.0`; Kubescape `cis-eks-t1.7.0` |
| Auto Mode 1.1.0 (current) / 1.0.0 | 2026-11-02 / 2026-05-28 | not verified | **none** |

EKS versions on 2026-12-05: standard support **1.37, 1.36, 1.35**; extended support 1.34, 1.33, 1.32.
Security Hub control EKS.2 fails on any version below 1.35. Running a 1.34 cluster to match a
tool-supported benchmark costs extended-support fees and fails EKS.2.

### Responsibility model

The EKS user guide says the CIS EKS benchmark "is applicable to Amazon EC2 nodes (both managed and
self-managed) where you are responsible for security configurations of Kubernetes components" and
"consists of four sections; control plane logging configuration, node security configurations, policies,
and managed services". The numbered sections are 2–5. Section 1 exists only as an empty header (kube-bench
`master.yaml` has no checks).

| Section | Owner | Notes |
|---|---|---|
| 1 Control Plane Components | **AWS** | No recommendations; AWS manages the API server, etcd, scheduler and controller manager. |
| 2 Control Plane Configuration (logging) | **Customer** | Enabling control-plane log types is a cluster setting the customer owns; the audit policy itself is AWS's. |
| 3 Worker Nodes | **Customer** on EC2 managed/self-managed nodes; **AWS** on Auto Mode/Fargate | With Auto Mode, AWS owns the node OS (Bottlerocket) and kubelet config. That is why CIS publishes a separate Auto Mode benchmark. AWS documents node-level CIS evidence for Auto Mode via `apiclient report cis` (CIS **Bottlerocket** Benchmark), not kube-bench. |
| 4 Policies | **Customer** | In-cluster RBAC, PSS, NetworkPolicy, secrets, namespaces. |
| 5 Managed Services | **Customer** | Configuration of AWS services: ECR, IAM, KMS, endpoint and networking, access entries. |

Two EKS defaults matter for Section 5. Since k8s 1.28, EKS envelope-encrypts **all** API data with an
AWS-owned KMS key by default, with an optional customer-managed key. CIS 5.3.1 asks specifically for a
customer-managed key, which costs $1/month plus requests.

### Status column: CIS assessment status vs. tool automation

- **CIS status** is the "(Automated)" or "(Manual)" suffix CIS puts in each title. It says whether the
  audit procedure *can* be automated.
- **kube-bench** is what kube-bench's YAML actually does: `scored` means it runs an audit command, while
  `manual` means it only prints instructions.
- **Kubescape** gives the Kubescape control ID for v1.8.0.

The two do differ. kube-bench treats every Section 5 recommendation as manual, because they need AWS API
calls.

### v1.8.0 control list (kube-bench `cfg/eks-1.8.0`, cross-checked with Kubescape)

Count: 50 in kube-bench and 49 in Kubescape, which has no 2.1.2. The authoritative count needs the PDF.

| ID | Title | CIS status | kube-bench | Kubescape | Owner |
|---|---|---|---|---|---|
| **2.1** | **Logging** | | | | |
| 2.1.1 | Enable audit Logs | Manual | manual | C-0067 | Customer |
| 2.1.2 | Ensure audit logs are collected and managed | Manual | manual | — | Customer |
| **3.1** | **Worker Node Configuration Files** | | | | |
| 3.1.1 | Ensure that the kubeconfig file permissions are set to 644 or more restrictive | Automated | scored | C-0238 | Customer (EC2 nodes) |
| 3.1.2 | Ensure that the kubelet kubeconfig file ownership is set to root:root | Automated | scored | C-0167 | Customer (EC2 nodes) |
| 3.1.3 | Ensure that the kubelet configuration file has permissions set to 644 or more restrictive | Automated | scored | C-0235 | Customer (EC2 nodes) |
| 3.1.4 | Ensure that the kubelet configuration file ownership is set to root:root | Automated | scored | C-0171 | Customer (EC2 nodes) |
| **3.2** | **Kubelet** | | | | |
| 3.2.1 | Ensure that the Anonymous Auth is Not Enabled | Automated | scored | C-0172 | Customer (EC2 nodes) |
| 3.2.2 | Ensure that the --authorization-mode argument is not set to AlwaysAllow | Automated | scored | C-0173 | Customer (EC2 nodes) |
| 3.2.3 | Ensure that a Client CA File is Configured | Automated | scored | C-0174 | Customer (EC2 nodes) |
| 3.2.4 | Ensure that the --read-only-port is disabled | Automated | scored | C-0175 | Customer (EC2 nodes) |
| 3.2.5 | Ensure that the --streaming-connection-idle-timeout argument is not set to 0 | Automated | scored | C-0176 | Customer (EC2 nodes) |
| 3.2.6 | Ensure that the --make-iptables-util-chains argument is set to true | Automated | scored | C-0178 | Customer (EC2 nodes) |
| 3.2.7 | Ensure that the --eventRecordQPS argument is set to 0 or a level which ensures appropriate event capture | Automated | scored | C-0180 | Customer (EC2 nodes) |
| 3.2.8 | Ensure that the --rotate-certificates argument is not present or is set to true | Automated | scored | C-0181 | Customer (EC2 nodes) |
| 3.2.9 | Ensure that the RotateKubeletServerCertificate argument is set to true | Automated | scored | C-0183 | Customer (EC2 nodes) |
| **4.1** | **RBAC and Service Accounts** | | | | |
| 4.1.1 | Ensure that the cluster-admin role is only used where required | Automated | scored | C-0185 | Customer |
| 4.1.2 | Minimize access to secrets | Automated | scored | C-0186 | Customer |
| 4.1.3 | Minimize wildcard use in Roles and ClusterRoles | Automated | scored | C-0187 | Customer |
| 4.1.4 | Minimize access to create pods | Automated | scored | C-0188 | Customer |
| 4.1.5 | Ensure that default service accounts are not actively used. | Automated | scored | C-0189 | Customer |
| 4.1.6 | Ensure that Service Account Tokens are only mounted where necessary | Automated | scored | C-0190 | Customer |
| 4.1.7 | Cluster Access Manager API to streamline and enhance the management of access controls within EKS clusters | Manual | manual | C-0285 | Customer |
| 4.1.8 | Limit use of the Bind, Impersonate and Escalate permissions in the Kubernetes cluster | Manual | manual | C-0191 | Customer |
| 4.1.9 | Minimize access to create PersistentVolume objects | Manual | manual | C-0278 | Customer |
| 4.1.10 | Minimize access to the proxy sub-resource of Node objects | Manual | manual | C-0279 | Customer |
| 4.1.11 | Minimize access to webhook configuration objects | Manual | manual | C-0281 | Customer |
| 4.1.12 | Minimize access to the service account token creation | Manual | manual | C-0282 | Customer |
| **4.2** | **Pod Security Standards** | | | | |
| 4.2.1 | Minimize the admission of privileged containers | Automated | scored | C-0193 | Customer |
| 4.2.2 | Minimize the admission of containers wishing to share the host process ID namespace | Automated | scored | C-0194 | Customer |
| 4.2.3 | Minimize the admission of containers wishing to share the host IPC namespace | Automated | scored | C-0195 | Customer |
| 4.2.4 | Minimize the admission of containers wishing to share the host network namespace | Automated | scored | C-0196 | Customer |
| 4.2.5 | Minimize the admission of containers with allowPrivilegeEscalation | Automated | scored | C-0197 | Customer |
| **4.3** | **CNI Plugin** | | | | |
| 4.3.1 | Ensure CNI plugin supports network policies | Manual | manual | C-0205 | Customer |
| 4.3.2 | Ensure that all Namespaces have Network Policies defined | Automated | scored | C-0206 | Customer |
| **4.4** | **Secrets Management** | | | | |
| 4.4.1 | Prefer using secrets as files over secrets as environment variables | Automated | scored | C-0207 | Customer |
| 4.4.2 | Consider external secret storage | Manual | manual | C-0234 | Customer |
| **4.5** | **General Policies** | | | | |
| 4.5.1 | Create administrative boundaries between resources using namespaces | Manual | manual | C-0209 | Customer |
| 4.5.2 | The default namespace should not be used | Automated | scored | C-0212 | Customer |
| **5.1** | **Image Registry and Image Scanning** | | | | |
| 5.1.1 | Ensure Image Vulnerability Scanning using Amazon ECR image scanning or a third party provider | Manual | manual | C-0221 | Customer |
| 5.1.2 | Minimize user access to Amazon ECR | Manual | manual | C-0222 | Customer |
| 5.1.3 | Minimize cluster access to read-only for Amazon ECR | Manual | manual | C-0223 | Customer |
| 5.1.4 | Minimize Container Registries to only those approved | Manual | manual | C-0078 | Customer |
| **5.2** | **Identity and Access Management (IAM)** | | | | |
| 5.2.1 | Prefer using dedicated Amazon EKS Service Accounts | Manual | manual | C-0225 | Customer |
| **5.3** | **AWS EKS Key Management Service** | | | | |
| 5.3.1 | Ensure Kubernetes Secrets are encrypted using Customer Master Keys (CMKs) managed in AWS KMS | Manual | manual | C-0066 | Customer |
| **5.4** | **Cluster Networking** | | | | |
| 5.4.1 | Restrict Access to the Control Plane Endpoint | Manual | manual | C-0227 | Customer |
| 5.4.2 | Ensure clusters are created with Private Endpoint Enabled and Public Access Disabled | Manual | manual | C-0228 | Customer |
| 5.4.3 | Ensure clusters are created with Private Nodes | Manual | manual | C-0229 | Customer |
| 5.4.4 | Ensure Network Policy is Enabled and set as appropriate | Manual | manual | C-0230 | Customer |
| 5.4.5 | Encrypt traffic to HTTPS load balancers with TLS certificates | Manual | manual | C-0231 | Customer |
| **5.5** | **Authentication and Authorization** | | | | |
| 5.5.1 | Manage Kubernetes RBAC users with AWS IAM Authenticator for Kubernetes or Upgrade to AWS CLI v1.16.156 or greater | Manual | manual | C-0232 | Customer |

v1.8.0 vs v1.7.0: kube-bench's 1.8.0 adds 4.1.9–4.1.12. All other titles are identical.

### v2.0.0 control list (kube-bench PR #2158, unmerged; titles may be paraphrased)

47 recommendations. Each title's suffix is the CIS status; "kb" is what the PR's kube-bench config does.

| ID | Title | CIS status | kb |
|---|---|---|---|
| 2.1.1 | Enable EKS control plane logging | Automated | manual |
| 3.1.1 | Ensure that the kubeconfig file permissions are set to 644 or more restrictive | Automated | scored |
| 3.1.2 | Ensure that the kubeconfig file ownership is set to root:root | Automated | scored |
| 3.1.3 | Ensure that the kubelet configuration file has permissions set to 644 or more restrictive | Automated | scored |
| 3.1.4 | Ensure that the kubelet configuration file ownership is set to root:root | Automated | scored |
| 3.2.1 | Ensure kubelet anonymous authentication is disabled | Automated | scored |
| 3.2.2 | Ensure kubelet authorization mode is set to Webhook | Automated | scored |
| 3.2.3 | Ensure the kubelet X.509 client CA file is configured | Automated | scored |
| 3.2.4 | Ensure the kubelet read-only port is disabled | Automated | scored |
| 3.2.5 | Ensure the kubelet iptables utility chains are enabled | Automated | scored |
| 3.2.6 | Ensure the kubelet event recording QPS is set to an appropriate value | Automated | scored |
| 3.2.7 | Ensure the kubelet client certificate rotation is enabled | Automated | scored |
| 3.2.8 | Ensure serverTLSBootstrap and RotateKubeletServerCertificate are enabled | Automated | scored |
| 4.1.1 | Ensure that the cluster-admin role is only used where required | Manual | scored |
| 4.1.2 | Ensure access to Secrets is minimized and granted only where required | Manual | scored |
| 4.1.3 | Minimize wildcard use in Roles and ClusterRoles | Manual | scored |
| 4.1.4 | Minimize access to create pods | Manual | scored |
| 4.1.5 | Ensure that default service accounts are not actively used. | Automated | scored |
| 4.1.6 | Ensure that Service Account Tokens are only mounted where necessary | Automated | scored |
| 4.1.7 | Standardize EKS cluster access by using access entries, policies, and scoped permissions | Automated | scored |
| 4.1.8 | Limit use of the Bind, Impersonate and Escalate permissions in the Kubernetes cluster | Manual | manual |
| 4.1.9 | Minimize access to create persistent volumes | Manual | manual |
| 4.1.10 | Minimize access to the proxy sub-resource of nodes | Manual | manual |
| 4.1.11 | Minimize access to webhook configuration objects | Manual | manual |
| 4.1.12 | Minimize access to the service account token creation | Manual | manual |
| 4.2.1 | Minimize the admission of privileged containers | Automated | scored |
| 4.2.2 | Minimize the admission of containers wishing to share the host process ID namespace | Automated | scored |
| 4.2.3 | Minimize the admission of containers wishing to share the host IPC namespace | Automated | scored |
| 4.2.4 | Minimize the admission of containers wishing to share the host network namespace | Automated | scored |
| 4.2.5 | Minimize the admission of containers with allowPrivilegeEscalation | Automated | scored |
| 4.3.1 | Ensure VPC CNI network policy support is enabled | Automated | scored |
| 4.3.2 | Ensure required workloads are covered by Kubernetes network policies | Manual | manual |
| 4.4.1 | Prefer exposing secrets as mounted files rather than environment variables | Automated | scored |
| 4.4.2 | Consider external secret storage | Manual | manual |
| 4.5.1 | Create administrative boundaries between resources using namespaces | Manual | manual |
| 4.5.2 | The default namespace should not be used | Automated | scored |
| 5.1.1 | Ensure Image Vulnerability Scanning using Amazon ECR image scanning or a third party provider | Automated | manual |
| 5.1.2 | Ensure least-privilege access is enforced for Amazon ECR repositories used by EKS workloads | Manual | manual |
| 5.1.3 | Restrict ECR access for EKS runtime identities to pull-only permissions | Manual | manual |
| 5.1.4 | Allow only approved container registries for images used by EKS workloads | Manual | manual |
| 5.2.1 | Prefer using dedicated EKS Service Accounts | Automated | manual |
| 5.3.1 | Use customer managed KMS keys for EKS envelope encryption of Kubernetes secrets | Manual | manual |
| 5.4.1 | Restrict EKS control plane endpoint access with private access and public CIDR allowlists | Automated | manual |
| 5.4.2 | Enable private-only EKS control plane access and disable the public endpoint | Automated | manual |
| 5.4.3 | Ensure clusters are created with Private Nodes | Manual | manual |
| 5.4.4 | Use TLS certificates on EKS load balancer listeners for encrypted client connections | Manual | manual |
| 5.5.1 | Use EKS access entries to manage IAM principal access to Kubernetes | Automated | scored |

**Renumbering from v1.8.0 to v2.0.0:**

- 2.1.2 dropped (merged into 2.1.1).
- 3.2.5 streaming-connection-idle-timeout dropped; 1.8.0's 3.2.6–3.2.9 become 3.2.5–3.2.8.
- 5.4.4 "Network Policy is Enabled" dropped (its substance moved to 4.3.1, now VPC-CNI specific);
  1.8.0's 5.4.5 becomes 5.4.4.
- 4.1.7 and 5.5.1 now both concern EKS **access entries**, replacing aws-auth ConfigMap / IAM
  Authenticator wording.
- Several RBAC items flipped from Automated to Manual, and several Section 5 items flipped from Manual to
  Automated.

### v2.1.0 and Auto Mode 1.1.0

Their control lists are not available from any public secondary source. Obtaining them needs a CIS
WorkBench account; the user would have to do that. No tool implements either version.

### Evidence tools per version

| Tool | EKS 1.8.0 | EKS 2.0.0 | EKS 2.1.0 / Auto Mode | Notes |
|---|---|---|---|---|
| **kube-bench** (`--benchmark eks-1.8.0`) | Yes: Sections 2–5, with 3.x and 4.x scored and 2.x and 5.x manual | PR #2158 only | No | Runs as a Job on a node (hostPID, host paths), so it **cannot assess Section 3 on Auto Mode/Fargate nodes**. Auto-detection maps EKS 1.32–1.34 → `eks-1.8.0`, but **1.35+ falls through to `eks-1.5.0`** (`cmd/util.go`), and the shipped `job-eks.yaml` hardcodes `eks-1.5.0`. Always pass `--benchmark` explicitly. It can publish to Security Hub via `--asff` (`job-eks-asff.yaml`). |
| **Kubescape** (framework `cis-eks-t1.8.0`) | Yes: 49 controls, including Section 5 via AWS APIs | No | No | Also `cis-eks-t1.7.0`. Node checks need its host-scanner DaemonSet. |
| **Prowler** | No CIS EKS framework | No | No | It ships CIS **Kubernetes** (generic) 1.8–2.0.1 for its kubernetes provider, whose control-plane sections do not apply to EKS. AWS-side `eks_*` checks cover pieces of 2.1/5.3/5.4: `eks_control_plane_logging_all_types_enabled`, `eks_cluster_kms_cmk_encryption_in_secrets_enabled`, `eks_cluster_not_publicly_accessible`, `eks_cluster_private_nodes_enabled`, `eks_cluster_network_policy_enabled`, `eks_cluster_vpc_cni_network_policy_enforced`, `eks_cluster_uses_a_supported_version`, `eks_cluster_deletion_protection_enabled`. |
| **Security Hub CSPM** | No CIS EKS standard | No | No | Its standards are FSBP, CIS AWS **Foundations**, NIST 800-53/171, PCI DSS, CRI, Tagging, AI, Control Tower. EKS controls are EKS.1 (endpoint not public), EKS.2 (supported version ≥ 1.35), EKS.6/EKS.7 (tagging), EKS.8 (audit logging), EKS.9 (node group version). It can ingest kube-bench findings via ASFF. |
| **Bottlerocket `apiclient report cis`** | n/a | n/a | n/a | Evidence for the CIS **Bottlerocket** Benchmark on Auto Mode nodes (AWS-documented), which is where Section 3-style node evidence comes from on Auto Mode. |

---

## Implications for later tickets (not decisions)

1. **Version pin trade-off.** There are three options:
   - **CIS EKS 1.8.0**: tool evidence from kube-bench and Kubescape. It targets k8s 1.32–1.34, which are
     extended-support only and fail Security Hub EKS.2.
   - **CIS EKS 2.0.0**: k8s 1.34–1.35; evidence only via the unmerged kube-bench PR.
   - **CIS EKS 2.1.0 / Auto Mode 1.1.0**: current, but no public IDs and no tool support.

   The tooling-backed pragmatic choice is to pin 1.8.0 IDs while running a standard-support EKS version,
   accept the version mismatch, and record it as an exception.
2. **Compute model changes which CIS benchmark applies.** On Auto Mode, Section 3 becomes AWS's, and the
   relevant CIS document is the Auto Mode benchmark. kube-bench node checks will not run there.
3. **Comments must carry the version.** Write `CIS-EKS-1.8.0 4.1.6` and `OWASP-K8s-2025 K08`, never a bare
   `4.1.6`.
4. **The coverage matrix carries the OWASP evidence.** No scanner maps findings to OWASP, so OWASP
   coverage is derived from the CIS, policy-engine and AWS checks mapped in the matrix.

## Open questions and unverified points

- The exact CIS titles and counts. The 1.8.0 total is 50 in kube-bench and 49 in Kubescape (no 2.1.2).
  The 2.0.0 titles come from an unmerged PR.
- The control lists and supported k8s versions of CIS EKS v2.1.0 and Auto Mode v1.0.0/1.1.0.
- Whether Kubescape plans `cis-eks` 2.x. No branch or issue was checked.
