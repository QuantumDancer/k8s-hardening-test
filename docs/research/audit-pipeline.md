# EKS audit log and CloudTrail detection

Research for issue #25. Question: what can the **EKS audit log** and **CloudTrail** feed into
detection and alerting in a cluster that exists only for one session, and at what cost? It covers
the Falco `k8saudit-eks` plugin, alerting on account events without GuardDuty or Security Hub,
alert forwarding with Falcosidekick, retention, and the controls each option serves.

Researched 2026-12-05 against Falco 0.45.2 and chart `falco-9.2.2` (the versions Runtime threat
detection chose, #22), `k8saudit-eks` 0.12.0, `k8saudit` rules 0.18.0, and Falcosidekick 2.35.1.
Sources are the `falcosecurity` repositories (source code, releases, open pull requests), the EKS,
CloudTrail, EventBridge, IAM and CloudWatch user guides, the AWS Price List API for eu-central-1,
and the OWASP Kubernetes Top 10 repository. The audit-only Falco Deployment was rendered locally
with `helm template`; no AWS account or cluster was involved. Every claim carries a source tag
`[S#]` that resolves in [Sources](#sources). Statements marked **(inference)** are my reasoning from
the sources. Statements marked **(unverified)** need a check in the sandbox account or a live
cluster.

## TL;DR

| Question | Answer |
|---|---|
| `k8saudit-eks`: version, compatibility | **0.12.0** (2026-06-19), rules `k8saudit` **0.18.0** [S3]. Built against plugin API 3.11; Falco 0.45.2 offers 3.12, so it loads [S7]. Maintained in the sense of regular dependency and version bumps, but the two open bug fixes below have had no maintainer review for 1–2 months [S4][S5]. |
| How it reads the log | **Polling, not a subscription.** `FilterLogEvents` on `/aws/eks/<cluster>/cluster`, streams prefixed `kube-apiserver-audit`, every 5 s, starting 1 s before pod start [S2]. Nothing before the pod's start is read, so a restart loses the gap. |
| Reliability | **It drops events.** The cursor advances to the newest event timestamp, but EKS writes one audit stream per API server and ingests them out of order. An open PR measured 57 of 60 `kubectl exec` delivered by 0.12.0, one of them twice [S4]. `shift` is also read as nanoseconds, not seconds [S5]. **Not dependable as evidence.** |
| IAM / Pod Identity | The code calls only `logs:FilterLogEvents` [S2]; the README asks for `logs:Describe*`, `Get*`, `List*` as well [S1]. Credentials come from the AWS SDK for Go v2 default chain (`config` v1.33.9), which has supported EKS Pod Identity since `config` v1.25.0 [S2][S9][S10]. **(unverified in a cluster)** |
| Latency | EKS delivers control plane logs "within a few minutes", best effort [S11], plus the 5 s poll. Minutes, not seconds. |
| Deployment shape | **A separate single-replica Deployment**, a second release of the same `falco` chart with the driver and collectors off. Inside the syscall DaemonSet every node would poll and alert once per node [S1]. With `falco.plugins_hostinfo: false` it renders with **no hostPath** [S8]. |
| Ruleset | 48 rules, all enabled: 2 ERROR, 21 WARNING, 4 NOTICE, 20 INFO, 1 DEBUG [S6]. Covers exec/attach, port-forward, `cluster-admin` bindings, anonymous requests, privileged/host-namespace pods, secret reads. **No rule for impersonation, CSRs or token requests**; the `ka.impuser.name` field exists for a custom rule [S6]. "Disallowed K8s User" fires on every non-`system:` user, which includes every SSO persona and the provisioner [S6][S12]. |
| Account events without GuardDuty | **An EventBridge rule in the sandbox account should see `AssumeRole` on the provisioner.** An organization trail places a copy of itself in every member account [S17], and EventBridge needs only "a CloudTrail trail with logging" [S15]. No AWS page says this in so many words, so it is the **first thing to check**. `AssumeRole` is a read-only event, so the rule needs state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` [S16][S18], which the AWS provider supports [S24]. The rule must be **standing**, because the point is to catch use outside sessions. |
| Metric filters on CloudTrail | **Not available.** An organization trail can only deliver to a log group in the account that owns it [S20]. A project trail with CloudWatch delivery would be a second copy at $2.00 per 100k events plus ingestion [S21]. |
| Evidence from CloudTrail | `lookup-events` on the free 90-day Event history, one attribute per query, per Region [S22]. Already the evidence path in #12. |
| Impersonation | Every elevation (ADR 0002) is visible in the audit log as `impersonatedUser` [S14]. A **CloudWatch metric filter + alarm** on the EKS log group or a custom Falco rule on `ka.impuser.name` both work; Logs Insights finds it after the fact. |
| Falcosidekick | **2.35.1** (2026-10-26); chart `falcosidekick-0.14.3`, now at `charts/falcosidekick-v2` because `charts/falcosidekick` carries the **v3.0.0-beta.1** rewrite [S32][S33]. Outputs include CloudWatch Logs, S3, SNS, webhook and Slack [S33]. 2 replicas, no resource requests, empty container `securityContext` by default [S33]. **Not worth it** unless alerts must survive node loss. |
| Retention cost | At a guessed 50–150 MB/h of control plane logs over 80 h/month: **$2.52–7.56/month** ingestion at $0.63/GB, storage negligible because the group is destroyed each session [S29][S36]. The Essentials class halves ingestion but forbids `FilterLogEvents` and metric filters [S25], so it rules out both the plugin and metric-filter alerts. |
| Keeping logs past teardown | **Nothing, except the committed evidence.** S3 export tasks are unsuitable at teardown: "Log data can take up to 12 hours to become available for export" [S28]. Firehose needs a bucket that outlives the session. Logs Insights queries in `mise run evidence` keep the relevant slice for cents [S29]. |
| Controls | **OWASP K10** is the main anchor: it asks for alerts on `cluster-admin` bindings, exec into system namespaces, `system:anonymous`, CSRs and token requests [S34]. K02 for elevation and the provisioner. `CIS-EKS-2.1.0 2.1.1` is met by enabling the logs; **`CIS-EKSAM-1.1.0` has no logging or detection recommendation**. Detection gives supporting evidence for `CIS-EKSAM-1.1.0 4.1.1`, `4.1.8`, `4.1.11`, `4.1.12` [S35]. |

**Bottom line (inference):** for a cluster that nobody watches between sessions, the audit log is
best used through CloudWatch itself. Logs Insights queries in the evidence task are complete and
cost cents. A few metric filters with alarms give live alerts without an in-cluster component.
`k8saudit-eks` works with Falco 0.45 but loses about one event in twenty until falcosecurity/plugins#1589
merges, so it is a demonstration, not evidence. For account events, one standing EventBridge rule
on `AssumeRole` of the provisioner is cheap and, if the first check confirms it, works with the
organization trail as it is. Falcosidekick and any archive past teardown are not needed.

---

## 1. The `k8saudit-eks` plugin

### Version and maintenance

- Latest release **`plugins/k8saudit-eks/v0.12.0`**, published 2026-06-19 together with
  `k8saudit` v0.18.0 and the other cloud variants [S3]. The OCI artifacts
  `ghcr.io/falcosecurity/plugins/plugin/k8saudit-eks:0.12.0` and
  `ghcr.io/falcosecurity/plugins/ruleset/k8saudit:0.18.0` exist, each with a `.sig` tag next to it
  [S3]. The `json` plugin it needs is at 0.7.4 [S3].
- The changelog since 0.10.0 is version bumps, the move from `aws-sdk-go` to `aws-sdk-go-v2`
  (0.11.0) and a `max_event_size` option (0.10.1) [S3]. Dependabot bumps land regularly; the last
  commit touching the plugin is 2026-10-23 [S3].
- Two bug-fix pull requests from outside contributors are open without maintainer review:
  #1589 (late-ingested events lost, opened 2026-10-25) and #1607 (`shift` units, opened
  2026-11-03) [S4][S5]. Issue #807 reported the `shift` bug and was closed by the stale bot;
  issue #893 reported event loss in 2025 and was closed as completed, yet the loss #1589 describes
  is still in 0.12.0 [S4][S5][S37].

### Compatibility with Falco 0.45.x / chart 9.2.x

- The plugin uses `plugin-sdk-go` v0.8.3, which declares plugin API **3.11** [S7]. Falco 0.45.2
  builds on `falcosecurity/libs` 0.26.1, which offers plugin API **3.12** [S7]. Same major, higher
  minor: the plugin loads. **(inference from the version check; unverified in a running pod)**
- The rules file needs engine version 15 and lists `k8saudit-eks` 0.12.0 and `json` 0.7.0 as
  required plugins [S6]. Falco 0.45.2's engine is 0.65 [S7].
- The README requires Falco ≥ 0.35.0 [S1].

### How it reads the audit log

From the source at `main` [S2]:

- `Open(cluster)` builds a filter on log group `/aws/eks/<cluster>/cluster` with stream prefix
  `kube-apiserver-audit`, the stream name EKS uses for the `audit` log type [S11].
- It calls **`FilterLogEvents`** through a paginator in a loop, sleeping `polling_interval`
  (default 5 s) between rounds. There is no subscription filter, Kinesis or Firehose path.
- The first `StartTime` is "now minus `shift`" (default 1 s). The plugin keeps no cursor across
  restarts, so after a pod restart, an OOM kill or a node replacement, everything since the last
  poll is skipped. (#504 asked for HA for this reason and was closed as stale [S37].)
- Any API error is pushed to Falco and ends the source; the pod then restarts and resumes from
  "now". **(inference from the code: `errors are blocking, so we can stop here`)**
- Lines that end in `[Truncated...]` are logged and skipped [S2]. The README says CloudWatch
  truncates at 10,000 characters [S1]; AWS's EKS best practices give 1 MB as the CloudWatch entry
  limit, against 1.5 MiB for a Kubernetes request [S13][S27]. Large `RequestResponse` entries can
  be missed either way.

### Event loss

- After each round the cursor moves to the **newest event timestamp seen**. EKS writes one
  `kube-apiserver-audit-*` stream per API server instance [S11], and a log group is not ingested in
  timestamp order. An event that arrives after a newer event from the other stream is older than
  the next `StartTime` and is never read [S4].
- The de-duplication check runs *after* the event has been sent, so events at the boundary
  timestamp are emitted twice [S2][S4].
- #1589's author measured this on a two-API-server cluster, and a comment on the PR reports a
  repeat with 60 `kubectl exec`: **0.12.0 emitted 57, one of them twice**; with #1589 and #1607, 60
  and no duplicates [S4]. The fix re-reads a 60 s window and de-duplicates by CloudWatch event ID.
- `shift` is passed as a bare `time.Duration`, so `shift: 10` means 10 ns, not 10 s [S5]. The
  README's example values set `shift: 10` [S1].

**Consequence (inference):** a deliberate trigger in the evidence task (one `kubectl exec`) has
roughly a one-in-twenty chance of not producing its alert. That is acceptable for a live demo and
not acceptable as **evidence** under ADR 0010, where a missing line reads as a failed control.

### IAM via Pod Identity

- Credentials: `config.Create` calls `awsconfig.LoadDefaultConfig` with only region and an
  optional profile [S2]. EKS Pod Identity credentials are used by the SDK's default chain through
  the container credential provider [S9]; Go v2 gained that in `config` v1.25.0 (2023-11-14)
  [S10]. The plugin pins `config` v1.33.9 [S2]. Pod Identity should therefore work without the
  README's IRSA annotation, as long as `profile` is left unset. **(inference; unverified)**
- Permissions: the code calls only `FilterLogEvents` [S2]. A least-privilege policy is
  `logs:FilterLogEvents` on
  `arn:aws:logs:<region>:<sandbox-account-id>:log-group:/aws/eks/<cluster>/cluster:*`, narrower
  than the README's `logs:Describe*`, `logs:Get*`, `logs:List*` [S1]. **(inference from the code)**
- Quota: `FilterLogEvents` is limited to **5 requests/s per account in eu-central-1**, not
  adjustable [S27]. One poller every 5 s is far below it, but the evidence task and the plugin
  share it.

### Deployment shape and footprint

- The README warns against more than one pod, because every instance polls the same logs and
  duplicates alerts, and recommends the `falco` chart as a **one-replica Deployment** with the
  driver and collectors disabled [S1]. Putting the plugin into the syscall DaemonSet (#22) would
  make every node a poller. **(inference)** The Deployment is therefore a second `HelmRelease` of
  the same chart.
- Rendered with chart 9.2.2 (`controller.kind: deployment`, `driver.enabled: false`,
  `collectors.enabled: false`) [S8]:
  - the container runs `falco --disable-source syscall`;
  - with the chart default `falco.plugins_hostinfo: true` it still mounts host **`/proc`**;
    setting `plugins_hostinfo: false` removes the last hostPath;
  - `podSecurityContext` and `containerSecurityContext` default to `{}`, so the pod runs as root.
    Whether Falco runs as non-root with the plugin only is **(unverified)**; if it does, the pod can
    meet PSA `restricted` and needs no Kyverno policy exemption.
  - Requests 100m / 512 MiB, limits 1 CPU / 1 GiB, as for the DaemonSet [S8]. A plugin-only
    process likely needs far less. **(unverified)**
  - Default tolerations miss the `platform` pool taint, as for the DaemonSet [S8].
- `falcoctl` installs plugin and rules from `ghcr.io` at pod start [S1][S8], the same egress need
  as the DaemonSet.

### Ruleset coverage

`k8s_audit_rules.yaml` at `k8saudit` 0.18.0 has **48 rules, none disabled** [S6]:

| Priority | Count | Rules (abridged) |
|---|---|---|
| ERROR | 2 | K8s Secret Get Successfully; Untrusted Node Successfully Joined the Cluster |
| WARNING | 21 | Disallowed K8s User; Create Privileged / HostNetwork / HostPid / HostIPC / Sensitive Mount Pod; Create NodePort Service; Anonymous Request Allowed; Attach to cluster-admin Role; ClusterRole With Wildcard Created; Pod / Service Account Created in Kube Namespace; System ClusterRole Modified/Deleted; Full K8s Administrative Access; Ingress Object without TLS Certificate Created; … |
| NOTICE | 4 | Attach/Exec Pod; port-forward; EphemeralContainers Created; ClusterRole With Write Privileges Created |
| INFO | 20 | Create/Delete of Deployment, Service, ConfigMap, Namespace, ServiceAccount, Role(Binding), ClusterRole(Binding), Secret (an audit trail) |
| DEBUG | 1 | All K8s Audit Events |

- **Gaps against OWASP K10's alert list** [S34]: no rule for `certificatesigningrequests`, for
  `serviceaccounts/token` creation, for admission webhook configuration changes, or for
  impersonation. The extractor has `ka.impuser.name` ("The impersonated user name") [S6], so a
  custom rule covers elevation, e.g. `kevt and ka.impuser.name exists and ka.impuser.name != ""`.
  **(inference; untested)**
- **Noise on this cluster (inference):** "Disallowed K8s User" matches any user outside two
  allow-lists and not starting with `system:` [S6]. Access entries for IAM roles produce usernames
  of the form `arn:aws:sts::<sandbox-account-id>:assumed-role/<role>/{{SessionName}}` [S12], so
  every SSO persona, the provisioner and the Argo CD capability would fire it. It needs an
  override list. "K8s Secret Get Successfully" (ERROR) fires on every non-system secret read.
- EKS's own audit policy decides what reaches the log: `Metadata` for secrets and configmaps,
  `Request` for `serviceaccounts/token`, `RequestResponse` for writes to most API groups [S13]. It
  cannot be changed. Everything K10 asks the policy to record is logged at least at `Metadata`.
  **(inference from the published policy)**

## 2. Alerting on account events without GuardDuty or Security Hub

### EventBridge in the sandbox account with only an organization trail

- EventBridge receives CloudTrail events on the **default bus** of the account and Region where the
  call is made, and "you must enable a CloudTrail trail with logging" to get them [S15].
- An organization trail creates **a copy of itself in each member account**: for a multi-Region
  trail whose home Region is not opt-in, in every enabled Region of every member account. Member
  accounts see it in `describe-trails` but cannot change it [S17].
- **(inference)** The sandbox account therefore has a logging trail in every Region, and a rule on
  its own default bus should match. No AWS page states the organization-trail case explicitly; a
  web search found only third-party write-ups that assume it works. **(unverified: first check in
  the sandbox account)**
- **Read-only events need a special rule state.** CloudTrail logs `AssumeRole`,
  `AssumeRoleWithSAML` and `AssumeRoleWithWebIdentity` as `readOnly: true` [S18]. A rule in the
  default `ENABLED` state does not match read-only management events; it needs
  `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`, settable through the CLI or CloudFormation only
  [S15][S16]. The AWS provider's `aws_cloudwatch_event_rule` accepts it as `state` [S24]. AWS's
  own example of such a rule is an `aws.sts` `AssumeRole` pattern [S16].
- **Which account and Region record it.** The STS call is logged in the calling account and in the
  role's account [S18]; here both are the sandbox account. Calls to the global STS endpoint are
  logged in **us-east-1**; calls to a Regional endpoint in that Region [S18]. AWS CLI v2 and the
  Go v2 SDK (OpenTofu's AWS provider) default to the Regional endpoint [S19]. **(inference)** A
  rule in the cluster's Region catches Terragrunt and CLI use; a copy in us-east-1 catches anything
  that still uses the global endpoint. Rules cost nothing, so both.
- **Pattern (inference):**

  ```json
  {
    "source": ["aws.sts"],
    "detail-type": ["AWS API Call via CloudTrail"],
    "detail": {
      "eventName": ["AssumeRole"],
      "requestParameters": { "roleArn": ["arn:aws:iam::<sandbox-account-id>:role/<provisioner-role>"] }
    }
  }
  ```

- **Standing, not session-scoped (inference).** The ticket's alert is "`AssumeRole` on the
  provisioner outside start/stop". Outside a session no session stack exists, so the rule and its
  target belong with the provisioner role in the bootstrap layer, which is already standing.
  #12's "nothing stays between sessions" covers services; this is a rule and a topic, both free
  while idle.
- **Target and cost.** AWS management events on EventBridge carry no ingestion charge [S23]. An
  SNS email subscription is the simplest target; the address belongs in untracked `*.auto.tfvars`
  (CLAUDE.md). **(inference)** Distinguishing start/stop from other use needs either the alert to
  be read against the session log, or a `roleSessionName` convention in `start.sh`/`stop.sh`
  matched with `anything-but`. **(inference)**

### Alternatives

| Option | Works with the org trail? | Cost | Notes |
|---|---|---|---|
| EventBridge rule on the default bus | **Likely** (above) | ≈ $0 | Live alert. Needs the read-only rule state and a standing stack. |
| CloudWatch metric filter on CloudTrail | **No** | — | A trail can only deliver to a log group "that exists in your current account" [S20]; the org trail's group would be in the management account. A project trail with CloudWatch delivery would be a second copy at **$2.00 per 100k management events** [S21] plus $0.63/GB ingestion [S29], and standing. |
| `lookup-events` as evidence | Yes (Event history is per account, independent of trails) | Free | 90 days, one Region and one attribute per query, e.g. `EventName=AssumeRole` [S22]. Already the CloudTrail evidence path in #12. Shows use, does not alert. |
| Logs Insights over CloudTrail | **No** | — | Same reason as metric filters: no CloudTrail log group in the sandbox account. |
| In-cluster rule on the audit log | Yes (EKS audit log) | See §4 | Sees what the provisioner and elevated users **do in the cluster**, not their AWS sign-in. The provisioner's username contains its role name [S12]; elevation shows as `impersonatedUser` [S14]. Complements the EventBridge rule; does not replace it. |

### Impersonation: three ways to see it

| Way | Latency | Reliability | Cost |
|---|---|---|---|
| CloudWatch **metric filter** such as `{ $.impersonatedUser.username = "platform-elevated" }` + alarm → SNS **(inference; pattern untested)** | minutes (log delivery [S11]) | "at least one time delivery" [S26] | metric $0.30/month and alarm $0.10/month, hourly-prorated; free tier covers 10 of each [S29][S31] |
| Custom Falco rule on `ka.impuser.name` via `k8saudit-eks` | minutes + 5 s | drops ~5 % today (§1) | an extra pod, ~512 MiB request as rendered [S8] |
| Logs Insights query in `mise run evidence` | after the fact | complete | $0.0063/GB scanned [S29] |

Metric filters need the **Standard** log class and do not apply retroactively [S25][S26]; created
by tofu with the log group, they cover the whole session. **(inference)**

## 3. Alert forwarding: Falcosidekick

- **Versions.** App **2.35.1** (2026-10-26) is the current stable; **3.0.0-beta.1** (2026-11-12) is
  a rewrite with breaking output changes ("follow each destination's own API … instead of v2's"),
  distroless, and a new UI [S32]. Chart `falcosidekick-0.14.3` (2026-11-12, `appVersion` 2.35.1)
  now lives at `charts/falcosidekick-v2`; `charts/falcosidekick` on `master` is the v3 chart
  1.0.0-beta.1 [S33]. The Falco chart 9.2.2 depends on `falcosidekick` `0.14.*` [S33].
- **Relevant outputs** in the 0.14.3 values: `aws.cloudwatchlogs` (log group/stream), `aws.s3`
  (bucket/prefix, one object per event), `aws.sns`, `webhook`, `slack`, plus ~60 others; each with
  a `minimumpriority` [S33]. `aws.useirsa: true` by default only controls the service-account
  annotation [S33]. The app uses the Go v2 SDK with `config` v1.25.3 [S32], new enough for Pod
  Identity [S10]. **(unverified)**
- **Footprint.** `replicaCount: 2`, `resources: {}`, `podSecurityContext` `runAsUser: 1234`,
  container `securityContext: {}` [S33]. It would need a `restricted`-style context set in values.
- **Worth it over JSON stdout? (inference)** Not now. Two Falco sources (DaemonSet and, maybe, the
  audit Deployment) both write JSON to stdout, which the evidence task reads with `kubectl logs`
  (#22). Falcosidekick's one real gain here is that alerts reach CloudWatch Logs before a node
  disappears (Spot interruption, consolidation), which stdout does not survive. Its costs are two
  more pods, an IAM role, an egress path and a component in the middle of the version-2-to-3
  transition. If live alerts are wanted, the metric-filter alarms of §2 reach a human without it.

## 4. Retention and cost

### CloudWatch Logs prices, eu-central-1 (Price List, published 2026-11-25) [S29]

| Item | Price |
|---|---|
| Ingestion, Standard class (custom logs; first tier of vended logs) | $0.63/GB |
| Ingestion, Essentials class (formerly Infrequent Access), custom logs | $0.315/GB |
| Storage | $0.0324/GB-month |
| Logs Insights | $0.0063/GB scanned |
| Free tier (account-wide, per month) | 5 GB ingestion, 5 GB storage, 5 GB scanned |
| Delivery to S3 / Firehose (vended logs only) | $0.285/GB |
| Firehose ingestion (Direct PUT, eu-central-1) [S30] | $0.033/GB |

EKS bills control plane logs at "the standard CloudWatch Logs data ingestion and storage costs"
[S11]. Which usage type that is (custom `DataProcessing-Bytes` or `VendedLog-Bytes`) is not stated;
both are $0.63/GB in the first tier [S29].

### Estimate for ~80 h/month

Volume is unmeasured; #12 plans to measure `IncomingBytes` in session 1. The earlier guess for all
five log types was 50–150 MB/h, dominated by the audit log [S36]. EKS's audit policy logs most
writes at `RequestResponse` and get/list/watch at `Request` [S13], so Flux, Argo CD and Kyverno
will be a large share. **(inference)**

| Volume | GB/month (80 h) | Standard ingestion | Essentials ingestion |
|---|---|---|---|
| 50 MB/h | 4 | $2.52 | $1.26 |
| 100 MB/h | 8 | $5.04 | $2.52 |
| 150 MB/h | 12 | $7.56 | $3.78 |

Storage is negligible while the log group is destroyed with the session: 10 GB held for 4 hours is
about $0.002. **(inference)** The 5 GB free tier is shared with VPC flow logs and anything else in
the account.

**Essentials is a trap here.** It halves ingestion but does not support `FilterLogEvents`, metric
filters or subscription filters [S25], so it rules out `k8saudit-eks`, metric-filter alarms and
Firehose. The class cannot be changed after creation [S25]. Whether EKS even delivers into a
pre-created Essentials group is **(unverified)**.

### Keeping a session's logs past teardown

| Option | Cost | Fit |
|---|---|---|
| **Nothing** (log group destroyed, as #12 decided) | $0 | Default. |
| **Logs Insights / `filter-log-events` in `mise run evidence`** | cents (scanned GB) | Keeps exactly the slice a control needs, redacted and committed (ADR 0010). No standing resource. |
| Keep the log group N days past teardown | $0.0324/GB-month | Breaks #12's "destroyed with the session"; tofu would have to stop owning it. |
| `CreateExportTask` to S3 at teardown | S3 storage only | **Unsuitable.** "Log data can take up to 12 hours to become available for export" [S28], one active task per account [S27], and AWS advises against regular exports for archiving [S28]. Needs a standing bucket. |
| Subscription filter → Firehose → S3 | $0.033/GB + S3 | Continuous and complete, but a standing bucket and a Firehose stream per session. Not needed when the evidence task extracts what matters. |

## 5. Controls served

CIS citations use IDs and titles only; checked against the owner's licensed copies [S35].

| Option | OWASP K8s Top 10 (2025) | `CIS-EKSAM-1.1.0` | `CIS-EKS-2.1.0` |
|---|---|---|---|
| Control plane logging (already decided, #12) | **K10** (enable and retain audit logs; on managed services export them explicitly) [S34] | none: the Auto Mode benchmark has **no logging recommendation** | **2.1.1** Enable EKS control plane logging |
| Logs Insights queries as evidence | **K10** (logs "only help if someone looks at them") [S34]; K02 (elevation traceable) | supporting: 4.1.8 (impersonate), 4.1.11 (webhook configuration), 4.1.12 (token creation), 4.1.2 (Secrets) | 2.1.1 (supporting) |
| Metric filter alarms on the audit log | **K10** (alert on `cluster-admin` bindings, exec in system namespaces, `system:anonymous`, CSRs, token requests) [S34]; **K02** (temporary elevated access recorded) [S34] | supporting: 4.1.8, 4.1.1 (use of the admin access policy by the provisioner) | — |
| `k8saudit-eks` + `k8s_audit` rules | **K10**; K02 (`cluster-admin` bindings, wildcard roles); K01 (privileged/host-namespace pods); **K09** (`system:anonymous`) [S34] | supporting: 4.1.3 (wildcards), 4.1.8, 4.2.1–4.2.4 (pods that admission should already block) | — |
| EventBridge `AssumeRole` rule on the provisioner | **K10**, K02 (break-glass use visible outside the cluster) [S34] | supporting: 4.1.1 (the only holder of `AmazonEKSClusterAdminPolicy`, ADR 0002) | — |
| `lookup-events` evidence | K10 | supporting: 4.1.1 | — |
| Falcosidekick | K10 (alert routing only) | — | — |

- `CIS-EKSAM-1.1.0 4.1.10` (`nodes/proxy`) notes that this permission lets a caller reach the
  kubelet without going through API auditing. Audit-log detection cannot see those actions; the
  control stays preventive. [S35] (paraphrase)
- K10 also asks for an audit policy that logs secrets only at `Metadata` and records CSRs and token
  requests [S34]. On EKS that policy is AWS's [S13]; it largely matches. **(inference)**
- None of these options touches a CIS control's status on its own: CIS-EKSAM has nothing for
  detection, and 2.1.1 is met by enabling the logs. They change the **K10** row from partial
  towards implemented and add detective evidence to K02 rows. **(inference)**

## Open questions for the grilling session

1. **Audit-log detection path:** metric filters + alarms on the EKS log group, `k8saudit-eks`, both,
   or Logs Insights evidence only? `k8saudit-eks` 0.12.0 drops about 5 % of events until #1589
   merges.
2. **If `k8saudit-eks`:** a second `falco` HelmRelease as a one-replica Deployment on the `platform`
   pool with `plugins_hostinfo: false`; tolerate the event loss, wait for #1589, or build the
   plugin from the PR? Which rules to keep, and the override list for "Disallowed K8s User"?
3. **Which audit alerts**, if any: impersonation (elevation), `cluster-admin` bindings, exec/attach
   in `kube-system` and platform namespaces, `system:anonymous`, CSRs and `serviceaccounts/token`
   from unexpected users?
4. **Provisioner `AssumeRole` alert:** accept a standing EventBridge rule and SNS topic in the
   bootstrap layer (eu-central-1 and us-east-1)? Target: email (address in untracked tfvars) or
   none? How to tell start/stop use apart (session-name convention)?
5. **Falcosidekick:** confirm "not now" (stdout + `kubectl logs`), or adopt for CloudWatch Logs so
   alerts survive node loss? If later, on 2.35.x or after v3 is stable?
6. **Retention:** confirm that nothing outlives the session except committed evidence, and that
   the log group stays in the Standard class.
7. **First checks** (unverified today):
   - an EventBridge rule in the sandbox account with state
     `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` fires on an `AssumeRole` recorded only by the
     organization trail, and in which Region;
   - real `IncomingBytes` per hour for each log type (#12's session-1 measurement);
   - if `k8saudit-eks` is chosen: Pod Identity credentials, non-root operation, memory use, and the
     share of triggered events that arrive.

## Sources

- [S1] falcosecurity/plugins, `plugins/k8saudit-eks/README.md` at `main` (commit `0b0a9d9`,
  2026-12-04): configuration, IAM policy, single-replica warning, Helm example, truncation note —
  https://github.com/falcosecurity/plugins/tree/main/plugins/k8saudit-eks
- [S2] falcosecurity/plugins source at `main`: `plugins/k8saudit-eks/pkg/k8sauditeks/k8sauditeks.go`,
  `shared/go/aws/cloudwatchlogs/cloudwatch.go`, `shared/go/aws/config/`, `plugins/k8saudit-eks/go.mod`
  — https://github.com/falcosecurity/plugins/tree/main/shared/go/aws
- [S3] falcosecurity/plugins releases (`plugins/k8saudit-eks/v0.12.0` and `plugins/k8saudit/v0.18.0`,
  2026-06-19), `plugins/k8saudit-eks/CHANGELOG.md`, and the OCI tag lists of
  `ghcr.io/falcosecurity/plugins/plugin/k8saudit-eks`, `.../ruleset/k8saudit`, `.../plugin/json`
  — https://github.com/falcosecurity/plugins/releases
- [S4] falcosecurity/plugins#1589, "fix(shared/go/aws/cloudwatchlogs): do not skip late-ingested
  events" (open; measurements in the description and comments) —
  https://github.com/falcosecurity/plugins/pull/1589
- [S5] falcosecurity/plugins#1607, "fix(plugins/k8saudit-eks): read shift as seconds" (open), and
  #807 (closed by the stale bot) — https://github.com/falcosecurity/plugins/pull/1607
- [S6] falcosecurity/plugins, `plugins/k8saudit/rules/k8s_audit_rules.yaml` (v0.18.0) and
  `plugins/k8saudit/pkg/k8saudit/fields.go` (`ka.impuser.name`) —
  https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit/rules/k8s_audit_rules.yaml
- [S7] Plugin API versions: `plugin-sdk-go` v0.8.3 `pkg/sdk/plugin_api.h` (3.11);
  `falcosecurity/libs` 0.26.1 `userspace/plugin/plugin_api.h` (3.12); Falco 0.45.2
  `cmake/modules/falcosecurity-libs.cmake` and `userspace/engine/falco_engine_version.h` (0.65) —
  https://github.com/falcosecurity/falco/tree/0.45.2
- [S8] falcosecurity/charts `falco-9.2.2` (`oci://ghcr.io/falcosecurity/charts/falco`), rendered
  locally with `helm template` as a plugin-only Deployment; `values.yaml` (`plugins_hostinfo`,
  security contexts) — https://github.com/falcosecurity/charts/tree/falco-9.2.2/charts/falco
- [S9] EKS User Guide, "Use pod identity with the AWS SDK" (container credential provider; minimum
  SDK versions) — https://docs.aws.amazon.com/eks/latest/userguide/pod-id-minimum-sdk.html
- [S10] aws-sdk-go-v2, `config/CHANGELOG.md` v1.25.0 (2023-11-14, EKS container host and auth-token
  file in the HTTP credential provider) —
  https://github.com/aws/aws-sdk-go-v2/blob/main/config/CHANGELOG.md
- [S11] EKS User Guide, "Send control plane logs to CloudWatch Logs" (delivery "within a few
  minutes", best effort; standard CloudWatch pricing; log group and stream names) —
  https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html
- [S12] EKS User Guide, "Create access entries" (generated usernames for IAM roles) —
  https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html
- [S13] EKS Best Practices Guide, "Auditing and logging" (EKS audit policy, 1 MB entry limit,
  Logs Insights queries, alarms) — https://docs.aws.amazon.com/eks/latest/best-practices/auditing-and-logging.html
- [S14] Kubernetes, "kube-apiserver Audit Configuration (v1)" (`Event.user`, `Event.impersonatedUser`) —
  https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/
- [S15] EventBridge User Guide, "AWS service events delivered via AWS CloudTrail" (trail required;
  default bus; rule states for read-only events) —
  https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html
- [S16] EventBridge User Guide, "Receiving read-only management events from AWS services"
  (`ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`, CLI/CloudFormation only, `AssumeRole` example) —
  https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail-management.html
- [S17] CloudTrail User Guide, "Creating a trail for an organization" (copies in member accounts;
  member accounts cannot modify) —
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html
- [S18] IAM User Guide, "Logging IAM and AWS STS API calls with AWS CloudTrail" (accounts that log
  `AssumeRole`; `readOnly: true`; global endpoint events in us-east-1) —
  https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
- [S19] AWS SDKs and Tools Reference Guide, "AWS STS Regional endpoints" (defaults per SDK) —
  https://docs.aws.amazon.com/sdkref/latest/guide/feature-sts-regionalized-endpoints.html
- [S20] CloudTrail User Guide, "Sending events to CloudWatch Logs" (log group must be in the current
  account; organization trails) —
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html
- [S21] AWS CloudTrail pricing (first copy free; $2.00 per 100k for further copies) —
  https://aws.amazon.com/cloudtrail/pricing/
- [S22] CloudTrail User Guide, "Working with CloudTrail event history" (90 days, per Region, one
  attribute filter, free) — https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html
- [S23] Amazon EventBridge pricing ("AWS management events are ingested by the event bus for free") —
  https://aws.amazon.com/eventbridge/pricing/
- [S24] Terraform AWS provider, `aws_cloudwatch_event_rule` (`state` values) —
  https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_rule
- [S25] CloudWatch Logs User Guide, "Log classes" (Essentials: no `FilterLogEvents`, metric or
  subscription filters; class fixed at creation) —
  https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch_Logs_Log_Classes.html
- [S26] CloudWatch Logs User Guide, "Creating metrics from log events using filters" (Standard only;
  not retroactive; at-least-once) — https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/MonitoringLogData.html
- [S27] CloudWatch Logs User Guide, "CloudWatch Logs quotas" (`FilterLogEvents` 5/s in eu-central-1;
  1 active export task; 1,024 KB event size) —
  https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch_limits_cwl.html
- [S28] CloudWatch Logs User Guide, "Exporting log data to Amazon S3" (up to 12 h until exportable;
  subscriptions recommended for archiving) —
  https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/S3Export.html
- [S29] AWS Price List API, `AmazonCloudWatch` eu-central-1 (publication 2026-11-25) —
  https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonCloudWatch/current/eu-central-1/index.json
- [S30] AWS Price List API, `AmazonKinesisFirehose` eu-central-1 (publication 2026-11-25) —
  https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonKinesisFirehose/current/eu-central-1/index.json
- [S31] Amazon CloudWatch pricing (free tier; "All CloudWatch metrics are prorated on an hourly
  basis") — https://aws.amazon.com/cloudwatch/pricing/
- [S32] falcosecurity/falcosidekick releases (2.35.1, 2026-10-26; v3.0.0-beta.1, 2026-11-12) and
  `go.mod` at 2.35.1 — https://github.com/falcosecurity/falcosidekick/releases
- [S33] falcosecurity/charts: release `falcosidekick-0.14.3` (`charts/falcosidekick-v2/values.yaml`,
  `Chart.yaml`), `charts/falcosidekick/Chart.yaml` on `master` (1.0.0-beta.1), and
  `charts/falco/Chart.yaml` at `falco-9.2.2` (dependency `falcosidekick` `0.14.*`) —
  https://github.com/falcosecurity/charts/releases/tag/falcosidekick-0.14.3
- [S34] OWASP Kubernetes Top 10 (2025), `2025/en/src/K10-Inadequate-Logging-And-Monitoring.md`
  (commit `4597ccac502d`, 2026-11-12), `K02-…`, `K09-…` —
  https://github.com/OWASP/www-project-kubernetes-top-ten/tree/main/2025/en/src
- [S35] CIS Amazon EKS Auto Mode Benchmark v1.1.0 and CIS Amazon EKS Benchmark v2.1.0, owner's
  licensed local copies (tables of contents and 4.1.10 rationale checked; not reproduced).
- [S36] This repo, `docs/research/aws-security-services.md` on branch `research/aws-security-services`
  (50–150 MB/h guess for control plane logs) —
  https://github.com/QuantumDancer/k8s-hardening-test/blob/research/aws-security-services/docs/research/aws-security-services.md
- [S37] falcosecurity/plugins#893 "k8saudit-eks losing events" (closed 2025-07-28) and #504 "Falco
  Audit Plugin for EKS - HA and sidekick" (closed as stale) —
  https://github.com/falcosecurity/plugins/issues/893
