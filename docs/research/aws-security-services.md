# Session-scoped AWS security services: cost and behaviour

Research for issue #3. Question: for a single sandbox account where nothing runs between sessions
and the stack is created and destroyed per session (budget ~$5–10/month extra), how do GuardDuty,
Security Hub, Inspector, CloudTrail, AWS Config, VPC flow logs and EKS control plane logging behave
when enabled at session start and disabled at teardown?

Researched 2026-12-05. Prices are **eu-central-1 (Frankfurt)**, taken from the AWS Price List bulk
API (`https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/<service>/current/eu-central-1/index.json`,
publication dates 2026-10-30 to 2026-11-25). US East prices from the public pricing pages are given
where they differ. All prices USD.

## Summary

| Service | Session-scoped? | Est. cost, 40 session-h/month (after free trial) | Main catch |
|---|---|---|---|
| GuardDuty (foundational + EKS Protection + Runtime Monitoring) | Yes, cleanly | ~$2–8 | Deleting the detector wipes findings; `enable = false` (suspend) is free and keeps them. Runtime Monitoring creates a VPC endpoint and SG outside tofu. |
| Security Hub CSPM (FSBP; CIS AWS Foundations optional) | Yes, with caveats | ~$2–10 incl. Config | No CIS **EKS** standard exists. Needs AWS Config. Findings survive 90 days after disable. |
| Inspector (ECR) | Yes | ~$1–10, scales with images pushed | Deactivating deletes all findings immediately. Only scans images in ECR. |
| CloudTrail | Mostly free | ~$0 (one management-event trail) | Event history (90 days) is always on and can't be turned off: free audit across sessions. |
| AWS Config | Yes, but the cost trap | ~$1–20, scales with resource churn | Each create/delete of each recorded resource is a billed CI. Record only the types the Security Hub controls need. |
| VPC flow logs | Yes | < $0.50 | None worth noting. |
| EKS control plane logging | Yes | ~$1–5 (audit log volume dominates) | Log group outlives the cluster unless tofu owns it. |

Everything listed can be enabled and torn down by OpenTofu with the `hashicorp/aws` provider. A
sensible session-scoped bundle (GuardDuty with EKS Protection and Runtime Monitoring, Security Hub
CSPM with FSBP only, Config limited to the resource types it needs, Inspector ECR, one management
trail, flow logs to S3, EKS audit and authenticator logs with short retention) lands around
**$6–15/month** after the trials end. The low end fits the budget. The high end needs Config
scoped tightly and fewer image pushes. During the first 30 days (GuardDuty, Security Hub) and 15
days (Inspector), most of this is free *if those trials are unused in eu-central-1 for this
account*. That is unknown, because the account is shared with `../grafana-cloud-test`.

Cost assumptions behind every estimate: 10 sessions × 4 h, one cluster of about 3 nodes and 6 vCPU,
light traffic, a few hundred AWS resources created and destroyed per session. Event and log
volumes are **guesses, not measurements**. Measure them in the first session (GuardDuty's usage
statistics page, CloudWatch `IncomingBytes`, Cost Explorer) before deciding anything that depends
on them.

## GuardDuty

**Pricing (eu-central-1)**, from the AWS Price List and [GuardDuty pricing](https://aws.amazon.com/guardduty/pricing/):

| Dimension | eu-central-1 | us-east-1 |
|---|---|---|
| CloudTrail management events analyzed (foundational) | $4.60 / 1M events | $4.00 / 1M |
| VPC flow logs + DNS logs analyzed (foundational) | $1.15/GB first 500 GB | $1.00/GB |
| EKS Protection (Kubernetes audit logs) | $2.25 / 1M events first 100M, then $1.12, then $0.28 | $1.60 / 1M first 100M |
| Runtime Monitoring, EKS (`EUC1-PaidEKSvCPUMonitored`) | $1.92 / vCPU-month first 500 vCPU, prorated hourly | $1.50 / vCPU-month |

- Runtime Monitoring is "prorated by the hours each workload runs". VPC flow log analysis isn't
  charged for instances where the GuardDuty agent is active
  ([pricing page](https://aws.amazon.com/guardduty/pricing/)).
- The pricing page lists no minimum or always-on charge.

**Free trial.** 30 days "when using GuardDuty for the first time in an AWS Region", per account per
Region. EKS Protection is enabled by default and included. Runtime Monitoring is *not* enabled by
default, but a protection plan enabled for the first time after the initial trial gets "its own
30-day free trial" ([GuardDuty pricing docs](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-pricing.html)).
Toggling GuardDuty off and on doesn't restart the trial: the trial is tied to first use.

**Disabling vs. suspending** ([docs](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_suspend-disable.html)):
- Suspend: "You don't get charged for using GuardDuty when the service is suspended", and "existing
  findings remain intact".
- Disable: "your existing findings and the GuardDuty configuration are lost and can't be
  recovered".
- In OpenTofu, destroying `aws_guardduty_detector` *disables* (wipes findings). Setting
  `enable = false` *suspends* ([provider docs](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/r/guardduty_detector.html.markdown)).

  A suspended detector bills nothing and runs no analysis, so keeping one between sessions is
  arguably compatible with "nothing runs between sessions". That is a decision for the grilling
  session, not this research.

**EKS Protection.** GuardDuty "uses its own independent stream to collect and analyze EKS audit
logs – no additional configuration is required". EKS control plane logging is *not* required for
it. On disable, "GuardDuty immediately stops monitoring"
([docs](https://docs.aws.amazon.com/guardduty/latest/ug/kubernetes-protection.html)).

**Runtime Monitoring on EKS** ([prerequisites](https://docs.aws.amazon.com/guardduty/latest/ug/prereq-runtime-monitoring-eks-support.html),
[clean-up](https://docs.aws.amazon.com/guardduty/latest/ug/runtime-monitoring-agent-resource-clean-up.html)):
- Supports EKS on EC2 and **EKS Auto Mode**. Doesn't support Fargate or Hybrid Nodes.
- The agent is the `aws-guardduty-agent` EKS add-on, using 200m–1000m CPU and 256–1024 Mi memory
  per node. That is real capacity on a small cluster.
- With automated agent management, GuardDuty creates a VPC endpoint and a security group, both
  tagged `GuardDutyManaged: true`, outside OpenTofu's state.
- Disabling Runtime Monitoring makes GuardDuty delete that endpoint and SG and remove the agent
  from EKS. Disabling only *automated agent configuration* leaves the endpoint ("GuardDuty doesn't
  delete the VPC endpoint").
- **Teardown implication:** disable Runtime Monitoring (or the detector) *before* destroying the
  VPC. Otherwise the leftover endpoint ENI can block VPC deletion. The alternative is manual agent
  management, with tofu owning the endpoint. I didn't test the ordering; the first implementation
  session should verify it.
- Agent rollout latency after enabling isn't documented on the pages I read. Measure it.

**OpenTofu:** `aws_guardduty_detector` and `aws_guardduty_detector_feature`, with `name` values
`EKS_AUDIT_LOGS` and `RUNTIME_MONITORING`. The latter takes an `additional_configuration` named
`EKS_ADDON_MANAGEMENT`. Only one of `EKS_RUNTIME_MONITORING` and `RUNTIME_MONITORING` can be set
([provider docs](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/r/guardduty_detector_feature.html.markdown)).
Declare unwanted default-on features (`S3_DATA_EVENTS`, `EBS_MALWARE_PROTECTION`,
`RDS_LOGIN_EVENTS`, `LAMBDA_NETWORK_LOGS`) explicitly as `DISABLED` so nothing bills unexpectedly.
EBS malware scans bill $0.04/GB in Frankfurt.

**Estimate (40 h):**
- Runtime: 6 vCPU × 40/720 × $1.92 ≈ $0.64.
- EKS audit events: perhaps 0.5–3M/month (Flux, Argo CD and controllers are chatty), so ≈ $1–7.
- Foundational analysis: ≈ $0.50–2.
- **Total ≈ $2–8.**

**Controls served:**
- CIS EKS has no control requiring GuardDuty.
- OWASP K8s Top 10 (2025): K10 Inadequate Logging and Monitoring (detection), K08 Cluster to Cloud
  Lateral Movement (credential-exfiltration findings), and detective signal for K02 Overly
  Permissive Authorization and K06 Overly Exposed Components (anonymous-access findings).
- Candidate for the "runtime threat detection" open area on the map.

## Security Hub

Two products exist, and the naming changed:
- **Security Hub CSPM** is the classic service with standards, controls and security checks:
  `aws_securityhub_account`.
- **Security Hub (v2, "Essentials")** is the new unified service, priced per resource-hour:
  `aws_securityhub_account_v2`.

The provider says the two "can coexist"
([provider docs](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/r/securityhub_account_v2.html.markdown)).
For CIS/FSBP-style posture checks, CSPM is the relevant one.

**Pricing, Security Hub CSPM** ([CSPM pricing](https://aws.amazon.com/security-hub/cspm/pricing/) and price list):
- $0.001 per security check for the first 100k checks per account per Region per month, then
  $0.0008.
- Finding ingestion: a perpetual free tier of 10,000 events per month, then $0.00003. Ingestion
  from security checks is free.
- "Customers are not charged separately for any AWS Config rules enabled by Security Hub CSPM".
  Config **configuration items are billed separately** (see AWS Config below).
- 30-day free trial per account per Region.

**Pricing, Security Hub v2 Essentials (eu-central-1):**
- $0.0056944 per EC2 instance-hour.
- $0.0003164 per container image per hour.
- $0.0004745 per Lambda function per hour.
- 30-day trial ([pricing page](https://aws.amazon.com/security-hub/pricing/)).

Per-hour billing suits session-scoped use well: 3 nodes × 40 h ≈ $0.68. I didn't establish what v2
Essentials bundles in place of standalone Inspector or GuardDuty.

**No CIS Amazon EKS Benchmark standard.** CSPM's standards are FSBP, AI Security, Resource Tagging,
CIS **AWS Foundations**, NIST 800-53/171, PCI DSS, CRI Profile and Control Tower
([standards reference](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-reference.html)).
The EKS-relevant controls ([EKS controls](https://docs.aws.amazon.com/securityhub/latest/userguide/eks-controls.html)) are:

| Control | Check | Schedule |
|---|---|---|
| EKS.1 | Endpoint not public | periodic |
| EKS.2 | Supported Kubernetes version (≥ 1.35) | change-triggered |
| EKS.6/7 | Tagging | change-triggered |
| EKS.8 | Audit logging enabled | change-triggered |
| EKS.9 | Node groups on supported version | change-triggered |

**Requires AWS Config.** "Security Hub CSPM uses AWS Config rules to run security checks and
generate findings for most controls." CSPM-only setups need a customer-managed recorder. With both
CSPM and v2 enabled, CSPM creates the service-linked recorder
`AWSConfigurationRecorderForSecurityHubCSPM` instead
([Config prerequisite](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-prereq-config.html)).
Whether that recorder's scope is billed (PAID) or free (INTERNAL) isn't stated there. Find out
before relying on it.

**Latency:** "After you enable a security standard, … Security Hub CSPM begins to run all checks
within two hours. Most checks begin to run within 25 minutes." Periodic checks rerun every 12–24 h
([schedule](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards-schedule.html)).
This suits a 4-hour session, but periodic controls run only once per session.

**Disabling** ([docs](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-disable.html)):
- Archived findings are deleted after 30 days.
- Active findings, insights and settings are deleted after 90 days.
- Re-enabling within 90 days restores them, possibly stale or duplicated.
- So findings from one session are visible in the next, provided sessions are fewer than 90 days
  apart.

**OpenTofu:**
- `aws_securityhub_account`. Its `enable_default_standards` defaults to `true` (FSBP plus CIS AWS
  Foundations 1.2.0). Set it to `false` and subscribe explicitly via
  `aws_securityhub_standards_subscription`.
- `aws_securityhub_account_v2`.

**Estimate (40 h):** checks scale with resources × applicable controls × runs. At perhaps 300–1,000
checks per session, that's ≈ $3–10 for 10 sessions, plus Config. FSBP alone is cheaper than FSBP
plus CIS AWS Foundations. Turn on consolidated control findings
(`control_finding_generator = "SECURITY_CONTROL"`) to avoid duplicate findings across standards.
The checks-per-session figure is the least certain number in this document.

**Controls served:**
- CIS EKS 5.4.1/5.4.2 via EKS.1, 2.1.1 via EKS.8.
- OWASP 2025 K06 (EKS.1), K07 Misconfigured and Vulnerable Cluster Components (EKS.2/EKS.9) and
  K10 (EKS.8).
- An automated **evidence** source for the coverage matrix.

## Inspector (ECR scanning)

**Pricing (eu-central-1)**, from the price list; us-east-1 figures from [Inspector pricing](https://aws.amazon.com/inspector/pricing/):

| Item | eu-central-1 | us-east-1 |
|---|---|---|
| Container image initial scan | $0.11 / image | $0.09 |
| Continuous rescan | $0.01 / rescan | $0.01 |
| EC2 agent-based scanning | $0.0021 / instance-hour (prorated) | $1.2528 / instance-month |

Free trial: 15 days for new accounts. It excludes CIS assessments and on-demand AMI scans.

**Behaviour** ([ECR scanning](https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html)):
- Activating ECR scanning makes Inspector the registry's enhanced scanner.
- On activation, it "detects images pushed within the last 7 days".
- For accounts activated on or after 2026-10-15, continuous scanning rescans images for 7 days,
  based on last-in-use date.
- On-push mode scans once with no rescans, so there are no rescan charges.
- Only images in **ECR** are scanned. Images pulled from GHCR, Docker Hub and similar registries
  aren't covered.
- Time-to-first-result isn't stated on the page. In-use mapping to EKS pods "can take up to 36
  hours", so it won't show within one session.

**Deactivating** ([docs](https://docs.aws.amazon.com/inspector/latest/user/deactivating-best-practices.html)):
"all Amazon Inspector scan settings, including filters, suppression rules, and findings are
deleted". Findings must be **exported in-session** (e.g. a findings report to S3) if they are to be
committed as evidence.

**OpenTofu:** `aws_inspector2_enabler` with `resource_types = ["ECR"]`. EC2 scanning is optional;
it's cheap but has little value on ephemeral nodes.

**Estimate:** dominated by image pushes. If ECR repositories (and images) are recreated each
session, every session pays initial scans again: 10 images × $0.11 × 10 sessions ≈ $11. Pushing
only changed images keeps it around $1–3.

**Controls served:**
- CIS EKS **5.1.1** "Ensure Image Vulnerability Scanning using Amazon ECR image scanning or a third
  party provider" ([kube-bench eks-1.8.0](https://github.com/aquasecurity/kube-bench/blob/main/cfg/eks-1.8.0/managedservices.yaml)).
- OWASP 2025 K07 for platform images (2022: K02 Supply Chain, K10 Outdated Components).
- ECR *basic* scanning (billed by ECR) or a CI scanner such as Trivy also satisfies 5.1.1. That
  overlaps with the CI supply-chain decision.

## CloudTrail

**Pricing** ([CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/); eu-central-1 matches the price list):
- Event history: 90 days of management events, always on and free.
- The first trail copy of management events to S3 is free (pay only for S3 storage).
- Additional copies cost $2.00 per 100k events.
- Data events cost $0.10 per 100k.
- CloudTrail Lake ingestion costs $0.75/GB on one-year retention, after a 30-day trial.
- Insights cost $0.35 per 100k events analyzed.

**Behaviour:**
- Event history can't be disabled and spans sessions. Every session's API activity stays
  queryable for 90 days at no cost.
- A trail's S3 objects persist independently of the trail. Deleting the trail stops delivery but
  doesn't delete logs, so the evidence bucket must outlive the session for logs to persist.
- I didn't verify trail delivery latency in this pass.

**OpenTofu:** `aws_cloudtrail` plus an S3 bucket and policy.

**Estimate:** ≈ $0 for one management-event trail. Avoid data events and Lake unless a control
needs them.

**Controls served:**
- CIS AWS Foundations (CloudTrail section, via Security Hub CSPM).
- Supports CIS EKS 5.2.1's audit-ability rationale (IRSA/Pod Identity calls appear in CloudTrail).
- OWASP 2025 K10 and K08 (tracing pod-role AWS API calls).

## AWS Config

**Pricing (eu-central-1)** ([Config pricing](https://aws.amazon.com/config/pricing/) and price list; same as us-east-1):
- $0.003 per configuration item (continuous recording), or $0.012 per daily-recording CI.
- Rule evaluations cost $0.001 each for the first 100k, $0.0008 for the next 400k.
- Conformance packs are priced the same as rule evaluations.
- **No free tier or trial.**

**Behaviour:**
- One customer-managed recorder per account per Region. It defaults to all supported regional
  types ([recorder docs](https://docs.aws.amazon.com/config/latest/developerguide/stop-start-recorder.html)).
- CIs are retained for a default of 7 years, configurable from 30 to 2,557 days
  ([retention](https://docs.aws.amazon.com/config/latest/developerguide/delete-config-data-with-retention-period.html)).
  History survives recorder deletion.
- Turning the recorder off means "AWS Config cannot capture deletion events". If the recorder is
  stopped *before* `tofu destroy`, deleted resources keep stale evaluation results. Stop it *after*
  the destroy instead. Security Hub controls also go to `WARNING` when recording is off.

**The cost trap.** An ephemeral stack creates and deletes every resource each session, and every
change of a recorded type is a billed CI. ENIs, instances, volumes, security groups and Auto Mode
node churn add up quickly. A few hundred to a few thousand CIs per session × $0.003 × 10 sessions
≈ **$1–20/month**. Mitigations:
- Record only the types the enabled controls need
  ([required resources list](https://docs.aws.amazon.com/securityhub/latest/userguide/controls-config-resources.html)),
  or use `EXCLUSION_BY_RESOURCE_TYPES` for `AWS::EC2::NetworkInterface`, `AWS::EC2::Instance` and
  `AWS::EC2::Volume`.
- Turn off recording of `AWS::Config::ResourceCompliance`. AWS itself recommends this when Config
  exists only for Security Hub
  ([Config prerequisite](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-prereq-config.html)).
- Record global IAM types in only one Region.

**OpenTofu:** `aws_config_configuration_recorder` (with `recording_group` and `recording_strategy`),
`aws_config_delivery_channel`, `aws_config_configuration_recorder_status`, and an S3 bucket.

**Controls served:** indirectly, as the engine behind Security Hub CSPM controls (above). OWASP K10
change history.

## VPC flow logs

**Pricing:** "vended logs" ([flow logs docs](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html)).
In eu-central-1:
- CloudWatch Logs: $0.63/GB ingested (Standard) or $0.285/GB (Infrequent Access).
- S3 delivery: $0.285/GB.
- Firehose is also supported.

Storage is extra: $0.0324 per GB-month in CloudWatch, or S3 rates.

**Behaviour:** a flow log is a subscription on the VPC, subnet or ENI, and is deleted with it.
Delivered logs persist in the destination. Aggregation interval and delivery delay weren't verified
in this pass.

**OpenTofu:** `aws_flow_log`.

**Estimate:** a small, quiet cluster produces well under 1 GB per month. **< $0.50.** GuardDuty's
foundational analysis reads flow logs through its own independent stream, so creating flow logs
isn't needed for GuardDuty.

**Controls served:**
- Security Hub control EC2.6 "VPC flow logging should be enabled in all VPCs" (FSBP and CIS AWS
  Foundations).
- OWASP 2025 K05 Missing Network Segmentation Controls (evidence that segmentation holds) and K10.
- Not in CIS EKS.

## EKS control plane logging

**Pricing:** "standard CloudWatch Logs data ingestion and storage costs"
([EKS docs](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html)). In
eu-central-1 that's $0.63/GB vended ingestion and $0.0324 per GB-month storage. Logs Insights costs
$0.0063/GB scanned.

**Behaviour:**
- Five per-cluster types: `api`, `audit`, `authenticator`, `controllerManager`, `scheduler`. All
  are off by default.
- Logs go to log group `/aws/eks/<cluster>/cluster` and are "delivered to CloudWatch Logs within a
  few minutes", best effort.
- Enabling a type is an asynchronous cluster update that needs up to 5 free IPs per subnet.
- The log group is a separate CloudWatch resource. The EKS page doesn't say what happens to it on
  cluster deletion, so assume it persists with "never expire" retention unless tofu pre-creates it
  as `aws_cloudwatch_log_group` with a `retention_in_days`.

**OpenTofu:** `enabled_cluster_log_types` on `aws_eks_cluster`, plus a pre-created
`aws_cloudwatch_log_group`.

**Estimate:** audit logs dominate. A guess of 50–150 MB/h with all types, over 40 h, is 2–6 GB ≈
**$1–4**. Enabling only `audit` and `authenticator` is cheaper.

**Controls served:**
- CIS EKS **2.1.1** "Enable audit Logs" (the benchmark text toggles all five types) and **2.1.2**
  "Ensure audit logs are collected and managed"
  ([kube-bench eks-1.8.0](https://github.com/aquasecurity/kube-bench/blob/main/cfg/eks-1.8.0/controlplane.yaml)).
- Security Hub EKS.8.
- OWASP 2025 K10.
- GuardDuty EKS Protection works without this feature, so the two are complementary.

## Cross-cutting findings

- **Trials are per account per Region and one-time.** Toggling services off and on doesn't renew
  them. The sandbox account may already have used them in eu-central-1 for `grafana-cloud-test`.
  Check the GuardDuty, Security Hub and Inspector consoles' usage pages (or Cost Explorer) before
  counting on free months.
- **Findings persistence differs by service:**
  - GuardDuty: wiped on disable, kept on suspend.
  - Security Hub CSPM: kept 90 days after disable.
  - Inspector: wiped on deactivate.
  - CloudTrail event history: 90 days, always.
  - Config: 7 years by default.

  Committed **evidence** must be exported within the session.
- **Teardown ordering matters:**
  - Disable GuardDuty Runtime Monitoring before destroying the VPC.
  - Stop the Config recorder after `tofu destroy`, so deletions are recorded.
  - Export Inspector findings before deactivating it.
- **CIS EKS coverage from AWS services is narrow:** 2.1.1/2.1.2 (control plane logging), 5.1.1
  (Inspector or ECR scanning), and 5.4.1/5.4.2 checked by Security Hub EKS.1. Most CIS EKS sections
  (3.x worker nodes, 4.x policies) need in-cluster tooling (kube-bench, policy engine), not AWS
  services.

## Not verified / open

- Real event and log volumes for this cluster. They drive the GuardDuty, CloudWatch and Config
  estimates. Measure them in session 1.
- Whether the Security Hub CSPM service-linked Config recorder (CSPM plus v2) bills CIs (PAID
  versus INTERNAL scope).
- What Security Hub v2 Essentials bundles relative to standalone Inspector and GuardDuty.
- GuardDuty Runtime Monitoring agent rollout time, and whether its VPC endpoint carries an hourly
  charge.
- Inspector time-to-first-finding, CloudTrail delivery latency, and flow log delivery delay.
