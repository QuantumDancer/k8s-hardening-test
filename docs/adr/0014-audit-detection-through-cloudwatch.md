# Audit detection runs on CloudWatch; one standing rule watches the provisioner

The EKS audit log is watched where it already lands: the per-session CloudWatch log group that
holds all five control plane log types. Metric filters with alarms raise live alerts, and
Logs Insights queries in `mise run evidence` are the complete record. There is no in-cluster
audit engine. The filters and alarms live in the same per-session unit as the log group, so they
are created and destroyed with it. The log group stays in the **Standard** class, because
Essentials blocks metric filters.

## Detections

| Detection | Alarm | Evidence query |
|---|---|---|
| Impersonation of `platform-elevated` (**elevation**) | yes | yes |
| New `cluster-admin` (Cluster)RoleBinding | yes | yes |
| exec, attach or port-forward into `kube-system` and platform namespaces | yes | yes |
| Allowed `system:anonymous` request, excluding the non-resource URLs `system:public-info-viewer` grants | yes | yes |
| CSR or `serviceaccounts/token` from an unexpected user | no | yes |

CSRs and token requests stay evidence-only: Auto Mode nodes and controllers issue them constantly,
and an alarm would need a per-identity allowlist that rots.

## The provisioner alert

Assuming the **provisioner** outside a session is the one event worth catching while no cluster
exists, so its rule is **standing**, in `infra/sandbox/_global/` next to the role. An EventBridge
rule with `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` (`AssumeRole` is a read-only event)
matches the role's ARN in the cluster Region and in us-east-1, for the global STS endpoint. Each
rule targets a standing SNS topic in its own Region, so delivery needs no cross-Region forwarding.
Each topic has one email subscription, the address in untracked tfvars, and they live in their own
`alerts` unit. The topics are unencrypted, because EventBridge cannot publish to an `aws/sns`
topic; a customer-managed KMS key is the production alternative. The audit alarms publish to the
eu-central-1 topic.

Every assumption alerts. `start.sh` and `stop.sh` assume the role once each (ADR 0002), so a
session costs about two emails, and the session name only labels them. Filtering on it would be
cosmetic: anyone holding the owner's SSO session can choose any name.

The rule compares the ARN exactly as the caller spelled it. That leaves no way around it: STS
refused all five variants tried (upper-case role name, one letter in the other case, an inserted
path, a doubled slash, `Role/` for `role/`) with `AccessDenied`, for a caller who may assume the
role under its real ARN (live, 2026-12-24, #134). CloudTrail records a refused call without its
`requestParameters`, so refused attempts do not alert.

This rests on an unverified fact: that the organization trail, owned by the management account,
delivers the sandbox account's management events to its EventBridge. It is the first check of
the implementation. If it fails, the alert becomes an exception and `lookup-events` stays the
only record.

## Retention

Only committed **evidence** outlives a session. An S3 export at teardown can take up to 12 hours
and, like Firehose, needs a standing bucket. Missing long-term audit retention is an **exception**;
a central log-archive account is the production alternative, out of scope with the other
multi-account controls.

## Evidence

`mise run evidence` sets off each alarm on purpose: `kubectl --as platform-elevated`, a throwaway
`cluster-admin` binding to a dummy subject created and deleted, an exec into a platform pod. It
waits for `ALARM`, then writes `describe-alarm-history` and the five query results to
`evidence/cloudwatch/` (ADR 0010). An allowed anonymous resource request cannot be produced
without weakening RBAC, so that row shows a rejected anonymous request and a zero count. For the
provisioner, the trigger is `start.sh` itself; evidence is its `lookup-events` record and the
rule's `AWS/Events` `MatchedEvents` and `Invocations`, since the email cannot be captured.

## Controls

- `OWASP-K8S-2025 K10`: partial. Gaps: nothing is retained past a session, CSR and token-request
  detection is evidence-only, and delivery is best-effort within minutes. Implemented would need
  a log archive and a SIEM.
- `OWASP-K8S-2025 K02` (elevation, provisioner) and `K09` (`system:anonymous`): supporting.
- `CIS-EKS-2.1.0 2.1.1`: implemented by enabling the logs. `CIS-EKSAM-1.1.0` has no logging
  control; the detections are supporting evidence for 4.1.1, 4.1.3, 4.1.8, 4.1.11 and 4.1.12.
  4.1.10 (`nodes/proxy`) bypasses API auditing and is not covered.

## Considered Options

- **Falco `k8saudit-eks`** as a second one-replica Falco Deployment: loads on Falco 0.45, but
  0.12.0 drops about one event in twenty (out-of-order polling across API server streams) until
  falcosecurity/plugins#1589 ships, and it adds a root pod with a Pod Identity. Revisit when the
  fix is released; the K10 row says so.
- **Logs Insights evidence only**: complete, but no live alert, which K10 asks for.
- **Falcosidekick**: its only gain over Falco's JSON stdout is that alerts survive node loss, and
  v3 is in beta with breaking changes. It is the production forwarding option, with a SIEM.
- **Metric filters on CloudTrail**: an organization trail delivers only to a log group in the
  account that owns it; a project trail would be a standing second copy at $2.00 per 100k events.
- **Filtering the provisioner alert by session name**: spoofable, so it would only hide noise.
- **Terragrunt `iam_role` per unit**: one assumption, and one email, per unit and run.
