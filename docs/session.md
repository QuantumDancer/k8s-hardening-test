# Session runbook

A **session** builds the per-session units at its start and tears them down at its end (see
`GLOSSARY.md`). This runbook covers the setup only the owner can do. It grows with each piece of
the session lifecycle; today it covers the provisioner profile, the profile check, the start and stop
scripts, the leftover check, evidence collection and publishing a work branch's platform artifact. It
assumes the account bootstrap stands (`docs/account-bootstrap.md`).

## 1. Define the provisioner profile

The per-session units, kubectl, `start.sh` and `stop.sh` all act as the **provisioner** (ADR
0002), through one local AWS profile. Its `credential_process` is
`scripts/provisioner-credentials.sh`, which assumes the provisioner from the `k8sht-sandbox`
profile and caches the credentials, so every unit and command of the next hour reuses one
assumption. Every assumption sends an alert email (ADR 0014); the cache is what keeps that to
about one email per hour of work.

Add the profile to `~/.aws/config`, next to the two from the account bootstrap. Point it at the
main checkout, not at a linked worktree, which may be deleted:

```ini
[profile k8sht-provisioner]
credential_process = <repo-path>/scripts/provisioner-credentials.sh
region = eu-central-1
```

The profile holds no account ID: the script builds the role ARN from `sandbox-account-id` in
`confidential-values`, as the account guard does. Units under a Region folder
(`infra/<account>/<region>/`) use this profile; units under `_global/` keep their account's SSO
profile (`infra/root.hcl`).

How it behaves:

- **Sign-in.** The script assumes the role with the `k8sht-sandbox` SSO profile, so that profile's
  sign-in must be fresh: `aws sso login --profile k8sht-sandbox`. When it has expired, the script
  fails and says so.
- **Session name.** Each assumption carries the session name from `K8SHT_PROVISIONER_SESSION`,
  `apply` by default. `start.sh` and `stop.sh` set `start` and `stop`, and the break-glass runbook
  `break-glass`. The alert email shows it.
- **Cache.** One file, `$XDG_RUNTIME_DIR/k8sht-provisioner-credentials.json`, mode 0600, on the
  per-user tmpfs that is cleared at logout. Cached credentials are reused while more than 10
  minutes remain; after that the next call assumes again. The cache is reused whatever session
  name made it. To force a fresh assumption with a new name, delete the file first:

  ```sh
  rm -f "$XDG_RUNTIME_DIR/k8sht-provisioner-credentials.json"
  ```

## 2. Check the profile

Run it from the repo root. Call STS twice through the profile, then look for the assumptions
CloudTrail recorded:

```sh
rm -f "$XDG_RUNTIME_DIR/k8sht-provisioner-credentials.json"
aws sts get-caller-identity --profile k8sht-provisioner --query Arn --output text
aws sts get-caller-identity --profile k8sht-provisioner --query Arn --output text
```

Both print `arn:aws:sts::<sandbox-account-id>:assumed-role/k8sht-provisioner/apply`. After a few
minutes, the `lookup-events` command of `docs/account-bootstrap.md` step 6 lists one `AssumeRole`
with `roleSessionName` `apply` for the two calls, and one alert email arrives.

Redact the account ID before pasting any of it, as in that step.

## 3. Start and stop a session

From the repo root:

```sh
scripts/start.sh   # builds every unit under infra/sandbox/eu-central-1/
scripts/stop.sh    # destroys them again
```

Both, and `mise run evidence`, also need the Cloudflare API token of the `tunnel` unit in the
environment, as `CLOUDFLARE_API_TOKEN`, and refuse without it before changing anything:

```sh
export CLOUDFLARE_API_TOKEN=$(secret-tool lookup project k8s-hardening-test purpose cloudflare-api-token)
```

How the token is made, its scope and where it is kept: `docs/account-bootstrap.md`, step 2. The
`tunnel` unit applies before the cluster, so a missing token, a token without the scope, or a
hostname that clashes with an existing DNS record fails the start before anything billable exists.
It is destroyed after the cluster, so the tunnel has no live connection left when it is deleted.
Nothing is left at Cloudflare after a stop; the orphan check does not look there, since only
OpenTofu creates those resources.

Both first check that the `k8sht-sandbox` SSO token outlasts the run: 25 minutes for a start (the
measured 11 to 21 with margin) and 12 for a stop (the measured 9 to 10: about a minute to prune the Flux
layers, 2.5 to drain the nodes and 5 to destroy), overridable with
`K8SHT_START_EXPECTED_MINUTES` and `K8SHT_STOP_EXPECTED_MINUTES`. The token lasts an hour after
`aws sso login`, so sign in shortly before a start or stop. Increment 4's closing gate (#115,
2026-12-12, from stopped, everything so far) measured a start of 13m55s, `mise run evidence` 12m47s
and a stop of 12m35s with a clean orphan check, some 46 minutes in all. On
2026-12-24, before increment 8, a start took 19m12s (EKS 7m34s, the Argo CD capability 6m55s) and
the last Flux layer was Ready 6 minutes after it, `mise run evidence` took 6m28s and a stop 9m04s.
The second session of that day, with the `cert-manager-crds` layer, took 20m46s, 6m26s, 7m25s and
10m26s.
The stop of increment 4 was slower than the 9 to 10 above because the cluster's destroy took 6m57s;
the 12-minute guard is a floor, not a limit, so sign in just before a stop.
When it does not, or the token cannot be read, they change nothing and name the
`aws sso login --profile k8sht-sandbox` that fixes it. They then delete the provisioner cache, so
that each makes its own assumption, named `start` or `stop`; `stop.sh` deletes it again at the end.

Before any live step (a start, a stop, `mise run evidence`, a `kubectl` check), run
`mise run session:status`. It reports how many minutes the token has left, whether each guard
would pass, whether the cluster is up, and which profile the `k8sht` context signs in with. It
exits 1 when a guard would refuse. It assumes the provisioner, which sends an alert email (ADR 0014),
only to read the `FluxInstance`'s tag from a cluster that is up and whose `k8sht` context signs in
as the provisioner, as a session named `status`; in any other state it sends none.
It also says whether the workstation's egress IP still matches `workstation-ip` and which persona test
profiles are missing; neither changes the exit status, since a stop must still run. An agent refreshes
an expired sign-in itself (`docs/agents/live-phases.md`, "Gating").

It prints one `Alert subscription` line for each Region's `k8sht-alerts` topic, read through
`k8sht-sandbox`: `confirmed`, `not confirmed`, `missing` (no topic, or no active email
subscription) or `unknown` (a call failed). Anything but `confirmed` means that Region's alerts may
not reach the owner (`docs/account-bootstrap.md`, step 4). It does not change the exit status.

While the cluster is up it also prints `Argo CD capability:` with the capability's status and the
codes of its health issues, read through `k8sht-sandbox`; anything but `ACTIVE` names the command
that prints the messages. It does not change the exit status, since a stop must still run. The
status can turn some time after a start, so look again before a later live step.
`mise run evidence` fails, naming each health issue, when the capability is not `ACTIVE`.

`start.sh` also installs Flux (the `flux` unit, ADR 0007), which syncs `clusters/sandbox/` from the
signed platform artifact of the `main` branch in GHCR and verifies its signature first. To run a
work branch instead, export its name before `start.sh` or any apply of the `flux` unit:
`export K8SHT_FLUX_REF=<branch>`; `mise run session:status` prints that value and the artifact tag
(the branch with `/` as `-`) a running cluster's `FluxInstance` syncs. The branch needs a published
platform artifact (ADR 0008). After
the apply, `start.sh` waits up to 5 minutes (`K8SHT_FLUX_WAIT`) for the `access` layer to be Ready
and fails naming it otherwise; the other layers' states are printed, not waited for.
`stop.sh` removes the `flux` unit from state instead of destroying it. While the cluster is up and
the `k8sht` context exists, it also has Flux remove the platform layers first (ADR 0007): it
suspends the `flux` layer, the `FluxInstance` and the root `flux-system` Kustomization, then
deletes the `ingress`, `tenant-apps`, `tenants`, `mesh`, `platform-services`, `policies`,
`kyverno` and `cert-manager-crds` Kustomizations in reverse `dependsOn` order (`tenant-apps` before `tenants`, so that the
Applications' finalizers empty the team namespaces while their AppProjects exist), each
waiting until what it applied is gone. Otherwise a PodDisruptionBudget such as Kyverno's would
block the nodes' drain once the NodePools are gone, and the NodeClass destroy would time out. A
layer that does not finish within its `spec.timeout` plus a minute, or a failed suspension, is a
warning, and the destroy goes on. `access` and Flux itself stay. Then the rest is destroyed.

### The watchdog

Both scripts run Terragrunt beside a watcher (`scripts/session-watch.sh`, #102). Every 30 seconds
it reads the cluster and prints a `watch:` line only when something is wrong; a quiet run prints
none. A **known failure** that has held for its grace window prints `watch: FATAL <diagnosis>` and
interrupts the run (SIGINT, which stops OpenTofu cleanly), and the script exits non-zero with that
line last:

- at start, a Flux source or the `FluxInstance` not Ready with a failure reason for 2 minutes, or a
  pod Pending, in `ImagePullBackOff` or in `CrashLoopBackOff` for 3;
- at stop, a NodeClaim being deleted for 2 minutes beside a PodDisruptionBudget that allows no
  disruption, which the line names.

A capability that turns `DEGRADED` is deliberately not one of them (#160). It turned some time
after the start when it was seen, so a watcher that ends with the start can miss it, and it was
slow to recover, so interrupting the start would mend nothing and leave a half-built cluster that
bills. `session:status` (above) and `mise run evidence` report it instead.

A resource "Still creating" or "Still destroying" past its budget (`session_resource_budget_seconds`
in `scripts/session-lib.sh`, beside the measured durations) prints `watch: over budget: ...`. That is
reported, not fatal.

An agent runs each script in the background (`run_in_background`), its output teed to a file:

```sh
scripts/start.sh 2>&1 | tee tmp/start.log        # likewise stop.sh and tmp/stop.log
```

Two things wake the agent, so it ends its turn and waits for them:

- **The script's exit.** The harness reports the end of the background command however the script
  ends, a crash included. The pipe's exit status is `tee`'s, so the log says whether it succeeded.
- **A `watch: FATAL` line,** which the watchdog prints as it interrupts the run, ahead of the exit.
  A Monitor passes it on, armed once the script has started, with `timeout_ms: 1800000`:

  ```sh
  tail -n +1 -F tmp/start.log | grep --line-buffered 'watch: FATAL'
  ```

Load both tools before their first call (ToolSearch `select:Monitor,TaskStop`). Use this filter as
it stands. The Monitor tool's own advice is to widen a filter until it catches every way a run can
end; here the exit does that, and each further line only wakes the agent, which then notifies its
parent: 53 of 74 such notifications in increments 6 and 7 came from added progress and error lines
(#161). A Monitor expires after 30 minutes: arm a new one if the script still runs. When the script
exits, stop the Monitor with TaskStop, then read the other `watch:` lines, an `over budget` among
them, with `grep 'watch:' tmp/start.log`.

The watcher reads the cluster through a kubeconfig of its own in a temporary directory, never the
owner's, so during a start it works before `start.sh` writes the `k8sht` context. The NodePools
carry a `terminationGracePeriod` of 5 minutes (`infra/modules/node-pools`), so a drain a budget
blocks ends on its own; the `flux` unit's bootstrap has a 4-minute `timeout`
(`infra/modules/flux`; it measured 1m18s).

A stop the watchdog interrupts says so, skips the orphan check and ends with the diagnosis: the
destroy was cut short on purpose, so the check would list most of the session as left behind and
look again for minutes. Fix the cause and run `stop.sh` again; that run's orphan check is the one
that counts. A clean start or stop prints no `watch: FATAL`; a clean stop prints no `watch:` line
at all (a start prints a few `watch: pod ... is Pending (fatal if it lasts 180s)` lines while the
nodes launch).

### The platform artifact guard

Flux syncs the signed **platform artifact** CI published for the branch (ADR 0008), so after the
SSO check and before any apply, `start.sh` compares it with the branch's head. It reads the
revision of the branch's tag (the branch name with `/` replaced by `-`) in the public GHCR package
with `flux list artifacts`, and the branch's head with `git ls-remote` over the repository's public HTTPS URL. Both reads are
anonymous: no GitHub credential and no GitHub API call.

- **Refuses**, changing nothing, when the tag is missing, when it was built from a commit whose
  `clusters/` or `platform/` differ from the head on `origin` (the only paths the artifact holds;
  both commits must be in the local clone to compare, or it refuses), when the branch is not on
  `origin`, or when GitHub cannot be reached to read the head. A head that changed only `infra/`,
  `evidence/`, docs or tests needs no republish. It names the fix:
  `gh workflow run publish.yml --ref <branch>`. GHCR answers a package that does not exist and one
  that is still private alike (denied), so the read then fails with a message covering both; a new
  package starts private, so make it public by hand after the first publish.
- **Warns, and proceeds,** when the local branch has commits that origin lacks: the cluster runs
  what was published, not your working copy. A branch merely behind origin gets no warning.
- **No override.** No environment variable skips the check.

The guard takes any artifact: `session_artifact_guard <script> <name> <url> <path>...` in
`scripts/session-lib.sh`, where the paths are those whose change makes the artifact stale and the
name appears in every refusal. `start.sh` passes the platform artifact's, then each product team's
**team artifact**: package `ghcr.io/quantumdancer/k8s-hardening-test-team-<team>`, stale when
`teams/<team>/deploy/` changed since its commit. A refusal names the team artifact, and a team
artifact whose directory did not change since its commit is accepted. `session:status` prints one
line per team artifact.

`mise run session:status` prints the artifact's commit next to the head on `origin` and says when
`start.sh` would refuse, without failing on it.

### The team image guard

After the artifact guards, `start.sh` refuses to build a cluster that would reject a team image
(ADR 0012). It pulls each team artifact by the branch's tag, anonymously, and judges the digests
their manifests name, which are what Argo CD will sync, not those in your checkout. To them it adds
the toolbox of the checkout's `teams/toolbox-image`, which the evidence run uses. It runs
`scripts/admission-check.sh --max-scan-age-hours 144`, so a scan with less than 24 hours left is
refused like an expired one. Each refusal names the image and the fix: the rescan, a rebuild, or
making the package public. A registry that cannot be reached is a refusal too, and there is no
override.

It also applies `restrict-team-image-repositories` and `disallow-image-volumes` to the pulled
manifests, so an image from another team or registry, or an image volume, is refused by name.

The check applies the checkout's policy files, so it also pulls the platform artifact and refuses
when those or its team image policies differ: check out the branch the session syncs. It takes about 10
seconds. `mise run session:status` prints the same result. To run it alone, for `main` or with
`K8SHT_FLUX_REF`:

```sh
bash -c 'source scripts/session-lib.sh; session_image_check'
```

A failed `start.sh` leaves what it built: run it again to converge, or run `stop.sh`. `stop.sh`
with nothing to destroy succeeds. After a successful destroy, `stop.sh` also removes the `k8sht`
kubeconfig context and user that `start.sh` made; after a failed one they stay, since the cluster
may still be there. A persona's own context and user (below) are not `stop.sh`'s: the guided
persona check removes them itself when its checks finish.

A successful `start.sh` ends by writing the kubeconfig context `k8sht` and making it current. It
authenticates as the provisioner, through the `k8sht-provisioner` profile, whatever `AWS_PROFILE`
the shell has:

```sh
kubectl --context k8sht get nodes
```

The cluster's public endpoint admits only the workstation's egress IP. `start.sh` looks the IP up
before it builds anything and refuses, naming the `workstation-ip` key, when it differs from that
value in `confidential-values`; the cluster unit's own precondition repeats the check at apply.
Update the value there and re-run `start.sh`.

To act in the cluster as a persona, run the guided check with the persona's group name (one of the
`k8sht-*` groups of `docs/account-bootstrap.md`; the AWS profile defaults to the test user's name,
`<group>-test`, and `K8SHT_PERSONA_PROFILE` names one called otherwise):

```sh
mise run persona-check k8sht-storefront-lead
```

It has you sign in as the test user with `--no-browser` in a private window, writes the persona's
own context and kubeconfig user (the `k8sht` ones stay untouched, and it stops when they change),
runs `kubectl auth whoami`, the Kubernetes checks of that persona's bindings (below), and the
AWS-side `eks list-clusters` (allowed) and `s3 ls` (`AccessDenied`). When the checks finish,
whatever their result, it removes the persona's own context and user again and makes the context
that was current before the check current again (none, when none was). It ends with the
output redacted (the access key ID and role unique ID that `auth whoami` prints included), ready to
paste into an issue, and exits 1 when a check does not match. It needs
the profile from step 11 of the bootstrap and a running cluster.

What each persona is checked against follows `platform/access/bindings.yaml`:

| Persona | Must be allowed | Must be refused |
|---|---|---|
| `k8sht-platform-engineer` | `get pods` | `get secrets`; `can-i patch deployments` (says `no`); the rollout restart without elevation; impersonating any identity but `platform-elevated` |
| `k8sht-platform-engineer`, elevated | the same rollout restart, with `--as platform-elevated --as-group platform-elevated` | |
| `k8sht-it-security` | `get pods` | `get secrets`; `can-i patch deployments`; elevation |
| team leads and developers (`<team>` is the persona's own team, `<other>` the other one) | `get pods -n <team>`; `can-i get pods/log -n <team>` (says `yes`) | `get pods -n <other>`, `get pods -n flux-system` and `get pods --all-namespaces`; `get secrets -n <team>`; `can-i patch deployments -n <team>` and `can-i delete pods -n <team>` (both say `no`: a lead's restart and pod deletion go through Argo CD) |

The platform engineering check also proves two behaviours live (issue #101). The rollout restart
is `flux-system/source-controller`, which restarts Flux's source controller for a moment; name
another `<namespace>/<deployment>` in `K8SHT_RESTART_TARGET` to restart something else. Then it
asks CloudWatch Logs Insights, through the `k8sht-provisioner` profile (`K8SHT_AUDIT_PROFILE`
names another; the persona's permission set grants no `logs:*`), for the elevated `patch` on
`/aws/eks/k8sht/cluster`, and expects the `user.username` to end with the signed-in person's SSO
session name beside `impersonatedUser.username=platform-elevated`. The log arrives with a delay,
so it asks again for about three minutes (`K8SHT_AUDIT_ATTEMPTS` times `K8SHT_AUDIT_INTERVAL`
seconds).

To record at a session, with a cluster up and the `access`, `tenants` and `tenant-apps` layers synced, for each
persona:

```sh
mise run persona-check k8sht-platform-engineer
mise run persona-check k8sht-it-security
mise run persona-check k8sht-storefront-lead
mise run persona-check k8sht-storefront-developer
mise run persona-check k8sht-payments-lead
mise run persona-check k8sht-payments-developer
```

Paste each redacted output into the evidence issue. For the platform engineer, the restart pair
(refused, then `restarted`) and the audit-log line (the person beside `platform-elevated`) are the
evidence of issue #85's "the audit log names the person"; a mismatch there may be a wrong guess
at the `user.username` shape rather than a missing control, so look at the printed query result
before judging. The `can-i` evidence of `mise run evidence` stays the record of each group's
reach.

By hand, the same is (and the entries stay until you run `kubectl config delete-context` and
`delete-user` for the alias): sign in as the test user (`docs/account-bootstrap.md`, step 11, with
`--no-browser` and a private window), then give it a context and a kubeconfig user of its own:

```sh
aws eks update-kubeconfig --name k8sht --alias <persona-alias> --user-alias <persona-alias> \
  --profile <test-user-profile> --region eu-central-1
kubectl --context <persona-alias> auth whoami
```

Without `--user-alias`, the CLI names the kubeconfig user after the cluster ARN, which every
context for the cluster shares: the persona's entry replaces the provisioner's, and
`--context k8sht` then authenticates as the persona until the next `start.sh`.

## 4. Check for leftovers

After the destroy, failed or not, `stop.sh` runs the **orphan check**, `scripts/orphan-check.sh`,
and fails when it does. The one exception is a destroy the watchdog interrupted (see "The
watchdog" above): that run skips the check, so a session counts as torn down clean only when a
re-run of `stop.sh` finishes without a watchdog interrupt and its orphan check finds nothing. Run
the check on its own at any time, signed in to `k8sht-sandbox`:

```sh
scripts/orphan-check.sh
```

It searches eu-central-1 and us-east-1 for anything tagged `project=k8s-hardening-test` or with
the cluster-name tags EKS and Auto Mode set to `k8sht`, the IAM roles on the `/k8sht-session/`
path, and the log groups under `/k8sht-session/` and `/aws/eks/k8sht/`. It ignores the account
bootstrap (a `unit` tag under `_global/`), KMS keys in `PendingDeletion`, which stay listed for
their 7-day window (ADR 0013), and EC2 resources that EC2 itself reports gone, deleted or
terminated, which the tagging API keeps listing long after a destroy. EKS Auto Mode's instances,
volumes and network interfaces are EC2 **managed resources**, hidden by default: a describe call
answers as if they were gone unless it passes `--include-managed-resources`. The check passes it on
the three calls that support it, and a look by hand needs it too. It looks again for about two
minutes while anything remains, since the tagging API lists a resource for a while after its
deletion. Then it prints each leftover's ARN and exits 1; delete those by hand. Exit 2 means it
could not search, for example after the sign-in expired. The script's header names the resource
types it cannot see.

## 5. Collect evidence

In any session that changes a control, collect the **evidence** before `stop.sh` (ADR 0010):

```sh
mise run evidence
```

It reads the running cluster as the provisioner, through the `k8sht` kubeconfig context that
`start.sh` writes, and overwrites the files under `evidence/`, `evidence/manifest.json` and the
date and commit SHA in the coverage matrix header. Early on it dry-runs the requests admission must
refuse and stops there, naming each case that went wrong, before the long steps start (two cases
that need the kube-bench namespace follow later). Besides the AWS exports it runs Kubescape's
`cis-eks-t1.8.0` scan, exports the NodeClass and NodePools, and probes one node per pool: it
starts a pod on each pool in the namespace `k8sht-evidence-probe`, waits up to ten minutes for
Auto Mode to launch the nodes, and records their subnets and network interfaces. While those
nodes stand it runs the Kubescape scan, which needs a node, and kube-bench's `eks-1.8.0` node
checks as a Job in the namespace `k8sht-evidence-kube-bench`, with the kubelet's config beside
them. Then it deletes both namespaces, also when the run fails. If a run is killed hard, delete
them yourself with
`kubectl --context k8sht delete namespace k8sht-evidence-probe k8sht-evidence-kube-bench`. Every file is
redacted with the values in `confidential-values` first; a run whose output still holds a
confidential value fails and writes nothing for that file. It also reads the tunnel's routing rules
and the Access application and policy back from the Cloudflare API (`evidence/cloudflare/`), with
`CLOUDFLARE_API_TOKEN`, and fails when either is missing at Cloudflare or when the application
allows any login method but the one-time PIN. From the workstation it asks every published
hostname without signing in and fails unless Access redirects it to its login. To show that only
the Gateway reaches the Flux UI, it starts a meshed pod in the namespace `k8sht-evidence-flux-web`
and, for the first half of the probe, a NetworkPolicy `evidence-probe-ingress` in `flux-web` that
admits it; both go when the probe ends, also when the run fails. If a run is killed hard, delete them with
`kubectl --context k8sht delete networkpolicy evidence-probe-ingress -n flux-web` and
`kubectl --context k8sht delete namespace k8sht-evidence-flux-web`. Review the diff, then commit it. A
failed run may leave a mix of new and old files: run it again, or `git restore evidence`.

Beside all of this it scans every image the cluster's pods run with Trivy (`evidence/trivy/`, one
file per image and an index, `images.json`) and verifies each platform image's upstream signature
at the running digest (`evidence/cosign/platform-images.json`, with the public keys in
`scripts/signers/`). Findings are recorded and do not fail the run; a scan or verification that
did not happen does, and so does a signed image that `scripts/image-evidence.sh` names no signer
for. The workstation pulls each image anew, four at a time (`K8SHT_IMAGE_PARALLEL`), and Docker
Hub counts anonymous pulls per address, so repeated runs can be refused for a while.

For the team images it records that the running `payments` pod passed the four attestation policies
(`evidence/kyverno/team-image-attestations.json`). That takes the background scan's policy report
and a scan less than 7 days old; without them the run stops and says so. To look first:

```sh
kubectl --context k8sht get policyreport -n payments -o yaml | grep -B2 require-team-image
```

### The Access login

The closing gate of increment 5 ends with one login through Access by hand, which no script can
do without an Access service token (out of scope, #121). After `mise run evidence` has passed and
before `stop.sh`, from the workstation:

1. Open `https://flux.<test-domain>/` in a private browser window. Access answers with its login
   page, which offers the one-time PIN alone.
2. Enter the owner's email, then the PIN that Access mails to it.
3. The Flux UI opens: every Flux layer listed with its reconciliation status, all Ready.

An Access 403 after the PIN means the policy did not match the address the browser came from.
Access shows that address on the page. Over IPv6 it must lie in the /64 of
`<workstation-ipv6-prefix>`, the address's first four hextets, which the `tunnel` unit reads from
`confidential-values`. A home connection's prefix can change, so update the value and re-run
`scripts/start.sh` to apply it.

Record the result in the closing gate's issue in words ("logged in with the one-time PIN, every
layer Ready"), without the test domain, the email or a screenshot that shows either. A login page
that offers another method than the PIN, or a UI that shows no layers, fails the gate.

## 6. Publish a work branch's platform artifact

A session's Flux syncs the **platform artifact** of the branch it runs, not the repository, which
it cannot read in SHA-256 format (ADR 0007, ADR 0008). The publish workflow,
`.github/workflows/publish.yml`, publishes one for `main` on every push. For a work branch,
dispatch it once the branch's last commit is pushed:

```sh
gh workflow run publish.yml --ref <branch>
```

Dispatch only when a session will sync that branch, never on every push: most pushes never reach
a session, and each run takes CI time and adds versions to the packages. The run checks the
commit with `mise run check`, then pushes `clusters/` and `platform/` to
`ghcr.io/quantumdancer/k8s-hardening-test-manifests` with the commit recorded as the revision,
signs the digest with cosign keyless, and tags it `sha-<commit>` and with the branch name, `/`
replaced by `-`. A branch whose tag is not a valid OCI tag, `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`,
fails the run; rename the branch. `gh run list --workflow publish.yml --branch
<branch>` shows the run.

GitHub dispatches only a workflow whose file is on the default branch: until `publish.yml` is on
`main`, `gh workflow run` fails, whatever branch it names. A dispatched run then uses the file from
the branch it names, so the signature's subject ends in
`.github/workflows/publish.yml@refs/heads/<branch>`, the subject Flux verifies.

A new GHCR package starts private, and Flux reads it anonymously. After the first publish the
owner makes it public once, under the package's settings (Danger Zone, Change visibility); GitHub
cannot make it private again.

The same run also publishes one **team artifact** per product team, which Argo CD syncs (ADR 0006):
`teams/<team>/deploy/` packed by `scripts/push-team-artifact.sh` with ORAS as one reproducible
`tar+gzip` layer whose root is the directory's content, with the commit time as `created`. It goes
into `ghcr.io/quantumdancer/k8s-hardening-test-team-storefront` and
`ghcr.io/quantumdancer/k8s-hardening-test-team-payments`, signed with cosign keyless and tagged
like the platform artifact, `sha-<commit>` first and the branch tag after the signature. Verify one
with the workflow's identity:

```sh
cosign verify ghcr.io/quantumdancer/k8s-hardening-test-team-<team>@<digest> \
  --certificate-identity https://github.com/QuantumDancer/k8s-hardening-test/.github/workflows/publish.yml@refs/heads/<branch> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Both packages start private, like the platform artifact's. After the first publish, the owner makes
each public once (pending: not done yet, since no publish run has pushed them). Under each
package's settings (Danger Zone, Change visibility) choose public; GitHub cannot make it private
again. Then check an anonymous read, with an empty Docker config so no credential helps:

```sh
DOCKER_CONFIG=$(mktemp -d) flux list artifacts oci://ghcr.io/quantumdancer/k8s-hardening-test-team-<team>
```

`start.sh` refuses until both packages are public and current.

**Old versions are pruned.** After publishing from `main`, the workflow's `prune` job deletes from
these three packages every digest that has no tag but `sha-<commit>` and was replaced more than 14
days ago, that is, a newer signed artifact of the same branch is older than that, together with its
signature (`scripts/prune-artifacts.sh`, ADR 0008). A branch's newest artifact and a branch tag's
digest stay, also after the branch is deleted. List what would go, without deleting, from the
workstation (needs `read:packages`; a few minutes) or from a dispatch on any branch, which publishes
nothing:

```sh
mise exec -- scripts/prune-artifacts.sh
gh workflow run publish.yml --ref <branch> -f prune-dry-run=true
```

The job deletes with the job token, so the repository needs the Admin role on each package
(package settings, Manage Actions access).

**Team images** are published from `main` only, never for a work branch: a push that changes an
image's source (`teams/images.json`) builds, tests and scans it in `.github/workflows/image.yml`,
and `publish-image.yml` pushes it to `ghcr.io/quantumdancer/k8s-hardening-test/<team>/<image>`,
tags it `sha-<commit>`, attests it and moves the `main` tag. Each image that passed its build, test
and scan is published even when another one failed; the run stays red. To publish what is missing,
re-run that run's failed jobs or rebuild the image (below): a later push builds only what it changed
itself. Each new package starts private, and Kyverno reads it anonymously, so
after an image's first publish the owner makes its package public once, by hand, under the
package's settings (Danger Zone, Change visibility); GitHub cannot make it private again. Then
check an anonymous read:

```sh
DOCKER_CONFIG=$(mktemp -d) oras resolve ghcr.io/quantumdancer/k8s-hardening-test/<team>/<image>:main
```

**The rescan** (`image.yml`, Mondays and Thursdays) scans each own image that a deploy manifest under
`teams/*/deploy/` or `teams/toolbox-image` names, and what each image's `main` tag points at, and
attests a fresh vulnerability result to each one that passes. An image that fails, or has no
readable `main` tag (never published), gets none and makes the run fail. Run it by hand:

```sh
gh workflow run image.yml --ref main
```

- **After GitHub paused the schedule** (60 days without repository activity, which disables the
  whole workflow, the required `image` check included): first `gh workflow enable image.yml`.
- **After a rollback** to an older digest, once the rollback is merged: that digest was not
  rescanned while nothing named it.

**Check what admission would say**, without a cluster. It runs the cluster's image policies
(`platform/policies/require-*-image-*.yaml`) in the Kyverno CLI, each image against the policies
whose pattern covers it, and needs only the network:

```sh
mise run admission-check
scripts/admission-check.sh --max-scan-age-hours 144 <image>@sha256:<digest>
scripts/admission-check.sh --platform
```

Without images, the script judges the deployed team images and the toolbox; with `--platform`, the
Istio, cert-manager and Flux Operator images their HelmReleases pin. The task runs both, and proves
that the policies reject an unattested image, another signer, an expired scan and, for each
upstream signer, an image that signer did not sign. The script prints one line per image
(`admitted`, `missing`, `expired`, `denied`, `absent` or `unreachable`, tab-separated from the image, the policies that
rejected it and their message). The `image` workflow runs the task after a rescan, and on a pull
request or push that changes an image policy, a HelmRelease that pins an upstream image, the check
itself, a file under `teams/*/deploy/`, `teams/toolbox-image` or the Kyverno pin. When a pull
request fails on an expired scan, run the rescan on `main`, then re-run the failed job.

**Bump an upstream image** together with its chart, as the comment in its HelmRelease says
(`platform/platform-services/istio`, `platform/platform-services/cert-manager`,
`platform/ingress/flux-web`). `test/image-pins.bats` fails a chart bump that leaves the old image.

**Rebuild by hand** when a rescan says so: a digest that has 10 attestations is close to what an
admission can download within 30 s, so the rescan fails, having attested the fresh result first
(ADR 0012). Rebuild, then merge the bump of the digest.

**Rebuild by hand** also when a rescan fails on a vulnerability that a new build of the same source
fixes. That is the case for the toolbox's Alpine packages, which float (ADR 0015). A finding in a
pinned base image or module needs a source change instead.

```sh
gh workflow run image.yml --ref main -f mode=rebuild -f image=storefront/toolbox
```

`image=all`, the default, rebuilds every image. The run builds, tests, scans and publishes from
`main`, as a push does, and is refused on any other ref. It moves the image's `main` tag, and the
commit's `sha-<commit>` tag if that commit was built before. A rescan still fails on an old digest
that a file under `teams/` pins, so merge the bump of that pin to the new digest. Do not re-run an
older run's publish jobs afterwards: that would move `main` back to the older build.

`teams/toolbox-image` says which toolbox digest the evidence run uses, as one line,
`ghcr.io/quantumdancer/k8s-hardening-test/storefront/toolbox:main@sha256:<digest>`.
