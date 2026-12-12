# shellcheck shell=bash
# What the session scripts share: the session's names, the credential lifetime guard and the
# provisioner credential cache (docs/session.md). Sourced, not run, by start.sh, stop.sh,
# session-status.sh, evidence.sh, mesh-check.sh, netpol-node-log.sh, orphan-check.sh and
# provisioner-credentials.sh.

# ── Session constants ───────────────────────────────────────────────────────────────────────────
# The shell's one copy of the names the session is built on. HCL cannot source shell, so
# infra/root.hcl keeps its own copy of the cluster name, the Region, the provisioner profile and
# the IAM path (`cluster_name`, `region`, `profile`, `session_iam_path`); change both together.
# Sourcing scripts use these variables, though not every one needs all of them.
# shellcheck disable=SC2034
{
  session_cluster=k8sht
  session_region=eu-central-1
  session_provisioner_profile=k8sht-provisioner
  session_iam_path=/k8sht-session/

  # The platform's Flux layers (GLOSSARY.md), in ADR 0007's order, each a Flux Kustomization in
  # flux-system. `access` is the one start.sh waits for. The names are declared in
  # clusters/sandbox/; change both together.
  session_flux_layers=(access kyverno policies platform-services mesh tenants)
  session_flux_wait_layer=access
  # The ref the `flux` unit syncs when K8SHT_FLUX_REF is unset. infra/sandbox/eu-central-1/flux
  # keeps its own copy of this default.
  session_flux_default_ref=main

  # The expected durations the guard compares the SSO token with, overridable per run by
  # K8SHT_START_EXPECTED_MINUTES and K8SHT_STOP_EXPECTED_MINUTES. Kept here, not in start.sh and
  # stop.sh, so that session-status.sh judges a run exactly as the guard will.
  #
  # Start, measured on 2026-12-06 from empty: all three units (network, cluster, node-pools)
  # 718 s, about 12 minutes; network and cluster 696 s; the network alone 125 s. The cluster
  # resource is nearly all of it.
  #
  # Stop, measured on 2026-12-06: all three units with two pool nodes running 770 s, about 13
  # minutes, the orphan check included; a second run 294 s for the destroy (node-pools 24 s,
  # cluster 189 s, network 81 s) plus 49 s for a clean orphan check; network and cluster 292 s;
  # the network alone 69 s; seconds with nothing to destroy.
  #
  # Start, measured on 2026-12-12 (#107): network, cluster and node-pools from empty took about 11
  # minutes (the cluster 8m23s, the NAT gateway 1m35s), and the `flux` unit's bootstrap 1m18s on
  # top, with the `access` layer Ready within about a minute after it: some 13 minutes in all.
  # Twenty minutes covers that with a slow EKS create, and the guard below explains why a lower
  # number buys little.
  #
  # Stop, measured the same day, in two runs because the first was stopped on purpose: the Flux
  # prune and the state removal about 1 minute, the NodeClaim drain about 2.5 minutes when nothing
  # blocks it (the run that was interrupted spent them on a planted budget), then the destroy 5
  # minutes (cluster 3m19s, NAT gateway 1m1s, the rest seconds) and a clean orphan check under a
  # minute: about 9 to 10 minutes. Twelve covers that with a slow destroy, and a stop is the run
  # that must not be refused: a refused stop leaves the billable cluster running.
  #
  # Closing gate of increment 4 (#115), 2026-12-12, from stopped with every increment so far:
  # start 13m55s, `mise run evidence` 12m47s, stop 12m35s (the cluster's destroy alone took 6m57s,
  # against 3m19s the first time), the orphan check clean: some 46 minutes in all. That stop ran
  # past the 12 minutes below. It still finished, since the guard only reads the token's remaining
  # time at the start; a stop begun with under 13 minutes left could run out of token.
  #
  # Stop is not sized for its worst case, on purpose. Since the Flux layers are pruned before the
  # destroy (stop.sh), a stop in which every layer runs into its `spec.timeout` plus the client's
  # minute takes about 34 minutes for the prune and about 13 for the destroy, some 47 in all. A
  # guard set to that would refuse a stop in all but the first 13 minutes of the token's hour,
  # and a refused stop leaves the billable cluster running, which costs more than the stop that
  # runs out of token: that one fails at the destroy, with the orphan check naming what is left,
  # and running stop.sh again after signing in finishes the job. A healthy prune took
  # about a minute (the measurement above), which the 12 minutes cover. Revisit when a measured
  # prune or destroy shows it is slower than that.
  session_start_expected_minutes=20
  session_stop_expected_minutes=12
}

# The provisioner credential cache that scripts/provisioner-credentials.sh keeps.
provisioner_cache() {
  printf '%s/%s-credentials.json' "${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR must name the per-user runtime directory}" "$session_provisioner_profile"
}

# Usage: session_cluster_state
#
# Prints whether the session's EKS cluster exists: `up`, `not-running` or `unknown`. The clusters
# are listed rather than described, so "not running" needs no parsing of an error message; a failed
# call, such as after the sign-in expired, is `unknown`. What to do with `unknown` is the caller's:
# session-status.sh reports it, stop.sh takes it as up.
session_cluster_state() {
  local clusters
  if ! clusters=$(aws eks list-clusters --profile k8sht-sandbox --region "$session_region" --output json 2>/dev/null); then
    echo unknown
  elif jq -e --arg name "$session_cluster" '.clusters | index($name)' <<<"$clusters" >/dev/null; then
    echo up
  else
    echo not-running
  fi
}

# ── Credential lifetime guard ───────────────────────────────────────────────────────────────────
# Usage: session_guard <script name> <expected minutes>
#
# The provisioner's credentials are renewed from the owner's sandbox SSO session while it lives
# (scripts/provisioner-credentials.sh), so a run outlasting the SSO token dies halfway: a teardown
# would strand the cluster and the VPC. The guard refuses up front instead, when the token expires
# sooner than the run is expected to take. Any failure to find or read the token is a refusal too,
# so a check that did not run is never taken for one that passed.
#
# Where the token lives, read from botocore (the AWS CLI v2.42.5's, utils.py `SSOTokenLoader` and
# tokens.py `SSOTokenProvider`): ~/.aws/sso/cache/<SHA-1 hex of the profile's sso_session>.json,
# with an ISO 8601 `expiresAt`. The CLI refreshes the access token with its refresh token once fewer
# than 15 minutes remain, so `expiresAt` moves on while the Identity Center session lives; the
# session's own end is not in the cache, nor anywhere else on the workstation. What the guard reads
# is the access token's hour after the last login or refresh, and a long run is carried by the
# CLI's own refreshes for as long as the Identity Center session lives. So in practice the guard
# means "you signed in recently enough" (owner's decision on #60): the expected durations in
# start.sh and stop.sh are measured times with margin, kept well under the hour. It errs towards
# refusing: it can refuse a run that a refresh would have carried, never pass one that the token
# cannot cover.
#
# So that it sees a refresh the CLI would do anyway, the guard first makes one cheap call through
# the profile (`sts get-caller-identity`) and only then reads `expiresAt`. This helps only partly:
# the CLI refreshes only under 15 minutes left, and the default expected duration is 20, so a token
# with 15 to 20 minutes left is still refused without the call having changed it.
#
# HYPOTHESIS, not verified: a login that reuses a browser's open access-portal session can get a
# token capped at that session's end. Seen live: a token that expired 23 minutes after the login.
# The refusal below advises `--no-browser` in a private window, where the login starts a session
# of its own; if a capped token still shows up that way, the hypothesis is wrong.
session_sso_fix="Sign in again with: aws sso login --profile k8sht-sandbox"

# Usage: sso_token_minutes
#
# Reads the SSO token as described above, after the refreshing call. Sets `sso_minutes_left`, or,
# returning 1, sets `sso_problem` to why the token could not be read. Variables rather than output,
# so a caller learns both without making the refreshing call twice.
sso_token_minutes() {
  sso_minutes_left='' sso_problem=''
  local sso_session token expires_at expires_epoch
  if ! sso_session=$(aws configure get sso_session --profile k8sht-sandbox) || [[ -z "$sso_session" ]]; then
    sso_problem="The k8sht-sandbox profile names no sso_session in the local AWS config (docs/account-bootstrap.md)."
    return 1
  fi
  # Output and failure are ignored: an expired sign-in fails the call, and the expiry read below
  # then reports it.
  aws sts get-caller-identity --profile k8sht-sandbox >/dev/null 2>&1 || true
  token="$HOME/.aws/sso/cache/$(printf '%s' "$sso_session" | sha1sum | cut -d' ' -f1).json"
  if ! expires_at=$(jq -er '.expiresAt' "$token" 2>/dev/null) ||
    ! expires_epoch=$(date -d "$expires_at" +%s 2>/dev/null); then
    sso_problem="Could not read the SSO token's expiry for sso_session $sso_session."
    return 1
  fi
  # shellcheck disable=SC2034 # read by the callers
  sso_minutes_left=$(((expires_epoch - $(date +%s)) / 60))
}

# The advice that goes with a token too short for a run.
session_short_token_advice() {
  echo "$session_sso_fix" \
    "If the token is shorter than an hour, the login may have reused an open access-portal session in the browser and been capped at that session's end:" \
    "sign in with --no-browser, opening the printed URL in a private window."
}

session_guard() {
  local script=$1 expected_minutes=$2
  local refusal="$script: Nothing was changed."

  if ! sso_token_minutes; then
    echo "$refusal $sso_problem $session_sso_fix" >&2
    return 1
  fi
  if ((sso_minutes_left < expected_minutes)); then
    echo "$refusal The SSO token expires in $sso_minutes_left minutes, and $script is expected to take up to $expected_minutes." \
      "$(session_short_token_advice)" >&2
    return 1
  fi
}

# ── Session start ───────────────────────────────────────────────────────────────────────────────
# Usage: session_begin <session name>
#
# The cache is cleared so that the run makes its own assumption, named after it in the alert email
# (ADR 0014), with a full hour of credentials ahead. The name reaches the credential process, which
# Terragrunt's OpenTofu and the AWS CLI start, through the environment.
session_begin() {
  rm -f "$(provisioner_cache)"
  export K8SHT_PROVISIONER_SESSION=$1
}

# ── Platform artifact staleness guard ───────────────────────────────────────────────────────────
# Flux syncs the signed platform artifact CI published for the branch, not the repository (ADR
# 0008), so a session on a missing or stale artifact would run manifests other than the branch's.
# Both reads are anonymous and need no GitHub credential: the artifact's revision from the public
# GHCR package with the `flux` CLI, and the branch's head with `git ls-remote` over the public
# HTTPS URL, not the `origin` remote, which may be SSH. Neither is a GitHub API call.
#
# This guard is not itself a control, so it carries no `# Controls:` comment: the control is the
# signature check of the FluxInstance (infra/modules/flux, ADR 0008), which rejects a forged
# artifact whatever this guard says. The guard only keeps a session from silently running manifests
# older than the branch's head.
#
# The artifact URL and the tag derivation (the branch with `/` replaced by `-`) are also written in
# .github/workflows/publish.yml, infra/sandbox/eu-central-1/flux/terragrunt.hcl and
# infra/modules/flux/main.tf; they cannot share code across languages, so change them together.
session_artifact_url=oci://ghcr.io/quantumdancer/k8s-hardening-test-manifests
session_artifact_origin_url=https://github.com/QuantumDancer/k8s-hardening-test.git
session_artifact_repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# Usage: session_artifact_read
#
# Reads both sides for the branch K8SHT_FLUX_REF names (default main) and sets `artifact_branch`,
# `artifact_dispatch` (the command that publishes it), `artifact_commit`, `origin_commit` and
# `artifact_state`, one of:
#   current             the artifact was built from the head on origin
#   stale               it was built from another commit
#   missing             the package has no tag for the branch
#   unreadable          the registry denied the read, or the flux CLI failed
#   not-on-origin       origin answered and has no such branch (never pushed, or deleted)
#   origin-unreachable  the head could not be read from origin (network, or GitHub down)
# Variables rather than output, as with sso_token_minutes, so that start.sh refuses on them and
# session-status.sh only prints them.
session_artifact_read() {
  artifact_branch=${K8SHT_FLUX_REF:-$session_flux_default_ref}
  artifact_dispatch="gh workflow run publish.yml --ref $artifact_branch"
  artifact_commit='' origin_commit='' artifact_state=''
  # The publisher's tag is the branch name with `/` replaced by `-` (a tag cannot hold a slash).
  # It is matched as a regular expression below, where `.` is the only special character a valid
  # tag can hold.
  local tag=${artifact_branch//\//-} listing rev docker_config

  # No prompt: a repository that wants a login must fail, not wait for a password.
  if ! origin_commit=$(GIT_TERMINAL_PROMPT=0 git ls-remote "$session_artifact_origin_url" "refs/heads/$artifact_branch" 2>/dev/null); then
    origin_commit=''
    artifact_state=origin-unreachable
    return 0
  fi
  origin_commit=$(cut -f1 <<<"$origin_commit")
  if [[ -z "$origin_commit" ]]; then
    artifact_state=not-on-origin
    return 0
  fi

  # An empty DOCKER_CONFIG hides any registry credential of the workstation, so the read is
  # anonymous whatever `docker login` left behind: it then proves the package really is public,
  # which is what the cluster's Flux relies on. GHCR answers DENIED for a package that does not
  # exist and for one that is still private alike, so a failed read cannot be told from either.
  # The temporary directory is removed once, whatever the call returned.
  docker_config=$(mktemp -d)
  listing=$(DOCKER_CONFIG=$docker_config flux list artifacts "$session_artifact_url" \
    --filter-regex "^${tag//./\\.}\$" 2>/dev/null) || artifact_state=unreadable
  rm -rf "$docker_config"
  [[ -z "$artifact_state" ]] || return 0

  # The output of `flux list artifacts` (flux2 v2.10.1, cmd/flux/list_artifact.go): a table of the
  # columns artifact, digest, source and revision printed by `printers.TablePrinter`, header first,
  # one row per matching tag; there is no `--output` flag. Tab-separated with a trailing tab, as
  # observed with the v2.10.1 binary against a public package. A missing tag leaves the header
  # alone and exits 0. The REVISION column is the `--revision` the publisher pushed with,
  # `<branch>@<algorithm>:<commit>`; only the commit after the last `:` is compared.
  rev=$(awk -F'\t' 'NR == 2 { print $4 }' <<<"$listing")
  if [[ -z "$rev" ]]; then
    artifact_state=missing
    return 0
  fi
  artifact_commit=${rev##*:}
  if [[ "$artifact_commit" == "$origin_commit" ]]; then
    artifact_state=current
  else
    artifact_state=stale
  fi
}

# Usage: session_artifact_refusal
#
# Prints why start.sh refuses the state `session_artifact_read` set, nothing when it is current.
# session-status.sh uses it too, so the two never disagree on what start.sh refuses.
session_artifact_refusal() {
  case $artifact_state in
    stale) echo "The platform artifact for $artifact_branch was built from commit $artifact_commit, but the branch's head on origin is $origin_commit." ;;
    missing) echo "There is no platform artifact for $artifact_branch yet." ;;
    unreadable) echo "The platform artifact for $artifact_branch could not be read from GHCR (denied: it may not exist yet, or the package may still be private; make it public by hand after the first publish)." ;;
    not-on-origin) echo "The branch $artifact_branch is not on origin, so there is nothing to publish." ;;
    origin-unreachable) echo "The head of $artifact_branch on origin could not be read from $session_artifact_origin_url (is GitHub reachable?)." ;;
  esac
}

# Usage: session_artifact_guard <script name>
#
# Refuses (returns 1) unless the branch's platform artifact is current, and warns when the local
# branch holds commits that are not on origin: the cluster runs what was published, not the
# working copy. There is no override, so the check cannot be left switched off.
session_artifact_guard() {
  local script=$1 why local_commit relation
  session_artifact_read

  if [[ "$artifact_state" != current ]]; then
    why=$(session_artifact_refusal)
    echo "$script: Nothing was changed. $why Push the branch if needed, then publish it with: $artifact_dispatch" >&2
    return 1
  fi

  # Warn only for commits that origin lacks. An absent local branch (a detached checkout, say) has
  # nothing to compare. `merge-base --is-ancestor` exits 0 when local is at or behind origin (a
  # branch merely behind needs no warning), 1 when local holds commits origin lacks, and 128 when
  # origin's head is not in the local clone (not fetched): then local cannot be told from behind,
  # and the warning is for the sure case only.
  if local_commit=$(git -C "$session_artifact_repo_root" rev-parse --verify --quiet "refs/heads/$artifact_branch"); then
    git -C "$session_artifact_repo_root" merge-base --is-ancestor "$local_commit" "$origin_commit" 2>/dev/null && relation=0 || relation=$?
    if ((relation == 1)); then
      echo "$script: warning: local $artifact_branch ($local_commit) has commits not pushed to origin; the session runs the published commit $artifact_commit, not your working copy." >&2
    fi
  fi
}

# ── Watchdog ────────────────────────────────────────────────────────────────────────────────────
# start.sh and stop.sh run their Terragrunt command through session_run_watched, which has
# scripts/session-watch.sh read the cluster beside it (#102).

# Usage: session_resource_budget_seconds <resource type> <creating|destroying|modifying>
#
# How long one resource may be "Still creating" or "Still destroying" before the watchdog reports
# it. Measured on 2026-12-06 (see the durations above): the EKS cluster takes 696 s to create and
# 189 s to destroy, and every other resource in the network, cluster and node-pools units under
# two minutes (the network's whole destroy takes 69 s). The budget is about 1.3 times the measured
# time for the cluster's create, twice for its destroy, and 5 minutes for the rest. The bootstrap's
# Helm release gets 5: its module's `timeout` is 4 minutes (infra/modules/flux; the bootstrap
# measured 78 s on 2026-12-12), and the watchdog
# should speak just after OpenTofu's own timeout does; test/session-watch.bats fails when the two
# drift apart. A resource over its budget is reported, not
# stopped; only a known failure in the cluster stops a run.
session_resource_budget_seconds() {
  case "$1/$2" in
    aws_eks_cluster/creating) echo 900 ;;
    aws_eks_cluster/destroying) echo 420 ;;
    helm_release/creating) echo 300 ;;
    *) echo 300 ;;
  esac
}

# Usage: session_run_watched <start|stop> <directory> <command...>
#
# Runs the command in the directory with its output teed through to the caller's and a watcher
# beside it. It returns the command's status, or 1 when the watcher interrupted the run, whatever
# the interrupted tool exited with; then `session_watch_fatal` holds the watcher's `watch: FATAL`
# line. The command is started through `bash -c 'echo $$ >pidfile; exec ...'` so that the watcher
# knows the process to interrupt (a pipeline gives no pid); it signals Terragrunt alone, not a
# process group, which stops OpenTofu the way Ctrl-C does. The watcher is killed on every way out,
# and also ends by itself when this script does.
#
# The caller prints the diagnosis last (session_watch_report), after whatever the tool and the
# script said on the way out.
session_run_watched() {
  local mode=$1 directory=$2 state watcher status=0
  shift 2
  state=$(mktemp -d)
  : >"$state/terragrunt.log"
  session_watch_fatal=''
  # By the absolute repo root, not this file's own path: start.sh sources this library by a
  # relative path and then changes into infra/, so a relative path no longer resolves (#107).
  "$session_artifact_repo_root/scripts/session-watch.sh" run "$mode" "$state" "$$" &
  watcher=$!
  # shellcheck disable=SC2064 # the values are fixed now, deliberately
  trap "kill $watcher 2>/dev/null || true; rm -rf '$state'" EXIT
  bash -c 'echo $$ >"$1"; cd "$2" && shift 2 && exec "$@"' _ "$state/terragrunt.pid" "$directory" "$@" 2>&1 | tee "$state/terragrunt.log" || status=$?
  kill "$watcher" 2>/dev/null || true
  wait "$watcher" 2>/dev/null || true
  if [[ -s "$state/fatal" ]]; then
    session_watch_fatal=$(<"$state/fatal")
    status=1
  fi
  rm -rf "$state"
  trap - EXIT
  return "$status"
}

# Prints the watchdog's diagnosis, if it stopped the run.
session_watch_report() {
  [[ -z "${session_watch_fatal:-}" ]] || echo "$session_watch_fatal"
}

# ── Talking to the cluster ──────────────────────────────────────────────────────────────────────
# What evidence.sh, mesh-check.sh and netpol-node-log.sh share: kubectl on the session's context,
# and the probe pods of the two checks that make network calls.
kubectl_session() {
  kubectl --context "$session_cluster" "$@"
}

# The curl image of every probe pod that makes a call, pinned by digest (ADR 0008: the index
# docker.io served for curlimages/curl:8.24.0 on 2026-12-12; increment 7's registry allowlist
# reviews it). It runs as its own user, UID 100 (`curl_user`), so that PSA `restricted` can verify
# it is not root.
# shellcheck disable=SC2034 # used by the sourcing scripts
session_curl_image=docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c

# Usage: session_restricted_pod <name> <namespace> <image> <uid> <command-json> [container-json]
#
# Prints one Pod as JSON: it meets PSA `restricted` and runs on the `product` pool where team pods
# run. `<command-json>` is a JSON array, or `null` for the image's own entrypoint; the optional
# `<container-json>` is merged into the container (a readiness probe, for example). The pod has no
# mesh label, as no team pod may (disallow-mesh-opt-out), and the label `app: <name>` that a policy
# can select it by.
session_restricted_pod() {
  local extra=${6:-'{}'}
  jq -n --arg name "$1" --arg namespace "$2" --arg image "$3" --argjson user "$4" \
    --argjson command "$5" --argjson extra "$extra" '{
      apiVersion: "v1",
      kind: "Pod",
      metadata: {name: $name, namespace: $namespace, labels: {app: $name}},
      spec: {
        nodeSelector: {"karpenter.sh/nodepool": "product"},
        automountServiceAccountToken: false,
        securityContext: {runAsNonRoot: true, runAsUser: $user, runAsGroup: $user, seccompProfile: {type: "RuntimeDefault"}},
        containers: [({
          name: "probe",
          image: $image,
          resources: {requests: {cpu: "10m", memory: "16Mi"}, limits: {memory: "32Mi"}},
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
        } + (if $command then {command: $command} else {} end) + $extra)]
      }
    }'
}

# Usage: session_curl_exit <pod> <namespace> <url>
#
# Calls the URL from inside a pod with curl and prints curl's exit status (0 for any answer,
# whatever its HTTP status). `kubectl exec` runs through the API server and the kubelet, not the
# pod network, so network policy does not touch it. The certificate is not checked: the calls ask
# whether a connection gets through, not whom it reaches.
session_curl_exit() {
  local result=0
  kubectl_session exec "$1" -n "$2" -- curl -sS -k -o /dev/null --max-time 5 "$3" >/dev/null 2>&1 || result=$?
  echo "$result"
}
