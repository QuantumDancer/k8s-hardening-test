# shellcheck shell=bash

# HCL cannot source shell, so infra/root.hcl keeps its own copy of the cluster name, the Region,
# the provisioner profile and the IAM path (`cluster_name`, `region`, `profile`,
# `session_iam_path`); change both together.
# shellcheck disable=SC2034
{
  session_cluster=k8sht
  session_region=eu-central-1
  session_provisioner_profile=k8sht-provisioner
  session_iam_path=/k8sht-session/

  # The names are declared in clusters/sandbox/; change both together.
  session_flux_layers=(access cert-manager-crds kyverno policies platform-services mesh ingress tenants tenant-apps)
  session_flux_wait_layer=access

  # The identity unit's groups (infra/modules/identity); persona-check.sh maps each to its
  # Kubernetes group. test/session.bats holds the three lists together.
  session_personas=(k8sht-platform-engineer k8sht-it-security k8sht-storefront-lead
    k8sht-storefront-developer k8sht-payments-lead k8sht-payments-developer)
  # infra/sandbox/eu-central-1/flux keeps its own copy of this default.
  session_flux_default_ref=main

  # Kept here, not in start.sh and stop.sh, so that session-status.sh judges a run exactly as the
  # guard will. Start measured 11 to 19 minutes from empty; 25 covers a slow EKS create. Stop
  # measured 9 to 13 minutes; 12 covers a healthy prune and destroy. The last stop ran past it and
  # still finished, since the guard only reads the token's remaining time at the start.
  #
  # Stop is not sized for its worst case, on purpose. Since the Flux layers are pruned before the
  # destroy (stop.sh), a stop in which every layer runs into its `spec.timeout` plus the client's
  # minute takes about 40 minutes for the prune and about 13 for the destroy, some 53 in all. A
  # guard set to that would refuse a stop in all but the first 13 minutes of the token's hour,
  # and a refused stop leaves the billable cluster running, which costs more than the stop that
  # runs out of token: that one fails at the destroy, with the orphan check naming what is left,
  # and running stop.sh again after signing in finishes the job. Revisit when a measured prune or
  # destroy shows it is slower than the 12 minutes.
  session_start_expected_minutes=25
  session_stop_expected_minutes=12
}

provisioner_cache() {
  printf '%s/%s-credentials.json' "${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR must name the per-user runtime directory}" "$session_provisioner_profile"
}

# A failed call, such as after the sign-in expired, is `unknown`: stop.sh takes it as up.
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

# Any failure to find or read the SSO token is a refusal, so a check that did not run is never
# taken for one that passed.
#
# Where the token lives, read from botocore (the AWS CLI v2.42.5's, utils.py `SSOTokenLoader` and
# tokens.py `SSOTokenProvider`): ~/.aws/sso/cache/<SHA-1 hex of the profile's sso_session>.json,
# with an ISO 8601 `expiresAt`. The CLI refreshes the access token with its refresh token once fewer
# than 15 minutes remain, so `expiresAt` moves on while the Identity Center session lives; the
# session's own end is not in the cache, nor anywhere else on the workstation. What the guard reads
# is the access token's hour after the last login or refresh, and a long run is carried by the
# CLI's own refreshes for as long as the Identity Center session lives. So in practice the guard
# means "you signed in recently enough". It errs towards refusing: it can refuse a run that a
# refresh would have carried, never pass one that the token cannot cover.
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

sso_token_minutes() {
  sso_minutes_left='' sso_problem=''
  local sso_session token expires_at expires_epoch
  if ! sso_session=$(aws configure get sso_session --profile k8sht-sandbox) || [[ -z "$sso_session" ]]; then
    sso_problem="The k8sht-sandbox profile names no sso_session in the local AWS config (docs/account-bootstrap.md)."
    return 1
  fi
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

# A stop that found the token missing would destroy the cluster and only then fail at the tunnel.
session_cloudflare_guard() {
  local script=$1
  if [[ -z "${CLOUDFLARE_API_TOKEN:-}" ]]; then
    echo "$script: Nothing was changed. CLOUDFLARE_API_TOKEN is not set. Export it from the keyring with:" \
      "export CLOUDFLARE_API_TOKEN=\$(secret-tool lookup project k8s-hardening-test purpose cloudflare-api-token)" \
      "(docs/account-bootstrap.md, step 2)." >&2
    return 1
  fi
}

# The cluster unit refuses an IP that differs from `workstation-ip` (infra/modules/cluster), but only
# after the network and the tunnel are built and billing. This asks first, the same service and the
# same value. Messages name the key, never an IP.
session_workstation_ip_problem() {
  local expected actual
  if ! expected=$("$session_artifact_repo_root/scripts/confidential-value.sh" workstation-ip 2>&1); then
    echo "$expected"
  elif ! actual=$(curl -fsS --max-time 10 https://checkip.amazonaws.com 2>/dev/null); then
    echo "checkip.amazonaws.com did not answer, so the workstation's egress IP could not be checked."
  elif [[ "$actual" != "$expected" ]]; then
    echo "The workstation's egress IP differs from <workstation-ip> in confidential-values. Update the value there."
  fi
}

session_workstation_ip_guard() {
  local script=$1 problem
  problem=$(session_workstation_ip_problem)
  [[ -z "$problem" ]] || { echo "$script: Nothing was changed. $problem" >&2; return 1; }
}

# The cache is cleared so that the run makes its own assumption, named after it in the alert email
# (ADR 0014), with a full hour of credentials ahead.
session_begin() {
  rm -f "$(provisioner_cache)"
  export K8SHT_PROVISIONER_SESSION=$1
}

# The branch's head is read with `git ls-remote` over the public HTTPS URL, not the `origin`
# remote, which may be SSH.
#
# This guard is not itself a control, so it carries no `# Controls:` comment: the control is the
# signature check of the FluxInstance (infra/modules/flux, ADR 0008), which rejects a forged
# artifact whatever this guard says.
#
# The artifact URL and the tag derivation (the branch with `/` replaced by `-`) are also written in
# .github/workflows/publish.yml, infra/sandbox/eu-central-1/flux/terragrunt.hcl and
# infra/modules/flux/main.tf; they cannot share code across languages, so change them together.
# The platform artifact: its name, URL and the paths it holds.
session_platform_artifact_name='platform artifact'
session_platform_artifact_url=oci://ghcr.io/quantumdancer/k8s-hardening-test-manifests
session_platform_artifact_paths=(clusters platform)
# Each product team has one artifact of its own, in its own flat package: the team's deploy
# directory (ADR 0006). The package names are also written in publish.yml; change them together.
session_team_artifact_prefix=oci://ghcr.io/quantumdancer/k8s-hardening-test-team
session_teams=(storefront payments)

# Sets `session_team_artifact_args` to <team>'s artifact as `session_artifact_read` takes it.
session_team_artifact() {
  session_team_artifact_args=("$1 team artifact" "$session_team_artifact_prefix-$1" "teams/$1/deploy")
}
session_artifact_origin_url=https://github.com/QuantumDancer/k8s-hardening-test.git
session_artifact_repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# Any artifact is read the same way: `session_artifact_read <name> <url> <path>...`, where the
# paths are the repository paths whose change makes the artifact stale and the name is what the
# messages call it.
session_artifact_read() {
  artifact_name=$1 artifact_url=$2
  shift 2
  local -a artifact_paths=("$@")
  artifact_branch=${K8SHT_FLUX_REF:-$session_flux_default_ref}
  artifact_dispatch="gh workflow run publish.yml --ref $artifact_branch"
  artifact_commit='' origin_commit='' artifact_state=''
  # The publisher's tag is the branch name with `/` replaced by `-` (a tag cannot hold a slash).
  # It is matched as a regular expression below, where `.` is the only special character a valid
  # tag can hold.
  local tag=${artifact_branch//\//-} listing rev docker_config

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
  docker_config=$(mktemp -d)
  listing=$(DOCKER_CONFIG=$docker_config flux list artifacts "$artifact_url" \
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
  # The artifact holds only the given paths: a head that changed none of them needs no republish.
  # `git diff` exits 128 when a commit is not in the local clone: stale.
  if [[ "$artifact_commit" == "$origin_commit" ]] ||
    git -C "$session_artifact_repo_root" diff --quiet "$artifact_commit" "$origin_commit" -- "${artifact_paths[@]}" 2>/dev/null; then
    artifact_state=current
  else
    artifact_state=stale
  fi
}

session_artifact_refusal() {
  case $artifact_state in
    stale) echo "The $artifact_name for $artifact_branch was built from commit $artifact_commit, but the branch's head on origin is $origin_commit." ;;
    missing) echo "There is no $artifact_name for $artifact_branch yet." ;;
    unreadable) echo "The $artifact_name for $artifact_branch could not be read from GHCR (denied: it may not exist yet, or the package may still be private; make it public by hand after the first publish)." ;;
    not-on-origin) echo "The branch $artifact_branch is not on origin, so there is nothing to publish." ;;
    origin-unreachable) echo "The head of $artifact_branch on origin could not be read from $session_artifact_origin_url (is GitHub reachable?)." ;;
  esac
}

# There is no override, so the check cannot be left switched off.
# `session_artifact_guard <script> <name> <url> <path>...`; start.sh passes each artifact in turn.
session_artifact_guard() {
  local script=$1 why local_commit relation
  shift
  session_artifact_read "$@"

  if [[ "$artifact_state" != current ]]; then
    why=$(session_artifact_refusal)
    echo "$script: Nothing was changed. $why Push the branch if needed, then publish it with: $artifact_dispatch" >&2
    return 1
  fi

  # `merge-base --is-ancestor` exits 0 when local is at or behind origin (a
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

# 7 days less a 24 hour margin (ADR 0012).
session_image_max_scan_age_hours=144
session_image_repository=ghcr.io/quantumdancer/k8s-hardening-test

# Judges the team images the session's cluster will run: Argo CD syncs each team artifact by the
# branch's tag, so the checkout's deploy manifests may name other digests. Prints one summary line,
# or returns 1 and prints one line per reason to refuse.
session_image_check() (
  branch=${K8SHT_FLUX_REF:-$session_flux_default_ref}
  tag=${branch//\//-}
  root=$session_artifact_repo_root
  work=$(mktemp -d) || exit 1
  trap 'rm -rf "$work"' EXIT
  mkdir -p "$work/docker" "$work/platform"

  pull() {
    DOCKER_CONFIG="$work/docker" flux pull artifact "$1:$tag" --output "$2" >"$3" 2>&1
  }
  pull "$session_platform_artifact_url" "$work/platform" "$work/platform.log" &
  pids=($!) names=("$session_platform_artifact_name") logs=("$work/platform.log")
  for team in "${session_teams[@]}"; do
    session_team_artifact "$team"
    mkdir -p "$work/tree/teams/$team/deploy"
    pull "${session_team_artifact_args[1]}" "$work/tree/teams/$team/deploy" "$work/$team.log" &
    pids+=($!) names+=("${session_team_artifact_args[0]}") logs+=("$work/$team.log")
  done
  failed=0
  for n in "${!pids[@]}"; do
    wait "${pids[n]}" && continue
    echo "The ${names[n]} for $branch could not be pulled, so its images were not judged: $(tail -n 1 "${logs[n]}")"
    failed=1
  done
  ((failed == 0)) || exit 1

  rules=(platform/policies/restrict-team-image-repositories.yaml platform/policies/disallow-image-volumes.yaml)
  for policy in $("$root/scripts/admission-check.sh" --list-policies | grep require-team-image-) "${rules[@]}"; do
    cmp -s "$root/$policy" "$work/platform/$policy" && continue
    echo "The checkout's $policy differs from the one in the platform artifact for $branch, which the cluster will apply." \
      "Check out $branch at its published commit."
    exit 1
  done

  cp "$root/teams/toolbox-image" "$work/tree/teams/"
  if ! deployed=$(IMAGE_REPOSITORY=$session_image_repository \
    "$root/scripts/select-rescan-images.sh" --deployed "$work/tree" 2>"$work/select.err"); then
    echo "The deployed team images could not be listed: $(tail -n 1 "$work/select.err")"
    exit 1
  fi
  unpinned=$(jq -r --arg repository "$session_image_repository" \
    '.[] | select(.digest == "unresolved") | "\($repository)/\(.name): a deploy manifest names it without a sha256 digest. Pin it by digest."' <<<"$deployed")
  if [[ -n "$unpinned" ]]; then
    echo "$unpinned"
    exit 1
  fi
  # The list above drops another registry's image, and another team's passes on its attestations.
  refused=0
  for team in "${session_teams[@]}"; do
    cat >"$work/values.yaml" <<YAML
apiVersion: cli.kyverno.io/v1alpha1
kind: Value
metadata: {name: values}
namespaces:
YAML
    # The CLI puts a manifest without a namespace in `default`; Argo CD puts it in the team's.
    for name in "$team" default; do
      echo "  - {apiVersion: v1, kind: Namespace, metadata: {name: $name, labels: {kubernetes.io/metadata.name: $name," \
        "k8s-hardening-test/namespace-type: team, k8s-hardening-test/owner: $team}}}" >>"$work/values.yaml"
    done
    status=0
    report=$(kyverno apply "${rules[@]/#/$root/}" --resource "$work/tree/teams/$team/deploy" \
      --values-file "$work/values.yaml" --policy-report --output-format json 2>"$work/rules.err") || status=$?
    findings=$(jq -r '.results[] | select(.result != "pass") | .message' <<<"$report" 2>/dev/null)
    if [[ -n "$findings" ]]; then
      echo "$findings"
      refused=1
    elif ((status != 0)); then
      echo "The $team team artifact for $branch could not be judged: $(cat "$work/rules.err" <(echo "$report") | grep . | tail -n 1)"
      exit 1
    fi
  done
  ((refused == 0)) || exit 1

  mapfile -t images < <(jq -r --arg repository "$session_image_repository" '.[] | "\($repository)/\(.name)@\(.digest)"' <<<"$deployed")
  # admission-check.sh without images would judge the checkout's.
  if ((${#images[@]} == 0)); then
    echo "Team images, $branch: none deployed"
    exit 0
  fi

  status=0
  verdicts=$(IMAGE_REPOSITORY=$session_image_repository "$root/scripts/admission-check.sh" \
    --max-scan-age-hours "$session_image_max_scan_age_hours" "${images[@]}" 2>"$work/check.err") || status=$?
  if ((status != 0 && status != 1)); then
    echo "The team images could not be judged: $(tail -n 1 "$work/check.err")"
    exit 1
  fi
  rescan="gh workflow run image.yml --ref main"
  while IFS=$'\t' read -r verdict image policies detail; do
    name=${image#"$session_image_repository/"}
    name=${name%@*}
    case $verdict in
      admitted) ;;
      expired) echo "$image: its newest vulnerability scan has expired or has less than 24 hours left. Rescan it with: $rescan" ;;
      missing)
        if [[ "$policies" == require-team-image-vulnerability-scan ]]; then
          echo "$image: it has no vulnerability scan that admission accepts. Rescan it with: $rescan"
        else
          echo "$image: admission rejects its attestations ($policies). Rebuild it with:" \
            "$rescan -f mode=rebuild -f image=$name" "then merge the bump of its digest."
        fi
        ;;
      denied)
        # GHCR's token endpoint answers a private package and an absent one alike.
        echo "$image: GHCR denies an anonymous read: the package is still private, or does not exist." \
          "Make the package k8s-hardening-test/$name public in its settings on GitHub (Danger Zone, Change visibility)."
        ;;
      absent) echo "$image: the registry does not have this digest. Pin one that was published, or rebuild with: $rescan -f mode=rebuild -f image=$name" ;;
      *) echo "$image: not judged, the registry or Sigstore could not be reached. Try again. ($detail)" ;;
    esac
  done <<<"$verdicts"
  ((status == 0)) || exit 1
  echo "Team images, $branch: all ${#images[@]} admitted, with more than 24 hours of scan left"
)

session_image_guard() {
  local script=$1 report
  if ! report=$(session_image_check); then
    echo "$script: Nothing was changed. $report" >&2
    return 1
  fi
}

# The budget is about 1.3 times the measured create time of the EKS cluster (696 s), twice its
# destroy (189 s), the capability's create (363 s, its destroy is unmeasured), and 5 minutes for the
# rest (every other resource took under two minutes). The bootstrap's Helm release gets 5: its
# module's `timeout` is 4 minutes (infra/modules/flux), and the watchdog should speak just after
# OpenTofu's own timeout does; test/session-watch.bats fails when the two drift apart. A resource over its budget is reported, not stopped; only a known
# failure in the cluster stops a run.
session_resource_budget_seconds() {
  case "$1/$2" in
    aws_eks_cluster/creating) echo 900 ;;
    aws_eks_cluster/destroying) echo 420 ;;
    aws_eks_capability/creating) echo 480 ;;
    helm_release/creating) echo 300 ;;
    *) echo 300 ;;
  esac
}

# The command is started through `bash -c 'echo $$ >pidfile; exec ...'` so that the watcher knows
# the process to interrupt (a pipeline gives no pid); it signals Terragrunt alone, not a process
# group, which stops OpenTofu the way Ctrl-C does. The status is 1 when the watcher interrupted the
# run, whatever the interrupted tool exited with.
#
# The watcher gets a process group of its own (`set -m`), and the group is signalled and waited
# for: a kubectl it had started through a process substitution outlived a kill of the watcher
# alone (#120).
session_run_watched() {
  local mode=$1 directory=$2 state watcher tries status=0
  shift 2
  state=$(mktemp -d)
  : >"$state/terragrunt.log"
  session_watch_fatal=''
  # By the absolute repo root, not this file's own path: start.sh sources this library by a
  # relative path and then changes into infra/, so a relative path no longer resolves (#107).
  set -m
  "$session_artifact_repo_root/scripts/session-watch.sh" run "$mode" "$state" "$$" </dev/null &
  watcher=$!
  set +m
  # shellcheck disable=SC2064 # the values are fixed now, deliberately
  trap "kill -- -$watcher 2>/dev/null || true; rm -rf '$state'" EXIT
  bash -c 'echo $$ >"$1"; cd "$2" && shift 2 && exec "$@"' _ "$state/terragrunt.pid" "$directory" "$@" 2>&1 | tee "$state/terragrunt.log" || status=$?
  kill -- "-$watcher" 2>/dev/null || true
  wait "$watcher" 2>/dev/null || true
  for ((tries = 0; tries < 100; tries++)); do
    kill -0 -- "-$watcher" 2>/dev/null || break
    sleep 0.05
  done
  kill -KILL -- "-$watcher" 2>/dev/null || true
  if [[ -s "$state/fatal" ]]; then
    session_watch_fatal=$(<"$state/fatal")
    status=1
  fi
  rm -rf "$state"
  trap - EXIT
  return "$status"
}

session_watch_report() {
  [[ -z "${session_watch_fatal:-}" ]] || echo "$session_watch_fatal"
}

kubectl_session() {
  kubectl --context "$session_cluster" "$@"
}

# Pinned by digest (ADR 0008): the index docker.io served for curlimages/curl:8.24.0 on
# 2026-12-12. It runs as its own user, UID 100 (`curl_user`), so that PSA `restricted` can verify
# it is not root.
# shellcheck disable=SC2034 # used by the sourcing scripts
session_curl_image=docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c

# The pod has no mesh label, as no team pod may (disallow-mesh-opt-out).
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

# `kubectl exec` runs through the API server and the kubelet, not the pod network, so network
# policy does not touch it. The certificate is not checked: the calls ask whether a connection
# gets through, not whom it reaches.
session_curl_exit() {
  local result=0
  kubectl_session exec "$1" -n "$2" -- curl -sS -k -o /dev/null --max-time 5 "$3" >/dev/null 2>&1 || result=$?
  echo "$result"
}
