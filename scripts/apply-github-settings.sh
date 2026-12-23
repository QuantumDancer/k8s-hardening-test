#!/usr/bin/env bash
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

repo=${1:-QuantumDancer/k8s-hardening-test}
definition="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.github/rulesets/main.json"

# JSON holds no comments, so the reasons for .github/rulesets/main.json are here.
#
# - `allowed_merge_methods: [squash]` with `required_linear_history`: GitHub writes and signs the
#   squash commit, and the PR title becomes its Conventional Commit subject. The repo settings
#   below switch the other two methods off as well, so the merge button does not offer them.
# - `required_approving_review_count: 0`: the owner is the only maintainer, and GitHub does not
#   let an author approve their own pull request. The gate is the PR, the check and the signature.
# - `required_status_checks`: the jobs `check` (check.yml) and `image` (image.yml), by name, so
#   adding a `check:` subtask or an image never touches the ruleset. `integration_id` 15368 is the
#   GitHub Actions app (GET /apps/github-actions): a commit status of either name posted by
#   anything else does not satisfy it. `strict_required_status_checks_policy` is off: requiring the branch to be
#   up to date would make every queued Renovate PR wait for a rebase after each merge, and the
#   `check` run on each push to `main` still catches a broken combination.
# - Admin bypass, available but off by default: the admin role (RepositoryRole `actor_id` 5) with
#   `bypass_mode: pull_request`. Admins still cannot push to `main` directly; on a pull request,
#   the merge box offers a "bypass rules" option that is unticked unless the admin ticks it for
#   that merge, which the audit log records. That is the way out of a broken ruleset or a red
#   `check`, and for a Renovate PR whose unsigned commits block the squash merge.
#   `bypass_mode: always` would let the admin push straight to `main`; `exempt` would skip the
#   rules silently, without an audit entry.

# The ruleset is found by its name, the one key that survives being deleted and recreated. With
# `pipefail`, a failed read stops the script instead of looking like an empty list, which would
# create a second ruleset next to the first. `includes_parents=false` keeps out rulesets inherited
# from an organization, which a repository-level PUT could not update.
name=$(jq -r .name "$definition")
ids=$(gh api --paginate "repos/$repo/rulesets?includes_parents=false" |
  jq -r --arg name "$name" '.[] | select(.name == $name) | .id')
mapfile -t ids <<<"$ids"

if ((${#ids[@]} > 1)); then
  echo "apply-github-settings: $repo has ${#ids[@]} rulesets named \"$name\" (IDs ${ids[*]})." >&2
  echo "apply-github-settings: delete all but one in the repo settings, then run this again." >&2
  exit 1
fi

# Before the ruleset, so that the ruleset's squash-only rule meets a repo that already offers only
# squash.
gh api --method PATCH "repos/$repo" --input - >/dev/null <<'JSON'
{
  "allow_squash_merge": true,
  "allow_merge_commit": false,
  "allow_rebase_merge": false,
  "squash_merge_commit_title": "PR_TITLE",
  "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" }
  }
}
JSON

gh api --method PUT "repos/$repo/vulnerability-alerts"

if [[ -z "${ids[0]}" ]]; then
  gh api --method POST "repos/$repo/rulesets" --input "$definition" >/dev/null
  echo "apply-github-settings: created ruleset \"$name\" on $repo"
else
  gh api --method PUT "repos/$repo/rulesets/${ids[0]}" --input "$definition" >/dev/null
  echo "apply-github-settings: updated ruleset \"$name\" (ID ${ids[0]}) on $repo"
fi
