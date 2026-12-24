#!/usr/bin/env bash
# Usage: prune-artifacts.sh [--delete]
# One publish adds three versions per package (cosign 3.1.6, seen in GHCR): the artifact, tagged
# `sha-<commit>`; an untagged signature bundle whose `subject` is the artifact; and a referrers
# index listing the bundle, tagged `sha256-<artifact hex>`. The three are kept or deleted together.
#
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

usage="usage: prune-artifacts.sh [--delete]"
delete=false
case "${1-}" in
  '') ;;
  --delete) delete=true ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
(($# <= 1)) || { echo "$usage" >&2; exit 2; }

fail() {
  echo "prune-artifacts: $*" >&2
  exit 1
}
# A dispatch runs the branch's own copy of this script; only reviewed code deletes.
if $delete && [[ -n "${GITHUB_ACTIONS-}" && "${GITHUB_REF-}" != refs/heads/main ]]; then
  fail "in GitHub Actions, --delete runs on refs/heads/main only, not on '${GITHUB_REF-}'."
fi

# Longer than any session, so no cluster still syncs what goes.
retention_days=14

# shellcheck source=scripts/session-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/session-lib.sh"
repositories=("${session_platform_artifact_url#oci://}")
for team in "${session_teams[@]}"; do
  repositories+=("${session_team_artifact_prefix#oci://}-$team")
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
now=${PRUNE_NOW:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}

api_path() {
  local owner_and_name=${1#ghcr.io/}
  echo "/users/${owner_and_name%%/*}/packages/container/${owner_and_name#*/}"
}

plan() {
  local repository=$1 path package pages count name manifest
  path=$(api_path "$repository")

  package=$(gh api "$path")
  pages=$(gh api --paginate --slurp "$path/versions?per_page=100")
  # The count catches a listing that is short without any call having failed.
  count=$(jq -e '.version_count | numbers' <<<"$package") || fail "no version count for $repository."
  jq -e --argjson count "$count" '
    [.[][]]
    | length == $count and $count > 0 and (map(.id) | unique | length) == $count
      and (map(.name) | unique | length) == $count
      and all(.[];
        (.id | type) == "number" and (.name | test("^sha256:[0-9a-f]{64}$"))
        and (.metadata.container.tags | type == "array" and all(type == "string"))
        and ([.created_at, .updated_at] | all(fromdateiso8601 | type == "number")))
  ' <<<"$pages" >/dev/null || fail "the listing of $repository is incomplete or unexpected (the package counts $count versions)."

  : >"$work/manifests"
  for name in $(jq -r '.[][].name' <<<"$pages"); do
    manifest=$(oras manifest fetch "$repository@$name") || fail "cannot fetch $repository@$name."
    jq -ec --arg name "$name" '{name: $name, manifest: .}' <<<"$manifest" >>"$work/manifests" ||
      fail "$repository@$name is not a manifest."
  done

  jq --slurpfile manifests "$work/manifests" --arg now "$now" --argjson days "$retention_days" '
    "application/vnd.dev.sigstore.bundle.v0.3+json" as $bundle
    | ($manifests | map({key: .name, value: .manifest}) | from_entries) as $manifest
    | def kind:
        $manifest[.name] as $m
        | if $m.mediaType == "application/vnd.oci.image.manifest.v1+json" then
            if $m.artifactType == $bundle and $m.subject != null then "signature"
            elif $m.artifactType != $bundle and $m.subject == null and ($m.layers | type) == "array"
            then "artifact"
            else error("unexpected manifest \(.name)") end
          elif $m.mediaType == "application/vnd.oci.image.index.v1+json"
            and ($m.manifests | length) > 0 and all($m.manifests[]; .artifactType == $bundle)
          then "index"
          else error("unexpected manifest \(.name)") end;
    # A superseded referrers index has no tag left, so its bundles name its digest.
      def subject:
        $manifest[.name] as $m
        | if .kind == "artifact" then .name
          elif .kind == "signature" then $m.subject.digest | strings
          else
            ([.metadata.container.tags[] | capture("^sha256-(?<hex>[0-9a-f]{64})$") | "sha256:" + .hex]
             + [$m.manifests[].digest | $manifest[.] | select(. != null) | .subject.digest]
             | unique) as $subjects
            | if ($subjects | length) > 1 then error("\(.name) lists signatures of several digests")
              else $subjects[0] // .name end
          end;
      (($now | fromdateiso8601) - $days * 86400) as $cutoff
    | [.[][] | .kind = kind | .subject = subject]
    | group_by(.subject)
    | map(
        (all(.[];
          . as $v
          | ([.created_at, .updated_at] | map(fromdateiso8601) | max) <= $cutoff
            and all(.metadata.container.tags[];
              test("^sha-[0-9a-f]{64}$") or . == "sha256-" + $v.subject[7:]))) as $old
        | sort_by({artifact: 0, index: 1, signature: 2}[.kind])
        | .[] | .delete = $old)
  ' <<<"$pages" >"$work/versions" || fail "cannot tell what the versions of $repository are."

  jq -r --arg repository "$repository" '
    (.[] | select(.delete)
     | "would delete \($repository) \(.id) \(.name[:19]) \(.kind) created \(.created_at) "
       + (.metadata.container.tags | if . == [] then "untagged" else join(",") end)),
    (map(select(.delete)) as $gone
     | "\($repository): \(length) versions, keep \(length - ($gone | length)), would delete \($gone | length) ("
       + ([("artifact", "index", "signature") as $kind
           | "\($gone | map(select(.kind == $kind)) | length) \($kind)"] | join(", ")) + ")")
  ' "$work/versions"

  jq -r --arg path "$path" '
    .[] | select(.delete)
    | "\($path)/versions/\(.id) \([.name, (.metadata.container.tags | sort), .updated_at] | tojson)"
  ' "$work/versions" >>"$work/plan"
}

: >"$work/plan"
for repository in "${repositories[@]}"; do
  plan "$repository"
done

$delete || {
  echo "Dry run: nothing was deleted."
  exit 0
}

deleted=0
while read -r path planned; do
  # A publish of another branch, or a re-run, may have moved a tag since the listing.
  current=$(gh api "$path" | jq -c '[.name, (.metadata.container.tags | sort), .updated_at]')
  [[ "$current" == "$planned" ]] || fail "$path changed since it was listed (now $current); stopping."
  gh api --method DELETE "$path"
  deleted=$((deleted + 1))
done <"$work/plan"
echo "Deleted $deleted versions."
