#!/usr/bin/env bash
# Usage: comment-ratchet.sh [--update] [root]
# A count below the baseline fails too, so a deletion is locked in by --update and cannot be
# quietly undone; --update never raises a count once a baseline exists.
set -euo pipefail

update=0
if [[ "${1:-}" == --update ]]; then
  update=1
  shift
fi
root=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
baseline="$root/.comment-baseline"

marker='T[O]DO|F[I]XME|X[X]X'
exempt="Controls:|shellcheck |trivy:|^#MISE|^#USAGE|Stub, not recorded:|($marker)[(]#[0-9]+[)]"

count_prose() {
  awk -v exempt="$exempt" '
    FNR == 1 && /^#!/ { next }
    /^[ \t]*(#|\/\/)/ && $0 !~ exempt { n++ }
    END { print n + 0 }
  ' "$1"
}

failed=0
fail() {
  echo "check:comments: $1" >&2
  failed=1
}

declare -A allowed=() current=()
seeded=0
if [[ -f "$baseline" ]]; then
  seeded=1
  while read -r n path; do
    [[ -n "${path:-}" ]] && allowed["$path"]=$n
  done <"$baseline"
fi

# A renamed file keeps its old allowance. Renames are read against the commit that last wrote the
# baseline, so one committed before --update still counts, and against the index, for a baseline
# not yet committed.
declare -A renamed_from=()
rename_diffs() {
  local base
  base=$(git -C "$root" log -1 --format=%H -- .comment-baseline 2>/dev/null || true)
  [[ -n "$base" ]] && git -C "$root" diff --find-renames --name-status "$base"
  git -C "$root" diff --cached --find-renames --name-status
}
while IFS=$'\t' read -r status old new; do
  [[ "$status" == R* && -n "${allowed[$old]:-}" && -z "${allowed[$new]:-}" ]] || continue
  allowed["$new"]=${allowed[$old]}
  unset 'allowed[$old]'
  renamed_from["$new"]=$old
done < <(rename_diffs || true)

while IFS= read -r -d '' file; do
  case "$file" in
  *.md | *.json | *.lock.hcl | mise.lock | .comment-baseline | test/fixtures/* | evidence/* | \
    platform/platform-services/gateway-api/standard-install.yaml) continue ;;
  esac
  [[ -f "$root/$file" && ! -L "$root/$file" ]] || continue
  n=$(count_prose "$root/$file")
  ((n > 0)) && current["$file"]=$n

  while IFS=: read -r line _; do
    fail "$file:$line: deferred-work marker without an issue; file one and write it as <marker>(#<issue>)"
  done < <(grep -nP "(^|\\s)(#|//|/\\*).*\\b($marker)\\b(?!\\(#[0-9]+\\))" "$root/$file" || true)
done < <(git -C "$root" ls-files -z)

for file in "${!current[@]}"; do
  n=${current[$file]}
  max=${allowed[$file]:-0}
  if ((n > max && (seeded || !update))); then
    fail "$file: $n prose comment lines, baseline $max; comments are banned, delete it or record the decision in an ADR"
    ((update)) && current["$file"]=$max
  elif ((n < max && !update)); then
    fail "$file: $n prose comment lines, baseline $max; run \`mise run comments:update\` to lock the reduction in"
  fi
done
for file in "${!allowed[@]}"; do
  if [[ -z "${current[$file]:-}" ]] && ((!update)); then
    fail "$file: baseline ${allowed[$file]}, now 0 or untracked; run \`mise run comments:update\`"
  fi
done
if ((!update)); then
  for file in "${!renamed_from[@]}"; do
    fail "$file: renamed from ${renamed_from[$file]}; run \`mise run comments:update\` to move its baseline"
  done
fi

if ((update)); then
  for file in "${!current[@]}"; do
    ((current[$file] > 0)) && printf '%s %s\n' "${current[$file]}" "$file"
  done | sort -k2 >"$baseline"
fi
exit "$failed"
