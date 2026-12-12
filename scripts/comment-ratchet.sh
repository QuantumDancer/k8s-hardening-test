#!/usr/bin/env bash
# Usage: comment-ratchet.sh [--update] [root]
#
# The comment ratchet behind `check:comments`. Prose comments are banned in new code; the ones that
# exist are frozen in .comment-baseline (`<count> <path>`). Fails when a file has more prose
# comment lines than its baseline (a new file's baseline is 0), or fewer (lock the gain in with
# --update), or when the baseline names an untracked file. --update only ever lowers counts, except that it seeds a missing baseline.
# Exempt, because a tool or a repo rule needs them: shebangs, `Controls:` citations, `shellcheck`
# and `trivy:` directives, `#MISE`/`#USAGE` task headers, and `Stub, not recorded:` markers.
set -euo pipefail

update=0
if [[ "${1:-}" == --update ]]; then
  update=1
  shift
fi
root=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
baseline="$root/.comment-baseline"

count_prose() {
  awk '
    FNR == 1 && /^#!/ { next }
    /^[ \t]*(#|\/\/)/ && !/Controls:|shellcheck |trivy:|^#MISE|^#USAGE|Stub, not recorded:/ { n++ }
    END { print n + 0 }
  ' "$1"
}

declare -A allowed=() current=()
seeded=0
if [[ -f "$baseline" ]]; then
  seeded=1
  while read -r n path; do
    [[ -n "${path:-}" ]] && allowed["$path"]=$n
  done <"$baseline"
fi

while IFS= read -r -d '' file; do
  case "$file" in
  *.md | *.json | *.lock.hcl | mise.lock | .comment-baseline | test/fixtures/* | evidence/* | \
    platform/platform-services/gateway-api/standard-install.yaml) continue ;;
  esac
  [[ -f "$root/$file" && ! -L "$root/$file" ]] || continue
  n=$(count_prose "$root/$file")
  ((n > 0)) && current["$file"]=$n
done < <(git -C "$root" ls-files -z)

failed=0
fail() {
  echo "check:comments: $1" >&2
  failed=1
}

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

if ((update)); then
  for file in "${!current[@]}"; do
    ((current[$file] > 0)) && printf '%s %s\n' "${current[$file]}" "$file"
  done | sort -k2 >"$baseline"
  exit "$failed"
fi
exit "$failed"
