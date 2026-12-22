#!/usr/bin/env bash
# Usage: affected-tests.sh [base]
# Prints the bats files that a change since <base> (default HEAD, so the uncommitted work) can
# affect: changed bats files, and those that name a changed file, one of its directories, or a
# script that uses it. It reads names, not behaviour, so it can miss one; `mise run check` cannot.
set -euo pipefail

base=${1:-HEAD}
cd "$(git rev-parse --show-toplevel)"

changed=$(git diff --name-only --no-renames "$base" -- && git ls-files --others --exclude-standard)
if [[ -z "$changed" ]]; then
  echo "affected-tests: nothing changed since $base; name an older commit as the base." >&2
  exit 2
fi

declare -A seen=() selected=()
queue=()
enqueue() {
  [[ -z "${seen[$1]:-}" ]] || return 0
  seen[$1]=1
  queue+=("$1")
}
while IFS= read -r file; do enqueue "$file"; done <<<"$changed"

# A name counts only outside a comment and where it ends: `infra/modules` is not named by
# `infra/modules/flux`.
mentions() {
  local name=${1//./\\.}
  shift
  grep -lE -- "^[^#]*$name/?(\$|[^A-Za-z0-9_./-])" "$@" 2>/dev/null || true
}

mapfile -t tests < <(git ls-files --cached --others --exclude-standard 'test/*.bats')
mapfile -t scripts < <(git ls-files --cached --others --exclude-standard scripts mise-tasks .githooks .claude/hooks 'test/*.sh')

for ((i = 0; i < ${#queue[@]}; i++)); do
  file=${queue[i]}
  names=("$file")
  case $file in
    test/policies/*) continue ;;
    test/*.bats)
      [[ ! -e "$file" ]] || selected[$file]=1
      continue
      ;;
    test/fixtures/*) names+=("$(basename "${file%.*}")" "test/fixtures") ;;
    scripts/* | test/*.sh)
      names+=("$(basename "$file")")
      while IFS= read -r user; do
        [[ -z "$user" ]] || enqueue "$user"
      done < <(mentions "$(basename "$file")" "${scripts[@]}")
      ;;
  esac
  directory=$(dirname "$file")
  while [[ "$directory" == */* ]]; do
    names+=("$directory")
    directory=$(dirname "$directory")
  done
  names+=("$directory/[*]")
  for name in "${names[@]}"; do
    while IFS= read -r test; do
      [[ -z "$test" ]] || selected[$test]=1
    done < <(mentions "$name" "${tests[@]}")
  done
done

((${#selected[@]} == 0)) || printf '%s\n' "${!selected[@]}" | sort
