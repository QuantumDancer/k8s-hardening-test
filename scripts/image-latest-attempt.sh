#!/usr/bin/env bash
# Usage: image-latest-attempt.sh <dir>...
# Each <dir> holds what `download-artifact` merged from `<name>~*`: one directory per run attempt.
# Leaves in <dir> the latest attempt's files only. A job claims its attempt with an upload before
# it does anything, so a job that fails leaves no earlier attempt's result to be used.
# Controls: OWASP-K8S-2025 K04
set -euo pipefail
shopt -s nullglob dotglob

(($#)) || {
  echo "usage: image-latest-attempt.sh <dir>..." >&2
  exit 2
}
for dir; do
  latest=0
  for attempt in "$dir"/*; do
    number=${attempt##*/}
    [[ -d "$attempt" && ! -L "$attempt" && "$number" =~ ^[1-9][0-9]*$ ]] || continue
    ((number <= latest)) || latest=$number
  done
  ((latest)) || {
    echo "image-latest-attempt: no attempt uploaded anything to $dir." >&2
    exit 1
  }
  keep=$(mktemp -d "$dir.XXXXXX")
  mv "$dir/$latest" "$keep/latest"
  rm -rf "$dir"
  mv "$keep/latest" "$dir"
  rmdir "$keep"
done
