#!/usr/bin/env bash
# Packs a team's deploy directory as one reproducible tar+gzip layer and pushes it with ORAS,
# printing the manifest digest. The archive's root is the directory's content, and its bytes depend
# only on that content and the commit time. Extra flags go to `oras push`, so a test can add
# `--oci-layout` and push to a local directory.
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

if (($# < 5)); then
  echo "usage: $0 <deploy-dir> <ref> <revision> <source> <created-epoch> [oras flags...]" >&2
  exit 2
fi
dir=$1 ref=$2 revision=$3 source=$4 epoch=$5
shift 5
[[ -d "$dir" ]] || {
  echo "$0: $dir is not a directory." >&2
  exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Sorted entries, fixed owner and mtime, and no name or time in the gzip header.
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --format=posix \
  --pax-option=delete=atime,delete=ctime -C "$dir" -cf - . | gzip -n >"$work/deploy.tar.gz"

cd "$work"
oras push "$@" --no-tty --format go-template='{{.reference}}' \
  --annotation "org.opencontainers.image.created=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)" \
  --annotation "org.opencontainers.image.revision=$revision" \
  --annotation "org.opencontainers.image.source=$source" \
  "$ref" deploy.tar.gz:application/vnd.oci.image.layer.v1.tar+gzip |
  sed 's/^.*@//'
