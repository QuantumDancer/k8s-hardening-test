#!/usr/bin/env bash
set -euo pipefail

root=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
matrix_rel=docs/coverage-matrix.md
matrix="$root/$matrix_rel"

failed=0
fail() {
  echo "check:matrix: $1: $2" >&2
  failed=1
}

# The accepted citation forms, with the editions pinned in the matrix header.
valid_token='OWASP-K8S-2025 K[0-9]{2}|CIS-EKSAM-1\.1\.0 [0-9]+(\.[0-9]+)*|CIS-EKS-2\.1\.0 [0-9]+(\.[0-9]+)*'
# Citation-like text, valid or not, judged afterwards against the accepted forms, so a wrong
# edition and a missing edition are both malformed. The bare `CIS <id>` is caught separately,
# because it names no benchmark at all.
#
# The id is what makes it a citation, so prose naming a benchmark and even its edition (`CIS EKS
# v2.1.0 delta`) passes. An id ends at a non-alphanumeric character, so `OWASP K8s` is not read as
# id K8. In prose, an edition after a benchmark name without its `v` is indistinguishable from an
# id and is flagged, so prose writes the `v`.
benchmark_name='OWASP(?:[- ]K8S)?|CIS[- ]EKS(?:AM|[- ]Auto[- ]Mode)?'
edition='(?:[- ]v?[0-9][0-9.]*)?'
control_id='(?:K[0-9]+|[0-9]+(?:\.[0-9]+)*)(?![A-Za-z0-9])'
citation_like="(?:$benchmark_name)$edition +$control_id"'|(?<![A-Za-z-])CIS +[0-9]+(\.[0-9]+)*'

# A pattern matching the token as a whole: a row for id 5.4.1 must not be satisfied by a citation
# of id 5.4.10.
token_regex() {
  local escaped=${1//./\\.}
  printf '%s(?![0-9]|\\.[0-9])' "$escaped"
}

[[ -f "$matrix" ]] || {
  fail "$matrix_rel" "the coverage matrix is missing"
  exit 1
}

declare -A row_exists=()
while IFS= read -r line; do
  [[ "$line" == '|'* ]] || continue
  IFS='|' read -r -a cells <<<"$line"
  token=${cells[1]:-}
  token=${token//[\` ]/ }
  token=$(xargs <<<"$token")
  grep -qxE "$valid_token" <<<"$token" || continue
  status=$(sed -E 's/^[[:space:]]+|[[:space:]]+$//g' <<<"${cells[3]:-}")
  where=${cells[4]:-}
  evidence=${cells[5]:-}
  row_exists["$token"]=1

  mapfile -t targets < <(grep -oP '\]\(\K[^)#]+' <<<"$where" || true)
  case "$status" in
  implemented | partial | AWS-managed)
    ((${#targets[@]} > 0)) || fail "$matrix_rel" "$token is $status but has no Where"
    ;;
  esac
  regex=$(token_regex "$token")
  for target in "${targets[@]}"; do
    if [[ ! -e "$root/$target" ]]; then
      fail "$target" "Where target of $token does not exist"
    elif ! grep -rIqP -- "$regex" "$root/$target"; then
      fail "$target" "Where target of $token does not contain $token"
    fi
  done

  # Evidence may be a pull request comment rather than a file, so only repo-relative targets are
  # checked for existence; they need not cite the token, since evidence files are tool output.
  case "$status" in
  implemented | AWS-managed)
    [[ "$evidence" =~ [^[:space:]] ]] || fail "$matrix_rel" "$token is $status but has no Evidence"
    ;;
  esac
  mapfile -t targets < <(grep -oP '\]\(\K[^)#]+' <<<"$evidence" || true)
  for target in "${targets[@]}"; do
    [[ "$target" == *://* || -e "$root/$target" ]] || fail "$target" "Evidence target of $token does not exist"
  done
done <"$matrix"

# Every tracked file is scanned, so a new kind of file is covered by default; only the ADRs and
# the glossary are left out, since they discuss citation forms rather than make citations.
while IFS= read -r -d '' file; do
  case "$file" in
  docs/adr/* | GLOSSARY.md) continue ;;
  esac
  [[ -f "$root/$file" && ! -L "$root/$file" ]] || continue
  while IFS= read -r cited; do
    if grep -qxP "$valid_token" <<<"$cited"; then
      [[ -n "${row_exists[$cited]:-}" ]] || fail "$file" "$cited has no matrix row"
    else
      fail "$file" "malformed citation $cited: name the benchmark and its edition, as in the matrix header"
    fi
  done < <(grep -IoP -- "$citation_like" "$root/$file" | sort -u || true)

  # The annotation counts only as a key under metadata.annotations, found by indentation in
  # block-style YAML: the same text in a comment or a label does not annotate the policy. A
  # flow-style `annotations: {...}` map is not parsed and so fails, which errs on the side of the
  # check.
  case "$file" in
  *.yaml | *.yml)
    if ! awk '
      function judge() {
        if (kyverno && policy && !annotated) unannotated = 1
        kyverno = policy = annotated = 0
        in_metadata = in_annotations = 0
        metadata_indent = -1
      }
      BEGIN { metadata_indent = -1 }
      /^---/ { judge(); next }
      /^[ \t]*(#|$)/ { next }
      {
        match($0, /^ */)
        indent = RLENGTH
      }
      indent == 0 {
        in_metadata = ($0 ~ /^metadata:[ \t]*$/)
        in_annotations = 0
        metadata_indent = -1
      }
      /^apiVersion:.*kyverno\.io/ { kyverno = 1 }
      /^kind:[ \t]*[A-Za-z]*Policy[ \t]*$/ { policy = 1 }
      in_metadata && indent > 0 {
        if (metadata_indent < 0) metadata_indent = indent
        if (indent == metadata_indent) {
          in_annotations = ($0 ~ /^ *annotations:[ \t]*$/)
        } else if (in_annotations && $0 ~ /^ *["\047]?k8s-hardening-test\/controls["\047]?[ \t]*:/) {
          annotated = 1
        }
      }
      END { judge(); exit unannotated }
    ' "$root/$file"; then
      fail "$file" "Kyverno policy lacks the k8s-hardening-test/controls annotation"
    fi
    ;;
  esac
done < <(git -C "$root" ls-files -z)

exit "$failed"
