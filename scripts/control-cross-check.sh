#!/usr/bin/env bash
# Usage: control-cross-check.sh [root]
#
# The control-token cross-check behind `check:matrix`. It keeps the citations in the repo and the
# coverage matrix (docs/coverage-matrix.md under <root>, default the repo root) in agreement, and
# exits 1, naming file and token, when:
#   1. a cited token has no matrix row;
#   2. an `implemented`, `partial` or `AWS-managed` row has an empty Where, or an `implemented`
#      or `AWS-managed` row an empty Evidence;
#   3. a Where target does not exist, or does not contain the row's token; a repo-relative
#      Evidence target does not exist;
#   4. a Kyverno policy lacks the k8s-hardening-test/controls annotation;
#   5. a citation is malformed: a benchmark name followed by an id with a wrong or missing
#      edition, or the benchmark's short name alone (the bare form ADR 0009 quotes as forbidden).
# The matrix format it parses is a contract, documented at the top of the matrix itself.
set -euo pipefail

root=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
matrix_rel=docs/coverage-matrix.md
matrix="$root/$matrix_rel"

failed=0
fail() {
  echo "check:matrix: $1: $2" >&2
  failed=1
}

# --- Token forms -------------------------------------------------------------------------------
# The accepted citation forms, with the editions pinned in the matrix header.
valid_token='OWASP-K8S-2025 K[0-9]{2}|CIS-EKSAM-1\.1\.0 [0-9]+(\.[0-9]+)*|CIS-EKS-2\.1\.0 [0-9]+(\.[0-9]+)*'
# Citation-like text, valid or not: a benchmark name, an optional edition, then an id. What it
# finds is then judged against the accepted forms, so a wrong edition and a missing edition are
# both malformed without listing each way of getting it wrong. The bare `CIS <id>` is caught
# separately, because it names no benchmark at all.
#
# Names and editions are matched loosely, as people write them: hyphens or spaces between the
# words (`CIS EKS Auto Mode`, `OWASP K8S`, plain `OWASP`), and an edition with or without a `v`.
# The id is what makes it a citation, so prose naming a benchmark and even its edition (`the CIS
# EKS Auto Mode Benchmark`, `CIS EKS v2.1.0 delta`) passes. An id ends at a non-alphanumeric
# character, so `OWASP K8s` is not read as id K8. In prose, an edition after a benchmark name
# without its `v` is indistinguishable from an id and is flagged, so prose writes the `v`.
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

# --- Matrix ------------------------------------------------------------------------------------
[[ -f "$matrix" ]] || {
  fail "$matrix_rel" "the coverage matrix is missing"
  exit 1
}

declare -A row_exists=()
while IFS= read -r line; do
  [[ "$line" == '|'* ]] || continue
  IFS='|' read -r -a cells <<<"$line"
  # cells[0] is the empty text before the leading pipe.
  token=${cells[1]:-}
  token=${token//[\` ]/ }
  token=$(xargs <<<"$token")
  # Rows are recognised by their Control cell holding exactly a token; the header and separator
  # rows, and the matrix header's Field/Value table, therefore fall away.
  grep -qxE "$valid_token" <<<"$token" || continue
  status=$(sed -E 's/^[[:space:]]+|[[:space:]]+$//g' <<<"${cells[3]:-}")
  where=${cells[4]:-}
  evidence=${cells[5]:-}
  row_exists["$token"]=1

  # --- Rules 2 and 3: where --------------------------------------------------------------------
  # Targets are repo-relative paths; an #anchor is ignored.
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

  # --- Rules 2 and 3: evidence -----------------------------------------------------------------
  # The statuses that claim proof must link it: the matrix defines `implemented` as backed by
  # evidence and `AWS-managed` as defended with it. A `partial` row's evidence may still be to
  # come, and an exception or a not-applicable row argues in Notes. Evidence may be a pull request
  # comment rather than a file, so only repo-relative targets are checked for existence; they need
  # not cite the token, since evidence files are tool output.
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

# --- Rules 1 and 5: citations in tracked files -------------------------------------------------
# Every tracked file is scanned, so a new kind of file is covered by default; only the ADRs and
# the glossary are left out, since they discuss citation forms rather than make citations. The
# matrix is scanned too. Binary files are skipped by grep.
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

  # --- Rule 4: Kyverno policies ----------------------------------------------------------------
  # Per YAML document, since one file can hold several policies. A document is a Kyverno policy
  # when it has a Kyverno apiVersion and a kind ending in Policy (ClusterPolicy, ValidatingPolicy
  # and so on, but not PolicyException). The annotation counts only as a key under
  # metadata.annotations, found by indentation in block-style YAML: the same text in a comment or
  # a label does not annotate the policy. A flow-style `annotations: {...}` map is not parsed and
  # so fails, which errs on the side of the check; manifests here are written in block style.
  # awk exits 1 when any policy in the file is unannotated; an awk error fails the same way.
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
      # Blank and comment lines carry no structure, and a comment never annotates.
      /^[ \t]*(#|$)/ { next }
      {
        match($0, /^ */)
        indent = RLENGTH
      }
      # Each top-level key opens metadata or closes it.
      indent == 0 {
        in_metadata = ($0 ~ /^metadata:[ \t]*$/)
        in_annotations = 0
        metadata_indent = -1
      }
      /^apiVersion:.*kyverno\.io/ { kyverno = 1 }
      /^kind:[ \t]*[A-Za-z]*Policy[ \t]*$/ { policy = 1 }
      in_metadata && indent > 0 {
        # The first key under metadata sets the indent of its direct children, such as labels
        # and annotations; anything deeper belongs to the last of them.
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
