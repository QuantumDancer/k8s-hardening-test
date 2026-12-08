#!/usr/bin/env bats
# The control-token cross-check (`check:matrix`), driven as `mise run check` drives it: pointed at
# a small fixture tree that is a real Git repository, since the check scans `git ls-files`. Tests
# assert only the exit code and the message naming the file and the offending token.

# Citation tokens are spelled in pieces so that this file passes the cross-check and the
# confidentiality hooks when it is committed: a literal token here would be a citation. For the
# same reason no variable is named plain `OWASP`, which followed by an id would read as one.
OWASP_K8S="OWASP-K8S""-2025"
EKSAM="CIS-EKSAM""-1.1.0"
EKS="CIS-EKS""-2.1.0"
BARE_CIS="CI""S 5.4.1"

CHECK="$BATS_TEST_DIRNAME/../scripts/control-cross-check.sh"

setup() {
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  ROOT="$BATS_TEST_TMPDIR/tree"
  mkdir -p "$ROOT/docs/adr" "$ROOT/infra" "$ROOT/policies"
  git init --quiet --initial-branch=main "$ROOT"

  # The passing tree: a partial row linking two files (one with an anchor), an implemented row
  # and an AWS-managed row, each with its evidence, and planned rows with no Where, each cited
  # where its Where says.
  cat >"$ROOT/docs/coverage-matrix.md" <<MATRIX
# Coverage matrix

| Field | Value |
| --- | --- |
| Evidence date: | |

## OWASP

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| \`$OWASP_K8S K04\` | Policy | partial | [a](infra/a.tf#L3)<br>[b](infra/b.tf) | | |
| \`$OWASP_K8S K05\` | Other | planned | | | |

## EKSAM

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| \`$EKSAM 5.4.1\` | Endpoint | implemented | [a](infra/a.tf) | [cluster](evidence/cluster.json) | |

## Delta

| Control | Title | Status | Where | Evidence | Notes |
| --- | --- | --- | --- | --- | --- |
| \`$EKS 2.1.1\` | Audit | planned | | | |
| \`$EKS 3.1.1\` | Kubeconfig | AWS-managed | [collect](scripts/collect.sh) | [bench](evidence/bench.json)<br>[live](https://example.test/pr#1) | |
MATRIX
  echo "# Controls: $OWASP_K8S K04, $EKSAM 5.4.1" >"$ROOT/infra/a.tf"
  echo "# Controls: $OWASP_K8S K04" >"$ROOT/infra/b.tf"
  mkdir -p "$ROOT/scripts" "$ROOT/evidence"
  echo "# Controls: $EKS 3.1.1" >"$ROOT/scripts/collect.sh"
  echo '{}' >"$ROOT/evidence/cluster.json"
  echo '{}' >"$ROOT/evidence/bench.json"
  echo "A bare $BARE_CIS is discussed here." >"$ROOT/docs/adr/0001-x.md"
  echo "$BARE_CIS" >"$ROOT/GLOSSARY.md"
  # Prose naming a benchmark, even with its edition, but no control id is not a citation.
  cat >"$ROOT/README.md" <<README
Benchmarked against the OWASP Kubernetes Top 10 (2025) and the CIS EKS Auto Mode Benchmark.
The CIS EKS Auto Mode v1.1.0 target comes with a short CIS EKS v2.1.0 delta.
README
  cat >"$ROOT/policies/ok.yaml" <<POLICY
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: ok
  annotations:
    k8s-hardening-test/controls: "$OWASP_K8S K04"
POLICY
}

# Stages the fixture tree and runs the check against it.
run_check() {
  git -C "$ROOT" add -A
  run "$CHECK" "$ROOT"
  echo "$output"
}

# Asserts that the last run failed and that its message contains each argument.
assert_fails_naming() {
  ((status != 0))
  local expected
  for expected in "$@"; do
    [[ "$output" == *"$expected"* ]]
  done
}

@test "the passing tree passes, with an ADR and the glossary holding bare CIS citations" {
  run_check
  ((status == 0))
}

@test "a cited token with no matrix row fails, naming file and token" {
  echo "# Controls: $EKSAM 9.9.9" >>"$ROOT/infra/b.tf"
  run_check
  assert_fails_naming "infra/b.tf" "$EKSAM 9.9.9"
}

@test "a token is not satisfied by a row for a longer id" {
  echo "# Controls: $EKSAM 5.4" >>"$ROOT/infra/b.tf"
  run_check
  assert_fails_naming "infra/b.tf" "$EKSAM 5.4"
}

@test "a new kind of file is scanned by default" {
  mkdir "$ROOT/novel"
  echo "$OWASP_K8S K99" >"$ROOT/novel/thing.xyz"
  run_check
  assert_fails_naming "novel/thing.xyz" "$OWASP_K8S K99"
}

@test "a citation in the matrix without its own row fails" {
  sed -i "s/| planned | | | |\$/| planned | | | see $OWASP_K8S K77 |/" "$ROOT/docs/coverage-matrix.md"
  run_check
  assert_fails_naming "docs/coverage-matrix.md" "$OWASP_K8S K77"
}

@test "an implemented row with an empty Where fails" {
  sed -i "s#| implemented | \[a\](infra/a.tf) |#| implemented | |#" "$ROOT/docs/coverage-matrix.md"
  run_check
  assert_fails_naming "docs/coverage-matrix.md" "$EKSAM 5.4.1"
}

@test "an AWS-managed row with an empty Where fails" {
  sed -i "s#| AWS-managed | \[collect\](scripts/collect.sh) |#| AWS-managed | |#" "$ROOT/docs/coverage-matrix.md"
  run_check
  assert_fails_naming "docs/coverage-matrix.md" "$EKS 3.1.1" "no Where"
}

# The statuses that claim proof must link it: `implemented` is "backed by evidence" and
# `AWS-managed` is "defended with evidence" (the matrix's status list). Increment 2's review found
# AWS-managed rows the ticket required to be complete, missing cells no check looked at.

@test "an implemented row with an empty Evidence fails" {
  sed -i "s#| \[cluster\](evidence/cluster.json) |#| |#" "$ROOT/docs/coverage-matrix.md"
  run_check
  assert_fails_naming "docs/coverage-matrix.md" "$EKSAM 5.4.1" "no Evidence"
}

@test "an AWS-managed row with an empty Evidence fails" {
  sed -i "s#| \[bench\](evidence/bench.json)<br>\[live\](https://example.test/pr\#1) |#| |#" "$ROOT/docs/coverage-matrix.md"
  run_check
  assert_fails_naming "docs/coverage-matrix.md" "$EKS 3.1.1" "no Evidence"
}

@test "a repo-relative Evidence target that does not exist fails" {
  rm "$ROOT/evidence/bench.json"
  run_check
  assert_fails_naming "evidence/bench.json" "$EKS 3.1.1"
}

@test "a partial row with a non-existent Where fails" {
  sed -i "s#\[b\](infra/b.tf)#[b](infra/gone.tf)#" "$ROOT/docs/coverage-matrix.md"
  run_check
  assert_fails_naming "infra/gone.tf" "$OWASP_K8S K04"
}

@test "a Where target without the row's token fails" {
  echo "# nothing cited" >"$ROOT/infra/b.tf"
  run_check
  assert_fails_naming "infra/b.tf" "$OWASP_K8S K04"
}

@test "a Where target citing only a longer id does not satisfy the row" {
  echo "# Controls: $OWASP_K8S K04, $EKSAM 5.4.10" >"$ROOT/infra/a.tf"
  printf '| %s | Longer | planned | | | |\n' "\`$EKSAM 5.4.10\`" >>"$ROOT/docs/coverage-matrix.md"
  run_check
  assert_fails_naming "infra/a.tf" "$EKSAM 5.4.1"
}

@test "a Kyverno policy without the controls annotation fails" {
  sed -i '/annotations:/,$d' "$ROOT/policies/ok.yaml"
  run_check
  assert_fails_naming "policies/ok.yaml" "k8s-hardening-test/controls"
}

@test "a Kyverno policy naming the controls annotation only in a comment fails" {
  sed -i '/annotations:/,$d' "$ROOT/policies/ok.yaml"
  echo "# k8s-hardening-test/controls: \"$OWASP_K8S K04\"" >>"$ROOT/policies/ok.yaml"
  run_check
  assert_fails_naming "policies/ok.yaml" "k8s-hardening-test/controls"
}

@test "a Kyverno policy carrying the controls key only as a label fails" {
  sed -i 's/annotations:/labels:/' "$ROOT/policies/ok.yaml"
  run_check
  assert_fails_naming "policies/ok.yaml" "k8s-hardening-test/controls"
}

@test "a bare CIS citation in code fails, naming file and token" {
  echo "# Controls: $BARE_CIS" >>"$ROOT/infra/b.tf"
  run_check
  assert_fails_naming "infra/b.tf" "$BARE_CIS"
}

@test "a benchmark without its edition fails" {
  echo "# Controls: CIS-EKS""AM 5.4.1" >>"$ROOT/infra/b.tf"
  run_check
  assert_fails_naming "infra/b.tf" "CIS-EKS""AM 5.4.1"
}

@test "an OWASP citation without its edition fails" {
  echo "# Controls: OWASP-K""8S K04" >>"$ROOT/infra/b.tf"
  run_check
  assert_fails_naming "infra/b.tf" "OWASP-K""8S K04"
}

@test "a benchmark named with spaces fails" {
  printf '%s\n' "OWAS""P K04" "OWAS""P K8S 2025 K04" "CI""S EKS 2.1.1" \
    "CI""S EKS Auto Mode 4.1.1" >>"$ROOT/infra/b.tf"
  run_check
  assert_fails_naming "infra/b.tf" "OWAS""P K04" "OWAS""P K8S 2025 K04" "CI""S EKS 2.1.1" \
    "CI""S EKS Auto Mode 4.1.1"
}

@test "an edition prefixed with v fails" {
  printf '%s\n' "CIS-EKS""AM v1.1.0 4.1.1" "CIS-EKS""AM-v1.1.0 4.1.1" >>"$ROOT/infra/b.tf"
  run_check
  assert_fails_naming "infra/b.tf" "CIS-EKS""AM v1.1.0 4.1.1" "CIS-EKS""AM-v1.1.0 4.1.1"
}
