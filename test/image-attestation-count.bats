#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

COUNT="$BATS_TEST_DIRNAME/../scripts/image-attestation-count.sh"

setup() {
  export RECORDING="$BATS_TEST_TMPDIR/discover.json"
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/oras" <<'STUB'
#!/usr/bin/env bash
[[ "$*" == "discover --format json --depth 1 "*@sha256:* ]] || exit 2
cat "$RECORDING"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/oras"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

# Stub, not recorded: the recording of 5 attestations, repeated; no digest holds <n> yet.
attestations() {
  jq --argjson n "$1" '.referrers = [limit($n; repeat(.referrers[]))]' \
    "$BATS_TEST_DIRNAME/fixtures/oras/discover-payments.json" >"$RECORDING"
}

count() { run "$COUNT" billing/billing "registry.example/billing/billing@sha256:$(printf 'a%.0s' {1..64})"; }

@test "passes a digest below the limit" {
  attestations 9
  count

  ((status == 0))
  [[ $output == *"9 attestations"* ]]
}

@test "fails a digest at the limit, naming the rebuild command" {
  attestations 10
  count

  ((status == 1))
  [[ $output == *"10 attestations"*"gh workflow run image.yml --ref main -f mode=rebuild -f image=billing/billing"* ]]
}

@test "fails when the registry's answer lists no referrers" {
  echo '{"digest": "sha256:0"}' >"$RECORDING"
  count

  ((status != 0))
}
