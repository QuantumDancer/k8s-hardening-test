#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

setup() {
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  export CALLS="$BATS_TEST_TMPDIR/calls"
  : >"$CALLS"
  # Stub, not recorded: only the CI run on `main` tags in GHCR.
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/oras" <<'STUB'
#!/usr/bin/env bash
echo "oras $*" >>"$CALLS"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/oras"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"

  git init -q -b main "$BATS_TEST_TMPDIR/origin"
  cd "$BATS_TEST_TMPDIR/origin" || return
  mkdir -p scripts teams/billing/src teams/billing/deploy
  cp "$BATS_TEST_DIRNAME/../scripts/image-tag.sh" scripts/
  echo '[{"name": "billing/billing", "source": "teams/billing/src"}]' >teams/images.json
  echo one >teams/billing/src/main.go
  commit
  git clone -q --depth=1 "file://$BATS_TEST_TMPDIR/origin" "$BATS_TEST_TMPDIR/run"
  GITHUB_SHA=$(git -C "$BATS_TEST_TMPDIR/run" rev-parse HEAD)
  export GITHUB_SHA
}

commit() { git add -A && git -c user.name=t -c user.email=t@example.test commit -qm change; }

tag() { run "$BATS_TEST_TMPDIR/run/scripts/image-tag.sh" billing/billing registry.example/billing/billing sha256:abc; }

@test "moves the main tag when main holds the source this run built" {
  echo two >teams/billing/deploy/app.yaml
  commit
  tag

  ((status == 0))
  [ "$(cat "$CALLS")" = "oras tag registry.example/billing/billing@sha256:abc main" ]
}

@test "leaves the main tag to the newer run when main has changed the source since" {
  echo two >teams/billing/src/main.go
  commit
  tag

  ((status == 0))
  [ ! -s "$CALLS" ]
  [[ $output == *'::notice::'* ]]
}

@test "fails, moving nothing, when main cannot be read" {
  rm -rf "$BATS_TEST_TMPDIR/origin"
  cd "$BATS_TEST_TMPDIR" || return
  tag

  ((status != 0))
  [ ! -s "$CALLS" ]
}
