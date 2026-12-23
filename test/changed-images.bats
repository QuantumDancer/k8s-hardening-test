#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

CHANGED="$BATS_TEST_DIRNAME/../scripts/changed-images.sh"

setup() {
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  git init -q "$BATS_TEST_TMPDIR/repo"
  cd "$BATS_TEST_TMPDIR/repo" || return
  mkdir -p teams/billing/src teams/shop/src/tools teams/billing/deploy
  cat >teams/images.json <<'JSON'
[{"name": "billing/billing", "source": "teams/billing/src"},
 {"name": "shop/tools", "source": "teams/shop/src/tools"}]
JSON
  echo one | tee teams/billing/src/main.go teams/billing/src-notes teams/shop/src/tools/Dockerfile teams/billing/deploy/app.yaml >/dev/null
  commit
}

commit() { git add -A && git -c user.name=t -c user.email=t@example.test commit -qm change; }

changed_after() {
  "$@"
  commit
  run "$CHANGED" HEAD^
  ((status == 0))
}

@test "a change in one image's source builds that image only" {
  changed_after sed -i s/one/two/ teams/shop/src/tools/Dockerfile

  [ "$output" = '[{"name":"shop/tools","source":"teams/shop/src/tools","slug":"shop-tools"}]' ]
}

@test "a change outside every image's source builds nothing" {
  changed_after sed -i s/one/two/ teams/billing/deploy/app.yaml teams/billing/src-notes

  [ "$output" = '[]' ]
}

@test "a deleted source file counts as a change" {
  changed_after git rm -q teams/billing/src/main.go

  [ "$(jq -r '.[].name' <<<"$output")" = billing/billing ]
}

@test "a base that does not exist fails instead of building nothing" {
  run "$CHANGED" 0000000000000000000000000000000000000000

  ((status != 0))
}

@test "each listed image is built by a change in its own source, and by no other's" {
  cp "$BATS_TEST_DIRNAME/../teams/images.json" teams/images.json
  mapfile -t sources < <(jq -r '.[].source' teams/images.json)
  mkdir -p "${sources[@]}"
  commit

  for source in "${sources[@]}"; do
    changed_after touch "$source/changed"

    [ "$(jq -r '.[].source' <<<"$output")" = "$source" ]
  done
}
