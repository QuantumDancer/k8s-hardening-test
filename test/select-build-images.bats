#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

ROOT="$BATS_TEST_DIRNAME/.."
SELECT="$ROOT/scripts/select-build-images.sh"
BOTH='["billing/billing","shop/tools"]'

setup() {
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  export GITHUB_REF=refs/heads/main
  git init -q "$BATS_TEST_TMPDIR/repo"
  cd "$BATS_TEST_TMPDIR/repo" || return
  mkdir -p teams/billing/src teams/shop/src/tools teams/billing/deploy scripts .github/workflows
  cat >teams/images.json <<'JSON'
[{"name": "billing/billing", "source": "teams/billing/src"},
 {"name": "shop/tools", "source": "teams/shop/src/tools"}]
JSON
  echo one | tee teams/billing/src/main.go teams/billing/src-notes teams/shop/src/tools/Dockerfile teams/billing/deploy/app.yaml >/dev/null
  cp "$ROOT/.github/workflows/image.yml" "$ROOT/.github/workflows/publish-image.yml" .github/workflows/
  cp "$ROOT/mise.toml" "$ROOT/mise.lock" .
  commit
}

commit() { git add -A && git -c user.name=t -c user.email=t@example.test commit -qm change; }

changed_after() {
  local event=$1
  shift
  "$@"
  commit
  run --separate-stderr "$SELECT" "$event" HEAD^
  ((status == 0))
}

names() { jq -c '[.[].name]' <<<"$output"; }

bump_lock() {
  sed -i "/^\[tools\.$1\.\"platforms/,/^checksum/s/^checksum = .*/checksum = \"sha256:new\"/" mise.lock
}

@test "a change in one image's source builds that image only" {
  for event in pull_request push; do
    changed_after "$event" sh -c 'echo >>teams/shop/src/tools/Dockerfile'

    [ "$output" = '[{"name":"shop/tools","source":"teams/shop/src/tools","slug":"shop-tools"}]' ]
  done
}

@test "a change outside every image's source builds nothing" {
  changed_after pull_request sed -i s/one/two/ teams/billing/deploy/app.yaml teams/billing/src-notes

  [ "$output" = '[]' ]
}

@test "a deleted source file counts as a change" {
  changed_after push git rm -q teams/billing/src/main.go

  [ "$(names)" = '["billing/billing"]' ]
}

@test "a base that does not exist fails instead of building nothing" {
  run "$SELECT" push 0000000000000000000000000000000000000000

  ((status != 0))
}

@test "on a pull request, a change to the pipeline builds every image" {
  for file in .github/workflows/image.yml .github/workflows/publish-image.yml teams/images.json \
    scripts/image-build.sh scripts/image-new-step.sh scripts/layout-digest.sh scripts/select-build-images.sh; do
    changed_after pull_request sh -c "echo >>'$file'"

    [ "$(names)" = "$BOTH" ] || {
      echo "$file: $output"
      false
    }
  done
}

@test "on a push to main, a change to the pipeline alone builds nothing" {
  changed_after push sh -c 'echo >>.github/workflows/image.yml; echo >>teams/images.json'

  [ "$output" = '[]' ]
}

@test "on a pull request, a new pin of a tool the image jobs install builds every image" {
  for tool in cosign go jq oras trivy; do
    changed_after pull_request bump_lock "$tool"

    [ "$(names)" = "$BOTH" ] || {
      echo "$tool: $output"
      false
    }
  done
  changed_after pull_request sed -i 's/^trivy = .*/trivy = "9.9.9"/' mise.toml
  [ "$(names)" = "$BOTH" ]
}

@test "on a pull request, a new pin of another tool builds nothing" {
  for tool in opentofu shellcheck bats; do
    changed_after pull_request bump_lock "$tool"

    [ "$output" = '[]' ]
  done
  changed_after pull_request sed -i 's/^zizmor = .*/zizmor = "9.9.9"/' mise.toml
  [ "$output" = '[]' ]
}

@test "fails when the lock names no pin for a tool the image jobs install" {
  sed -i 's/install_args: trivy jq$/install_args: trivy yq/' .github/workflows/image.yml
  commit

  run "$SELECT" pull_request HEAD^

  ((status != 0))
  [[ $output == *yq* ]]
}

@test "every script of this repo that a pull request's image jobs run builds every image" {
  mapfile -t scripts < <(grep -ohE 'scripts/[a-z-]+\.sh' "$ROOT"/.github/workflows/{image,publish-image}.yml |
    grep -v rescan | sort -u)
  ((${#scripts[@]} > 5))

  for script in "${scripts[@]}"; do
    changed_after pull_request sh -c "echo '$RANDOM $script' >>'$script'"

    [ "$(names)" = "$BOTH" ] || {
      echo "$script: $output"
      false
    }
  done
}

@test "each listed image is built by a change in its own source, and by no other's" {
  cp "$ROOT/teams/images.json" teams/images.json
  mapfile -t sources < <(jq -r '.[].source' teams/images.json)
  mkdir -p "${sources[@]}"
  commit

  for source in "${sources[@]}"; do
    changed_after pull_request touch "$source/changed"

    [ "$(jq -r '.[].source' <<<"$output")" = "$source" ]
  done
}

rebuild() { run --separate-stderr "$SELECT" workflow_dispatch "$1"; }

@test "a rebuild by hand takes one image or all of them, changed or not" {
  rebuild shop/tools
  ((status == 0))
  [ "$output" = '[{"name":"shop/tools","source":"teams/shop/src/tools","slug":"shop-tools"}]' ]

  rebuild all
  ((status == 0))
  [ "$(names)" = "$BOTH" ]
}

@test "a rebuild of anything but a listed image fails, running none of it" {
  # shellcheck disable=SC2016
  for image in '' shop shop/tool 'all ' 'shop/tools"' '$(touch pwned)' '; touch pwned' $'all\nshop/tools'; do
    rebuild "$image"

    ((status != 0))
    [ -z "$output" ]
  done
  [ ! -e pwned ]
}

@test "a rebuild is refused on any ref but main" {
  for ref in refs/heads/feature refs/tags/main refs/pull/1/merge; do
    GITHUB_REF=$ref rebuild all

    ((status != 0))
    [ -z "$output" ]
  done
}

@test "the dispatch form offers every listed image, and all" {
  offered=$(sed -n '/^      image:$/,/^permissions:/p' "$ROOT/.github/workflows/image.yml" |
    sed -n 's/^          - //p' | sort)

  [ "$offered" = "$( (echo all && jq -r '.[].name' "$ROOT/teams/images.json") | sort)" ]
}

@test "admission is checked for a change to what it judges or how, and for no other" {
  mkdir -p platform/policies platform/ingress/flux-web platform/platform-services/istio mise-tasks
  for file in teams/billing/deploy/app.yaml teams/toolbox-image platform/policies/require-team-image-sbom.yaml \
    platform/policies/require-istio-image-signature.yaml platform/ingress/flux-web/helmrelease.yaml \
    platform/platform-services/istio/helmrelease.yaml \
    scripts/admission-check.sh scripts/select-rescan-images.sh scripts/unattested-image.sh mise-tasks/admission-check .github/workflows/image.yml; do
    changed_after needs-admission-check sh -c "echo >>'$file'"

    [ "$output" = true ] || {
      echo "$file: $output"
      false
    }
  done
  changed_after needs-admission-check sed -i 's/^"github:kyverno\/kyverno" = .*/"github:kyverno\/kyverno" = "9.9.9"/' mise.toml
  [ "$output" = true ]
  for file in teams/billing/src/main.go platform/policies/disallow-host-pid.yaml scripts/image-build.sh; do
    changed_after needs-admission-check sh -c "echo >>'$file'"
    [ "$output" = false ]
  done
  changed_after needs-admission-check sed -i 's/^trivy = .*/trivy = "9.9.9"/' mise.toml
  [ "$output" = false ]
}
