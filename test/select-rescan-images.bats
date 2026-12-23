#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

setup() {
  export IMAGE_REPOSITORY=registry.example/owner/repo
  export MAIN="$BATS_TEST_TMPDIR/main-tags"
  OLD=sha256:$(printf 'a%.0s' {1..64})
  NEW=sha256:$(printf 'b%.0s' {1..64})

  # Stub, not recorded: CI alone reaches GHCR. `oras resolve` prints the manifest digest alone,
  # as oras 1.4.0 did against a local registry, and fails for a tag the registry does not hold.
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/oras" <<'STUB'
#!/usr/bin/env bash
[[ $1 == resolve ]] && awk -v ref="$2" '$1 == ref { print $2; found = 1 } END { exit !found }' "$MAIN"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/oras"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"

  REPO="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$REPO/scripts" "$REPO/teams/billing/deploy" "$REPO/teams/shop/deploy"
  cp "$BATS_TEST_DIRNAME/../scripts/select-rescan-images.sh" "$REPO/scripts/"
  echo '[{"name": "billing/billing", "source": "teams/billing/src"}]' >"$REPO/teams/images.json"
  published billing/billing "$NEW"
}

published() { echo "$IMAGE_REPOSITORY/$1:main $2" >>"$MAIN"; }

deploy() {
  cat >"$REPO/teams/billing/deploy/$1.yaml" <<YAML
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: app
          image: $2
YAML
}

# Prints one `name digest` line per image to rescan.
selected() {
  run --separate-stderr "$REPO/scripts/select-rescan-images.sh"
  ((status == 0))
  jq -r '.[] | "\(.name) \(.digest)"' <<<"$output"
}

@test "a deployed digest that lags the newest image is rescanned beside it" {
  deploy app "$IMAGE_REPOSITORY/billing/billing:main@$OLD"

  [ "$(selected)" = "billing/billing $OLD
billing/billing $NEW" ]
}

@test "a deployed digest equal to the newest image is rescanned once" {
  deploy app "$IMAGE_REPOSITORY/billing/billing:main@$NEW"
  deploy worker "$IMAGE_REPOSITORY/billing/billing@$NEW"

  [ "$(selected)" = "billing/billing $NEW" ]
}

@test "an image that is not ours is not rescanned" {
  deploy cli "docker.io/amazon/aws-cli:2.44.6@$OLD"
  deploy artifact "registry.example/owner/repo-team-billing/billing@$OLD"
  deploy note "docker.io/library/busybox@$OLD # was $IMAGE_REPOSITORY/billing/billing@$OLD"

  [ "$(selected)" = "billing/billing $NEW" ]
}

@test "while no deploy manifest names an own image, each main tag is rescanned" {
  rm -r "$REPO/teams/billing/deploy"

  [ "$(selected)" = "billing/billing $NEW" ]
}

@test "each digest gets a slug of its own, fit for an artifact name" {
  deploy app "$IMAGE_REPOSITORY/billing/billing:main@$OLD"
  run "$REPO/scripts/select-rescan-images.sh"

  [ "$(jq -r '.[].slug' <<<"$output")" = "billing-billing-aaaaaaaaaaaa
billing-billing-bbbbbbbbbbbb" ]
}

@test "the toolbox digest the evidence run uses counts as deployed" {
  echo "$IMAGE_REPOSITORY/shop/toolbox:main@$OLD" >"$REPO/teams/toolbox-image"

  [ "$(selected)" = "billing/billing $NEW
shop/toolbox $OLD" ]
}

@test "a toolbox file that names no own image fails instead of skipping the toolbox" {
  echo "docker.io/library/busybox@$OLD" >"$REPO/teams/toolbox-image"
  run "$REPO/scripts/select-rescan-images.sh"

  ((status != 0))
}

@test "an image without a readable main tag is listed as unresolved, beside the others" {
  echo '[{"name": "billing/billing"}, {"name": "shop/new"}]' >"$REPO/teams/images.json"

  [ "$(selected)" = "billing/billing $NEW
shop/new unresolved" ]
}

@test "a deployed own image without a digest is listed as unresolved" {
  deploy app "$IMAGE_REPOSITORY/billing/billing:main"

  [ "$(selected)" = "billing/billing $NEW
billing/billing unresolved" ]
}

reason() { "$REPO/scripts/select-rescan-images.sh" | jq -r '.[] | select(.digest == "unresolved") | .reason'; }

@test "an unresolved image says why, per cause" {
  echo '[{"name": "shop/new"}]' >"$REPO/teams/images.json"
  [ "$(reason)" = "its main tag did not resolve (never published, or the registry failed)" ]

  echo '[{"name": "billing/billing"}]' >"$REPO/teams/images.json"
  deploy app "$IMAGE_REPOSITORY/billing/billing:main"
  [ "$(reason)" = "a file under teams/ names it without a sha256 digest" ]
}

@test "an image unresolved for two reasons is one entry that names both" {
  echo '[{"name": "shop/new"}]' >"$REPO/teams/images.json"
  deploy app "$IMAGE_REPOSITORY/shop/new:main"

  [ "$(reason)" = "a file under teams/ names it without a sha256 digest; its main tag did not resolve (never published, or the registry failed)" ]
}

@test "--deployed leaves out what only the main tag names" {
  deploy app "$IMAGE_REPOSITORY/billing/billing:main@$OLD"

  run "$REPO/scripts/select-rescan-images.sh" --deployed

  [ "$(jq -r '.[] | "\(.name) \(.digest)"' <<<"$output")" = "billing/billing $OLD" ]
}
