#!/usr/bin/env bats
# shellcheck disable=SC2016 # `$` in single quotes belongs to jq
bats_require_minimum_version 1.5.0

PRUNE="$BATS_TEST_DIRNAME/../scripts/prune-artifacts.sh"
FIXTURES="$BATS_TEST_DIRNAME/fixtures"

# The recorded listing holds four digests, each with its signature bundle (untagged) and its
# referrers index (`sha256-<hex>`): the tip of `main`, the tip of `feat-inc3-flux-policy`
# (2026-12-08), and two that carry only their commit tag, of 2026-12-08 and 2026-12-12. All three
# packages are answered with it. The first of the two is of `main` too, replaced by the tip on
# 2026-12-24T11:24:13Z; the second is the only one of `feat/increment-4`. At PRUNE_NOW the 14 days end
# at 2026-12-25T12:00:00Z.
OLD_ARTIFACT=1bb34b5b1081
OLD_INDEX=4272b0facf39
OLD_BUNDLE=d41bbacfdf14
YOUNG_ARTIFACT=934445a3a0bc

setup() {
  export LISTING="$BATS_TEST_TMPDIR/listing.json" CALLS="$BATS_TEST_TMPDIR/calls"
  export REREAD="$LISTING" MANIFESTS="$FIXTURES/oras/manifests" PACKAGE="$FIXTURES/github/package.json"
  export PRUNE_NOW=2027-01-08T12:00:00Z GH_FAIL='' DELETE_EXIT=0 COUNT_OFFSET=0
  unset GITHUB_ACTIONS GITHUB_REF
  cp "$FIXTURES/github/package-versions.json" "$LISTING"
  : >"$CALLS"

  mkdir -p "$BATS_TEST_TMPDIR/bin"
  # The package and the listing are recordings; `version_count` is set to the trimmed listing's
  # length. One version is answered with its listing item, which is what GitHub answered for the
  # single version on 2026-12-24.
  # Stub, not recorded: the DELETE and the failures, since no live run has deleted a version yet;
  # capture at the first real run.
  cat >"$BATS_TEST_TMPDIR/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "gh $*" >>"$CALLS"
path=${!#}
[[ -z "$GH_FAIL" || "$path" != *"$GH_FAIL"* ]] || exit 1
case "$*" in
  "api --method DELETE "*) exit "$DELETE_EXIT" ;;
  "api --paginate --slurp "*/versions\?per_page=100) cat "$LISTING" ;;
  "api "*/versions/*) jq -e --arg id "${path##*/}" '.[][] | select(.id == ($id | tonumber))' "$REREAD" ;;
  "api "*) jq --argjson n "$(($(jq '[.[][]] | length' "$LISTING") + COUNT_OFFSET))" '.version_count = $n' "$PACKAGE" ;;
  *) exit 2 ;;
esac
STUB
  cat >"$BATS_TEST_TMPDIR/bin/oras" <<'STUB'
#!/usr/bin/env bash
echo "oras $*" >>"$CALLS"
[[ "$1 $2" == "manifest fetch" ]] || exit 2
cat "$MANIFESTS/${3##*@sha256:}.json"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/gh" "$BATS_TEST_TMPDIR/bin/oras"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

edit() { jq "$@" "$LISTING" >"$LISTING.new" && mv "$LISTING.new" "$LISTING"; }
tag() { edit --arg p "sha256:$1" --arg t "$2" '(.[][] | select(.name | startswith($p)) | .metadata.container.tags) += [$t]'; }

deleted() {
  local id
  sed -n "s|^gh api --method DELETE .*/k8s-hardening-test-${1-manifests}/versions/||p" "$CALLS" |
    while IFS= read -r id; do
      jq -r --argjson id "$id" '.[][] | select(.id == $id) | .name[7:19]' "$LISTING"
    done
}
no_delete() { ! grep -q -- '--method DELETE' "$CALLS"; }

@test "a dry run lists what is old in all three packages and deletes nothing" {
  run "$PRUNE"

  ((status == 0))
  no_delete
  local package
  for package in manifests team-storefront team-payments; do
    [[ $output == *"k8s-hardening-test-$package: 12 versions, keep 9, would delete 3"* ]]
  done
  [[ $output == *"would delete"*"$OLD_ARTIFACT"* ]]
  [[ $output != *"would delete"*"$YOUNG_ARTIFACT"* ]]
}

@test "--delete removes an old digest, its referrers index and its bundle, the artifact first" {
  run "$PRUNE" --delete

  ((status == 0))
  local package
  for package in manifests team-storefront team-payments; do
    [ "$(deleted $package)" = "$(printf '%s\n' $OLD_ARTIFACT $OLD_INDEX $OLD_BUNDLE)" ]
  done
}

@test "a digest stays for 14 days after its replacement, however old it is itself" {
  PRUNE_NOW=2027-01-07T11:24:12Z run "$PRUNE" --delete

  ((status == 0))
  no_delete

  PRUNE_NOW=2027-01-07T11:24:13Z run "$PRUNE" --delete

  ((status == 0))
  [ "$(deleted)" = "$(printf '%s\n' $OLD_ARTIFACT $OLD_INDEX $OLD_BUNDLE)" ]
}

@test "a newer artifact that was never signed does not count as a replacement" {
  # A publish that stopped between the push and the signature never moved the branch tag.
  edit 'map(map(select(.name[7:19] | IN("300b3a10cf34", "724ca3afa32a") | not)))'
  run "$PRUNE" --delete

  ((status == 0))
  no_delete
}

@test "a digest whose manifest names no branch stays" {
  cp -R "$MANIFESTS" "$BATS_TEST_TMPDIR/manifests"
  local file revision recorded
  recorded=$(echo "$MANIFESTS"/1bb34b*.json)
  file="$BATS_TEST_TMPDIR/manifests/${recorded##*/}"

  # Stub, not recorded: publish.yml always writes the annotation.
  for revision in 'del(.annotations)' '.annotations["org.opencontainers.image.revision"] = "main"'; do
    jq "$revision" "$recorded" >"$file"
    MANIFESTS="$BATS_TEST_TMPDIR/manifests" run "$PRUNE" --delete

    ((status == 0))
    no_delete
  done
}

@test "a branch's newest digest, a branch tip and their signatures stay, whatever their age" {
  PRUNE_NOW=2030-01-01T00:00:00Z run "$PRUNE" --delete

  ((status == 0))
  run deleted
  # Only the replaced `main` digest and its signature.
  [ "$output" = "$(printf '%s\n' $OLD_ARTIFACT $OLD_INDEX $OLD_BUNDLE)" ]
}

@test "any tag that is not a commit or signature tag keeps its digest" {
  local name
  for name in v1 "sha-abc" "sha256-$(printf 'a%.0s' {1..64})" "sha256-$(printf 'a%.0s' {1..64}).sig"; do
    cp "$FIXTURES/github/package-versions.json" "$LISTING"
    : >"$CALLS"
    tag $OLD_ARTIFACT "$name"
    run "$PRUNE" --delete

    ((status == 0))
    no_delete
  done
}

@test "a protecting tag on a signature keeps the digest it signs" {
  tag $OLD_BUNDLE keep-me
  run "$PRUNE" --delete

  ((status == 0))
  no_delete
}

@test "a signature newer than the retention age keeps its digest" {
  edit '(.[][] | select(.name | startswith("sha256:d41bba")) | .updated_at) = "2027-01-07T00:00:00Z"'
  run "$PRUNE" --delete

  ((status == 0))
  no_delete
}

@test "a referrers index that lost its tag to a newer one goes with its digest" {
  edit '(.[][] | select(.name | startswith("sha256:4272b0")) | .metadata.container.tags) = []'
  run "$PRUNE" --delete

  ((status == 0))
  [ "$(deleted | sort)" = "$(printf '%s\n' $OLD_ARTIFACT $OLD_INDEX $OLD_BUNDLE | sort)" ]
}

@test "a signature whose digest is already gone is deleted" {
  edit 'map(map(select(.name | startswith("sha256:1bb34b") | not)))'
  run "$PRUNE" --delete

  ((status == 0))
  [ "$(deleted)" = "$(printf '%s\n' $OLD_INDEX $OLD_BUNDLE)" ]
}

@test "reads every page of the listing" {
  edit '.[0] as $all | [$all[:6], $all[6:]]'
  run "$PRUNE" --delete

  ((status == 0))
  [[ $output == *"k8s-hardening-test-manifests: 12 versions"* ]]
  [ "$(deleted)" = "$(printf '%s\n' $OLD_ARTIFACT $OLD_INDEX $OLD_BUNDLE)" ]
}

refuses() {
  run "$PRUNE" --delete
  ((status != 0)) || return 1
  no_delete
}

@test "deletes nothing when the listing cannot be read" {
  GH_FAIL='team-payments/versions?' refuses
}

@test "deletes nothing when the package holds another number of versions than were listed" {
  COUNT_OFFSET=1 refuses
}

@test "deletes nothing when the listing is empty" {
  echo '[[]]' >"$LISTING"
  refuses
}

@test "deletes nothing when a version lacks its tags or date" {
  edit 'del(.[0][3].metadata.container.tags)'
  refuses

  cp "$FIXTURES/github/package-versions.json" "$LISTING"
  edit '.[0][3].updated_at = "yesterday"'
  refuses
}

@test "deletes nothing when a manifest cannot be fetched" {
  cp -R "$MANIFESTS" "$BATS_TEST_TMPDIR/manifests"
  rm "$BATS_TEST_TMPDIR"/manifests/d03a80*.json
  MANIFESTS="$BATS_TEST_TMPDIR/manifests" refuses
}

@test "deletes nothing when a manifest is of a kind publish.yml does not push" {
  cp -R "$MANIFESTS" "$BATS_TEST_TMPDIR/manifests"
  local file
  file=$(echo "$BATS_TEST_TMPDIR"/manifests/934445*.json)

  # Stub, not recorded: publish.yml pushes no multi-arch index, other referrer or non-JSON.
  echo '{"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:0"}]}' >"$file"
  MANIFESTS="$BATS_TEST_TMPDIR/manifests" refuses
  echo '{"mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": "application/spdx+json", "subject": {"digest": "sha256:0"}}' >"$file"
  MANIFESTS="$BATS_TEST_TMPDIR/manifests" refuses
  echo '<html>rate limited</html>' >"$file"
  MANIFESTS="$BATS_TEST_TMPDIR/manifests" refuses
}

@test "reads a version's tags again before deleting it, and stops when they changed" {
  export REREAD="$BATS_TEST_TMPDIR/reread.json"
  jq '(.[][] | select(.name | startswith("sha256:1bb34b")) | .metadata.container.tags) += ["revived"]' \
    "$LISTING" >"$REREAD"

  refuses
}

@test "stops at the first delete GitHub refuses" {
  DELETE_EXIT=1 run "$PRUNE" --delete

  ((status != 0))
  [ "$(grep -c -- '--method DELETE' "$CALLS")" = 1 ]
}

@test "in GitHub Actions deletes on main only, and dry-runs anywhere" {
  export GITHUB_ACTIONS=true GITHUB_REF=refs/heads/feat-x
  refuses
  run "$PRUNE"
  ((status == 0))

  GITHUB_REF=refs/heads/main run "$PRUNE" --delete
  ((status == 0))
  [ -n "$(deleted)" ]
}

@test "a real delete does not say it would delete" {
  run "$PRUNE" --delete

  ((status == 0))
  [[ $output == *"will delete"*"$OLD_ARTIFACT"* ]]
  [[ $output != *"would delete"* ]]
}

@test "refuses an argument it does not know" {
  run "$PRUNE" --dry-rnu

  ((status == 2))
  [ ! -s "$CALLS" ]
}
