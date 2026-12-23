#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

POLICIES="$BATS_TEST_DIRNAME/../platform/policies"

shared() {
  sed '/^  attestations:$/,$d' "$1" | grep -vE '^[[:space:]]*#|^  name: '
}

@test "the four attestation policies share their match, condition, settings and signer" {
  local reference file
  reference=$(shared "$POLICIES/require-team-image-provenance.yaml")
  [[ $reference == *matchConditions* && $reference == *attestors* ]]
  for file in "$POLICIES"/require-team-image-{sbom,vulnerability-scan,test-result}.yaml; do
    diff <(echo "$reference") <(shared "$file")
    [ "$(grep -A1 -- '- name: images$' "$file")" = "$(grep -A1 -- '- name: images$' "$POLICIES/require-team-image-provenance.yaml")" ]
  done
}

@test "each predicate type, by its full URI, has a policy of its own" {
  [ "$(sed -n 's/^        type: //p' "$POLICIES"/require-team-image-*.yaml | sort)" = "https://cosign.sigstore.dev/attestation/vuln/v1
https://cyclonedx.org/bom
https://in-toto.io/attestation/test-result/v0.1
https://slsa.dev/provenance/v1" ]
}

@test "every image policy the cluster gets is one the networked check applies" {
  local listed deployed
  listed=$("$BATS_TEST_DIRNAME/../scripts/admission-check.sh" --list-policies | sort)
  deployed=$(cd "$BATS_TEST_DIRNAME/.." && grep -l '^kind: ImageValidatingPolicy$' platform/policies/*.yaml | sort)
  [ "$listed" = "$deployed" ]
  for policy in $listed; do
    grep -qxF "  - ${policy##*/}" "$POLICIES/kustomization.yaml"
  done
}
