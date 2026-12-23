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

UPSTREAM=("$POLICIES"/require-{istio,cert-manager,flux-operator}-image-signature.yaml)

embedded_key() {
  sed -n '/BEGIN PUBLIC KEY/,/END PUBLIC KEY/s/^ *//p' "$1"
}

@test "the Istio and cert-manager policies hold the committed keys of their signers, and no key is unused" {
  local signers="$BATS_TEST_DIRNAME/../scripts/signers"
  diff <(embedded_key "$POLICIES/require-istio-image-signature.yaml") "$signers/istio-key-v2.pub"
  diff <(embedded_key "$POLICIES/require-cert-manager-image-signature.yaml") "$signers/cert-manager-pubkey-2021-09-20.pem"
  [ "$(ls "$signers")" = "cert-manager-pubkey-2021-09-20.pem
istio-key-v2.pub" ]
}

@test "each upstream signer policy denies, never mutates, fails closed and runs when an image changes" {
  local policy condition
  condition=$(sed -n '/^  matchConditions:$/,/^  matchImageReferences:$/p' "$POLICIES/require-team-image-provenance.yaml")
  for policy in "${UPSTREAM[@]}"; do
    grep -qxF '  validationActions: [Deny]' "$policy"
    grep -qxF '  failurePolicy: Fail' "$policy"
    grep -qxF '    mutateDigest: false' "$policy"
    grep -qxF '    verifyDigest: true' "$policy"
    grep -qxF '        resources: [pods, pods/ephemeralcontainers]' "$policy"
    diff <(echo "$condition") <(sed -n '/^  matchConditions:$/,/^  matchImageReferences:$/p' "$policy")
  done
}

@test "each upstream signer policy covers every namespace that is not a team's" {
  local policy selector
  selector=$(sed -n '/^    namespaceSelector:$/,/^    resourceRules:$/p' "$POLICIES/require-istio-image-signature.yaml")
  [[ $selector == *NotIn*team* ]]
  for policy in "${UPSTREAM[@]}"; do
    diff <(echo "$selector") <(sed -n '/^    namespaceSelector:$/,/^    resourceRules:$/p' "$policy")
  done
}
