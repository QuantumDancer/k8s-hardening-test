# Recorded tool output

A recording is a tool's or API's real response from a live session, redacted. A bats test that
stubs the tool replays it instead of a hand-written answer (the rule is in `CODING_STANDARDS.md`).
`test/fixtures.bats` checks every `*.json` file here.

## Adding a recording

1. During a cluster session, run the exact call the script makes and keep the raw output in the
   gitignored `tmp/`, for example
   `aws ec2 describe-nat-gateways --region eu-central-1 --filter Name=nat-gateway-id,Values=<id>`.
   Record errors too when a script handles one (`aws ... 2>&1`, with the exit status in the name).
2. Redact it with the step evidence uses:
   `scripts/redact.sh <main worktree>/confidential-values < tmp/raw.json > test/fixtures/<tool>/<call>.json`.
   It fails closed. Then read the result: redaction knows the values in `confidential-values`, not
   every ID that could identify the account (a bucket name, an ARN of a third party).
3. Name the file `<tool>/<subcommand>[-<case>].json`, and add a row to the table below with the
   date, the tool version and the exact command.
4. Point the stub at the file. Where the test needs the response to carry its own ID or account
   (an ARN the check compares with), substitute the placeholder with `jq` or `sed` in the test
   and say so next to it; do not edit the recording.
5. Run `mise run check`. `test/fixtures.bats` holds recordings to the evidence rules: valid JSON,
   no 12-digit run, and `check:evidence`'s placeholder rule.

A response no live run has produced (an error, an edge state) stays a hand-written stub, marked
`Stub, not recorded:` with the reason, at the stub.

## Recordings

Increment 2's committed `evidence/` holds the scripts' trimmed output, not the tools' raw
responses, so it cannot stand in for one. The calls still to capture are listed in each stub's
`Stub, not recorded:` comment (`grep -rn "Stub, not recorded" test/`).

A recording of an error message is plain text (`.txt`), not JSON: `test/fixtures.bats` then checks
it only with the confidentiality scan.

| File | Tool and version | Command | Captured |
| ---- | ---------------- | ------- | -------- |
| `kubectl/nodeclaims-deleting.json` | kubectl, EKS 1.37 | `kubectl get nodeclaims -o json`, the `NodeClaim` items of the list `kubectl get nodeclaims,pdb -A -o json` printed, split with `jq '.items \|= map(select(.kind == "NodeClaim"))'` | 2026-12-12 (#107), the planted failing stop: a NodeClaim of the `product` pool being deleted |
| `kubectl/poddisruptionbudgets-blocker.json` | kubectl, EKS 1.37 | `kubectl get pdb -A -o json`, the `PodDisruptionBudget` items of the same list, split the same way | 2026-12-12 (#107), the same moment: the `blocker-test/blocker` budget with `maxUnavailable: 0` |
| `kubectl/auth-whoami-platform-engineer.txt`, `kubectl/get-secrets-forbidden.txt`, `aws/eks-list-clusters.json`, `aws/s3-ls-accessdenied.txt` | kubectl, aws-cli v2 | `kubectl auth whoami`, `get secrets --all-namespaces`, `aws eks list-clusters`, `aws s3 ls`, as the platform engineer | 2026-12-12 (#107). From the persona-check wizard's redacted output (placeholders as `scripts/redact.sh` writes them, access key ID and role unique ID included), not saved raw |
| `netpol/network-policy-agent.log` | Auto Mode network policy agent, EKS 1.37 | `tail` of `/var/log/aws-routed-eni/network-policy-agent.log` on a node, read through `kubectl debug node/<node> --profile=sysadmin` | 2026-12-12 (#110). Four real lines, unedited: two `Verdict DENY` flows (the flow is in the `msg` text, no `Verdict` field) and two DNS proxy health checks. The addresses are private pod and Service IPs |
| `kubectl/rollout-restart-forbidden.txt` | kubectl, EKS 1.37 | `kubectl --context <persona> -n flux-system rollout restart deployment/source-controller`, as a platform engineer without elevation | 2026-12-12 (#107). Transcribed from the run's error, not saved raw: the user's ARN and the role suffix are replaced by placeholders |
| `kubectl/apply-anp-domain-name-star-schema.txt` | kubectl, EKS 1.37 | `kubectl apply --dry-run=server -f -` of an `ApplicationNetworkPolicy` whose egress peer has `domainNames: ["*"]`, in the team namespace `storefront` | 2026-12-12 (#112). The API server's own refusal by the CRD pattern, before Kyverno; the `*.com` case is `kubectl/apply-anp-star-com-rejected.txt` |
| `cloudflare/tunnels.json`, `cloudflare/configurations.json`, `cloudflare/apps.json`, `cloudflare/identity-providers.json` | Cloudflare API v4 | `GET accounts/<id>/cfd_tunnel?name=k8sht&is_deleted=false`, `cfd_tunnel/<id>/configurations`, `access/apps`, `access/identity_providers`, as `evidence.sh` calls them | 2026-12-13 (#126). Besides `redact.sh`, every UUID is replaced by a stable fake (`00000000-0000-4000-8000-f000000000NN`, the same fake for the same ID across the files), and the Access team, the application's `aud`, the connector's public `origin_ip` and the identity providers' `version` hashes by placeholders |
| `cloudflare/access-redirect-flux.txt`, `cloudflare/access-redirect-storefront.txt` | curl 8.18.0 | `curl -sS -o /dev/null --max-time 15 -w '%{http_code} %{redirect_url}' https://<host>.<test-domain>/` from the workstation | 2026-12-13 (#126). The Access team, the `kid` and the signed `meta` value (a JWT that carries the hostname and the client's country, base64-encoded past the redaction) are placeholders |
| `kubectl/pods-cloudflared.json`, `kubectl/clusterissuers.json`, `kubectl/certificates.json`, `kubectl/helmrelease-flux-web.json`, `kubectl/deployment-flux-web.json`, `kubectl/deployment-flux-operator.json`, `kubectl/service-flux-operator.json`, `kubectl/services.json`, `kubectl/gateway.json` | kubectl, EKS 1.37 | the `kubectl get ... -o json` calls `evidence.sh` makes for them | 2026-12-13 (#126). `metadata.managedFields` dropped with jq |
| `kubectl/serviceaccounts.json`, `kubectl/namespaces.json` | kubectl, EKS 1.37 | `kubectl get serviceaccounts --all-namespaces -o json`, `kubectl get namespaces -o json` | 2026-12-13 (#126), after a run had deleted its namespaces. `metadata.managedFields` dropped with jq |
| `kubectl/create-reviews-ingress-ca.json`, `kubectl/create-reviews-flux-web.json` | kubectl, EKS 1.37 | `kubectl create -f - -o json` of the two `SubjectAccessReview` lists `evidence.sh` builds (the CA key's readers over every service account above; the Flux UI's identities), re-issued with the script's own jq | 2026-12-13 (#126). kubectl prints one answer after another, not a List; compacted to one answer per line with `jq -c` |
| `ztunnel/flux-web-node.log` | ztunnel, Istio 1.32.1 | `kubectl logs -n istio-system <ztunnel pod on flux-web's node> --since=30m` | 2026-12-13 (#126), right after a failed evidence run: the Gateway's HBONE lines to flux-web and the flux-web probe's refusals, all over one pooled connection each |
| `kubectl/apply-team-deployment-no-requests-rejected.txt`, `-default-sa-`, `-platform-toleration-`, `-token-mount-`, `-mesh-opt-out-` (same suffix `-rejected.txt`) | kubectl, EKS 1.37, Kyverno 1.20 | `kubectl apply --dry-run=server -f -` (stderr included) of a team Deployment that breaks `require-team-pod-resources`, `disallow-team-default-service-account`, `disallow-team-platform-pool`, `disallow-team-pod-token-mount` and `disallow-mesh-opt-out`, in `storefront` | 2026-12-22 (#154 closing gate). The `message` of each case in `evidence/kyverno/dry-run-rejections.json`, which `evidence.sh` captured with `2>&1`; the objects' names are the cases' own |
| `kubectl/apply-nodeport-service-`, `-namespace-without-psa-level-`, `-namespace-unclassified-`, `-deployment-in-default-`, `-privileged-pod-`, `-unlisted-image-pod-`, `-host-pid-pod-`, `-no-privilege-escalation-`, `-ingress-ca-certificate-`, `-anp-ipblock-`, `-anp-star-com-`, `-anp-aws-wildcard-`, `-anp-aws-host-`, `-anp-platform-name-`, `-team-deployment-unattested-image-`, `-team-deployment-untagged-image-`, `-team-deployment-other-team-image-`, `-team-deployment-foreign-registry-image-`, `-team-deployment-image-volume-` (same suffix `-rejected.txt`) | kubectl, EKS 1.37, Kyverno 1.20 | `kubectl apply --dry-run=server -f -` of each dry-run case of `evidence.sh` | 2026-12-23 (spec #164 trial run; the image volume from the final run, #177). The `message` of the case as the script wrote it, already redacted |
| `kubectl/pods-payments.json`, `kubectl/logs-payments.log` | kubectl, EKS 1.37 | `kubectl get pods -n payments -l app=payments -o json`, `kubectl logs -n payments deploy/payments` | 2026-12-23. The pod trimmed to the fields `evidence.sh` reads; the log unedited, two STS retries before the identity line |
| `kubectl/pods-all.json` | kubectl, EKS 1.37 | `kubectl get pods --all-namespaces -o json` | 2026-12-23. Trimmed to each pod's name, namespace, images and `imageID`s |
| `kubectl/policyreport-payments-pod.json` | kubectl, EKS 1.37, Kyverno 1.20 | `kubectl get policyreport -n payments -o json` | 2026-12-23. The running payments pod's report, trimmed to the results of the four `require-team-image-*` policies |
| `kubectl/applications.json`, `kubectl/appprojects.json` | kubectl, EKS 1.37, Argo CD capability | `kubectl get applications.argoproj.io -n argocd -o json`, `kubectl get appprojects.argoproj.io -n argocd -o json` | 2026-12-23. Trimmed to identity, `spec`, sync and health |
| `kubectl/peerauthentications.json`, `kubectl/authorizationpolicies.json`, `kubectl/clusternetworkpolicies.json` | kubectl, EKS 1.37 | `kubectl get <resource> [-A] -o json` | 2026-12-23. `metadata.managedFields` dropped with jq |
| `kubectl/validatingwebhookconfigurations.json` | kubectl, EKS 1.37 | `kubectl get validatingwebhookconfigurations -o json` | 2026-12-23. Trimmed to the fields `evidence.sh` reads and a few it drops; `caBundle` replaced by `<ca-bundle>` |
| `kubectl/debug-node.txt` | kubectl 1.37 | `kubectl debug node/<instance-id> -n kube-system --profile=sysadmin --image=... -- bash -c true` | 2026-12-23. The node's instance ID is `<instance-id>` |
| `netpol/segmentation-probe-node.log` | Auto Mode network policy agent, EKS 1.37 | `scripts/netpol-node-log.sh deny --raw <node>` | 2026-12-23. One `DENY` line per call of the segmentation probe and one dropped ingress line, unedited; private pod IPs and the addresses of `example.com` and IMDS |
| `ztunnel/segmentation-refusal.log` | ztunnel, Istio 1.32.1 | `kubectl logs -n istio-system <ztunnel pod on the product node> --since=45m` | 2026-12-23. One of the probe's refusals by the mesh, unedited |
| `kubectl/team-access-answers.json` | kubectl, EKS 1.37 | the `SubjectAccessReview`s of `kubectl create -f - -o json` for each team lead and developer in both team namespaces, as `evidence.sh` asks them | 2026-12-22 (#154 closing gate). `evidence/kubectl/team-access.json` as the script wrote it: persona, question and answer, not the raw `SubjectAccessReview` list. The stub needs only the answers, and builds the review objects from the questions it is sent |
| `go/test-json-passed.json`, `go/test-json-failed.json`, `go/test-json-build-failed.json` | go 1.27.5 | `go test -count=1 -json ./...` in `teams/payments/src`, as its `test.sh` calls it | 2026-12-23 (#165), on the workstation: a passing run, a run whose health endpoint was changed to answer 418, and a build with an undefined name. JSON lines as printed, unedited |
| `kyverno/image-admitted.json`, `-unattested`, `-other-signer`, `-expired`, `-no-manifest`, `-no-tuf`, `-denied`, `-registry-down` (same prefix) | Kyverno CLI 1.20.0 | `kyverno apply platform/policies/require-team-image-*.yaml --resource <pod> -f <values> --policy-report --output-format json` as `scripts/admission-check.sh` calls it, against GHCR: the deployed `payments` digest; an attestation's manifest; the policies with the signer `publish.yml`; with the age limit 0; a digest of zeros; Sigstore's TUF host refused by a local proxy; a package that does not exist (GHCR answers a private one the same); `HTTPS_PROXY` pointed at a closed port | 2026-12-23 (#172; the last two #173), on the workstation |
| `oras/discover-payments.json`, `oras/discover-toolbox.json`, `oras/discover-unattested.json` | oras 1.4.0 | `oras discover --format json --depth 1 <image>@sha256:<digest>` of the deployed `payments` digest (after one rescan), the toolbox digest and one attestation's manifest | 2026-12-23 (#172), on the workstation |
| `cosign/version.json` | cosign 3.1.6 | `cosign version --json` | 2026-12-23 (#176) |
| `cosign/tree-signed-source-controller.txt`, `cosign/tree-unsigned-cloudflared.txt` | cosign 3.1.6 | `cosign tree <image>@sha256:<digest>` of `source-controller` and `cloudflared` | 2026-12-23 (#176) |
| `cosign/verify-key-istio-pilot.json`, `cosign/verify-keyless-source-controller.json` | cosign 3.1.6 | the `cosign verify` calls `scripts/image-evidence.sh` builds: with Istio's key and `--insecure-ignore-tlog`; with the certificate identity, issuer and `--certificate-github-workflow-repository fluxcd/source-controller` | 2026-12-23 (#176) |
| `cosign/verify-wrong-repository.txt` | cosign 3.1.6 | the keyless call for `source-controller` with `--certificate-github-workflow-repository fluxcd/helm-controller`, as the error names it; stderr | 2026-12-23 (#176) |
| `trivy/version.json` | Trivy 0.77.0 | `trivy version --format json` | 2026-12-23 (#176) |
| `trivy/image-istio-pilot.json` | Trivy 0.77.0 | the `trivy image ... --scanners vuln --format json` call of `scripts/image-evidence.sh` for `istio/pilot`. Trimmed; how was not recorded | 2026-12-23 (#176) |
| `trivy/image-manifest-unknown.txt` | Trivy 0.77.0 | the same scan of a digest of zeros; stderr | 2026-12-23 (#176) |
| `kyverno/image-upstream-admitted.json`, `kyverno/image-upstream-other-key.json` | Kyverno CLI 1.20.0 | `kyverno apply platform/policies/require-istio-image-signature.yaml --resource <pod> -f <values> --policy-report --output-format json` as `scripts/admission-check.sh` calls it: a pinned Istio image (the report does not name it), and `ztunnel` 1.31.0, signed with Istio's previous key | 2026-12-23 (#175) |
