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
| `kubectl/apply-anp-domain-name-star-schema.txt` | kubectl, EKS 1.37 | `kubectl apply --dry-run=server -f -` of an `ApplicationNetworkPolicy` whose egress peer has `domainNames: ["*"]`, in the team namespace `storefront` | 2026-12-12 (#112). The API server's own refusal by the CRD pattern, before Kyverno; the `*.com` case has no recording of its own (`Stub, not recorded:` in `test/evidence.bats`) |
