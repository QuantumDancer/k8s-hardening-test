# Committed evidence is redacted, trimmed and tool-faithful

**Evidence** is collected from the running cluster by an explicit `mise run evidence` task, run
before `stop.sh` in any session that changes a control, and committed under fixed paths
(`evidence/<tool>/...`) that each run overwrites. Git history is the timeline, and a diff shows what
changed between sessions. `evidence/manifest.json` records the collection date, the commit SHA the
cluster was built from, the Kubernetes version and the tool versions. The matrix header repeats the
date and SHA. Freshness is visible, not enforced.

The sources are the Kubescape CLI run from the workstation (`cis-eks-t1.8.0`, the main CIS
evidence), Kyverno `PolicyReport`s, one recorded rejection (a server-side dry run of a deliberately
non-compliant team manifest, which passes through the real admission webhook) and AWS CLI exports.
kube-bench runs once, as the §3 experiment on an Auto Mode node, and is kept only if it shows
something Kubescape does not. There is no in-cluster Kubescape operator. Its value is continuous
scanning, which an ephemeral cluster scanned once a session does not need.

Committed output is not the raw tool output, for two reasons:

- **Redacted.** Raw output contains values this public repo must not hold: account IDs in ARNs, the
  workstation IP in the API endpoint's allowed CIDRs, the test domain, and SSO names in CloudTrail
  events. The task replaces them with placeholders (`<sandbox-account-id>`, `<workstation-ip>`,
  `<test-domain>`). It reads the values from the same untracked source as the confidentiality
  pre-commit hook, which remains the backstop.
- **Trimmed.** Output is filtered by jq down to the per-control results. Raw Kubescape output runs
  to megabytes, mostly resource dumps nobody reviews in a diff.

Evidence keeps each tool's own control IDs (v1.8.0 IDs, Kubescape `C-0xxx`) and is never rewritten
into the target benchmark's IDs. The **coverage matrix** does the translation: a short crosswalk in
its header lists only the IDs that do not map 1:1, and a row's Evidence cell names the tool ID where
it differs. Rewriting IDs in the task would make the evidence say something the tool did not.

A row may not silently disagree with its evidence. When a tool reports a failure on a row the
matrix claims, the code is fixed, the row is downgraded to partial, or its Notes say why the tool's
verdict does not apply (typically v1.8.0 wording that the Auto Mode benchmark changed). Review
enforces this, not a script. The matrix is hand-written Markdown, and a script would need the
structured source rejected below.

## Considered Options

- **Raw tool output committed as is**: the most faithful option, but it leaks account-specific
  values and buries the per-control result in noise.
- **Evidence rewritten into target IDs**: easier to read next to the matrix, but it hides which
  benchmark edition the tool actually checked.
- **Matrix as YAML with a generated Markdown view**: would allow an automated claim-versus-evidence
  check, at the cost of a generator to maintain for about 60 rows.
- **Kubescape operator in the cluster**: continuous scans, runtime image scanning and a node agent,
  but it adds a privileged per-node workload and in-cluster storage, which a once-per-session scan
  does not need.
- **Timestamped evidence directories per session**: an explicit history, but duplicated files and
  no diffs. Git already provides both.
