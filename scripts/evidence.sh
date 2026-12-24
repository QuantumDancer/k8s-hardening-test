#!/usr/bin/env bash
# It runs as the provisioner, not as the IT security team persona, for two reasons: the run writes
# (the probe, the kube-bench Job and the dry-runs), which that persona must never be able to do, and
# a read-only identity would not see Secrets, so Kubescape would understate its findings.
#
# Vendor formats are those of the AWS CLI v2 command reference: eks describe-cluster
# (`cluster.resourcesVpcConfig`, `encryptionConfig`, `logging`, `accessConfig`, `computeConfig`),
# eks list-access-entries (`accessEntries[]`, principal ARNs), eks list-associated-access-policies
# (`associatedAccessPolicies[].{policyArn, accessScope}`), iam list-attached-role-policies
# (`AttachedPolicies[]`), iam list-role-policies (`PolicyNames[]`) and ec2 describe-flow-logs
# (`FlowLogs[]`).
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/evidence-lib.sh
source "$script_dir/evidence-lib.sh"
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"
repo_root=$(dirname "$evidence_root")
session_cloudflare_guard evidence.sh

# Admission takes only attested images in the team namespaces (ADR 0015).
toolbox_image=$(<"$repo_root/teams/toolbox-image")
if [[ ! "$toolbox_image" =~ @sha256:[0-9a-f]{64}$ ]]; then
  echo "evidence.sh: teams/toolbox-image does not name an image by digest: $toolbox_image" >&2
  exit 1
fi

cleanup_files=()
image_evidence_pid=
probe_started=
segmentation_started=
ingress_probe_started=
ingress_probe_pod=ingress-probe
ingress_probe_namespace=cloudflared
delete_ingress_probe() {
  kubectl_session delete pod "$ingress_probe_pod" -n "$ingress_probe_namespace" --ignore-not-found --wait=true --timeout=5m
}
flux_web_probe_started=
flux_web_probe_namespace=k8sht-evidence-flux-web
flux_web_probe_pod=flux-web-probe
flux_web_probe_allowance=evidence-probe-ingress
delete_flux_web_probe() {
  kubectl_session delete networkpolicy "$flux_web_probe_allowance" -n flux-web --ignore-not-found &&
    kubectl_session delete namespace "$flux_web_probe_namespace" --ignore-not-found --wait=true --timeout=5m
}
on_exit() {
  local status=$?
  rm -f "${cleanup_files[@]}"
  [[ -z "$image_evidence_pid" ]] || kill "$image_evidence_pid" 2>/dev/null || true
  if [[ -n "$ingress_probe_started" ]] && ! delete_ingress_probe; then
    echo "evidence.sh: the Gateway probe's pod may be left behind; delete it with: kubectl --context $session_cluster delete pod $ingress_probe_pod -n $ingress_probe_namespace" >&2
    status=1
  fi
  if [[ -n "$flux_web_probe_started" ]] && ! delete_flux_web_probe; then
    echo "evidence.sh: the flux-web probe's namespace or its allowance in flux-web may be left behind; delete them with: kubectl --context $session_cluster delete networkpolicy $flux_web_probe_allowance -n flux-web; kubectl --context $session_cluster delete namespace $flux_web_probe_namespace" >&2
    status=1
  fi
  if [[ -n "$segmentation_started" ]] && ! delete_segmentation_objects; then
    echo "evidence.sh: the segmentation probe's pods or the ordering rules may be left behind; delete them with: kubectl --context $session_cluster delete pod $segmentation_probe_pod -n $segmentation_probe_namespace; kubectl --context $session_cluster delete clusternetworkpolicies.networking.k8s.aws $ordering_accept_policy $ordering_deny_policy" >&2
    status=1
  fi
  if [[ -n "$probe_started" ]] && ! delete_probe_namespace; then
    echo "evidence.sh: the node probe's namespaces may be left behind; delete them with: kubectl --context $session_cluster delete namespace $probe_namespace_name $kube_bench_namespace $netpol_namespace" >&2
    status=1
  fi
  ((status == 0)) || echo "evidence.sh: collection failed (see above); evidence/ may mix this run with the last. Fix the cause and run it again, or git restore evidence." >&2
  exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

# shellcheck disable=SC2016
jq_defs='
  def exactly_one($what): if length == 1 then .[0] else error("expected one \($what), found \(length)") end;
  def review($user; $groups; $attributes): {apiVersion: "authorization.k8s.io/v1", kind: "SubjectAccessReview",
    spec: {user: $user, groups: $groups, resourceAttributes: $attributes}};
  def service_account($namespace; $name): ["system:serviceaccount:\($namespace):\($name)",
    ["system:serviceaccounts", "system:serviceaccounts:\($namespace)", "system:authenticated"]];
  def review_answers: [.[] | if .kind == "List" then .items[] else . end];
  def ztunnel_field($name): (capture("\($name)=\"?(?<v>[^\" ]*)\"?( |$)")? // {v: null}).v;
  def ztunnel_refusal: {direction: ((capture("direction=\"?(?<d>[a-z]+)")? // {d: null}).d),
    error: ((capture("error=\"(?<e>[^\"]*)\"")? // {e: null}).e)};
'
require_redirected() {
  if [[ "$(kubectl_session get pod "$2" -n "$1" -o json | jq -r '.metadata.annotations["ambient.istio.io/redirection"] // "absent"')" != enabled ]]; then
    echo "evidence.sh: the pod $1/$2 is not redirected to ztunnel, so $3; nothing was written for it." >&2
    exit 1
  fi
}

cluster=$session_cluster
aws_provisioner() {
  aws "$@" --profile "$session_provisioner_profile" --region "$session_region" --output json
}

# The pod list is taken before this run starts its probes, whose images are not the cluster's.
# Controls: CIS-EKSAM-1.1.0 5.1.1, OWASP-K8S-2025 K04
pods_list=$(mktemp)
cleanup_files+=("$pods_list")
kubectl_session get pods --all-namespaces -o json >"$pods_list"
AWS_PROFILE=$session_provisioner_profile AWS_REGION=$session_region "$script_dir/image-evidence.sh" "$pods_list" &
image_evidence_pid=$!

# Controls: CIS-EKSAM-1.1.0 5.4.1, CIS-EKSAM-1.1.0 5.3.1, CIS-EKS-2.1.0 2.1.1, CIS-EKSAM-1.1.0 4.1.7, CIS-EKSAM-1.1.0 5.5.1
cluster_json=$(aws_provisioner eks describe-cluster --name "$cluster")
jq '.cluster | {
      name,
      version,
      endpointAccess: (.resourcesVpcConfig | {endpointPrivateAccess, endpointPublicAccess, publicAccessCidrs}),
      encryptionConfig,
      logging,
      accessConfig
    }' <<<"$cluster_json" | evidence_write aws/eks-cluster.json

# Controls: CIS-EKSAM-1.1.0 4.1.1
entries_json=$(aws_provisioner eks list-access-entries --cluster-name "$cluster")
entries=()
while read -r principal; do
  entries+=("$(aws_provisioner eks list-associated-access-policies --cluster-name "$cluster" --principal-arn "$principal")")
done < <(jq -r '.accessEntries[]' <<<"$entries_json" | sort)
printf '%s\n' "${entries[@]}" |
  jq -s '[.[] | {principalArn, associatedAccessPolicies: ([.associatedAccessPolicies[] | {policyArn, accessScope}] | sort_by(.policyArn))}]' |
  evidence_write aws/eks-access-entries.json

# Controls: OWASP-K8S-2025 K02
capability_json=$(aws_provisioner eks describe-capability --cluster-name "$cluster" --capability-name argocd)
capability_status=$(jq -r '.capability.status' <<<"$capability_json")
if [[ "$capability_status" != ACTIVE ]]; then
  capability_issues=$(jq -r '[.capability.health.issues[]? | "\(.code): \(.message)"]
    | if length == 0 then "no health issue is reported" else join("; ") end' <<<"$capability_json")
  echo "evidence.sh: the Argo CD capability is $capability_status, not ACTIVE: $capability_issues" >&2
  exit 1
fi
capability_role_arn=$(jq -r '.capability.roleArn' <<<"$capability_json")
capability_policies_json=$(aws_provisioner eks list-associated-access-policies --cluster-name "$cluster" --principal-arn "$capability_role_arn")
jq -n --argjson capability "$capability_json" --argjson policies "$capability_policies_json" '
  $capability.capability
  | {capabilityName, type, status, version, deletePropagationPolicy, roleArn,
     namespace: .configuration.argoCd.namespace,
     rbacRoleMappings: .configuration.argoCd.rbacRoleMappings,
     accessPolicies: ($policies.associatedAccessPolicies | map({policyArn, accessScope}) | sort_by(.policyArn))}' |
  evidence_write aws/argocd-capability.json

# Controls: CIS-EKSAM-1.1.0 5.1.3
node_role_arn=$(jq -r '.cluster.computeConfig.nodeRoleArn' <<<"$cluster_json")
node_role=${node_role_arn##*/}
attached_json=$(aws_provisioner iam list-attached-role-policies --role-name "$node_role")
inline_json=$(aws_provisioner iam list-role-policies --role-name "$node_role")
jq -n --arg roleArn "$node_role_arn" --arg roleName "$node_role" \
  --argjson attached "$attached_json" --argjson inline "$inline_json" '{
    roleName: $roleName,
    roleArn: $roleArn,
    attachedPolicies: ($attached.AttachedPolicies | sort_by(.PolicyName)),
    inlinePolicyNames: ($inline.PolicyNames | sort)
  }' | evidence_write aws/eks-node-role-policies.json

vpc_id=$(jq -r '.cluster.resourcesVpcConfig.vpcId' <<<"$cluster_json")
flow_logs_json=$(aws_provisioner ec2 describe-flow-logs --filter "Name=resource-id,Values=$vpc_id")
jq '[.FlowLogs[] | {TrafficType, LogDestinationType, LogGroupName, DeliverLogsPermissionArn, FlowLogStatus, DeliverLogsStatus, MaxAggregationInterval}]
    | sort_by(.LogGroupName)' <<<"$flow_logs_json" | evidence_write aws/vpc-flow-logs.json

# Kinds from the EKS user guide (automode/create-node-class.adoc, create-node-pool.adoc): NodeClass
# `eks.amazonaws.com/v1`, NodePool `karpenter.sh/v1`.
for resource in nodeclasses.eks.amazonaws.com nodepools.karpenter.sh; do
  objects_json=$(kubectl_session get "$resource" -o json)
  jq '[.items[] | {apiVersion, kind, name: .metadata.name, spec}]
      | map((.spec | (.subnetSelectorTerms[]?.id, .securityGroupSelectorTerms[]?.id)) |= "(per session)"
            | if .spec.ephemeralStorage.kmsKeyID then .spec.ephemeralStorage.kmsKeyID |= sub("key/.+$"; "key/(per session)") else . end)
      | sort_by(.name)' <<<"$objects_json" |
    evidence_write "kubectl/${resource%%.*}.json"
done

# Group names are the ones the persona access entries carry (infra/modules/cluster).
#
# `can-i --list` prints a table (kubectl pkg/cmd/auth/cani.go): a header, then one row per rule
# with the columns Resources, Non-Resource URLs, Resource Names and Verbs, each list in brackets
# and blank Resources on non-resource rows. It has no JSON output, so each row becomes an object.
# A table with no row means the call did not work (kubectl prints its error on stderr or a header
# only), so it fails the run.
#
# Controls: CIS-EKSAM-1.1.0 4.1.2, CIS-EKSAM-1.1.0 4.1.3, CIS-EKSAM-1.1.0 4.1.8
can_i_json() {
  jq -R -s '[split("\n")[]
      | capture("^(?<resources>\\S*)\\s+\\[(?<urls>[^\\]]*)\\]\\s+\\[(?<names>[^\\]]*)\\]\\s+\\[(?<verbs>[^\\]]*)\\]\\s*$")?
      | {resources, nonResourceURLs: (.urls | split(" ") | map(select(. != ""))),
         resourceNames: (.names | split(" ") | map(select(. != ""))),
         verbs: (.verbs | split(" ") | map(select(. != "")))}]
    | if length == 0 then error("no can-i rows") else sort_by(.resources, .nonResourceURLs) end'
}
for persona_group in k8sht:platform-engineer k8sht:it-security k8sht:storefront:lead \
  k8sht:storefront:developer k8sht:payments:lead k8sht:payments:developer; do
  can_i=$(kubectl_session auth can-i --list "--as=evidence-${persona_group//:/-}" "--as-group=$persona_group")
  reach=$(can_i_json <<<"$can_i")
  evidence_write "kubectl/can-i-${persona_group//:/-}.json" <<<"$reach"
done
can_i=$(kubectl_session auth can-i --list --as=platform-elevated --as-group=platform-elevated)
reach=$(can_i_json <<<"$can_i")
evidence_write kubectl/can-i-platform-elevated.json <<<"$reach"

# The same questions asked of both team namespaces for each team's lead and developer, in one
# `kubectl create` as above: each reads its own namespace, Secrets excepted, and nothing in the
# other's; the lead's writes are in Argo CD. A different answer fails the run.
#
# Controls: CIS-EKSAM-1.1.0 4.1.2, CIS-EKSAM-1.1.0 4.1.4, OWASP-K8S-2025 K02
team_reviews=$(jq -n "$jq_defs"'
  [{verb: "get", resource: "pods"}, {verb: "list", resource: "pods"}, {verb: "get", resource: "pods", subresource: "log"},
   {verb: "get", resource: "deployments", group: "apps"}, {verb: "list", resource: "deployments", group: "apps"},
   {verb: "list", resource: "services"}, {verb: "list", resource: "configmaps"},
   {verb: "get", resource: "secrets"}, {verb: "list", resource: "secrets"},
   {verb: "create", resource: "pods"}, {verb: "delete", resource: "pods"}, {verb: "patch", resource: "deployments", group: "apps"}] as $questions
  | {apiVersion: "v1", kind: "List", items: [
      ("storefront", "payments") as $team | ("lead", "developer") as $role | ("storefront", "payments") as $namespace | $questions[]
      | review("evidence-k8sht-\($team)-\($role)"; ["k8sht:\($team):\($role)", "system:authenticated"]; (. + {namespace: $namespace}))]}')
team_answers=$(kubectl_session create -f - -o json <<<"$team_reviews")
team_access=$(jq -s "$jq_defs"'
  [review_answers[] | .spec.resourceAttributes as $r
    | {persona: (.spec.user | ltrimstr("evidence-k8sht-")), namespace: $r.namespace, verb: $r.verb,
       resource: ($r.resource + (if $r.subresource then "/" + $r.subresource else "" end) + (if ($r.group // "") != "" then "." + $r.group else "" end)),
       allowed: (.status.allowed == true)}
    | .expected = (.namespace == (.persona | split("-")[0]) and (.verb | IN("get", "list")) and .resource != "secrets")] as $answers
  | [$answers[] | select(.allowed != .expected) | "\(.persona) \(.verb) \(.resource) in \(.namespace) is \(if .allowed then "allowed" else "refused" end)"] as $wrong
  | if $wrong == [] then $answers | map(del(.expected)) | sort_by(.persona, .namespace, .resource, .verb)
    else error("a team persona'"'"'s access is not as the tenancy contract says (ADR 0006): \($wrong | join("; "))") end' <<<"$team_answers")
evidence_write kubectl/team-access.json <<<"$team_access"

# Controls: CIS-EKSAM-1.1.0 4.1.2, CIS-EKSAM-1.1.0 4.1.4, OWASP-K8S-2025 K02
team_platform_reviews=$(jq -n "$jq_defs"'
  [{verb: "get", resource: "pods"}, {verb: "list", resource: "pods"}, {verb: "list", resource: "deployments", group: "apps"},
   {verb: "get", resource: "secrets"}, {verb: "get", resource: "applications", group: "argoproj.io"}] as $questions
  | {apiVersion: "v1", kind: "List", items: [
      ("storefront", "payments") as $team | ("lead", "developer") as $role | ("kube-system", "flux-system", "argocd") as $namespace | $questions[]
      | review("evidence-k8sht-\($team)-\($role)"; ["k8sht:\($team):\($role)", "system:authenticated"]; (. + {namespace: $namespace}))]}')
team_platform_answers=$(kubectl_session create -f - -o json <<<"$team_platform_reviews")
team_platform_access=$(jq -s "$jq_defs"'
  [review_answers[] | .spec.resourceAttributes as $r
    | {persona: (.spec.user | ltrimstr("evidence-k8sht-")), namespace: $r.namespace, verb: $r.verb,
       resource: ($r.resource + (if ($r.group // "") != "" then "." + $r.group else "" end)), allowed: (.status.allowed == true)}] as $answers
  | [$answers[] | select(.allowed) | "\(.persona) \(.verb) \(.resource) in \(.namespace) is allowed"] as $wrong
  | if $wrong == [] then $answers | sort_by(.persona, .namespace, .resource, .verb)
    else error("a team persona may act in a platform namespace (ADR 0006): \($wrong | join("; "))") end' <<<"$team_platform_answers")
evidence_write kubectl/team-platform-access.json <<<"$team_platform_access"

# Asked as the group Flux wrote into `flux-runtime-info`, so the group name stays in one place.
#
# Controls: OWASP-K8S-2025 K02, CIS-EKSAM-1.1.0 4.1.1
runtime_info_json=$(kubectl_session get configmap flux-runtime-info -n flux-system -o json)
capability_group=$(jq -er '.data.argocd_capability_group' <<<"$runtime_info_json")
capability_reviews=$(jq -n --arg group "$capability_group" "$jq_defs"'
  def kind($verb; $resource; $group): {verb: $verb, resource: $resource} + (if $group == "" then {} else {group: $group} end);
  [kind("create"; "deployments"; "apps"), kind("delete"; "deployments"; "apps"), kind("create"; "statefulsets"; "apps"),
   kind("create"; "jobs"; "batch"), kind("create"; "cronjobs"; "batch"), kind("create"; "services"; ""),
   kind("create"; "configmaps"; ""), kind("create"; "serviceaccounts"; ""),
   kind("create"; "applicationnetworkpolicies"; "networking.k8s.aws"), kind("create"; "authorizationpolicies"; "security.istio.io"),
   kind("create"; "httproutes"; "gateway.networking.k8s.io"), kind("create"; "horizontalpodautoscalers"; "autoscaling"),
   kind("create"; "poddisruptionbudgets"; "policy")] as $allowlisted
  | [kind("create"; "secrets"; ""), kind("get"; "secrets"; ""), kind("create"; "roles"; "rbac.authorization.k8s.io"),
     kind("create"; "rolebindings"; "rbac.authorization.k8s.io"), kind("create"; "pods"; ""),
     kind("create"; "policyexceptions"; "kyverno.io"), kind("create"; "applications"; "argoproj.io"),
     kind("create"; "appprojects"; "argoproj.io"), kind("create"; "resourcequotas"; ""),
     kind("create"; "limitranges"; ""), kind("create"; "networkpolicies"; "networking.k8s.io")] as $forbidden
  | ["kube-system", "flux-system", "argocd"] as $platform
  | {apiVersion: "v1", kind: "List", items: [
      (("storefront", "payments") as $namespace | ($allowlisted[], $forbidden[]) | . + {namespace: $namespace}),
      (($platform[]) as $namespace | kind("create"; "deployments"; "apps"), kind("create"; "configmaps"; "")
        | . + {namespace: $namespace}),
      kind("list"; "deployments"; "apps"), kind("get"; "nodes"; ""), kind("list"; "namespaces"; ""),
      kind("list"; "secrets"; ""), kind("create"; "namespaces"; "")
      | review("evidence-argocd-capability"; [$group, "system:authenticated"]; .)]}')
capability_answers=$(kubectl_session create -f - -o json <<<"$capability_reviews")
capability_access=$(jq -s "$jq_defs"'
  ["deployments.apps", "statefulsets.apps", "jobs.batch", "cronjobs.batch", "services", "configmaps", "serviceaccounts",
   "applicationnetworkpolicies.networking.k8s.aws", "authorizationpolicies.security.istio.io",
   "httproutes.gateway.networking.k8s.io", "horizontalpodautoscalers.autoscaling", "poddisruptionbudgets.policy"] as $allowlisted
  | [review_answers[] | .spec.resourceAttributes as $r
    | {namespace: ($r.namespace // "all"), verb: $r.verb,
       resource: ($r.resource + (if ($r.group // "") != "" then "." + $r.group else "" end)),
       allowed: (.status.allowed == true)}
    | .expected = ((.namespace | IN("storefront", "payments")) and .verb == "create" and (.resource | IN($allowlisted[]))
                   or (.namespace | IN("storefront", "payments")) and .verb == "delete" and .resource == "deployments.apps"
                   or (.namespace == "all" and (.resource | IN("deployments.apps", "nodes", "namespaces")) and .verb != "create"))] as $answers
  | [$answers[] | select(.allowed != .expected)
     | "\(.verb) \(.resource) in \(.namespace) is \(if .allowed then "allowed" else "refused" end)"] as $wrong
  | if $wrong == [] then $answers | map(del(.expected)) | sort_by(.namespace, .resource, .verb)
    else error("the Argo CD capability'"'"'s access is not as the tenancy contract says (ADR 0006): \($wrong | join("; "))") end' <<<"$capability_answers")
evidence_write kubectl/argocd-capability-access.json <<<"$capability_access"

# Controls: OWASP-K8S-2025 K04, OWASP-K8S-2025 K02
applications_json=$(kubectl_session get applications.argoproj.io -n argocd -o json)
applications=$(jq "$jq_defs"'
  [.items[] | {name: .metadata.name, project: .spec.project,
     source: (.spec.source | {repoURL, path, targetRevision}), destination: .spec.destination,
     syncStatus: .status.sync.status, healthStatus: .status.health.status, syncedDigest: .status.sync.revision}]
  | sort_by(.name) as $apps
  | (["payments", "storefront"] - [$apps[].name]) as $missing
  | [$apps[] | select(.syncStatus != "Synced" or .healthStatus != "Healthy" or ((.syncedDigest // "") | test("^sha256:[0-9a-f]{64}$") | not))
     | "\(.name) is \(.syncStatus // "unknown")/\(.healthStatus // "unknown") at \(.syncedDigest // "no digest")"] as $wrong
  | if ($missing | length) > 0 then error("no Application for \($missing | join(", ")) in argocd")
    elif ($wrong | length) > 0 then error("an Application is not Synced and Healthy on a digest: \($wrong | join("; "))")
    else $apps end' <<<"$applications_json")
evidence_write kubectl/argocd-applications.json <<<"$applications"

# A terminating pod can still report Ready.
payments_pod() {
  local pods
  kubectl_session wait --for=condition=Available deployment/payments -n payments --timeout=5m >&2
  pods=$(kubectl_session get pods -n payments -l app=payments -o json)
  jq -e 'first(.items[] | select(.metadata.deletionTimestamp == null and any(.status.conditions[]?; .type == "Ready" and .status == "True")))' <<<"$pods" ||
    { echo "evidence.sh: there is no ready payments pod in payments." >&2; return 1; }
}

# Controls: OWASP-K8S-2025 K08
pod_identity_role=k8sht-payments-payments
identity_pod_json=$(payments_pod)
identity_pod=$(jq -r '.metadata.name' <<<"$identity_pod_json")
payments_log=$(kubectl_session logs "$identity_pod" -n payments)
identity_line=$(jq -Rsc '[split("\n")[] | fromjson? | select(type == "object" and .msg == "caller identity")] | last // empty' <<<"$payments_log")
identity_retry="Delete the pod (kubectl --context $session_cluster delete pod -l app=payments -n payments), let the Deployment replace it, and run this again."
if [[ -z "$identity_line" ]]; then
  echo "evidence.sh: the log of payments/$identity_pod holds no 'caller identity' line. $identity_retry" >&2
  exit 1
fi
if identity_error=$(jq -er '.error // empty' <<<"$identity_line"); then
  echo "evidence.sh: payments/$identity_pod logged a failed caller identity call: $identity_error. $identity_retry" >&2
  exit 1
fi
pod_identity_caller=$(jq --arg role "$pod_identity_role" '
  if (.arn | test(":assumed-role/" + $role + "/[^/]+$")) then
    {deployment: "payments/payments", serviceAccount: "payments", role: $role, arn: (.arn | sub("/[^/]+$"; "/<session>"))}
  else error("payments did not run as the \($role) role: its caller is \(.arn)") end' <<<"$identity_line")
evidence_write aws/pod-identity-caller-identity.json <<<"$pod_identity_caller"

projects_json=$(kubectl_session get appprojects.argoproj.io -n argocd -o json)
jq '[.items[] | select(.metadata.name | IN("payments", "storefront")) | {name: .metadata.name, spec}] | sort_by(.name)' \
  <<<"$projects_json" | evidence_write kubectl/argocd-appprojects.json

# Argo CD checks no cosign signature (ADR 0006), so it is checked here. Any branch's publish run is
# accepted: which branch a session follows is the session's choice.
# cosign v3.1.6 prints no signer subject (`optional` is empty, live 2026-12-22), so the record holds
# what the verification enforced.
team_signer_identity='^https://github[.]com/QuantumDancer/k8s-hardening-test/[.]github/workflows/publish[.]yml@refs/heads/.+$'
team_signer_issuer=https://token.actions.githubusercontent.com
team_signatures=()
while read -r team repository digest; do
  verification=$(cosign verify "${repository#oci://}@$digest" \
    --certificate-identity-regexp "$team_signer_identity" \
    --certificate-oidc-issuer "$team_signer_issuer")
  team_signatures+=("$(jq -c --arg team "$team" --arg repository "$repository" --arg digest "$digest" \
    --arg identity "$team_signer_identity" --arg issuer "$team_signer_issuer" '
    if (.[0].critical.image["docker-manifest-digest"]) == $digest
    then {team: $team, artifact: $repository, digest: $digest, verifiedIdentity: $identity, verifiedIssuer: $issuer}
    else error("cosign verified a different digest than \($digest) for \($team)") end' <<<"$verification")")
done < <(jq -r '.[] | "\(.name) \(.source.repoURL) \(.syncedDigest)"' <<<"$applications")
printf '%s\n' "${team_signatures[@]}" | jq -s 'sort_by(.team)' | evidence_write cosign/team-artifacts.json

# Kyverno's `kyverno-*` ValidatingWebhookConfigurations (names from kyverno pkg/config/config.go).
# A ValidatingPolicy's webhook entry (`vpol.validate.kyverno.svc-fail*`) exists only once a policy
# does, and its failure policy is the policy's own, `Fail` unless set otherwise (kyverno 1.20,
# pkg/controllers/webhook/validating.go).
# Controls: OWASP-K8S-2025 K04
webhooks_json=$(kubectl_session get validatingwebhookconfigurations -o json)
jq '[.items[] | select(.metadata.name | startswith("kyverno-"))
      | {name: .metadata.name,
         webhooks: ([.webhooks[]? | {name, failurePolicy, namespaceSelector}] | sort_by(.name))}]
    | sort_by(.name)' <<<"$webhooks_json" | evidence_write kyverno/webhook-configuration.json

# Controls: OWASP-K8S-2025 K04
reports_json=$(kubectl_session get policyreports.wgpolicyk8s.io,clusterpolicyreports.wgpolicyk8s.io --all-namespaces -o json)
jq '[.items[] | .scope as $scope | .results[]?
      | {policy, rule, result, scope: ($scope | {kind, namespace, name}), message, properties}
      | with_entries(select(.value != null))
      | .scope |= with_entries(select(.value != null))]
    | sort_by(.policy, .rule, .scope.kind, (.scope.namespace // ""), .scope.name)' <<<"$reports_json" |
  evidence_write kyverno/policy-reports.json

# The background scan's passes show the running pod's attestations verified in the cluster.
# Controls: CIS-EKSAM-1.1.0 5.1.4
payments_image=$(jq -er '.spec.containers[0].image' <<<"$identity_pod_json")
payments_attestations=$(oras discover --format json --depth 1 "$payments_image")
team_image_record=$(jq --arg pod "$identity_pod" --arg image "$payments_image" --argjson found "$payments_attestations" '
  [.items[] | select(.scope.kind == "Pod" and .scope.namespace == "payments" and .scope.name == $pod)
    | .results[]? | select(.policy | startswith("require-team-image-")) | {policy, result}]
  | unique
  | (["provenance", "sbom", "test-result", "vulnerability-scan"] | map({policy: "require-team-image-\(.)", result: "pass"})) as $wanted
  | if . != $wanted then error("payments/\($pod) has not passed \($wanted - . | map(.policy) | join(", ")) in a policy report")
    else {pod: "payments/\($pod)", image: $image, policies: .,
      attestations: [$found.referrers[].annotations
        | {predicateType: ."dev.sigstore.bundle.predicateType", created: ."org.opencontainers.image.created"}]} end' \
  <<<"$reports_json") || {
  echo "evidence.sh: see 'kubectl --context $session_cluster get policyreport -n payments'; the background scan may not have run yet, and a scan older than 7 days fails it." >&2
  exit 1
}
evidence_write kyverno/team-image-attestations.json <<<"$team_image_record"

# The reports controller can miss a kind altogether, and nothing in the cluster says so (#193).
# "Matches" reads resources and namespaceSelector only: a background policy that narrows further
# (matchConditions, objectSelector) could fail this without cause.
policies_json=$(kubectl_session get validatingpolicies.policies.kyverno.io,imagevalidatingpolicies.policies.kyverno.io -o json)
unreported=$(jq -r --slurpfile reports <(printf '%s' "$reports_json") '
  [$reports[0].items[].results[]?.policy] as $reported
  | .items[] | select(.spec.evaluation.background.enabled != false)
  | select(.metadata.name | IN($reported[]) | not)
  | .metadata.name as $policy | .spec.matchConstraints as $match
  | $match.resourceRules[] | .apiGroups[] as $group | .resources[] | select(contains("/") | not)
  | [$policy, . + (if $group == "" then "" else ".\($group)" end), ($match.namespaceSelector // {} | tojson)]
  | @tsv' <<<"$policies_json")
background_gaps=()
if [[ -n "$unreported" ]]; then
  policy_namespaces_json=$(kubectl_session get namespaces -o json)
  while IFS=$'\t' read -r policy resource selector; do
    [[ " ${background_gaps[*]} " != *" $policy "* ]] || continue
    objects_json=$(kubectl_session get "$resource" --all-namespaces -o json)
    matched=$(jq --argjson selector "$selector" --slurpfile namespaces <(printf '%s' "$policy_namespaces_json") '
      def selected($labels):
        all($selector.matchLabels // {} | to_entries[]; $labels[.key] == .value)
        and all($selector.matchExpressions // [] | .[]; . as {$key, $operator, $values}
          | ($labels | has($key)) as $present
          | if $operator == "In" then $present and ($labels[$key] | IN($values[]))
            elif $operator == "NotIn" then ($present and ($labels[$key] | IN($values[]))) | not
            elif $operator == "Exists" then $present
            else $present | not end);
      (INDEX($namespaces[0].items[]; .metadata.name) | map_values(.metadata.labels // {})) as $labels
      | [.items[]
          | if .kind == "Namespace" then selected(.metadata.labels // {})
            elif .metadata.namespace then selected($labels[.metadata.namespace] // {})
            else true end
          | select(.)] | length' <<<"$objects_json")
    ((matched == 0)) || background_gaps+=("$policy")
  done <<<"$unreported"
fi
if ((${#background_gaps[@]} > 0)); then
  echo "evidence.sh: no background result from ${background_gaps[*]}, though the cluster holds objects the policy matches." \
    "See 'kubectl --context $session_cluster -n kyverno logs deployment/kyverno-reports-controller'; a restart of it makes it watch the kinds again." >&2
  exit 1
fi

# Without these labels the namespace classification policy
# (platform/policies/require-namespace-classification.yaml) would refuse the throwaway namespaces
# below.
classification_labels='{"k8s-hardening-test/namespace-type": "platform", "k8s-hardening-test/owner": "platform-engineering"}'

# The expected text (a control token, or PSA's `violates PodSecurity`) is checked because Kyverno
# serves its policies through several webhook entries and the API server stops at the first one
# that denies: a case that two policies would reject names only one of them, and may not be the
# one it is there to demonstrate. Such a case fails the run, once the cases beside it are tried too;
# make the manifest comply with every other policy.
#
# The privileged Pod is meant for PSA, so `default` must carry its `restricted` label (the
# `policies` layer applies it).
# Controls: OWASP-K8S-2025 K01, OWASP-K8S-2025 K06, OWASP-K8S-2025 K07, CIS-EKSAM-1.1.0 4.5.2
dry_run_cases=()
dry_run_failures=0
dry_run_rejection() {
  local case_name=$1 expected=$2 manifest=$3 message alternative matched=
  if message=$(kubectl_session apply --dry-run=server -f - <<<"$manifest" 2>&1); then
    echo "evidence.sh: the dry-run '$case_name' was admitted, not rejected; nothing was written for the dry-runs." >&2
    dry_run_failures=$((dry_run_failures + 1))
    return
  fi
  for alternative in "$expected" "${@:4}"; do
    [[ "$message" != *"$alternative"* ]] || matched=1
  done
  if [[ -z "$matched" ]]; then
    echo "evidence.sh: the dry-run '$case_name' was rejected without '$expected' in the message, so it does not demonstrate that control; nothing was written for the dry-runs. Message: $message" >&2
    dry_run_failures=$((dry_run_failures + 1))
    return
  fi
  dry_run_cases+=("$(jq -n --arg case "$case_name" --argjson request "$manifest" --arg message "$message" \
    '{case: $case, request: $request, message: $message}')")
}
require_dry_runs() {
  ((dry_run_failures == 0)) || { echo "evidence.sh: $dry_run_failures dry-runs failed, each named above." >&2; exit 1; }
}
dry_run_rejection "a NodePort Service in default" "OWASP-K8S-2025 K06" '{
  "apiVersion": "v1", "kind": "Service",
  "metadata": {"name": "nodeport-service", "namespace": "default"},
  "spec": {"type": "NodePort", "selector": {"app": "web"}, "ports": [{"port": 80}]}
}'
dry_run_rejection "a Namespace without a PSA level" "OWASP-K8S-2025 K01" '{
  "apiVersion": "v1", "kind": "Namespace",
  "metadata": {"name": "unlabelled-namespace", "labels": '"$classification_labels"'}
}'
dry_run_rejection "a Namespace without a type and owner" "OWASP-K8S-2025 K07" '{
  "apiVersion": "v1", "kind": "Namespace",
  "metadata": {"name": "unclassified-namespace", "labels": {"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "latest"}}
}'
dry_run_rejection "a Deployment in default" "CIS-EKSAM-1.1.0 4.5.2" '{
  "apiVersion": "apps/v1", "kind": "Deployment",
  "metadata": {"name": "web-in-default", "namespace": "default"},
  "spec": {
    "replicas": 1,
    "selector": {"matchLabels": {"app": "web"}},
    "template": {
      "metadata": {"labels": {"app": "web"}},
      "spec": {
        "securityContext": {"runAsNonRoot": true, "runAsUser": 65535, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "web", "image": "registry.k8s.io/pause:3.10.1",
          "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]
      }
    }
  }
}'
dry_run_rejection "a privileged Pod in default" "violates PodSecurity" '{
  "apiVersion": "v1", "kind": "Pod",
  "metadata": {"name": "privileged-pod", "namespace": "default"},
  "spec": {"containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10.1", "securityContext": {"privileged": true}}]}
}'
# Controls: CIS-EKSAM-1.1.0 5.1.4
dry_run_rejection "a Pod with an image from an unlisted repository in a platform namespace" "Policy restrict-platform-image-repositories failed: CIS-EKSAM-1.1.0 5.1.4" '{
  "apiVersion": "v1", "kind": "Pod",
  "metadata": {"name": "unlisted-image-probe", "namespace": "cert-manager"},
  "spec": {
    "securityContext": {"runAsNonRoot": true, "runAsUser": 65535, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{"name": "probe", "image": "docker.io/library/busybox:1.37.0",
      "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]
  }
}'
# The API server validates each request against the ANP CRD first, which Auto Mode serves once the
# network policy controller is on.
# Controls: OWASP-K8S-2025 K07, OWASP-K8S-2025 K08
anp_case() {
  local case_name=$1 expected=$2 name=$3 peer=$4
  dry_run_rejection "$case_name" "$expected" '{
    "apiVersion": "networking.k8s.aws/v1alpha1", "kind": "ApplicationNetworkPolicy",
    "metadata": {"name": "'"$name"'", "namespace": "storefront"},
    "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"to": ['"$peer"']}]}
  }'
}
anp_case "an ApplicationNetworkPolicy with an ipBlock in a team namespace" \
  "Policy disallow-anp-ipblock failed: OWASP-K8S-2025 K07" anp-ipblock '{"ipBlock": {"cidr": "0.0.0.0/0"}}'
# `*` and `*.com` are refused by the CRD's own OpenAPI pattern on domainNames, which wants at least
# two labels after an optional `*.` (live, 2026-12-12: the API server answered `The
# ApplicationNetworkPolicy "..." is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value:
# ...` and Kyverno never saw the request). So these two cases record the schema's rejection, not
# Kyverno's message (restrict-anp-domain-names is defence in depth for them).
anp_case "an ApplicationNetworkPolicy with the domain name * in a team namespace (rejected by the CRD schema)" \
  'The ApplicationNetworkPolicy "anp-star" is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value: "*"' anp-star '{"domainNames": ["*"]}'
anp_case "an ApplicationNetworkPolicy with the domain name *.com in a team namespace (rejected by the CRD schema)" \
  'The ApplicationNetworkPolicy "anp-star-com" is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value: "*.com"' anp-star-com '{"domainNames": ["*.com"]}'
anp_case "an ApplicationNetworkPolicy with *.amazonaws.com in a team namespace" \
  "Policy restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08" anp-aws-wildcard '{"domainNames": ["*.amazonaws.com"]}'
anp_case "an ApplicationNetworkPolicy with an AWS host and no Pod Identity opt-in in a team namespace" \
  "Policy restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08" anp-aws-host '{"domainNames": ["dynamodb.eu-central-1.amazonaws.com"]}'
anp_case "an ApplicationNetworkPolicy named platform-egress in a team namespace" \
  "Policy disallow-anp-platform-name failed: OWASP-K8S-2025 K07" platform-egress '{"domainNames": ["api.example.com"]}'
# A Deployment, not a Pod: the ServiceAccount plugin refuses a Pod whose ServiceAccount does not
# exist before any webhook runs, and autogen carries the rules to the Deployment. Each manifest
# satisfies every other rule, so only the named one rejects it.
#
# Controls: OWASP-K8S-2025 K01, OWASP-K8S-2025 K07, CIS-EKSAM-1.1.0 4.1.5, CIS-EKSAM-1.1.0 4.1.6
team_deployment() {
  local labels=${4:-} image=${5:-$toolbox_image}
  [[ -n "$labels" ]] || labels='{}'
  jq -nc --arg name "$1" --argjson pod "$2" --argjson resources "$3" --argjson labels "$labels" --arg image "$image" '{
    apiVersion: "apps/v1", kind: "Deployment",
    metadata: {name: $name, namespace: "storefront"},
    spec: {replicas: 1, selector: {matchLabels: {app: $name}}, template: {
      metadata: {labels: ({app: $name} + $labels)},
      spec: ({
        securityContext: {runAsNonRoot: true, runAsUser: 65535, seccompProfile: {type: "RuntimeDefault"}},
        containers: [{name: "app", image: $image,
          securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}} + $resources]
      } + $pod)}}}'
}
bounded_resources='{"resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"memory": "16Mi"}}}'
# A bare Pod without resources is rejected by the team LimitRange before Kyverno (live, #151).
# Controls: OWASP-K8S-2025 K07
dry_run_rejection "a Deployment that opts out of the mesh in a team namespace" "Policy disallow-mesh-opt-out failed: OWASP-K8S-2025 K07" \
  "$(team_deployment mesh-opt-out '{"serviceAccountName": "evidence-probe"}' "$bounded_resources" '{"istio.io/dataplane-mode": "none"}')"
# Controls: OWASP-K8S-2025 K07
dry_run_rejection "a Certificate from the ingress-ca issuer in a team namespace" "Policy restrict-ingress-ca-issuer failed: OWASP-K8S-2025 K07" '{
  "apiVersion": "cert-manager.io/v1", "kind": "Certificate",
  "metadata": {"name": "storefront-listener", "namespace": "storefront"},
  "spec": {"secretName": "storefront-listener", "dnsNames": ["storefront.example.com"],
           "issuerRef": {"group": "cert-manager.io", "kind": "ClusterIssuer", "name": "ingress-ca"}}
}'
dry_run_rejection "a Deployment without requests in a team namespace" "Policy require-team-pod-resources failed: OWASP-K8S-2025 K01" \
  "$(team_deployment no-requests-probe '{"serviceAccountName": "evidence-probe"}' '{}')"
dry_run_rejection "a Deployment on the default ServiceAccount in a team namespace" "Policy disallow-team-default-service-account failed: CIS-EKSAM-1.1.0 4.1.5" \
  "$(team_deployment default-sa-probe '{}' "$bounded_resources")"
dry_run_rejection "a Deployment tolerating the platform taint in a team namespace" "Policy disallow-team-platform-pool failed: OWASP-K8S-2025 K07" \
  "$(team_deployment platform-toleration-probe '{"serviceAccountName": "evidence-probe", "tolerations": [{"key": "k8s-hardening-test/pool", "operator": "Equal", "value": "platform", "effect": "NoSchedule"}]}' "$bounded_resources")"
dry_run_rejection "a Deployment setting automountServiceAccountToken itself in a team namespace" "Policy disallow-team-pod-token-mount failed: CIS-EKSAM-1.1.0 4.1.6" \
  "$(team_deployment token-probe '{"serviceAccountName": "evidence-probe", "automountServiceAccountToken": true}' "$bounded_resources")"
# Controls: CIS-EKSAM-1.1.0 5.1.4
team_image_case() {
  local case_name=$1 name=$2 reason=$3 image=$4
  dry_run_rejection "a Deployment with $case_name in a team namespace" \
    "Policy restrict-team-image-repositories failed: CIS-EKSAM-1.1.0 5.1.4: Deployment $name uses an image $reason" \
    "$(team_deployment "$name" '{"serviceAccountName": "evidence-probe"}' "$bounded_resources" '' "$image")" \
    "${@:5}"
}
other_team_image=$(jq -er '.spec.containers[0].image' <<<"$identity_pod_json")
# The image policies refuse an untagged digest too (`verifyDigest: true`, ADR 0012), and the API
# server reports whichever webhook answers first, so either refusal demonstrates the control.
untagged_image=${toolbox_image%@*}
untagged_refusals=()
for predicate in provenance sbom test-result vulnerability-scan; do
  untagged_refusals+=("Policy require-team-image-$predicate failed: image $untagged_image does not have a digest")
done
team_image_case "an image without a digest" untagged-image-probe "without a sha256 digest" "$untagged_image" \
  "${untagged_refusals[@]}"
team_image_case "the other team's image" other-team-image-probe "outside the path of team storefront" "$other_team_image"
team_image_case "an image from a disallowed registry" foreign-registry-image-probe "outside the path of team storefront" "$session_curl_image"
dry_run_rejection "a Deployment with an image volume in a team namespace" "Policy disallow-image-volumes failed: CIS-EKSAM-1.1.0 5.1.4" \
  "$(team_deployment image-volume-probe \
    "$(jq -nc --arg image "$toolbox_image" '{serviceAccountName: "evidence-probe", volumes: [{name: "payload", image: {reference: $image}}]}')" \
    "$bounded_resources")"
unattested_image=$("$script_dir/unattested-image.sh" "$toolbox_image")
dry_run_rejection "a Deployment with an image without attestations in a team namespace" "signed by publish-image.yml on main" \
  "$(team_deployment unattested-image-probe '{"serviceAccountName": "evidence-probe"}' "$bounded_resources" '' "$unattested_image")"
require_dry_runs

# Pools are targeted by the `karpenter.sh/nodepool` label Auto Mode sets on every node
# (automode/associate-workload.adoc).
# Controls: CIS-EKSAM-1.1.0 5.4.3
probe_namespace_name=k8sht-evidence-probe
pause_image=registry.k8s.io/pause:3.10.1@sha256:278fb9dbcca9518083ad1e11276933a2e96f23de604a3a08cc3c80002767d24c
probe_pools=(platform product)
kube_bench_namespace=k8sht-evidence-kube-bench
netpol_namespace=k8sht-evidence-netpol
delete_probe_namespace() {
  kubectl_session delete namespace "$probe_namespace_name" "$kube_bench_namespace" "$netpol_namespace" \
    --ignore-not-found --wait=true --timeout=5m
}

probe_started=1
jq -n --argjson classification "$classification_labels" --arg namespace "$probe_namespace_name" --arg image "$pause_image" '{
    apiVersion: "v1",
    kind: "List",
    items: ([{
      apiVersion: "v1",
      kind: "Namespace",
      metadata: {name: $namespace, labels: ({"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "latest"} + $classification)}
    }] + [$ARGS.positional[] as $pool | {
      apiVersion: "v1",
      kind: "Pod",
      metadata: {name: "probe-\($pool)", namespace: $namespace},
      spec: ({
        nodeSelector: {"karpenter.sh/nodepool": $pool},
        automountServiceAccountToken: false,
        securityContext: {runAsNonRoot: true, runAsUser: 65535, runAsGroup: 65535, seccompProfile: {type: "RuntimeDefault"}},
        containers: [{
          name: "pause",
          image: $image,
          resources: {requests: {cpu: "10m", memory: "16Mi"}, limits: {memory: "16Mi"}},
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
        }]
      } + if $pool == "platform" then
        {tolerations: [{key: "k8s-hardening-test/pool", operator: "Equal", value: "platform", effect: "NoSchedule"}]}
      else {} end)
    }])
  }' --args "${probe_pools[@]}" | kubectl_session apply -f -

kubectl_session wait --for=condition=Ready pod --all -n "$probe_namespace_name" --timeout=10m

# The node's `spec.providerID` is `aws:///<az>/<instance-id>`. EC2 omits PublicIpAddress, and a
# network interface's Association, when there is no public IP; the trim turns both into null.
probe_nodes=()
for pool in "${probe_pools[@]}"; do
  pod_json=$(kubectl_session get pod "probe-$pool" -n "$probe_namespace_name" -o json)
  node_json=$(kubectl_session get node "$(jq -r '.spec.nodeName' <<<"$pod_json")" -o json)
  instance_id=$(jq -r '.spec.providerID | split("/") | last' <<<"$node_json")
  instance_json=$(aws_provisioner ec2 describe-instances --instance-ids "$instance_id")
  subnet_json=$(aws_provisioner ec2 describe-subnets \
    --subnet-ids "$(jq -r '.Reservations[0].Instances[0].SubnetId' <<<"$instance_json")")
  probe_nodes+=("$(jq -n --arg pool "$pool" --argjson node "$node_json" \
    --argjson instance "$instance_json" --argjson subnet "$subnet_json" '
      $instance.Reservations[0].Instances[0] as $i | $subnet.Subnets[0] as $s | {
        pool: $pool,
        nodePool: $node.metadata.labels["karpenter.sh/nodepool"],
        nodeExternalIps: [$node.status.addresses[] | select(.type == "ExternalIP") | .address],
        subnet: {
          name: ([$s.Tags[]? | select(.Key == "Name") | .Value][0] // null),
          mapPublicIpOnLaunch: $s.MapPublicIpOnLaunch
        },
        publicIp: ($i.PublicIpAddress // null),
        networkInterfaces: ([$i.NetworkInterfaces[] | {
          inNodeSubnet: (.SubnetId == $s.SubnetId),
          publicIp: (.Association.PublicIp // null)
        }])
      }')")
done
printf '%s\n' "${probe_nodes[@]}" | jq -s 'sort_by(.pool)' | evidence_write node-probe/nodes.json

# The framework is kubescape/regolibrary's frameworks/cis-eks-t1.8.0.json. --keep-local keeps the
# results off Kubescape's SaaS backend. Without a threshold flag Kubescape's exit status does not
# depend on failed controls, so a non-zero exit is a scan that did not run (kubescape
# docs/cli-reference.md, `kubescape scan framework --help` of v4.0.21).
#
# It runs while the probe's nodes stand, because it needs a node: Kubescape learns the cloud
# provider from the nodes' providerID (core/pkg/resourcehandler/k8sresources.go), and on a cluster
# without nodes it skipped the whole EKS framework (seen live on 2026-12-06). Auto Mode consolidates
# the probe's nodes about 100 s after the pods go.
#
# The controls are pinned like the binary (ADR 0008): without --controls-version Kubescape
# downloads the newest regolibrary release at every run, so the same cluster could get a different
# verdict between sessions with nothing changed. Re-check the matrix header's crosswalk against
# the new tag's frameworks/cis-eks-t1.8.0.json when bumping it.
kubescape_controls_version=v2.0.39
#
# The raw report goes to a private temporary file, never under evidence/, because it holds
# unredacted resource dumps. The framework's compliance score is rounded to two decimals: two
# scans of an unchanged cluster differed in its sixth significant digit (2026-12-06), which is
# float noise, not a change. Report shape: kubescape/opa-utils
# reporthandling/results/v1/reportsummary (`summaryDetails.controls` keyed by control ID,
# `statusInfo.{status, info}`, `ResourceCounters`) and resourcesresults (`results[].resourceID`,
# `results[].controls[].status.status`).
#
# The file name ends in `.json` because Kubescape appends the extension to an --output path that
# lacks it (seen live with v4.0.21 on 2026-12-06): with a bare mktemp name it wrote the report next
# to the file it was given, the trim read an empty file, and the evidence came out empty.
kubescape_report=$(mktemp --suffix=.json)
cleanup_files+=("$kubescape_report")
#
# The controls that read the cluster's AWS description (C-0227, C-0228, C-0229, C-0285 and the
# ECR ones) need AWS credentials, which Kubescape takes from the SDK's defaults: without them it
# skipped those controls as `cloud-describe-unavailable`. AWS_PROFILE hands it the provisioner.
# Only C-0222 and C-0223 read the account's IAM policies (regolibrary v2.0.39 rule metadata), and
# downloading those took 8 to 27 minutes per scan: without the two, a scan took 9 seconds
# (2026-12-24, #130). The coverage matrix covers both controls without Kubescape.
AWS_PROFILE=$session_provisioner_profile AWS_REGION=$session_region \
  kubescape scan framework cis-eks-t1.8.0 --kube-context "$session_cluster" --keep-local \
  --exclude-namespaces "$probe_namespace_name" --exclude-controls C-0222,C-0223 \
  --controls-version "$kubescape_controls_version" --format json --output "$kubescape_report"
# A scan can exit 0 having scanned nothing ("Kubescape did not scan any resources", seen live on
# 2026-12-06), and then the report holds no framework. The trim would turn that into an empty
# file, so it is refused here instead of committed as evidence.
if ! jq -e '.summaryDetails.frameworks[]? | select(.name == "cis-eks-t1.8.0")' "$kubescape_report" >/dev/null; then
  echo "evidence.sh: the Kubescape report holds no cis-eks-t1.8.0 results; the scan did not run. Nothing was written for it." >&2
  exit 1
fi
jq '([.results[]? | .resourceID as $resource | .controls[]? | select(.status.status == "failed")
      | {controlID, $resource}] | group_by(.controlID)
      | map({key: .[0].controlID, value: (map(.resource) | sort)}) | from_entries) as $failed
    | {
        framework: (.summaryDetails.frameworks[] | select(.name == "cis-eks-t1.8.0")
          | {name, version, complianceScore: (.complianceScore * 100 | round / 100)}),
        controls: ([.summaryDetails.controls[] | {
          controlID,
          name,
          status: (.statusInfo.status // .status),
          info: (.statusInfo.info // null),
          resourceCounters: (.ResourceCounters | {passed: .passedResources, failed: .failedResources, skipped: .skippedResources}),
          failedResources: ($failed[.controlID] // [])
        }] | sort_by(.controlID))
      }' "$kubescape_report" | evidence_write kubescape/cis-eks-t1.8.0.json

# Kubescape skips the CIS-EKS-2.1.0 §3 kubelet rows from the workstation (its host data comes only
# from the in-cluster Kubescape operator), so kube-bench checks them on a real node. It runs on the
# `product` probe node; both pools share one NodeClass and so one node image and kubelet config.
#
# The Job follows kube-bench v0.17.0's job-eks.yaml: hostPID and the kubelet's files mounted
# read-only. That needs the PSA `privileged` level, so it gets a namespace of its own. The image
# is the index docker.io served for aquasec/kube-bench:v0.17.0 on 2026-12-06. The trim drops
# `actual_value`, which is the node's whole kubelet config, providerID included.
#
# Controls: CIS-EKS-2.1.0 3.1.1, CIS-EKS-2.1.0 3.1.2, CIS-EKS-2.1.0 3.1.3, CIS-EKS-2.1.0 3.1.4, CIS-EKS-2.1.0 3.2.1, CIS-EKS-2.1.0 3.2.2, CIS-EKS-2.1.0 3.2.3, CIS-EKS-2.1.0 3.2.4, CIS-EKS-2.1.0 3.2.5, CIS-EKS-2.1.0 3.2.6, CIS-EKS-2.1.0 3.2.7, CIS-EKS-2.1.0 3.2.8
# (the matrix rows are `AWS-managed`: nothing here implements them, this collects their evidence,
# so it is their Where)
kube_bench_version=0.17.0
kube_bench_image=docker.io/aquasec/kube-bench:v$kube_bench_version@sha256:6ec44f70a156bc2b622a421c6848b280bfd514fd28ae198d8e78ea1c943984ea
kube_bench_node=$(kubectl_session get pod probe-product -n "$probe_namespace_name" -o json | jq -er '.spec.nodeName')
jq -n --argjson classification "$classification_labels" --arg namespace "$kube_bench_namespace" --arg image "$kube_bench_image" --arg node "$kube_bench_node" '{
    apiVersion: "v1",
    kind: "List",
    items: [{
      apiVersion: "v1",
      kind: "Namespace",
      metadata: {name: $namespace, labels: ({"pod-security.kubernetes.io/enforce": "privileged", "pod-security.kubernetes.io/enforce-version": "latest"} + $classification)}
    }, {
      apiVersion: "batch/v1",
      kind: "Job",
      metadata: {name: "kube-bench", namespace: $namespace},
      spec: {
        backoffLimit: 0,
        template: {spec: {
          hostPID: true,
          automountServiceAccountToken: false,
          nodeSelector: {"kubernetes.io/hostname": $node},
          restartPolicy: "Never",
          containers: [{
            name: "kube-bench",
            image: $image,
            command: ["kube-bench", "run", "--targets", "node", "--benchmark", "eks-1.8.0", "--json"],
            securityContext: {allowPrivilegeEscalation: false},
            volumeMounts: [
              {name: "var-lib-kubelet", mountPath: "/var/lib/kubelet", readOnly: true},
              {name: "etc-systemd", mountPath: "/etc/systemd", readOnly: true},
              {name: "etc-kubernetes", mountPath: "/etc/kubernetes", readOnly: true}
            ]
          }],
          volumes: [
            {name: "var-lib-kubelet", hostPath: {path: "/var/lib/kubelet"}},
            {name: "etc-systemd", hostPath: {path: "/etc/systemd"}},
            {name: "etc-kubernetes", hostPath: {path: "/etc/kubernetes"}}
          ]
        }}
      }
    }]
  }' | kubectl_session apply -f -
kubectl_session wait --for=condition=Complete job/kube-bench -n "$kube_bench_namespace" --timeout=5m

# Controls: CIS-EKSAM-1.1.0 4.2.2
dry_run_rejection "a hostPID Pod under another name in the kube-bench namespace" "CIS-EKSAM-1.1.0 4.2.2" '{
  "apiVersion": "v1", "kind": "Pod",
  "metadata": {"name": "host-pid-probe", "namespace": "'"$kube_bench_namespace"'"},
  "spec": {"hostPID": true, "containers": [{"name": "probe", "image": "registry.k8s.io/pause:3.10.1", "securityContext": {"allowPrivilegeEscalation": false}}]}
}'

# The policy matches Pods, yet a Deployment's pod template is judged too (seen live on 2026-12-08,
# #90: a Deployment without the field was rejected by this policy).
# Controls: CIS-EKSAM-1.1.0 4.2.5
dry_run_rejection "a Deployment without allowPrivilegeEscalation in the kube-bench namespace" "CIS-EKSAM-1.1.0 4.2.5" '{
  "apiVersion": "apps/v1", "kind": "Deployment",
  "metadata": {"name": "no-escalation-probe", "namespace": "'"$kube_bench_namespace"'"},
  "spec": {
    "replicas": 1,
    "selector": {"matchLabels": {"app": "no-escalation-probe"}},
    "template": {
      "metadata": {"labels": {"app": "no-escalation-probe"}},
      "spec": {"containers": [{"name": "probe", "image": "registry.k8s.io/pause:3.10.1"}]}
    }
  }
}'
require_dry_runs
jq -s 'sort_by(.case)' <<<"${dry_run_cases[*]}" | evidence_write kyverno/dry-run-rejections.json

# `kubectl logs` merges kube-bench's stderr into its stdout, so warnings can come before the
# report, which is one line of JSON (live on 2026-12-06 the log's first line was not JSON;
# presumably a warning about the Kubernetes version, which it cannot read without a service
# account token). The report is the line that starts with `{`.
kube_bench_logs=$(kubectl_session logs job/kube-bench -n "$kube_bench_namespace")
kube_bench_json=$(grep -m1 '^{' <<<"$kube_bench_logs" || true)
jq -e '[.Controls[]?.tests[]?.results[]?] | length > 0' <<<"$kube_bench_json" >/dev/null ||
  { echo "evidence.sh: kube-bench reported no checks; nothing was written for it." >&2; exit 1; }
jq '{
    benchmark: (.Controls[0] | {id, version, text}),
    totals: .Totals,
    checks: [.Controls[].tests[].results[] | {id: .test_number, title: .test_desc, status, scored, expected: .expected_result}]
  }' <<<"$kube_bench_json" | evidence_write kube-bench/eks-1.8.0-node.json

kubelet_config_json=$(kubectl_session get --raw "/api/v1/nodes/$kube_bench_node/proxy/configz")
jq '.kubeletconfig | del(.providerID, .maxPods, .kubeReserved)' <<<"$kubelet_config_json" |
  evidence_write kube-bench/kubelet-config.json

# Controls: CIS-EKSAM-1.1.0 4.3.1, CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07
cnp_json=$(kubectl_session get clusternetworkpolicies.networking.k8s.aws -o json)
jq '[.items[] | select(.metadata.name | startswith("platform-")) | {apiVersion, kind, name: .metadata.name, spec}]
    | sort_by(.name)' <<<"$cnp_json" | evidence_write kubectl/clusternetworkpolicies.json

for resource in peerauthentications authorizationpolicies; do
  mesh_json=$(kubectl_session get "$resource.security.istio.io" --all-namespaces -o json)
  jq '[.items[] | {apiVersion, kind, namespace: .metadata.namespace, name: .metadata.name, spec}]
      | sort_by(.namespace, .name)' <<<"$mesh_json" | evidence_write "kubectl/$resource.json"
done

# The target is the payments service, which listens on 8080: a call that reaches it gets an answer,
# one the mesh refuses fails at once, one the policy drops times out, and those differences are what
# the verdicts below read. The agent identifies a bare pod by its namespace and the part of its name
# before the last hyphen (EKS user guide, networking/cni-network-policy.adoc), so the probe's name
# differs from every other pod's in its namespace.
segmentation_probe_namespace=storefront
segmentation_target_namespace=payments
segmentation_probe_pod=netpol-probe
segmentation_target_workload=payments
segmentation_service_account=evidence-probe
ordering_accept_policy=evidence-ordering-accept
ordering_deny_policy=evidence-ordering-deny
delete_segmentation_objects() {
  kubectl_session delete clusternetworkpolicies.networking.k8s.aws "$ordering_accept_policy" "$ordering_deny_policy" --ignore-not-found &&
    kubectl_session delete pod "$segmentation_probe_pod" -n "$segmentation_probe_namespace" --ignore-not-found --wait=true --timeout=5m &&
    kubectl_session delete serviceaccount "$segmentation_service_account" -n "$segmentation_probe_namespace" --ignore-not-found
}

segmentation_started=1
{
  jq -n --argjson classification "$classification_labels" --arg netpol_namespace "$netpol_namespace" '{
    apiVersion: "v1", kind: "Namespace",
    metadata: {name: $netpol_namespace, labels: ({"pod-security.kubernetes.io/enforce": "privileged", "pod-security.kubernetes.io/enforce-version": "latest"} + $classification)}}'
  jq -n --arg name "$segmentation_service_account" --arg namespace "$segmentation_probe_namespace" \
    '{apiVersion: "v1", kind: "ServiceAccount", metadata: {name: $name, namespace: $namespace}, automountServiceAccountToken: false}'
  session_restricted_pod "$segmentation_probe_pod" "$segmentation_probe_namespace" "$toolbox_image" 65532 '["sleep", "3600"]' |
    jq --arg sa "$segmentation_service_account" '.spec.serviceAccountName = $sa'
} | jq -s '{apiVersion: "v1", kind: "List", items: .}' | kubectl_session apply -f -
kubectl_session wait --for=condition=Ready "pod/$segmentation_probe_pod" -n "$segmentation_probe_namespace" --timeout=10m

probe_json=$(kubectl_session get pod "$segmentation_probe_pod" -n "$segmentation_probe_namespace" -o json)
probe_pod_ip=$(jq -er '.status.podIP' <<<"$probe_json")
probe_pod_node=$(jq -er '.spec.nodeName' <<<"$probe_json")
target_json=$(payments_pod)
target_pod_ip=$(jq -er '.status.podIP' <<<"$target_json")
# istio-cni annotates a pod `ambient.istio.io/redirection: enabled` once it has set up the
# redirection to ztunnel (Istio docs, "Ambient traffic redirection"); a pod that started before
# istio-cni was ready on its node lacks it (ADR 0011, "New nodes"), and a probe that bypassed
# ztunnel would evidence the network layer alone.
for pod_json in "$probe_json" "$target_json"; do
  if [[ "$(jq -r '.metadata.annotations["ambient.istio.io/redirection"] // "absent"' <<<"$pod_json")" != enabled ]]; then
    echo "evidence.sh: the pod $(jq -r '.metadata.namespace + "/" + .metadata.name' <<<"$pod_json") is not redirected to ztunnel (no ambient.istio.io/redirection: enabled annotation), so the probe would not run meshed; nothing was written for the probe." >&2
    exit 1
  fi
done
# Kyverno's admission controller listens on 9443 (platform/kyverno/networkpolicy.yaml).
kyverno_pod_ip=$(kubectl_session get pods -n kyverno -l app.kubernetes.io/component=admission-controller -o json | jq -er '.items[0].status.podIP')

# A call is blocked when no response reached the probe, whichever way it failed; curl's exit status
# says which way, and the evidence records it:
#   28  a timeout: the network layer dropped the packet, the usual look of a blocked call;
#   7   a refused connection;
#   35, 52, 55, 56  a handshake that failed, an empty reply, a failed send, a failed receive: the
#       probe is meshed, so its own ztunnel may take the connection and then reset it, which a
#       blocked call can look like from inside the pod. Live (closing gate, 2026-12-12), the
#       mesh's `AuthorizationPolicy` refusal came as 56; 35, 52 and 55 were not seen, and stay
#       listed as the same kind of failure.
#
# Exit 6, a failed name lookup, says nothing about the network (DNS being accepted everywhere
# should prevent it), nor does any code outside the list, so those fail the run.
blocked_exit_codes=" 7 28 35 52 55 56 "
network_drop_exit=28
curl_exit() {
  session_curl_exit "$segmentation_probe_pod" "$segmentation_probe_namespace" "$1"
}
call_names=() call_destinations=() call_ips=() call_ports=() call_net_ports=() call_exits=()
probe_call() {
  local name=$1 destination=$2 dest_ip=$3 port=$4 net_port=$5 url=$6 result
  result=$(curl_exit "$url")
  if [[ "$result" == 0 ]]; then
    echo "evidence.sh: the probe's '$name' unexpectedly succeeded (curl exit 0); the platform's network rules did not hold, so nothing was written for the probe." >&2
    exit 1
  elif [[ "$blocked_exit_codes" != *" $result "* ]]; then
    echo "evidence.sh: the probe's '$name' did not fail as a blocked call does (curl exit $result, not one of$blocked_exit_codes), so it says nothing about the network rules and nothing was written for the probe." >&2
    exit 1
  fi
  call_names+=("$name") call_destinations+=("$destination") call_ips+=("$dest_ip") call_ports+=("$port") call_net_ports+=("$net_port") call_exits+=("$result")
}
# A call to a pod that is in the mesh leaves the probe's ztunnel as HBONE, to the target's port
# 15008 (ADR 0011, "Port 15008"), so the agent drops a packet to 15008 and the app port 8080 never
# appears in its log; that is the port the call is attributed by (`networkPort` below). The other
# three go to destinations outside the mesh, which ztunnel passes through unchanged.
probe_call "a call to a pod in another team namespace" "a pod in $segmentation_target_namespace" "$target_pod_ip" 8080 15008 "http://$target_pod_ip:8080/"
probe_call "a call to the instance metadata service" "169.254.169.254" 169.254.169.254 80 80 "http://169.254.169.254/latest/meta-data/"
probe_call "a call to a pod in a platform namespace" "the Kyverno admission controller in kyverno" "$kyverno_pod_ip" 9443 9443 "https://$kyverno_pod_ip:9443/"
probe_call "a call to a host no policy allows" "example.com" "" 443 443 "https://example.com/"

# The debug pod runs in the throwaway evidence namespace (PolicyException:
# platform/policies/exceptions/netpol-node-debug.yaml).
deny_lines=$(K8SHT_DEBUG_NAMESPACE=$netpol_namespace "$script_dir/netpol-node-log.sh" deny --json "$probe_pod_node" |
  jq -Rsc '[split("\n")[] | fromjson? | select(type == "object")]')
probe_results=()
for index in "${!call_names[@]}"; do
  probe_results+=("$(jq -n --arg call "${call_names[index]}" --arg destination "${call_destinations[index]}" \
    --arg dest "${call_ips[index]}" --argjson port "${call_ports[index]}" --argjson net_port "${call_net_ports[index]}" \
    --argjson exit "${call_exits[index]}" --arg src "$probe_pod_ip" --argjson denies "$deny_lines" '
      [$denies[] | select(."Src IP" == $src and ."Dest Port" == $net_port and ($dest == "" or ."Dest IP" == $dest))
        | {proto: .Proto, destPort: ."Dest Port", verdict: .Verdict}] | unique as $lines
      | {call: $call, destination: $destination, port: $port, networkPort: $net_port, curlExitCode: $exit, result: "blocked",
         refusedBy: "network policy", attributable: ($lines | length > 0), nodeDenyLines: $lines}')")
  if [[ "$(jq -r .attributable <<<"${probe_results[-1]}")" != true ]]; then
    echo "evidence.sh: the probe's '${call_names[index]}' failed but the node logged no DENY line for it, so the failure is not attributable to network policy (recorded as such in evidence/network-policy/segmentation-probe.json)." >&2
  fi
done

# The EKS user guide says ("Evaluation order") that every Admin `Deny` is evaluated before any
# `Accept`, whatever the priorities. Live (closing gate, 2026-12-12) the `Accept` won: priority
# alone decides, so the guide is wrong or outdated for this agent. The `Accept` carries a matching
# ingress rule, because the target's own `platform-default-deny` would otherwise drop the call
# after it. A rule takes a moment to reach the node, so each phase polls up to 12 times;
# "priority alone" is therefore the answer only if the call was refused throughout.
#
# Controls: CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07
poll_interval=${K8SHT_EVIDENCE_POLL_INTERVAL:-5}
ordering_url="http://$target_pod_ip:8080/"
ordering_policy() {
  jq -n --arg name "$1" --argjson priority "$2" --arg action "$3" --arg probe_namespace "$segmentation_probe_namespace" \
    --arg target_namespace "$segmentation_target_namespace" '
      def namespace($name): {namespaces: {matchLabels: {"kubernetes.io/metadata.name": $name}}};
      def ports: [{portNumber: {protocol: "TCP", port: 15008}}];
      {apiVersion: "v1", kind: "List", items: [
        {apiVersion: "networking.k8s.aws/v1alpha1", kind: "ClusterNetworkPolicy", metadata: {name: $name},
         spec: ({
           tier: "Admin",
           priority: $priority,
           subject: {namespaces: {matchExpressions: [{key: "kubernetes.io/metadata.name", operator: "In", values: [$probe_namespace, $target_namespace]}]}},
           egress: [{name: "ordering-egress", action: $action, to: [namespace($target_namespace)], ports: ports}]
         } + if $action == "Accept" then {ingress: [{name: "ordering-ingress", action: "Accept", from: [namespace($probe_namespace)]}]} else {} end)}]}'
}
ordering_policy "$ordering_accept_policy" 5 Accept | kubectl_session apply -f -
accept_exit=$network_drop_exit
for ((attempt = 1; attempt <= 12; attempt++)); do
  accept_exit=$(curl_exit "$ordering_url")
  [[ "$accept_exit" != "$network_drop_exit" ]] && break
  sleep "$poll_interval"
done
if [[ "$accept_exit" == "$network_drop_exit" ]]; then
  echo "evidence.sh: the ordering experiment's Accept never let the probe reach the target, so it shows nothing about the order or about the mesh's refusal; nothing was written for either." >&2
  exit 1
elif [[ "$blocked_exit_codes" != *" $accept_exit "* ]]; then
  echo "evidence.sh: with the ordering experiment's Accept in place the call got through the network layer, but the mesh did not refuse it (curl exit $accept_exit, not one of$blocked_exit_codes), so it shows nothing about the mesh's refusal; nothing was written for either." >&2
  exit 1
fi

# `--tail=-1` because a selector's default is 10 lines per pod. The line's exact field names are
# those of ztunnel's access log (Istio docs, "Observability"; unverified against this version, see
# test/fixtures/README.md), so every match is deliberately loose: here `policy rejection` and the
# two namespaces, from the field or from the SPIFFE identity.
ztunnel_lines() {
  local filter=$1 lines='[]' attempt
  shift
  for ((attempt = 1; attempt <= 12; attempt++)); do
    lines=$(kubectl_session logs -n istio-system -l app=ztunnel --tail=-1 --since=15m |
      jq -Rsc "$@" "$jq_defs"'[split("\n")[] | '"$filter"'] | unique')
    [[ "$lines" != '[]' ]] && break
    sleep "$poll_interval"
  done
  printf '%s\n' "$lines"
}
# shellcheck disable=SC2016
mesh_refusals=$(ztunnel_lines '
    select(contains("policy rejection")
           and test("src\\.namespace=\"?\($src)\"?( |$)|/ns/\($src)/")
           and test("dst\\.namespace=\"?\($dst)\"?( |$)|dst\\.workload=\"?\($dst_pod)\"?( |$)|/ns/\($dst)/"))
    | ztunnel_refusal' \
  --arg src "$segmentation_probe_namespace" --arg dst "$segmentation_target_namespace" --arg dst_pod "$segmentation_target_workload")
probe_results+=("$(jq -n --arg destination "a pod in $segmentation_target_namespace" --argjson exit "$accept_exit" --argjson lines "$mesh_refusals" '
  {call: "a call to a pod in another team namespace, with the network policy opened", destination: $destination,
   port: 8080, networkPort: 15008, curlExitCode: $exit, result: "refused", refusedBy: "mesh AuthorizationPolicy",
   attributable: ($lines | length > 0), ztunnelLines: $lines}')")
if [[ "$mesh_refusals" == '[]' ]]; then
  echo "evidence.sh: the probe's call with the network policy opened failed (curl exit $accept_exit) but ztunnel logged no policy rejection for it, so the failure is not attributable to the AuthorizationPolicy (recorded as such in evidence/network-policy/segmentation-probe.json)." >&2
fi
printf '%s\n' "${probe_results[@]}" | jq -s 'sort_by(.call)' | evidence_write network-policy/segmentation-probe.json
ordering_policy "$ordering_deny_policy" 6 Deny | kubectl_session apply -f -
deny_exit=$accept_exit
for ((attempt = 1; attempt <= 12; attempt++)); do
  sleep "$poll_interval"
  deny_exit=$(curl_exit "$ordering_url")
  [[ "$deny_exit" == "$network_drop_exit" ]] && break
done
jq -n --argjson accept_exit "$accept_exit" --argjson deny_exit "$deny_exit" --argjson drop "$network_drop_exit" '{
    case: "an Admin Accept at priority 5 and an Admin Deny at priority 6 match the same call",
    callWithAcceptAlone: {curlExitCode: $accept_exit, reached: ($accept_exit != $drop)},
    callWithBoth: {curlExitCode: $deny_exit, reached: ($deny_exit != $drop)},
    evaluatedFirst: (if $deny_exit == $drop then "Deny" else "Accept" end),
    reading: (if $deny_exit == $drop
      then "the Deny won although its priority number is higher: Deny rules are evaluated before Accept rules"
      else "the Accept won: priority alone decides, as the call still got through the network layer after every poll (the mesh refused it, as with the Accept alone)" end)
  }' | evidence_write network-policy/admin-rule-ordering.json

delete_segmentation_objects
segmentation_started=

delete_probe_namespace
probe_started=

# The running pod's spec, with the per-session name, UID, address and node left out. `ready` is
# the `/ready` probe's result, so it is true only while the tunnel is connected.
#
# Controls: CIS-EKSAM-1.1.0 4.4.1, OWASP-K8S-2025 K08
kubectl_session get pods -n cloudflared -l app.kubernetes.io/name=cloudflared -o json |
  jq "$jq_defs"'.items | exactly_one("cloudflared pod")
      | {ready: (any(.status.conditions[]?; .type == "Ready" and .status == "True")),
         serviceAccountName: .spec.serviceAccountName,
         automountServiceAccountToken: .spec.automountServiceAccountToken,
         securityContext: .spec.securityContext,
         containers: [.spec.containers[] | {name, image, args, env, envFrom, readinessProbe, securityContext, volumeMounts}
                      | with_entries(select(.value != null))],
         volumes: .spec.volumes}' |
  evidence_write kubectl/cloudflared-pod.json

# Controls: CIS-EKSAM-1.1.0 4.1.2
issuers_json=$(kubectl_session get clusterissuers.cert-manager.io -o json)
jq '[.items[] | {name: .metadata.name, spec, ready: (any(.status.conditions[]?; .type == "Ready" and .status == "True"))}]
    | sort_by(.name)' <<<"$issuers_json" | evidence_write kubectl/clusterissuers.json
certificates_json=$(kubectl_session get certificates.cert-manager.io --all-namespaces -o json)
jq '[.items[] | {namespace: .metadata.namespace, name: .metadata.name, spec,
                 ready: (any(.status.conditions[]?; .type == "Ready" and .status == "True"))}]
    | sort_by(.namespace, .name)' <<<"$certificates_json" | evidence_write kubectl/certificates.json

# Who can read the ingress CA's key: per service account and read verb, the question `kubectl auth
# can-i --as=system:serviceaccount:...` asks, as a SubjectAccessReview with the groups a service
# account token carries; all in one `kubectl create`, as each kubectl call fetches its own token. A
# ClusterIssuer's Secret is in cert-manager's namespace (cert-manager docs, "Cluster Resource
# Namespace"), and a review set in which cert-manager's controller cannot read it is wrong.
# Platform controllers with cluster-wide rights stay readers (ADR 0018); a reader on the ingress
# path or in a team namespace fails the run, as it could sign certificates cloudflared trusts.
#
# Controls: CIS-EKSAM-1.1.0 4.1.2, OWASP-K8S-2025 K07
ingress_ca_namespace=cert-manager
ingress_ca_secret=$(jq -er '.items[] | select(.metadata.name == "ingress-ca") | .spec.ca.secretName' <<<"$issuers_json") || {
  echo "evidence.sh: the CA ClusterIssuer ingress-ca, or its spec.ca.secretName, is missing; its key's readers were not reviewed." >&2
  exit 1
}
service_accounts_json=$(kubectl_session get serviceaccounts --all-namespaces -o json)
reviews=$(jq --arg namespace "$ingress_ca_namespace" --arg secret "$ingress_ca_secret" "$jq_defs"'{apiVersion: "v1", kind: "List", items: [
    .items[] | .metadata as $account | ("get", "list", "watch") as $verb
    | service_account($account.namespace; $account.name) as [$user, $groups]
    | review($user; $groups; ({namespace: $namespace, verb: $verb, resource: "secrets"} + if $verb == "get" then {name: $secret} else {} end))]}' \
  <<<"$service_accounts_json")
answers=$(kubectl_session create -f - -o json <<<"$reviews")
namespaces_json=$(kubectl_session get namespaces -o json)
must_not_read=$(jq -c '[.items[] | select(.metadata.labels["k8s-hardening-test/namespace-type"]? == "team") | .metadata.name]
    + $ARGS.positional | unique' --args cloudflared gateway flux-web <<<"$namespaces_json")
key_readers=$(jq -s --arg namespace "$ingress_ca_namespace" --arg secret "$ingress_ca_secret" \
  --argjson reviewed "$(jq '.items | length' <<<"$service_accounts_json")" --argjson must_not_read "$must_not_read" "$jq_defs"'
    [review_answers[] | select(.status.allowed == true)
      | {serviceAccount: (.spec.user | ltrimstr("system:serviceaccount:") | sub(":"; "/")), verb: .spec.resourceAttributes.verb}]
    | group_by(.serviceAccount) | map({serviceAccount: .[0].serviceAccount, verbs: (map(.verb) | sort)})
    | if any(.serviceAccount == "cert-manager/cert-manager") then . else
        error("cert-manager/cert-manager is not among the readers of \($namespace)/\($secret), so the reviews did not ask the right question") end
    | [.[] | .serviceAccount | select(split("/")[0] as $account_namespace | any($must_not_read[]; . == $account_namespace))] as $forbidden
    | if $forbidden == [] then . else
        error("\($forbidden | join(", ")) must not read \($namespace)/\($secret): no service account in \($must_not_read | join(", ")) may (ADR 0018)") end
    | {secret: {namespace: $namespace, name: $secret}, serviceAccountsReviewed: $reviewed, mustNotRead: $must_not_read, readers: .}' <<<"$answers")
evidence_write kubectl/ingress-ca-key-readers.json <<<"$key_readers"

# The `kubectl auth can-i --as` question, asked as above, for the Flux UI's anonymous identity (with
# the `system:authenticated` the API server adds when the UI impersonates it) and for the UI
# server's account. `system:masters` is what the chart's own role let the server impersonate
# (platform/ingress/flux-web/helmrelease.yaml); listing Kustomizations is the one read the UI needs,
# so its refusal means the reviews asked about the wrong identity.
#
# Controls: CIS-EKSAM-1.1.0 4.1.2, CIS-EKSAM-1.1.0 4.1.8, OWASP-K8S-2025 K06
flux_web_release_json=$(kubectl_session get helmreleases.helm.toolkit.fluxcd.io flux-web -n flux-web -o json)
flux_web_deployment_json=$(kubectl_session get deployment flux-web -n flux-web -o json)
flux_web_reviews=$(jq -n --argjson release "$flux_web_release_json" --argjson deployment "$flux_web_deployment_json" "$jq_defs"'
    ($release.spec.values.web.config.authentication.anonymous // error("the flux-web HelmRelease names no anonymous identity")) as $ui
    | ($deployment.spec.template.spec.serviceAccountName // "default") as $account
    | [$ui.username, ($ui.groups + ["system:authenticated"])] as [$ui_user, $ui_groups]
    | service_account("flux-web"; $account) as [$sa_user, $sa_groups]
    | {apiVersion: "v1", kind: "List", items: [
        (([$ui_user, $ui_groups], [$sa_user, $sa_groups]) as [$user, $groups] | ("secrets", "configmaps") as $resource | ("get", "list", "watch") as $verb
          | review($user; $groups; {verb: $verb, resource: $resource})),
        (("list", "patch") as $verb | review($ui_user; $ui_groups; {verb: $verb, group: "kustomize.toolkit.fluxcd.io", resource: "kustomizations"})),
        review($sa_user; $sa_groups; {verb: "impersonate", resource: "users", name: $ui_user}),
        ($ui.groups[] as $group | review($sa_user; $sa_groups; {verb: "impersonate", resource: "groups", name: $group})),
        review($sa_user; $sa_groups; {verb: "impersonate", resource: "groups", name: "system:masters"})]}')
flux_web_answers=$(kubectl_session create -f - -o json <<<"$flux_web_reviews")
flux_web_access=$(jq -s --argjson release "$flux_web_release_json" --argjson deployment "$flux_web_deployment_json" "$jq_defs"'
    $release.spec.values.web.config.authentication.anonymous as $ui
    | [review_answers[] | .spec.resourceAttributes as $r
        | {as: (if .spec.user == $ui.username then "ui" else "server" end), verb: $r.verb,
           resource: ($r.resource + if ($r.group // "") != "" then "." + $r.group else "" end), name: $r.name,
           allowed: (.status.allowed == true)}
        | .name as $name
        | .expected = ((.as == "ui" and .verb == "list" and .resource == "kustomizations.kustomize.toolkit.fluxcd.io")
                       or (.as == "server" and .verb == "impersonate"
                           and ((.resource == "users" and $name == $ui.username) or (.resource == "groups" and ($ui.groups | index($name)) != null))))
        | with_entries(select(.value != null))] as $answers
    | [$answers[] | select(.allowed != .expected) | "\(.as) \(.verb) \(.resource)\(if .name then " " + .name else "" end) is \(if .allowed then "allowed" else "refused" end)"] as $wrong
    | if $wrong == [] then . else error("the access of the Flux UI is not as intended (ADR 0004): \($wrong | join("; "))") end
    | {uiIdentity: {user: $ui.username, groups: $ui.groups},
       serverServiceAccount: "flux-web/\($deployment.spec.template.spec.serviceAccountName)",
       answers: ($answers | map(del(.expected)) | sort_by(.as, .resource, .verb, .name))}' <<<"$flux_web_answers")
evidence_write kubectl/flux-web-access-reviews.json <<<"$flux_web_access"

# With `web.enabled: false` the chart sets `WEB_SERVER_PORT` to 0, which keeps the Flux Operator from
# starting its web server, and renders neither the `http-web` port nor the Service's 9080 (chart
# 0.64.1 templates/deployment.yaml and service.yaml, cmd/operator/main.go).
#
# Controls: OWASP-K8S-2025 K06, CIS-EKS-2.1.0 4.1.1
operator_deployment_json=$(kubectl_session get deployment flux-operator -n flux-system -o json)
operator_service_json=$(kubectl_session get service flux-operator -n flux-system -o json)
operator_without_ui=$(jq -n --argjson deployment "$operator_deployment_json" --argjson service "$operator_service_json" '
    {deployment: "\($deployment.metadata.namespace)/\($deployment.metadata.name)",
     containers: [$deployment.spec.template.spec.containers[]
       | {name, webServerPort: ([.env[]? | select(.name == "WEB_SERVER_PORT") | .value] | first),
          ports: [.ports[]? | {name, containerPort}]}],
     service: {name: "\($service.metadata.namespace)/\($service.metadata.name)", ports: [$service.spec.ports[] | {name, port}]}}
    | [(.containers[] | select(.webServerPort != "0" or any(.ports[]; .name == "http-web" or .containerPort == 9080)) | "container \(.name)"),
       (.service.ports[] | select(.name == "http-web" or .port == 9080) | "Service port \(.port)")] as $ui
    | if $ui == [] then . else error("flux-system/flux-operator still serves the UI (\($ui | join(", "))); web.enabled must be false in both of its values (ADR 0004)") end')
evidence_write kubectl/flux-operator-without-ui.json <<<"$operator_without_ui"

# The token goes to curl through a config file, never on its command line, and no tunnel,
# application, policy or identity provider ID is kept. The endpoints called are cfd_tunnel,
# cfd_tunnel/{id}/configurations, access/apps (which embeds the application's policies) and
# access/identity_providers; test/fixtures/cloudflare/ holds their recorded responses.
#
# Controls: OWASP-K8S-2025 K06
cloudflare_account_id=$("$script_dir/confidential-value.sh" cloudflare-account-id)
cloudflare_get() {
  local answer
  if ! answer=$(curl -sS --fail-with-body --max-time 30 --config <(printf 'header = "Authorization: Bearer %s"\n' "$CLOUDFLARE_API_TOKEN") \
    "https://api.cloudflare.com/client/v4/accounts/$cloudflare_account_id/$1"); then
    echo "evidence.sh: the Cloudflare API call for ${1%%\?*} failed: $answer" >&2
    return 1
  fi
  printf '%s\n' "$answer"
}
tunnel_name=$session_cluster
tunnels_json=$(cloudflare_get "cfd_tunnel?name=$tunnel_name&is_deleted=false")
tunnel_id=$(jq -er --arg name "$tunnel_name" "$jq_defs"'.result | exactly_one("tunnel named \($name)") | .id' <<<"$tunnels_json")
jq '.result[0] | {status}' <<<"$tunnels_json" | evidence_write cloudflare/tunnel-status.json
routes_json=$(cloudflare_get "cfd_tunnel/$tunnel_id/configurations")
jq '{ingress: [.result.config.ingress[]
      | {hostname, service, originRequest: ((.originRequest // {}) | {caPool, matchSNItoHost, noTLSVerify, originServerName}
                                            | with_entries(select(.value != null)))}
      | with_entries(select(.value != null and .value != {}))]}' <<<"$routes_json" |
  evidence_write cloudflare/tunnel-routes.json

apps_json=$(cloudflare_get access/apps)
identity_providers_json=$(cloudflare_get access/identity_providers)
access_app=$(jq --arg name "$tunnel_name published hostnames" "$jq_defs"'
    [.result[] | select(.name == $name)] | exactly_one("Access application named \($name)")' <<<"$apps_json")
access_application=$(jq --argjson providers "$identity_providers_json" '
    (.allowed_idps // []) as $ids
    | {name, type, destinations: ([.destinations[]? | {type, uri}] | sort_by(.uri)), session_duration,
       allowedIdps: [$providers.result[] | select(.id as $id | $ids | index($id)) | {type, name}],
       policies: [.policies[]? | {name, decision, precedence}]}
    | if ($ids | length) == 1 and (.allowedIdps | map(.type)) == ["onetimepin"] then . else
        error("the Access application allows other login methods than the one-time PIN alone (\(.allowedIdps | map(.type)) for \($ids | length) allowed IDs; none means all of the account'\''s)") end' \
  <<<"$access_app")
evidence_write cloudflare/access-application.json <<<"$access_application"
access_policies=$(jq --arg required "$tunnel_name owner from the workstation" '
    [.policies[]? | {name, decision, precedence, include, require, exclude}] | sort_by(.precedence)
    | if any(.[]; .name == $required) then . else error("the Access application does not reference the policy named \($required)") end' \
  <<<"$access_app")
evidence_write cloudflare/access-policies.json <<<"$access_policies"

# Controls: OWASP-K8S-2025 K06, CIS-EKSAM-1.1.0 5.4.4
services_json=$(kubectl_session get services --all-namespaces -o json)
load_balancers=$(jq "$jq_defs"'[.items[] | select(.spec.type == "LoadBalancer") | "\(.metadata.namespace)/\(.metadata.name)"] as $balancers
    | if $balancers == [] then . else
        error("Services of type LoadBalancer exist (\($balancers | join(", "))), so AWS would accept inbound traffic (ADR 0004)") end
    | {servicesReviewed: (.items | length), loadBalancers: $balancers,
       gatewayService: ([.items[] | select(.metadata.namespace == "gateway" and .metadata.name == "gateway-istio")
           | {namespace: .metadata.namespace, name: .metadata.name, type: .spec.type, ports: [.spec.ports[] | {name, port, protocol}]}]
         | exactly_one("Gateway Service gateway/gateway-istio"))}' <<<"$services_json")
evidence_write kubectl/load-balancer-services.json <<<"$load_balancers"

# The probe stands where cloudflared does: its namespace and label, which the two network policies
# on the hop admit, and the same `ca.crt` alone. `--cacert` replaces curl's trust store, so a
# handshake that passes is verified against the ingress CA alone, and `--connect-to` keeps the
# public hostname as SNI and Host, as `match_sn_ito_host` does. curl's `%{certs}` shows the chain
# (OpenSSL backend only), and its `-v` trace names a CertificateRequest as `Request CERT`.
#
# Controls: OWASP-K8S-2025 K07
test_domain=$("$script_dir/confidential-value.sh" test-domain)
gateway_host=gateway-istio.gateway.svc.cluster.local
ingress_probe_started=1
session_restricted_pod "$ingress_probe_pod" "$ingress_probe_namespace" "$session_curl_image" 100 '["sleep", "3600"]' \
  '{"volumeMounts": [{"name": "ingress-ca", "mountPath": "/etc/ingress-ca", "readOnly": true}]}' |
  jq '.metadata.labels["app.kubernetes.io/name"] = "cloudflared"
      | .spec.volumes = [{name: "ingress-ca", secret: {secretName: "ingress-ca-trust", items: [{key: "ca.crt", path: "ca.crt"}]}}]' |
  jq -s '{apiVersion: "v1", kind: "List", items: .}' | kubectl_session apply -f -
kubectl_session wait --for=condition=Ready "pod/$ingress_probe_pod" -n "$ingress_probe_namespace" --timeout=10m
require_redirected "$ingress_probe_namespace" "$ingress_probe_pod" "it would not probe the Gateway from inside the mesh"

gateway_json=$(kubectl_session get gateways.gateway.networking.k8s.io gateway -n gateway -o json)
tls_trace=$(mktemp)
cleanup_files+=("$tls_trace")
listener_results=()
while IFS=$'\t' read -r listener hostname port; do
  tls_exit=0
  answer=$(kubectl_session exec "$ingress_probe_pod" -n "$ingress_probe_namespace" -- curl -sS -v -o /dev/null --max-time 10 \
    --cacert /etc/ingress-ca/ca.crt --connect-to "$hostname:443:$gateway_host:$port" \
    -w '%{http_code}\n%{certs}' "https://$hostname/" 2>"$tls_trace") || tls_exit=$?
  if ((tls_exit != 0)); then
    echo "evidence.sh: the handshake with the Gateway's listener for $hostname failed (curl exit $tls_exit; 60 is a certificate that does not verify against the ingress CA): $(tail -n 3 "$tls_trace"); nothing was written for the Gateway's listeners." >&2
    exit 1
  fi
  if grep -q 'TLS handshake, Request CERT' "$tls_trace"; then
    echo "evidence.sh: the Gateway's listener for $hostname asked for a client certificate, which cloudflared cannot present (ADR 0018); nothing was written for the Gateway's listeners." >&2
    exit 1
  fi
  entry=$(jq -n --arg name "$listener" --arg hostname "$hostname" --argjson port "$port" --arg answer "$answer" '
    ($answer | split("\n")) as $lines
    | {name: $name, hostname: $hostname, port: $port, curlExitCode: 0, verifiedAgainstIngressCaAlone: true,
       clientCertificateRequested: false, httpStatus: ($lines[0] | tonumber),
       chain: (reduce ($lines[1:][] | capture("^(?<key>Subject|Issuer|X509v3 Subject Alternative Name):(?<value>.*)$")?) as $field ([];
         if $field.key == "Subject" then . + [{subject: $field.value}]
         elif length == 0 then .
         elif $field.key == "Issuer" then .[length - 1].issuer = $field.value
         else .[length - 1].subjectAltName = $field.value end))}
    | if .chain == [] then error("curl showed no certificate chain for \($hostname): is its TLS backend OpenSSL?") else . end')
  listener_results+=("$entry")
done < <(jq -r '.spec.listeners[] | [.name, .hostname, .port] | @tsv' <<<"$gateway_json")

plain_url="http://$gateway_host:$(jq -r '.spec.listeners[0].port' <<<"$gateway_json")/"
plain_exit=0
plain_status=$(kubectl_session exec "$ingress_probe_pod" -n "$ingress_probe_namespace" -- curl -sS -o /dev/null --max-time 5 \
  -H "Host: storefront.$test_domain" -w '%{http_code}' "$plain_url" 2>/dev/null) || plain_exit=$?
if ((plain_exit == 0 || plain_exit == 6)) || [[ "$plain_status" != 000 ]]; then
  echo "evidence.sh: plain HTTP to the Gateway's listener port was not refused as it should be (curl exit $plain_exit, HTTP status $plain_status; exit 6 is a failed lookup, which proves nothing); nothing was written for the Gateway's listeners." >&2
  exit 1
fi
listeners_json=$(printf '%s\n' "${listener_results[@]}" | jq -s --argjson gateway "$gateway_json" --arg url "$plain_url" \
  --argjson exit "$plain_exit" --arg status "$plain_status" '{
    gateway: "\($gateway.metadata.namespace)/\($gateway.metadata.name)",
    programmed: any($gateway.status.conditions[]?; .type == "Programmed" and .status == "True"),
    listeners: .,
    plainHttp: {url: $url, curlExitCode: $exit, httpStatus: $status}}')
evidence_write ingress/gateway-listeners.json <<<"$listeners_json"

# The UI must be unreachable except through the Gateway. From cloudflared's position (a compromised
# internet-facing pod) its own egress policy drops the call, so a second meshed probe sits in a
# namespace whose egress allows flux-web's mesh port: the ingress policy must drop its call (curl's 28),
# then, with ingress opened to it, the AuthorizationPolicy must refuse it. The drop comes first: ztunnel
# reuses one HBONE connection per peer and a NetworkPolicy only judges new ones. Both phases poll.
#
# Controls: OWASP-K8S-2025 K06, OWASP-K8S-2025 K07
flux_web_url=http://flux-web.flux-web.svc.cluster.local:9080/
outside_exit=$(session_curl_exit "$ingress_probe_pod" "$ingress_probe_namespace" "$flux_web_url")
if [[ "$blocked_exit_codes" != *" $outside_exit "* ]]; then
  echo "evidence.sh: the call from $ingress_probe_namespace/$ingress_probe_pod to the Flux UI at $flux_web_url was not blocked as it should be (curl exit $outside_exit, not one of$blocked_exit_codes); nothing was written for it." >&2
  exit 1
fi
delete_ingress_probe
ingress_probe_started=

flux_web_probe_started=1
# shellcheck disable=SC2016
flux_web_defs='
  def flux_web_pods: {matchLabels: {"app.kubernetes.io/instance": "flux-web"}};
  def mesh_port: [{protocol: "TCP", port: 15008}];'
{
  jq -n --argjson classification "$classification_labels" --arg namespace "$flux_web_probe_namespace" '{
    apiVersion: "v1", kind: "Namespace",
    metadata: {name: $namespace, labels: ({"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "latest"}
      + $classification + {"istio.io/dataplane-mode": "ambient"})}}'
  jq -n --arg namespace "$flux_web_probe_namespace" "$flux_web_defs"'
    {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "flux-web-probe-egress", namespace: $namespace},
     spec: {podSelector: {}, policyTypes: ["Egress"],
            egress: [{to: [{namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": "flux-web"}}, podSelector: flux_web_pods}], ports: mesh_port}]}}'
  session_restricted_pod "$flux_web_probe_pod" "$flux_web_probe_namespace" "$session_curl_image" 100 '["sleep", "3600"]'
} | jq -s '{apiVersion: "v1", kind: "List", items: .}' | kubectl_session apply -f -
kubectl_session wait --for=condition=Ready "pod/$flux_web_probe_pod" -n "$flux_web_probe_namespace" --timeout=10m
require_redirected "$flux_web_probe_namespace" "$flux_web_probe_pod" "its calls would not reach flux-web as HBONE"

dropped_exit=
for ((attempt = 1; attempt <= 12; attempt++)); do
  dropped_exit=$(session_curl_exit "$flux_web_probe_pod" "$flux_web_probe_namespace" "$flux_web_url")
  [[ "$dropped_exit" == "$network_drop_exit" ]] && break
  sleep "$poll_interval"
done
if [[ "$dropped_exit" != "$network_drop_exit" ]]; then
  echo "evidence.sh: without an allowance, flux-web's ingress network policy did not drop the probe's call (curl exit $dropped_exit after every poll, not $network_drop_exit); nothing was written for it." >&2
  exit 1
fi

jq -n --arg namespace "$flux_web_probe_namespace" --arg allowance "$flux_web_probe_allowance" "$flux_web_defs"'
    {apiVersion: "v1", kind: "List", items: [
      {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: $allowance, namespace: "flux-web"},
       spec: {podSelector: flux_web_pods, policyTypes: ["Ingress"],
              ingress: [{from: [{namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": $namespace}}}], ports: mesh_port}]}}]}' |
  kubectl_session apply -f -
admitted_exit=$network_drop_exit
for ((attempt = 1; attempt <= 12; attempt++)); do
  admitted_exit=$(session_curl_exit "$flux_web_probe_pod" "$flux_web_probe_namespace" "$flux_web_url")
  [[ "$admitted_exit" != "$network_drop_exit" ]] && break
  sleep "$poll_interval"
done
if [[ "$admitted_exit" == "$network_drop_exit" ]]; then
  echo "evidence.sh: the temporary allowance in flux-web never got the probe past the network layer, so it shows nothing about flux-web's AuthorizationPolicy; nothing was written for it." >&2
  exit 1
elif [[ "$blocked_exit_codes" != *" $admitted_exit "* ]]; then
  echo "evidence.sh: with flux-web's ingress opened to the probe, flux-web's AuthorizationPolicy did not refuse the call (curl exit $admitted_exit, not one of$blocked_exit_codes); nothing was written for it." >&2
  exit 1
fi
# shellcheck disable=SC2016
probe_refusals=$(ztunnel_lines '
    select(contains("policy rejection")
           and test("src\\.namespace=\"?\($src)\"?( |$)|/ns/\($src)/")
           and test("dst\\.namespace=\"?flux-web\"?( |$)|/ns/flux-web/"))
    | ztunnel_refusal' --arg src "$flux_web_probe_namespace")
if [[ "$probe_refusals" == '[]' ]]; then
  echo "evidence.sh: the probe's call with flux-web's ingress opened failed (curl exit $admitted_exit) but ztunnel logged no policy rejection for it, so the failure is not attributable to flux-web's AuthorizationPolicy (recorded as such in evidence/ingress/flux-web-from-outside-the-gateway.json)." >&2
fi

delete_flux_web_probe
flux_web_probe_started=
jq -n --arg url "$flux_web_url" --arg cloudflared "$ingress_probe_namespace/$ingress_probe_pod" --argjson outside "$outside_exit" \
  --arg probe "$flux_web_probe_namespace/$flux_web_probe_pod" --argjson admitted "$admitted_exit" --argjson dropped "$dropped_exit" \
  --argjson lines "$probe_refusals" '{
    url: $url,
    calls: [
      {call: "a call from cloudflared'\''s position", from: $cloudflared, curlExitCode: $outside, result: "blocked", refusedBy: "network policy"},
      {call: "a call from a pod whose egress allows flux-web, with flux-web'\''s ingress opened to it", from: $probe, curlExitCode: $admitted,
       result: "refused", refusedBy: "flux-web AuthorizationPolicy", attributable: ($lines | length > 0), ztunnelLines: $lines},
      {call: "a call from a pod whose egress allows flux-web", from: $probe, curlExitCode: $dropped,
       result: "blocked", refusedBy: "flux-web ingress network policy"}]}' |
  evidence_write ingress/flux-web-from-outside-the-gateway.json

# The listener probe above went through the Gateway to the UI. The Gateway pod is not in the mesh
# but sends HBONE itself, so only the UI's ztunnel logs the call: an inbound connection on 15008
# that names both SPIFFE identities is mutual TLS (ADR 0018). The fields are matched as loosely as
# in the segmentation probe, for the same reason.
#
# Controls: OWASP-K8S-2025 K07
flux_hostname=$(jq -r '.spec.listeners[] | select(.name == "flux") | .hostname' <<<"$gateway_json")
flux_status=$(jq -r --arg hostname "$flux_hostname" '.listeners[] | select(.hostname == $hostname) | .httpStatus' <<<"$listeners_json")
if [[ "$flux_status" != 200 ]]; then
  echo "evidence.sh: the Gateway answered $flux_hostname with '${flux_status:-no listener}', not 200, so the call did not reach the Flux UI; nothing was written for the Gateway's hop to it." >&2
  exit 1
fi
gateway_namespace=$(jq -r '.metadata.namespace' <<<"$gateway_json")
gateway_account="$(jq -r '.metadata.name' <<<"$gateway_json")-istio"
# shellcheck disable=SC2016
hbone_lines=$(ztunnel_lines '
    select(contains("connection complete") and (contains("error=") | not)
           and test("src\\.identity=\"?spiffe://[^/ ]+/ns/\($namespace)/sa/\($account)\"?( |$)")
           and test("dst\\.namespace=\"?flux-web\"?( |$)|dst\\.identity=\"?spiffe://[^/ ]+/ns/flux-web/"))
    | {direction: ztunnel_field("direction"), srcIdentity: ztunnel_field("src\\.identity"), dstIdentity: ztunnel_field("dst\\.identity"),
       dstPort: (ztunnel_field("dst\\.addr") // "" | split(":") | last | tonumber? // null),
       appPort: (ztunnel_field("dst\\.hbone_addr") // "" | split(":") | last | tonumber? // null)}' \
  --arg namespace "$gateway_namespace" --arg account "$gateway_account")
if [[ "$hbone_lines" == '[]' ]]; then
  echo "evidence.sh: ztunnel logged no completed connection from the Gateway's identity to flux-web, so the hop's mutual TLS is not shown; nothing was written for it." >&2
  exit 1
fi
jq -n --arg route "$flux_hostname" --argjson status "$flux_status" --argjson lines "$hbone_lines" \
  '{route: $route, httpStatusThroughGateway: $status, ztunnelLines: $lines}' | evidence_write ingress/gateway-to-flux-web-mtls.json

# From the workstation, Access answers every published hostname first, with a redirect to its login
# on the account's team domain, whose name is masked here like the query's IDs and token.
#
# Controls: OWASP-K8S-2025 K06
access_redirects=()
while read -r hostname; do
  outside=$(curl -sS -o /dev/null --max-time 15 -w '%{http_code} %{redirect_url}' "https://$hostname/")
  outside_status=${outside%% *}
  outside_location=${outside#* }
  if [[ "$outside_status" != 302 || ! "$outside_location" =~ ^https://[^/]+\.cloudflareaccess\.com/cdn-cgi/access/login/ ]]; then
    echo "evidence.sh: from the workstation, $hostname answered $outside_status without a redirect to the Access login, so Access did not guard it; nothing was written for it." >&2
    exit 1
  fi
  access_redirects+=("$(jq -n --arg hostname "$hostname" --argjson status "$outside_status" --arg location "$outside_location" '
    {hostname: $hostname, httpStatus: $status,
     redirectsTo: ($location | sub("^https://[^/]+[.]cloudflareaccess[.]com"; "https://<access-team>.cloudflareaccess.com") | sub("[?].*$"; ""))}')")
done < <(jq -r '.spec.listeners[].hostname' <<<"$gateway_json")
access_redirects_json=$(printf '%s\n' "${access_redirects[@]}" | jq -s 'sort_by(.hostname)')
evidence_write ingress/access-redirects.json <<<"$access_redirects_json"

# Until a team route exists (increment 8), the Gateway answers storefront's hostname with 404.
storefront_hostname=storefront.$test_domain
inside_status=$(jq -r --arg hostname "$storefront_hostname" '.listeners[] | select(.hostname == $hostname) | .httpStatus' <<<"$listeners_json")
if [[ "$inside_status" != 404 ]]; then
  echo "evidence.sh: the Gateway answered $storefront_hostname with '${inside_status:-no listener}' from inside the mesh, not 404; once a team route exists, this check belongs to that increment. Nothing was written for it." >&2
  exit 1
fi
jq -n --arg hostname "$storefront_hostname" --argjson redirects "$access_redirects_json" --argjson inside "$inside_status" '{
    hostname: $hostname,
    fromOutside: ($redirects[] | select(.hostname == $hostname) | del(.hostname)),
    fromInsideTheMesh: {httpStatus: $inside}}' | evidence_write ingress/storefront-without-route.json

wait "$image_evidence_pid"
image_evidence_pid=

# The commit is HEAD when the evidence is collected, taken to be the one the cluster was built from:
# start.sh and any apply run from the same tree. `aws --version` prints
# `aws-cli/<version> Python/...`, `jq --version` prints `jq-<version>`, `kubescape version
# --format json` prints `{"version": "v<version>", ...}` (kubescape cmd/version/version.go) and
# `kubectl version --client -o json` prints `{"clientVersion": {"gitVersion": "v<version>"}}`.
collection_date=$(date -u +%Y-%m-%d)
commit=$(git -C "$repo_root" rev-parse HEAD)
aws_version=$(aws --version | sed -E 's|^aws-cli/([^ ]+).*|\1|')
jq_version=$(jq --version | sed 's/^jq-//')
kubescape_version=$(kubescape version --format json | jq -r '.version | ltrimstr("v")')
kubectl_version=$(kubectl version --client -o json | jq -r '.clientVersion.gitVersion | ltrimstr("v")')
trivy_version=$(trivy version --format json | jq -r '.Version')
cosign_version=$(cosign version --json | jq -r '.gitVersion | ltrimstr("v")')
jq -n --arg date "$collection_date" --arg commit "$commit" \
  --arg kubernetes "$(jq -r '.cluster.version' <<<"$cluster_json")" \
  --arg aws "$aws_version" --arg jq "$jq_version" \
  --arg kubescape "$kubescape_version" --arg kubectl "$kubectl_version" \
  --arg kube_bench "$kube_bench_version" --arg trivy "$trivy_version" --arg cosign "$cosign_version" '{
    collectionDate: $date,
    commit: $commit,
    kubernetesVersion: $kubernetes,
    tools: {"aws-cli": $aws, jq: $jq, kubescape: $kubescape, kubectl: $kubectl, "kube-bench": $kube_bench, trivy: $trivy, cosign: $cosign}
  }' | evidence_write manifest.json

matrix="$repo_root/docs/coverage-matrix.md"
updated=$(mktemp)
awk -v date="$collection_date" -v commit="$commit" '
  /^\| Evidence date: \|/ { print "| Evidence date: | " date " |"; seen_date = 1; next }
  /^\| Commit SHA: \|/ { print "| Commit SHA: | `" commit "` |"; seen_commit = 1; next }
  { print }
  END { if (!seen_date || !seen_commit) { print "evidence.sh: the matrix header lacks the Evidence date or Commit SHA row" > "/dev/stderr"; exit 1 } }
' "$matrix" >"$updated"
cat "$updated" >"$matrix"
rm -f "$updated"

echo "evidence.sh: wrote evidence/ and the matrix header for $commit; review the diff, then commit it."
