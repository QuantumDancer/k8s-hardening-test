# Pod traffic is segmented in layers: Auto Mode network policy first, Istio ambient on top

Pod-to-pod traffic is controlled by three layers of the built-in Auto Mode network policy, with Istio
ambient as a fourth layer for identity and encryption. Network policy stays the fail-closed control
for L3/L4 and FQDN egress (`CIS-EKSAM-1.1.0 4.3.1`, `CIS-EKSAM-1.1.0 4.3.2`, `OWASP-K8S-2025 K07`).
The mesh adds mTLS and authorization by workload identity.

## Network policy

- **Safety net.** The platform's NodeClass (ADR 0003), shared by the `platform` and `product`
  pools, sets `networkPolicy: DefaultDeny`, so a pod that no policy selects can send and receive
  nothing. It also sets `networkPolicyEventLogs: Enabled`. The decisions are
  logged on the node only.
- **Platform rules teams cannot override.** These are Admin-tier `ClusterNetworkPolicy`s. Teams
  cannot write the kind, and their namespaced policies cannot undo the tier:
  - **DNS:** `Accept` from every pod to the node DNS address.
  - **Pod Identity:** `Accept` to the Pod Identity agent, only from namespaces the platform has opted
    in.
  - **Platform namespaces:** `Deny` from team namespaces to every platform namespace.
  - **Everything else:** `Pass` to the namespaced policies.

  The rules get priorities that stay correct whether the agent orders rules by priority alone or
  evaluates `Deny` before `Accept`. The closing gate of increment 4 measured it: an `Accept` at
  priority 5 and a `Deny` at priority 6 matching the same call let it through, so priority alone
  decides (the lower number wins, whatever the action), not `Deny` first as the EKS user guide
  says. The existing priorities give the intended result under that rule: DNS (10), Flux's egress
  (20) and Pod Identity (30) are `Accept`s ahead of the platform `Deny` (40), and the final `Pass`
  (100) is last, so an `Accept` can never be shadowed by a `Deny`, and only traffic that
  matches none of them reaches the namespaced policies. The rules stay disjoint, so nothing depends
  on it.
- **Bootstrap.** The bootstrap-critical policies come from OpenTofu in the `flux` unit, before Flux
  starts: DNS, Flux's egress to GitHub and the API server, and the Kyverno webhook's ingress.
  Otherwise Flux could not fetch the policies that let it run. Every other platform component brings
  its own namespaced policies, written in that component's own implementation session. (As
  amended in increment 4, #33, below, the Kyverno rule moved into the `kyverno` layer and Flux's
  egress goes to GHCR and Sigstore.)
- **Team defaults.** Flux writes two `NetworkPolicy`s into each team namespace at onboarding:
  `platform-default-deny` (ADR 0006) and `platform-mesh-probes`, which admits the mesh's probe
  source address. They are kept as the standard kind so scanners recognise them. The probe
  allowance cannot be a `ClusterNetworkPolicy`, which takes no CIDRs on ingress.
- **Team policies.** Teams write only `ApplicationNetworkPolicy`. It is `NetworkPolicy` plus FQDN
  egress, so one kind covers everything a team may open. Kyverno checks its shape where network
  policy cannot express the contract:
  - **No `ipBlock`.** Bare-IP internet egress, other nodes, and the control-plane ENIs are
    unreachable by construction.
  - **Domain names.** FQDNs are exact hosts or a `*.` prefix on a registrable domain. `*.com` and
    `*` are rejected.
  - **AWS endpoints.** No `amazonaws.com` name unless the namespace is opted in to Pod Identity, and
    then exact service hosts only (`OWASP-K8S-2025 K08`).
  - **Names.** No `platform-` prefix: an `ApplicationNetworkPolicy` and a `NetworkPolicy` with the
    same name in one namespace corrupt each other's rules.
- **`cloudflared`.** Flux gives it an egress allow on TCP and UDP 7844 to Cloudflare's tunnel edge
  hosts.

## Istio ambient

Istio ambient runs from the upstream Helm charts through Flux. The platform's values set scheduling,
`istiod`'s single replica and the image pins (ADR 0012), and override no mesh behaviour.

- **Enrolled namespaces.** The two team namespaces, `gateway`, `cloudflared`'s namespace and
  `flux-web`, where the Flux UI runs (ADR 0004). Istio
  keeps its generated Gateway pod itself out of the mesh, so the hop from `cloudflared` to the
  Gateway is TLS through the ingress CA (ADR 0018), and the hop from the Gateway to the app is mTLS.
  Platform namespaces stay out: the API server, which calls Kyverno's webhook, cannot speak mesh
  mTLS.
- **Enforcement.** Flux sets the enrollment label on each namespace. Kyverno rejects team pods that
  opt out.
- **Mesh-wide defaults.**
  - A mesh-wide `PeerAuthentication` in `istio-system` sets `STRICT`, so a meshed pod accepts no
    plaintext.
  - Flux writes an allow-nothing `AuthorizationPolicy` into each team namespace.
  - Teams open ingress with their own `AuthorizationPolicy` by service-account principal. The kind
    joins the AppProject allowlist.
- **Port 15008.** Meshed traffic travels between pods as HBONE on port 15008. Network policy
  therefore still sees which pods talk, but not the app port. Teams list 15008 next to the app port,
  and the app-port check moves to the callee's `AuthorizationPolicy`.
- **What a cross-team call needs.** Four things: the caller's egress policy, the callee's ingress
  policy, the callee's `AuthorizationPolicy`, and a valid mesh identity.
- **The Gateway.** The shared Gateway is Istio's own Gateway API implementation, in the enrolled
  `gateway` namespace. Its pod is not meshed (ADR 0018); it calls apps over HBONE as a mesh client.
- **L7 demonstration.** One waypoint stands in front of `payments`. The platform grants it at
  onboarding like publishing, because teams cannot create Gateways. `payments` restricts by method
  and path which of `storefront`'s calls it accepts.
- **New nodes.** Pods that start before istio-cni is ready bypass ztunnel. istio-cni's built-in
  repair catches them; the exposure is mTLS and authorization only, since network policy already
  applies. A new node also has a gap the other way round: a pod whose redirect is in place before
  ztunnel listens has its outbound traffic refused for about a second (seen 2026-12-23: a
  `payments` pod's Pod Identity credential call failed with connection refused), so clients must
  retry. `payments` retries its startup identity call with a bounded backoff. The first gap was
  measured on 2026-12-23: on three new nodes under the image signature policies (ADR 0012, #175),
  the `payments` container started 0.4 to 2 s before the CNI agent began adding it to the mesh, and
  `ztunnel` took it 0.8 to 1.3 s later. On the one node measured before #175, the first gap was
  under 0.1 s and the second 2.7 s. The pod's redirection annotation ends `enabled`, so it does not
  reveal the gap. One baseline does not show whether #175 widened it.

## Exceptions, partials and evidence

- **Exception:** Istio on Auto Mode. AWS demonstrates it but does not support it.
- **Exception:** DNS exfiltration. The node DNS proxy never blocks queries, and closing it would
  need Route 53 Resolver DNS Firewall with an allowlist that duplicates every FQDN policy.
- **Exception, under ADR 0004's data perimeter:** the S3 gateway endpoint policy stays open.
  Scoping it to the sandbox account must exempt AWS's ECR layer bucket, or image pulls break.
- **Partial:** pod to its own node. The policy agent always accepts it so kubelet probes work, even
  against an Admin deny. Team pods cannot use `hostNetwork`, and the kubelet requires
  authentication.
- **Partial:** the new-node race described above.
- **Partial:** FQDN rules hold an address only briefly. The policy agent admits a `domainNames`
  address for about 30 seconds after the pod's own lookup, then drops new connections to it until
  the pod looks it up again (TCP and UDP alike; probes under 30 s were accepted, over 30 s denied,
  increment 5's closing gate, #126). A lookup answered before the agent's DNS proxy attaches to a
  new pod teaches it nothing. A client that caches addresses and redials later is cut off:
  `cloudflared`'s first pod could not reach the edge for five minutes. So `cloudflared` names
  Cloudflare's published edge addresses by `ipBlock` instead; clients that resolve before each
  connection, such as Flux's controllers, keep FQDN rules. Production alternative: an egress proxy
  that allowlists by name.
- **AWS-managed:** IMDS. Auto Mode fixes the hop limit at 1, so pods cannot reach it.
- **Evidence.** `mise run evidence` (ADR 0010) starts a probe pod in a team namespace. The probe
  tries a cross-team call, IMDS, a platform namespace and a non-allowlisted FQDN, and records each
  failure next to the node's `DENY` lines. The probe runs meshed, so the cross-team call is
  dropped at port 15008. A fifth entry opens the network layer for that call and shows the
  mesh's `AuthorizationPolicy` refusing it, from ztunnel's log (curl exit 56 live, against 28 for
  a network-layer drop). The `PeerAuthentication` and the
  `AuthorizationPolicy`s are exported with the configuration.
- **First-session checks.** `scripts/mesh-check.sh` makes the probes check and the FQDN check below.
  Results of the closing gate (2026-12-12):
  - probes under `DefaultDeny` and under the allow-nothing `AuthorizationPolicy`: a meshed pod
    became Ready (`scripts/mesh-check.sh`); the persona checks under `DefaultDeny` were not run
  - FQDN policies alongside ztunnel's DNS capture: work (an allowed name answers, another times
    out; `scripts/mesh-check.sh`)
  - the Admin `Deny`/`Accept` ordering: priority alone decides, see above
    ([admin-rule-ordering.json](../../evidence/network-policy/admin-rule-ordering.json))
  - the CPU cost of event logs on a node: measured in the integration session, 3 to 4 millicores
  - Pod Identity credentials from an ambient pod: observed on 2026-12-22 (#153). The smoke Job's
    pod in `payments` received `AWS_CONTAINER_CREDENTIALS_FULL_URI` and
    `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`, and its caller was
    `assumed-role/k8sht-payments-payments/<session>`, with no retries, so the Admin rule's `Accept`
    admits the STS call for an opted-in namespace. Pods under another ServiceAccount and in
    `storefront` received no credentials
    ([pod-identity-caller-identity.json](../../evidence/aws/pod-identity-caller-identity.json)).
    Since #170 the `payments` service has replaced the Job: it makes the call at startup, and
    `mise run evidence` reads the caller identity from the running pod's log. The linked file is the
    Job's until the next run.
  - still unverified: SELinux on Bottlerocket with the chart defaults (not run)

## Considered Options

- **Network policy alone, with mTLS and L7 authorization as exceptions.** No privileged mesh
  namespace and one node cheaper (about $0.46 a session), but the hop from `cloudflared` to the app
  would travel in plaintext.
- **A Baseline-tier deny-all instead of the namespaced default deny.** It duplicates what Flux
  already writes, and scanners do not recognise the kind.
- **One blanket Admin `Accept` for platform namespaces** (AWS's pattern). Simple, but platform
  traffic would not be segmented at all.
- **`DefaultDeny` on the product pool only.** Platform DaemonSets run on product nodes too, so the
  split would not hold.
- **An Admin `Accept` on 15008 between enrolled namespaces.** Teams would not need to know about the
  port, but network policy would stop enforcing "both sides must allow" for meshed traffic.
- **Envoy Gateway.** One more component, outside the mesh.
- **`startupTaints` plus an untaint controller against the node race.** No AWS page confirms that
  Auto Mode honours `startupTaints`.
- **An Admin `Deny` to IMDS.** CIDR denies are unverified on this agent, and the rule would add
  nothing for ordinary pods.

As amended in increment 4 (#33), two of the bootstrap policies changed before the first build:

- **The Kyverno webhook's ingress** is a namespaced `NetworkPolicy` in the `kyverno` layer, not a
  `ClusterNetworkPolicy` from OpenTofu. The API server calls the webhook from control-plane ENIs in
  the cluster's private subnets, so the rule needs a CIDR peer on ingress, which a
  `ClusterNetworkPolicy` does not take. The `kyverno` namespace also does not exist when the `flux`
  unit runs. Flux applies the policy in the same reconcile as Kyverno's HelmRelease, before any
  Kyverno pod starts, and does not prune it, so the webhook stays reachable while `stop.sh` removes
  the layer.
- **Flux's egress** goes to GHCR (`ghcr.io` and its blob host) and Sigstore, not GitHub. Flux syncs
  the signed platform artifact from GHCR (ADR 0007), and verifying its keyless signature needs
  Sigstore. The OpenTofu policy also covers the bootstrap Job's namespace. Hosts that later
  components need, such as a chart registry, go into Flux-managed policies shipped with that
  component, so the OpenTofu set stays what bootstrap needs.
- **Flux's built-in policies are off** (`cluster.networkPolicy: false` on the FluxInstance). Their
  `allow-egress` lets every Flux pod reach anywhere, and network policies only add, so the host
  list above would limit nothing. Traffic inside `flux-system` is part of the OpenTofu Admin
  policy instead of a Flux-managed one: the `flux` Kustomization that would apply it needs that
  traffic to run at all. Flux's controllers take no ingress from outside the namespace until a
  component that needs it (metrics, webhook receivers) ships a policy for it.
