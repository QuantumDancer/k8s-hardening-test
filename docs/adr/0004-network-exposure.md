# Public API endpoint for the workstation, NAT egress, ingress only through Cloudflare Tunnel

The EKS API endpoint is public and private, with the public side limited to the **workstation**'s
egress IP (`publicAccessCidrs`, looked up at apply time, never committed). Nodes use the private
endpoint. This implements `CIS-EKSAM-1.1.0 5.4.1`; 5.4.2 (private-only endpoint) is an **exception**: a real
company would reach a private endpoint over VPN or Direct Connect, and this experiment has no such
network. The managed Argo CD capability keeps its public hosted endpoint behind Identity Center
sign-in with MFA for the same reason.

The VPC spans 2 AZs, the minimum EKS accepts; nothing here needs a quorum across 3. Nodes run only
in private subnets without public IPs (`CIS-EKSAM-1.1.0 5.4.3`), pinned there by the NodeClass. Egress goes
through one NAT gateway in one AZ, plus the free S3 gateway endpoint. Egress is restricted inside
the cluster by FQDN network policies (ADR 0011), not at the network
edge.

Nothing in AWS accepts inbound traffic from the internet. Published applications are reached
only through a Cloudflare Tunnel on the owner's test domain: `cloudflared` makes outbound
connections to Cloudflare's edge, which terminates visitor TLS and enforces a Cloudflare Access
policy (one-time PIN to the owner's email, and the workstation's IPv4 address or, when it has
one, its IPv6 /64, since a dual-stack browser reaches Access over IPv6). The tunnel forwards to one
platform-owned Gateway API gateway, Istio's own implementation (ADR 0011), where product teams attach `HTTPRoute`s for their own hostnames
only; they may not create `LoadBalancer` Services, Ingresses or Gateways. `cloudflared` is a plain
Deployment that Flux reconciles; OpenTofu creates the tunnel, its routing rules, the DNS record and
the Access application per session, with a scoped Cloudflare API token that never enters the
cluster. The tunnel token reaches `cloudflared` as a write-only, tofu-written `Secret` read with
`--token-file` (ADR 0013). `CIS-EKSAM-1.1.0 5.4.4` (TLS on load balancer listeners) becomes an exception, because there are no
AWS load balancers. Cloudflare sees traffic in plaintext; inside the cluster, the hop from
`cloudflared` to the Gateway is TLS through the in-cluster **ingress CA**, and the hop from the
Gateway to the app is mesh mTLS (ADR 0018).

## Considered Options

- **Private-only API endpoint behind Client VPN** (~$0.15/h, certificates, a VPN client): what a
  company would run, but it builds the corporate network this experiment lacks. Bastions, EC2
  Instance Connect Endpoint and Verified Access are unproven for the EKS API, and CloudShell cannot
  run OpenTofu from the workstation.
- **Interface VPC endpoints instead of NAT**: about seven endpoints across 2 AZs cost three times
  the NAT gateway, every image would need an ECR pull-through cache, and Flux could not reach
  GitHub.
- **NAT plus interface endpoints with endpoint policies**, as a data perimeter against OWASP K08
  (cluster-to-cloud lateral movement): the strongest option, recorded as a cost exception, like AWS
  Network Firewall.
- **One shared, internet-facing ALB through Auto Mode's Gateway API**, restricted to the
  workstation IP: exercises `CIS-EKSAM-1.1.0 5.4.4` with an ACM certificate, but needs a public listener in the
  VPC and a hosted zone and certificate in AWS. The tunnel leaves nothing in AWS listening.
- **A load balancer per product team**: twice the cost, and teams would own AWS-facing
  configuration.
- **A community Cloudflare Kubernetes operator or Gateway API controller**: lets teams publish
  hostnames themselves, but holds a Cloudflare API token inside the cluster and comes from a small
  third-party project, the pattern OWASP K04 and K08 warn about.

As amended in increment 5 (#34), the platform publishes too, and the tunnel is wired as follows:

- **The Flux Web UI is published at `flux.<test-domain>`**, read-only and anonymous, with
  Cloudflare Access as its only authentication. It runs standalone (the flux-operator chart in
  server-only mode) in its own mesh-enrolled platform namespace, not inside the Flux Operator in
  `flux-system`, which is outside the mesh and bound to cluster-admin; the Flux Operator's built-in
  UI is switched off. The anonymous identity is bound to a role that reads Flux's API groups only: no
  `Secret`s, no `ConfigMap`s, no actions. The UI server's own service account does not keep the
  chart's role, which read every resource and could impersonate any user or group, so
  `system:masters` too; no chart value turns that role off, so a Flux post-renderer deletes it. The
  account may impersonate only the anonymous identity, and reads with its own rights only what the
  dashboard summarises without exposing it (Flux objects, Nodes, Pods, Jobs, Namespaces), never a
  `Secret` or a `ConfigMap`. The post-renderer also sets `flux-system` as the UI's Flux namespace,
  where the server would otherwise look for Flux in its own. Network policy and an
  `AuthorizationPolicy` admit only the Gateway's mesh identity, so Access is the only way in. The
  production alternative is OIDC against the company's identity provider, with groups mapped to
  RBAC and actions enabled. OIDC through Cloudflare Access for SaaS was rejected here: it needs a
  second tofu-written workload secret (against ADR 0013) and RBAC keyed on an email, a second
  identity model beside Identity Center.
- **Hostnames are listed, not wildcarded.** The test domain also serves other purposes, so the
  DNS records, tunnel routes and Access destinations are created per published hostname from an
  explicit list, and the Gateway has one listener per hostname. Publishing one more hostname
  therefore touches four files, which have to change together:
  1. the `hostnames` list of the `tunnel` unit (`infra/modules/tunnel/variables.tf`);
  2. a listener on the Gateway (`platform/ingress/gateway/gateway.yaml`);
  3. that listener's certificate (`platform/ingress/gateway/certificates.yaml`);
  4. the Gateway's egress to the namespace on 15008 (`platform/ingress/gateway/networkpolicy.yaml`).

  The published namespace then opens its own ingress from the Gateway and its
  `AuthorizationPolicy`, and `test/ingress.bats` counts the listeners.
- **The Cloudflare resources live in their own unit**, destroyed after the cluster, so the tunnel
  has no live connections when it is deleted. The `flux` unit is dropped from state at teardown
  (ADR 0007) and cannot own anything outside the cluster. Only OpenTofu creates Cloudflare
  resources, so the orphan check does not search Cloudflare.
- **The Gateway's Service is `ClusterIP`.** Istio would otherwise create a `LoadBalancer` Service,
  which Auto Mode turns into an AWS load balancer.
