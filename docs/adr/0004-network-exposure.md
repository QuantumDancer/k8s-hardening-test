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
policy (one-time PIN to the owner's email, and the workstation IP). The tunnel forwards to one
platform-owned Gateway API gateway, Istio's own implementation (ADR 0011), where product teams attach `HTTPRoute`s for their own hostnames
only; they may not create `LoadBalancer` Services, Ingresses or Gateways. `cloudflared` is a plain
Deployment that Flux reconciles; OpenTofu creates the tunnel, its routing rules, the DNS record and
the Access application per session, with a scoped Cloudflare API token that never enters the
cluster. The tunnel token reaches `cloudflared` as a write-only, tofu-written `Secret` read with
`--token-file` (ADR 0013). `CIS-EKSAM-1.1.0 5.4.4` (TLS on load balancer listeners) becomes an exception, because there are no
AWS load balancers. Cloudflare sees traffic in plaintext; the hop from `cloudflared` to the app is
encrypted by the service mesh, not by the tunnel.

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
