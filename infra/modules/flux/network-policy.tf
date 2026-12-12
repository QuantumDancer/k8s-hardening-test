# The two Admin `ClusterNetworkPolicy`s Flux needs before it can fetch anything else (ADR 0011, as
# amended in increment 4). The NodeClass sets `DefaultDeny` (node-pools unit), so from the first pod
# on, a pod that no policy selects sends and receives nothing; the bootstrap would hang on its first
# DNS lookup. Everything else the platform needs arrives through Flux, so these are exactly the
# rules that let Flux get there. They are applied before the bootstrap module (`depends_on` in
# main.tf), and, like the rest of this unit, die with the cluster.
#
# Vendor formats were checked against the EKS user guide (awsdocs/amazon-eks-user-guide, December
# 2026): automode/auto-configure-networking.adoc for the `ClusterNetworkPolicy` shape (Admin tier,
# `subject.namespaces`, `egress[].to[]` with `networks`, `ports[].portNumber`, DNS rule),
# agents/agents-network-policies.adoc for `domainNames` in an Admin egress rule and agents/
# agents-networking.adoc for "cluster-scoped ingress rules accept only namespaces and pods, not
# CIDRs, although cluster-scoped egress rules do accept networks", automode/auto-net-pol.adoc for
# the DNS address (the `.10` of the Service CIDR: Auto Mode runs CoreDNS on every node and creates
# no `kube-dns` Service), and Flux's documented default policies (fluxcd/website,
# flux-e2e.md) for what `cluster.networkPolicy` would otherwise add.
#
# Why both policies are `Accept` and select addresses or namespaces by name: the platform's Admin
# `Deny` (team namespaces to platform namespaces) and these `Accept`s never match the same
# traffic, so the result would not depend on the order. The agent evaluates by priority alone,
# whatever the action (measured at the closing gate, ADR 0011), and these `Accept`s sit at 10 and
# 20, ahead of the `Deny` at 40.
#
# Controls: CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07

locals {
  # The address every pod's resolver points at. `.10` of the Service CIDR, not looked up: EKS
  # picks the CIDR, the cluster unit outputs it, and the doc derives the address the same way.
  dns_address = cidrhost(var.service_ipv4_cidr, 10)

  # Where a pod reaches the API server: the control-plane ENIs in the private subnets, and the
  # `kubernetes` Service's ClusterIP, the first host of the Service CIDR. In-cluster clients dial
  # the ClusterIP, and the policy agent judges egress on that address before it is translated to
  # an ENI: the first live start under DefaultDeny (#110) logged every bootstrap call to
  # `172.20.0.1:443` as `Verdict DENY ... Tier DEFAULT` while the subnet CIDRs alone were allowed.
  api_server_networks = concat(var.api_server_cidrs, ["${cidrhost(var.service_ipv4_cidr, 1)}/32"])

  # The two namespaces the bootstrap runs in. The policy selects them by name so that it applies
  # to the pods as soon as they exist, and the namespaces need not exist when it is applied.
  flux_namespaces = ["flux-system", "flux-operator-bootstrap"]

  # What Flux reaches outside the cluster, besides the API server, and why:
  # - ghcr.io and pkg-containers.githubusercontent.com: the platform artifact (an OCI artifact in
  #   a public GHCR package, ADR 0007), the Flux Operator chart and the Kyverno chart (both
  #   `OCIRepository`s), and the blob host GHCR redirects layer downloads to.
  # - tuf-repo-cdn.sigstore.dev and rekor.sigstore.dev: cosign keyless verification of the
  #   artifact and the charts, which fetches Sigstore's trusted root and checks the transparency
  #   log.
  # This list is a first answer, confirmed or corrected from the node's `DENY` lines in the first
  # live session (#110). Hosts that later components need go into Flux-managed policies shipped
  # with the component, not here.
  flux_egress_hosts = [
    "ghcr.io",
    "pkg-containers.githubusercontent.com",
    "tuf-repo-cdn.sigstore.dev",
    "rekor.sigstore.dev",
  ]
}

# DNS from every pod to the node DNS address, TCP and UDP 53. Without it no name resolves under
# `DefaultDeny`, and no FQDN rule (which relies on the node's DNS proxy seeing the lookup) can
# ever match. The EKS user guide applies this policy before setting `DefaultDeny` for the same
# reason.
resource "kubernetes_manifest" "dns" {
  manifest = {
    apiVersion = "networking.k8s.aws/v1alpha1"
    kind       = "ClusterNetworkPolicy"
    metadata   = { name = "platform-dns" }
    spec = {
      tier     = "Admin"
      priority = 10
      subject  = { namespaces = { matchLabels = {} } }
      egress = [{
        name   = "allow-dns"
        action = "Accept"
        to     = [{ networks = ["${local.dns_address}/32"] }]
        ports = [
          { portNumber = { protocol = "UDP", port = 53 } },
          { portNumber = { protocol = "TCP", port = 53 } },
        ]
      }]
    }
  }
}

# Flux's own traffic, for `flux-system` and the bootstrap Job's namespace:
#
# - Egress to the API server on TCP 443: the control-plane network interfaces are in the private
#   subnets, so the rule names those CIDRs. They also hold every pod address, so it admits more
#   than the API server on 443; what a pod can reach inside the subnets is bounded by the other
#   policies (a team namespace cannot, the Admin `Deny` takes it).
# - Egress to the hosts above on TCP 443.
# - Traffic inside `flux-system`, both directions: kustomize-controller, helm-controller and
#   notification-controller fetch artifacts from source-controller (TCP 9090) and send events to
#   notification-controller (TCP 9690), and the Flux Operator talks to the controllers. This is
#   here, not in a namespaced policy, because the `flux` Kustomization that would apply one needs
#   exactly this traffic to run. Flux's built-in policies, which would carry it (an `allow-egress`
#   that also allows egress to everywhere), are switched off in the FluxInstance
#   (`cluster.networkPolicy: false`); they would make the host list above meaningless.
#
# `ingress` takes a namespace, not a CIDR, so this is all the policy admits into `flux-system`:
# the kubelet's probes are accepted by the agent on its own, and Flux receives no webhooks and
# serves no metrics yet. A later component that needs to reach Flux brings its own policy.
resource "kubernetes_manifest" "flux_bootstrap" {
  manifest = {
    apiVersion = "networking.k8s.aws/v1alpha1"
    kind       = "ClusterNetworkPolicy"
    metadata   = { name = "platform-flux-bootstrap" }
    spec = {
      tier     = "Admin"
      priority = 20
      subject = {
        namespaces = {
          matchExpressions = [{
            key      = "kubernetes.io/metadata.name"
            operator = "In"
            values   = local.flux_namespaces
          }]
        }
      }
      egress = [
        {
          name   = "allow-api-server"
          action = "Accept"
          to     = [{ networks = local.api_server_networks }]
          ports  = [{ portNumber = { protocol = "TCP", port = 443 } }]
        },
        {
          name   = "allow-ghcr-and-sigstore"
          action = "Accept"
          to     = [{ domainNames = local.flux_egress_hosts }]
          ports  = [{ portNumber = { protocol = "TCP", port = 443 } }]
        },
        {
          name   = "allow-flux-system"
          action = "Accept"
          to     = [{ namespaces = { matchLabels = { "kubernetes.io/metadata.name" = "flux-system" } } }]
        },
      ]
      ingress = [{
        name   = "allow-flux-system"
        action = "Accept"
        from   = [{ namespaces = { matchLabels = { "kubernetes.io/metadata.name" = "flux-system" } } }]
      }]
    }
  }
}
