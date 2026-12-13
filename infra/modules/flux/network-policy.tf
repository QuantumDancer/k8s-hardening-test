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
  dns_address = cidrhost(var.service_ipv4_cidr, 10)

  # Where a pod reaches the API server: the control-plane ENIs in the private subnets, and the
  # `kubernetes` Service's ClusterIP, the first host of the Service CIDR. In-cluster clients dial
  # the ClusterIP, and the policy agent judges egress on that address before it is translated to
  # an ENI: the first live start under DefaultDeny (#110) logged every bootstrap call to
  # `172.20.0.1:443` as `Verdict DENY ... Tier DEFAULT` while the subnet CIDRs alone were allowed.
  api_server_networks = concat(var.api_server_cidrs, ["${cidrhost(var.service_ipv4_cidr, 1)}/32"])

  flux_namespaces = ["flux-system", "flux-operator-bootstrap"]

  # What Flux reaches outside the cluster, besides the API server, and why:
  # - ghcr.io and pkg-containers.githubusercontent.com: the platform artifact (an OCI artifact in
  #   a public GHCR package, ADR 0007), the Flux Operator chart and the Kyverno chart (both
  #   `OCIRepository`s), and the blob host GHCR redirects layer downloads to.
  # - tuf-repo-cdn.sigstore.dev and rekor.sigstore.dev: cosign keyless verification of the
  #   artifact and the charts, which fetches Sigstore's trusted root and checks the transparency
  #   log.
  # Hosts that later components need go into Flux-managed policies shipped with the component,
  # not here.
  flux_egress_hosts = [
    "ghcr.io",
    "pkg-containers.githubusercontent.com",
    "tuf-repo-cdn.sigstore.dev",
    "rekor.sigstore.dev",
  ]
}

# No FQDN rule (which relies on the node's DNS proxy seeing the lookup) can ever match without
# this one. The EKS user guide applies it before setting `DefaultDeny` for the same reason.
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

# The API server rule names the private-subnet CIDRs, which also hold every pod address, so it
# admits more than the API server on 443; what a pod can reach inside the subnets is bounded by the
# other policies (a team namespace cannot, the Admin `Deny` takes it).
#
# The traffic inside `flux-system` is here, not in a namespaced policy, because the `flux`
# Kustomization that would apply one needs exactly this traffic to run.
#
# `ingress` takes a namespace, not a CIDR, so this is all the policy admits into `flux-system`
# ("cluster-scoped ingress rules accept only namespaces and pods, not CIDRs, although
# cluster-scoped egress rules do accept networks", EKS user guide, agents/agents-networking.adoc):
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
