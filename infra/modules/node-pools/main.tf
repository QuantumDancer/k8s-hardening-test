# The platform's own NodeClass and its two NodePools, beside the built-in `system` pool (ADR 0003).
# Every workload node comes from here: in the private subnets without a public IP, with its
# ephemeral storage encrypted by the per-session `node-storage` key, and tagged so the orphan
# check finds what Auto Mode launched.
#
# Vendor formats were checked against the EKS user guide (awsdocs/amazon-eks-user-guide, December
# 2026: automode/create-node-class.adoc for the NodeClass fields, automode/create-node-pool.adoc
# for the NodePool fields and the `eks.amazonaws.com/` labels, automode/auto-kms.adoc for
# `ephemeralStorage.kmsKeyID`) and hashicorp/terraform-provider-kubernetes (docs/index.md for the
# exec authentication, docs/resources/manifest.md for `kubernetes_manifest`).
#
# Controls: CIS-EKSAM-1.1.0 5.4.3, CIS-EKSAM-1.1.0 4.3.1, CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 3.0"
    }
  }
}

# The cluster comes from the `cluster` unit, never from this one: `kubernetes_manifest` needs the
# API at plan time, so its cluster cannot be created in the same apply (provider docs). The token
# comes from the provisioner profile, as kubectl's does (docs/session.md); the API version is the
# one `aws eks update-kubeconfig` writes for kubectl.
provider "kubernetes" {
  host                   = var.endpoint
  cluster_ca_certificate = base64decode(var.certificate_authority_data)
  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    args        = ["eks", "get-token", "--cluster-name", var.cluster_name, "--region", var.region, "--profile", var.aws_profile]
  }
}

locals {
  node_class_name = "k8sht"

  # What both pools launch: amd64 only, so images stay single-arch (ADR 0003), current-generation
  # c, m and r families (generation 5 and later, which leaves out the previous-generation c4, m4
  # and r4), sizes `large` to `2xlarge`.
  common_requirements = [
    { key = "kubernetes.io/arch", operator = "In", values = ["amd64"] },
    { key = "eks.amazonaws.com/instance-category", operator = "In", values = ["c", "m", "r"] },
    { key = "eks.amazonaws.com/instance-generation", operator = "Gt", values = ["4"] },
    { key = "eks.amazonaws.com/instance-size", operator = "In", values = ["large", "xlarge", "2xlarge"] },
  ]

  # How long Karpenter drains a node being deleted before it force-deletes what is left, budgets
  # and `do-not-disrupt` included, measured from the start of the deletion. Auto Mode applies 24
  # hours when a pool sets none (EKS user guide, automode/create-node-pool.adoc), and the field is
  # `spec.template.spec.terminationGracePeriod` of karpenter.sh/v1, a duration of `[0-9]+(s|m|h)`
  # (kubernetes-sigs/karpenter, designs/nodeclaim-termination-grace-period.md). A
  # PodDisruptionBudget that allows no disruption hung the first stop of increment 3 until the destroy's 10-minute
  # timeout; with this a blocked drain ends on its own in 5 minutes, well inside it. A backstop
  # beside stop.sh's removal of the Flux layers, which takes the budgets away first; it would also
  # override a budget in a production cluster, which is why a real setup would pick it per pool
  # and workload. Changing it replaces the pool's nodes (drift), which a session accepts.
  termination_grace_period = "5m"

  # Both pools: at most 8 vCPU each, so a runaway Deployment cannot scale a sandbox bill up, and
  # idle or underused nodes go away a minute after they become so.
  common_pool_spec = {
    limits = { cpu = "8" }
    disruption = {
      consolidationPolicy = "WhenEmptyOrUnderutilized"
      consolidateAfter    = "1m"
    }
  }
}

# ---------------------------------------------------------------------------------------------
# The network policy controller
# ---------------------------------------------------------------------------------------------

# The ConfigMap that switches on Auto Mode's network policy controller: without it no policy is
# enforced, `ClusterNetworkPolicy` and `ApplicationNetworkPolicy` included (EKS user guide,
# automode/auto-configure-networking.adoc, "Step 1: Enable Network Policy Controller": a ConfigMap
# `amazon-vpc-cni` in `kube-system` with `enable-network-policy-controller: "true"`). The name and
# namespace are fixed by AWS. Created, not adopted: a new Auto Mode cluster has no such ConfigMap,
# and an apply that finds one fails instead of overwriting what someone else put there.
#
# Controls: CIS-EKSAM-1.1.0 4.3.1, CIS-EKS-2.1.0 4.3.1, CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07
resource "kubernetes_config_map_v1" "network_policy_controller" {
  metadata {
    name      = "amazon-vpc-cni"
    namespace = "kube-system"
  }
  data = {
    "enable-network-policy-controller" = "true"
  }
}

# ---------------------------------------------------------------------------------------------
# The NodeClass
# ---------------------------------------------------------------------------------------------

# Nodes go only into the cluster's private subnets, selected by ID rather than by tag so no
# similarly tagged subnet elsewhere in the account can match, and never get a public IP, whatever
# a subnet's default says (CIS-EKSAM-1.1.0 5.4.3). The cluster security group is the one EKS
# creates; the node role already has its access entry, which EKS created with the cluster.
#
# `role` is immutable: the API rejects a change with "immutable field changed", so changing it on
# a running session needs `-replace=kubernetes_manifest.node_class` (seen live in #69). Nothing
# replaces it by itself, because the role does not change within a session.
#
# The `tags` go onto the instances, volumes and network interfaces Auto Mode launches; the
# cluster role's `tag-auto-mode-resources` policy (cluster unit) is what lets it apply them.
#
# `networkPolicy: DefaultDeny` makes a pod that no policy selects send and receive nothing,
# including in the window before its own policies load; `networkPolicyEventLogs: Enabled` makes the
# node's network policy agent log every ACCEPT and DENY decision to
# /var/log/aws-routed-eni/network-policy-agent.log, which is the evidence for the segmentation
# and the way to find an allow that is missing (ADR 0011; EKS user guide,
# automode/auto-configure-networking.adoc and automode/create-node-class.adoc, "Network policy
# event logs"). The agent reads both at node boot, so a node launched before this applies keeps
# `DefaultAllow`; sessions are rebuilt, so nothing migrates. Both pools share this class, so the
# `platform` and the `product` pool are covered, DaemonSets on product nodes included. The
# built-in `system` pool keeps AWS's own NodeClass without `DefaultDeny` (a gap the coverage
# matrix records).
#
# The class depends on the ConfigMap below: a node that booted into `DefaultDeny` with the policy
# controller still off blocks DNS for every pod and no policy can allow it (EKS user guide,
# automode/auto-net-pol.adoc, "Using DefaultDeny with CoreDNS").
#
# Controls: CIS-EKSAM-1.1.0 4.3.1, CIS-EKS-2.1.0 4.3.1, CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07
resource "kubernetes_manifest" "node_class" {
  manifest = {
    apiVersion = "eks.amazonaws.com/v1"
    kind       = "NodeClass"
    metadata   = { name = local.node_class_name }
    spec = {
      role                       = var.node_role_name
      subnetSelectorTerms        = [for id in var.private_subnet_ids : { id = id }]
      securityGroupSelectorTerms = [{ id = var.cluster_security_group_id }]
      advancedNetworking         = { associatePublicIPAddress = false }
      ephemeralStorage           = { kmsKeyID = var.node_storage_key_arn }
      networkPolicy              = "DefaultDeny"
      networkPolicyEventLogs     = "Enabled"
      tags = {
        project = "k8s-hardening-test"
        unit    = var.unit
      }
    }
  }

  depends_on = [kubernetes_config_map_v1.network_policy_controller]
}

# ---------------------------------------------------------------------------------------------
# The NodePools
# ---------------------------------------------------------------------------------------------

# `platform`: On-Demand only, and tainted, so only platform workloads that tolerate the taint land
# there (ADR 0003). Deleting a pool drains and terminates its nodes before the NodeClass goes, so
# both pools depend on it.
resource "kubernetes_manifest" "platform_pool" {
  manifest = {
    apiVersion = "karpenter.sh/v1"
    kind       = "NodePool"
    metadata   = { name = "platform" }
    spec = merge(local.common_pool_spec, {
      template = {
        spec = {
          nodeClassRef           = { group = "eks.amazonaws.com", kind = "NodeClass", name = local.node_class_name }
          terminationGracePeriod = local.termination_grace_period
          taints                 = [{ key = "k8s-hardening-test/pool", value = "platform", effect = "NoSchedule" }]
          requirements = concat(local.common_requirements, [
            { key = "karpenter.sh/capacity-type", operator = "In", values = ["on-demand"] },
          ])
        }
      }
    })
  }

  depends_on = [kubernetes_manifest.node_class]
}

# `product`: shared by both product teams, Spot and On-Demand, so team workloads run cheaply (ADR
# 0003). Dedicated pools per team are an exception for cost.
resource "kubernetes_manifest" "product_pool" {
  manifest = {
    apiVersion = "karpenter.sh/v1"
    kind       = "NodePool"
    metadata   = { name = "product" }
    spec = merge(local.common_pool_spec, {
      template = {
        spec = {
          nodeClassRef           = { group = "eks.amazonaws.com", kind = "NodeClass", name = local.node_class_name }
          terminationGracePeriod = local.termination_grace_period
          requirements = concat(local.common_requirements, [
            { key = "karpenter.sh/capacity-type", operator = "In", values = ["spot", "on-demand"] },
          ])
        }
      }
    })
  }

  depends_on = [kubernetes_manifest.node_class]
}
