# EKS Auto Mode for compute

The cluster runs on EKS Auto Mode rather than managed node groups or self-managed Karpenter. Auto
Mode gives the strictest node defaults with nothing to build: Bottlerocket with SELinux enforcing
and a read-only root, IMDSv2 locked to hop limit 1, no SSH or SSM, a minimal node role, and the
CNI, CoreDNS, EBS CSI, load balancer controller, Pod Identity agent and Karpenter running off
cluster. Its fee (+12 % of EC2) costs cents per session, while self-managed Karpenter would need
always-on node-group capacity to host its controller.

Two trade-offs a reader would not expect from a hardening blueprint are accepted. First, the
`CIS-EKS-2.1.0` §3 worker-node (kubelet) controls become **AWS-managed** in the coverage matrix, backed by
scan evidence, because Auto Mode exposes none of those kubelet settings; no customer-configured
node is added just to exercise them. Second, the CNI cannot be replaced, so Cilium and Calico are
out. Segmentation uses the built-in network policy support (`NetworkPolicy`,
`ClusterNetworkPolicy`, FQDN `ApplicationNetworkPolicy`, NodeClass default-deny); L7 policy and
pod-to-pod encryption are left to the segmentation decision, where Istio ambient is a candidate
that layers on top of the built-in CNI.

The platform defines its own NodeClass and two NodePools beside the built-in `system` pool: a
tainted `platform` pool (On-Demand) and a `product` pool shared by both product teams (Spot and
On-Demand), amd64 only. Dedicated nodes per product team are an **exception** for cost.

## Considered Options

- **Managed node groups (AL2023 or Bottlerocket)**: customer-owned kubelet settings make `CIS-EKS-2.1.0` §3
  "implemented", and the CNI is replaceable, at the cost of launch templates, add-on lifecycle and
  a node role to harden and tear down every session.
- **Mixed mode** (Auto Mode plus one small AL2023 node group for `CIS-EKS-2.1.0` §3): adds a second node
  lifecycle and a node less hardened than the rest, only to show configurable controls.
- **Built-in `general-purpose` pool**: cannot be modified, so it cannot carry default-deny, a
  customer-managed key for ephemeral storage, or the tags the teardown orphan check relies on.
- **Graviton or t-family instances**: slightly cheaper, but Graviton means multi-arch images,
  which complicates signing and admission verification.
