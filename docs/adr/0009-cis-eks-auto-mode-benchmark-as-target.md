# CIS EKS Auto Mode Benchmark v1.1.0 is the target, with a v2.1.0 delta

The blueprint targets the **CIS Amazon EKS Auto Mode Benchmark v1.1.0**, the benchmark CIS
publishes for the compute model chosen in ADR 0003. Code comments and the coverage matrix cite its
controls. The better-known **CIS Amazon EKS Benchmark v2.1.0** appears only in a short delta section
of the matrix: the rows where it asks for something the Auto Mode benchmark does not. Those are
2.1.1 (control-plane logging), the twelve §3 kubelet controls (AWS-managed on Auto Mode), and the §4
checks whose substance differs, such as 4.1.1 (`cluster-admin` bindings rather than
`AmazonEKSClusterAdminPolicy` holders) and 4.3.1 (VPC CNI rather than Auto Mode network policy).
The delta keeps the standard-EKS view, which is the transferable lesson. It also gives the
control-plane logging built for OWASP K10 a CIS anchor, which the Auto Mode benchmark lacks.

The two benchmarks share their control IDs in §4 and §5, but a few checks differ under the same
ID, and IDs have already drifted between editions (v1.8.0 to v2.0.0). Every citation therefore names
the benchmark and edition: `CIS-EKSAM-1.1.0 4.2.1` for the target and `CIS-EKS-2.1.0 2.1.1` for a
delta row. A bare `CIS 5.4.1` is not used.

No scanner supports either benchmark. kube-bench and Kubescape stop at v1.8.0. The target was
chosen for fit, not for tool support. Tool output against v1.8.0 still counts as **evidence**
through an ID crosswalk. That crosswalk is close to identity for §4 and §5: only v1.8.0's
5.4.4/5.4.5 merge into one 5.4.4. How it is built belongs to the evidence tooling decision.

Both editions are pinned. Moving to a newer CIS release is a deliberate change of its own that
re-checks every cited ID, like a Kubernetes version bump.

## Considered Options

- **CIS EKS v2.1.0 only**: the edition most teams on standard EKS know. On Auto Mode, its twelve
  §3 kubelet controls all become AWS-managed claims to defend, and its 4.1.1 flags the
  `platform-elevated` binding that ADR 0002 deliberately uses for elevation.
- **CIS EKS v1.8.0**: the newest edition kube-bench and Kubescape score, but it targets Kubernetes
  1.32–1.34. The cluster runs 1.34–1.37 (ADR 0005), and EKS standard support starts at 1.35.
- **Both benchmarks in full**: two matrices of 34 and 47 rows that are mostly identical, for little
  more than the delta already shows.
