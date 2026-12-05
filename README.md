# k8s-hardening-test

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/QuantumDancer/k8s-hardening-test/badge)](https://scorecard.dev/viewer/?uri=github.com/QuantumDancer/k8s-hardening-test)

A security-hardened EKS blueprint, built with OpenTofu, Terragrunt, Flux and managed Argo CD, and
benchmarked against the OWASP Kubernetes Top 10 (2025) and the CIS EKS Auto Mode Benchmark. Every
control is either implemented and cited by ID, or recorded as an exception with a reason. The
cluster is ephemeral and built per session.

- [Wayfinder map (issue #1)](https://github.com/QuantumDancer/k8s-hardening-test/issues/1)
- [Coverage matrix](docs/coverage-matrix.md)
