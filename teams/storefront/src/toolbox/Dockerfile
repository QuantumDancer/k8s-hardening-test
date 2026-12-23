# Controls: OWASP-K8S-2025 K04
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# The upgrade takes fixes that no base release holds yet (busybox in 3.25.1), which Trivy blocks on.
# Package versions float, as Alpine drops old ones; the attested SBOM records them.
RUN apk upgrade --no-cache && apk add --no-cache curl
# A number, so that the kubelet can verify `runAsNonRoot`.
USER 65532:65532
