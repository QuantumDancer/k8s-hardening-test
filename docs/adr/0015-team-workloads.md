# Team workloads: a Next.js storefront, a Go payments service, and a toolbox for evidence

The two **product teams** deploy one service each. The services are minimal and written for this
repo, so every control in the **tenancy contract** has a real subject without the apps turning into
a product of their own.

- **`storefront`** is a fullstack Next.js app with `output: 'standalone'` on distroless
  `nodejs22-debian12:nonroot`, pinned by digest. Its catalogue is static data in the app. Checkout
  is a server-side handler that calls `payments` `POST /charges` inside the cluster, so the browser
  only ever talks to `storefront`. It publishes `storefront.<test-domain>` through its `HTTPRoute`
  (ADR 0006). The root filesystem is read-only, with one `emptyDir` mounted at `.next/cache`: the
  only writable path, which needs no PVC.
- **`payments`** is a Go service on distroless `static-debian12:nonroot`, pinned by digest, with
  `POST /charges`, `GET /charges/{id}` and `POST /charges/{id}/refund`. It has no `HTTPRoute`. It
  stores charges in one on-demand DynamoDB table that OpenTofu creates and destroys per session,
  reached through the opt-in Pod Identity association scoped to `payments` (ADR 0006), and an
  `ApplicationNetworkPolicy` FQDN egress rule to `dynamodb.<region>.amazonaws.com` (ADR 0011).
- **Waypoint authorization** (ADR 0011): `storefront`'s principal may `POST /charges` and
  `GET /charges/*`. Nobody may refund. No back-office caller is modelled, so refund exists to be
  denied, and the denied call is the L7 **evidence**.

`teams/<team>/src/` holds one service each (ADR 0007). Both images are built from multi-stage
Dockerfiles with `docker buildx --output type=oci`, which gives the OCI layout ADR 0012's pipeline
scans and attests. pnpm and the Go toolchain come through mise (ADR 0008). The PVC quota stays at
zero, and no app needs a credential beyond mesh identity and Pod Identity, so ASCP stays unbuilt
(ADR 0013).

## The test attestation

The test stage runs unit tests only. `storefront` runs Vitest with its JSON reporter, with
`payments` mocked. `payments` runs `go test -json ./...` against an in-memory fake of its store.
For each, a jq step maps the output to the in-toto `test-result/v0.1` predicate, so `publish.yml`
signs the same shape for both teams (ADR 0012). Browser tests, DynamoDB Local and container smoke
tests are left out: they would add service containers to CI for checks that the running cluster
and `mise run evidence` already make.

## The toolbox

Distroless images have no shell, but four of the five Falco triggers chosen in the runtime
detection decision need shell tools: a terminal shell, reading `/etc/shadow`, Find AWS Credentials
(which matches `grep`/`find` command lines), and the API server call. `storefront`'s pipeline
therefore also builds a **toolbox** image (busybox and curl) from `teams/storefront/src/toolbox/`,
attested like any team image. `mise run evidence`, under **elevation**, attaches it to the running
`storefront` pod as a `kubectl debug` ephemeral container and fires all five triggers. The toolbox
shares the pod's network namespace, so its calls carry `storefront`'s mesh identity, and the same
container makes the refund call the waypoint denies. Argo CD never deploys it.

This also tests something else: PSA `restricted` and image admission must hold for ephemeral
containers too.

TODO: three facts are unverified and are checked first in implementation:
- whether Kyverno's `ImageValidatingPolicy` covers the `pods/ephemeralcontainers` subresource. If
  not, that is a finding in its own right and may become an **exception**.
- whether "Terminal shell in container" fires from a scripted `-it` session.
- whether ADR 0012's "team's own GHCR path" rule admits the `storefront/toolbox` sub-path.

## Considered Options

- **Reusing Spyglass** (the `../grafana-cloud-test` shop): rejected. It brings a JVM image with a
  large SBOM and noisy scans, Postgres (a PVC or RDS), and observability instrumentation unrelated
  to any control.
- **A Go HTML handler for `storefront`**: rejected as an unrealistic storefront. A React-only
  frontend would have forced `payments` to be exposed to the browser.
- **React Router v7 framework mode**: smaller, and it writes nothing to disk. Next.js won because it
  is the common choice, which helps transfer to the workplace. Its CVE history also gives the
  vulnerability attestation and the scheduled rescan something real to catch.
- **RDS instead of DynamoDB**: slower to create and destroy, it needs a subnet group, and it costs
  per hour. IAM authentication would teach little that Pod Identity on DynamoDB doesn't.
- **A fake payment-provider API key**: would justify building ASCP, but a credential invented only
  for that, in a public repo, is a liability (ADR 0013).
- **An attack-simulation subcommand in the app**: puts attack code in a production image and still
  cannot fire the shell and Find AWS Credentials rules, which match process names.
- **A shell in the app image**: makes every trigger trivial, but contradicts the minimal-image
  practice the blueprint shows.

As amended in increment 7's grilling (#36), two pieces come forward from the team workloads
increment, because image admission needs them:

- **`payments`** starts as a minimal Go service: a health endpoint, and its STS caller identity
  logged at startup. It replaces the Pod Identity smoke Job, whose `aws-cli` image admission would
  reject. The charge API, DynamoDB and the waypoint follow in increment 8 (#37).
- **The toolbox** is built now. The segmentation probe runs in the team namespaces, where admission
  rejects its `curl` and `pause` images, so the toolbox becomes its client and `payments` its
  target. The toolbox may therefore also run as a short-lived probe pod, not only as an ephemeral
  container. It is still never part of a team's deploy manifests. The alternative, a policy
  exemption in a team namespace, would weaken the rule being shown. The toolbox has no unit tests:
  its test attestation records a smoke test that its tools run as non-root.

As built in increment 7 (#167), the toolbox is Alpine, pinned by digest, with `apk upgrade` and
`curl` on top, running as UID 65532. The `curlimages/curl` image and the newest Alpine release both
carried a fixable HIGH busybox finding, which the Trivy gate blocks. So package versions float:
two builds of one source can differ, and the attested SBOM records what each holds. Pinning them
is no alternative, because Alpine removes old versions from its repositories. A finding that the
rescan reports against the toolbox is fixed by a rebuild, which a change under its source
directory or a dispatch by hand starts (ADR 0012). The smoke test runs each tool under the team pod rules, from a throwaway
registry pinned by digest, because Docker cannot load an OCI layout.
