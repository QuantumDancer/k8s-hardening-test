# TLS from `cloudflared` to the Gateway through an in-cluster CA

Every hop inside the cluster is encrypted, so that traffic between nodes cannot be read if the
provider's network is compromised. The mesh cannot cover the hop from `cloudflared` to the shared
Gateway: Istio labels its generated Gateway pod `istio.io/dataplane-mode: none`, gateway proxies
have no inbound HBONE listener, and upstream rejects enrolling ingress gateways (istio#54824). A
meshed `cloudflared` therefore reaches the Gateway in plaintext, and the "mTLS from `cloudflared`
on" that ADR 0004 and ADR 0011 promised did not hold.

The Gateway terminates TLS on that hop instead. cert-manager creates the **ingress CA** in the
cluster at the start of each **session**: a SelfSigned `ClusterIssuer` issues the CA `Certificate`,
whose key cert-manager generates, and a CA `ClusterIssuer` signs with it. Each Gateway listener
gets its own certificate for its public hostname. `cloudflared` sends the public hostname as SNI
(`match_sn_ito_host`), so Istio still picks one listener per hostname, and verifies the Gateway
against the CA (`ca_pool`). It gets the CA certificate from a client-auth-only `Certificate` of its
own namespace, of which it mounts only `ca.crt`. The CA key never leaves the cluster and is never in
tofu state or Git (ADR 0013). The Gateway's onward hop to the app stays mesh mTLS.

Cloudflare reads the traffic by design: its edge terminates visitor TLS and acts as the WAF, and
Access needs the HTTP request to check the one-time PIN and the workstation IP.

Legend for the diagrams:

```
  ====>   encrypted (TLS or mTLS)
  ---->   plaintext on the pod network
  ::::>   plaintext on loopback (stays inside one pod)
  [ X ]   X can read the HTTP content
```

The chosen path:

```
 Workstation                Cloudflare edge                 EKS cluster
 ───────────                ───────────────                 ───────────
 [Browser] ==TLS==> [Cloudflare: TLS ends here,  ==tunnel==> [cloudflared]   ns cloudflared (mesh)
                     Access checks PIN + IP]      QUIC/TLS        ║
                                                  port 7844       ║  TLS, SNI = public hostname,
                                                                  ║  verified against the ingress CA
                                                                  ▼
                                                             [Gateway]       ns gateway (pod not in mesh)
                                                                  ║
                                                                  ║  HBONE mTLS, port 15008
                                                                  ▼
                                                             [app]           mesh-enrolled namespace
```

```
  ClusterIssuer "selfsigned"            (SelfSigned: signs a certificate with its own key)
        │ issues
        ▼
  Certificate "ingress-ca"  isCA: true   → cert-manager generates the key, Secret in cert-manager ns
        │
        ▼
  ClusterIssuer "ingress-ca"            (CA: signs with the key in that Secret)
        │ issues
        ├──▶ one Certificate per Gateway listener   → Secrets in ns gateway
        └──▶ Certificate in ns cloudflared           → only its ca.crt is mounted
```

## Consequences

- **The hop authenticates the Gateway only.** `cloudflared` cannot present a client certificate to
  its origin (cloudflared#860, open since 2022), so the Gateway admits `cloudflared` by network
  policy alone, on the HTTPS listener port. The Gateway API's frontend client-certificate
  validation, which Istio implements, stays off.
- **Public CAs are trusted too.** `cloudflared` adds `ca_pool` to the system and Cloudflare root
  pools instead of trusting it alone. A publicly issued certificate for a published hostname would
  also pass, but using one needs a position inside the cluster that network policy denies.
- **cert-manager's chart is pinned by digest, not verified by Flux.** cert-manager signs with a
  KMS key and SHA-512 digests; Flux's source-controller checks public-key signatures with SHA-256
  only. The chart is `OWASP-K8S-2025 K04` partial under ADR 0012.
- **Platform controllers can still read the CA key.** Controllers with cluster-wide rights to
  Secrets (Flux, istiod, cert-manager's cainjector, some `kube-system` controllers) remain readers
  of the key's Secret. `mise run evidence` lists every reader and fails if a service account on the
  ingress path (`cloudflared`, `gateway`, `flux-web`) or in a team namespace can read it. A Kyverno
  policy admits certificates from the CA's issuer only in the `gateway` and `cloudflared`
  namespaces, so no team can get one signed for a published hostname. Like every Kyverno policy of
  the platform, it does not judge `kube-system`, `flux-system` and `kyverno`, so that Flux can
  always repair Kyverno (ADR 0005). That carve-out adds no signer: whoever can create a
  `Certificate` there (Flux, an elevated platform engineer, the provisioner) can already read the
  CA's key, and with it sign anything.
- **cert-manager stays out of the mesh.** The API server calls its webhook and cannot speak mesh
  mTLS, as for Kyverno (ADR 0011).
- **The production alternative** is AWS Private CA or the company's PKI behind a cert-manager
  issuer, with a CA that outlives the cluster.

## Considered Options

**A. Accept the plaintext hop.** No change; network policy limits who sends on it. Rejected: the hop
crosses the pod network between nodes unencrypted.

```
 [cloudflared] ---- HTTP :80 ----> [Gateway] ==== mTLS ====> [app]
```

**B. `cloudflared` as a second container in the Gateway pod**, added through the Gateway's
`parametersRef` overlay. The plaintext stays on loopback. Rejected: the overlay is coupled to how
each Istio version generates the pod, and the token and the tunnel's egress move into the Gateway.

```
                 ┌──────────── Gateway pod (ns gateway) ────────────┐
 Cloudflare ==tunnel==> [cloudflared] ::: HTTP localhost:80 :::> [Envoy] ==== mTLS ====> [app]
                 └──────────────────────────────────────────────────┘
```

**C. No Gateway: `cloudflared` calls each app's Service**, meshed end to end. Rejected: product
teams lose their `HTTPRoute` on the shared Gateway, and the hostname-to-Service map moves into the
platform's tofu (ADR 0006).

```
 Cloudflare ==tunnel==> [cloudflared] ====== HBONE mTLS ======> [flux-web]
     hostname → Service map                         ║
     held at Cloudflare (tofu)                      ╚== mTLS ==> [storefront]
```

**D. TLS from `cloudflared` to the Gateway**, chosen.

**E. TLS from the browser to the Gateway** through the WARP client and Cloudflare's private
network, so Cloudflare relays only encrypted bytes. Rejected: Cloudflare is meant to read the
traffic as the WAF, and Access would work per device instead of per request.

```
 [Browser + WARP client] ==TLS, ends at Gateway==> ... WARP ==> Cloudflare ==tunnel==> [cloudflared] ==> [Gateway] ==> [app]
```

**trust-manager to copy the CA certificate to `cloudflared`.** Rejected: its chart is unsigned and
it must read the Secrets in cert-manager's namespace, the CA key among them.

**A CA from the OpenTofu `tls` provider.** Rejected: the key would sit in local state.

| Option | All hops encrypted | Cloudflare can read | Team `HTTPRoute` kept | New parts |
|---|---|---|---|---|
| A, accept | no | yes | yes | none |
| B, sidecar in Gateway | yes (loopback only plaintext) | yes | yes | overlay |
| C, direct to Service | yes | yes | no | none |
| D, TLS to Gateway | yes | yes | yes | cert-manager, CA |
| E, end-to-end TLS | yes | no | yes | WARP, certificates |
