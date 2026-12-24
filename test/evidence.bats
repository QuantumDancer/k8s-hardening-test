#!/usr/bin/env bats
# shellcheck disable=SC2031 # the harness prepares the default run in a subshell, on purpose
bats_require_minimum_version 1.5.0

# shellcheck source=test/evidence-harness.sh
source "$BATS_TEST_DIRNAME/evidence-harness.sh"

setup_file() { share_default_run; }

@test "every evidence file is written redacted: no account ID or workstation IP is left" {
  default_run
  ((status == 0))
  [[ -n "$(files)" ]]
  run ! grep -r -e "$ACCOUNT" -e "$IP" "$REPO/evidence"
  "$BATS_TEST_DIRNAME/../scripts/confidentiality-scan.sh" "$REPO/confidential-values" evidence \
    < <(cat "$REPO"/evidence/*/* "$REPO/evidence/manifest.json")
}

@test "the tunnel's routing rules are exported with the hostnames redacted, the catch-all last, and no IDs" {
  default_run
  ((status == 0))
  local routes="$REPO/evidence/cloudflare/tunnel-routes.json"
  [[ "$(jq -c '.ingress | map(.hostname)' "$routes")" == '["flux.<test-domain>","storefront.<test-domain>",null]' ]]
  [[ "$(jq -r '.ingress[-1].service' "$routes")" == http_status:404 ]]
  run ! grep -rE '[0-9a-f]{8}-[0-9a-f]{4}-' "$REPO/evidence/cloudflare"
}

@test "each published route goes to the Gateway over https, verified against the mounted ingress CA by the public hostname" {
  default_run
  ((status == 0))
  local routes="$REPO/evidence/cloudflare/tunnel-routes.json"
  [[ "$(jq -c '.ingress[0]' "$routes")" == \
    '{"hostname":"flux.<test-domain>","service":"https://gateway-istio.gateway.svc.cluster.local:443","originRequest":{"caPool":"/etc/cloudflared/ingress-ca/ca.crt","matchSNItoHost":true}}' ]]
  [[ "$(jq -c '.ingress[-1]' "$routes")" == '{"service":"http_status:404"}' ]]
}

@test "the cert-manager issuers and certificates are exported with their specs and readiness, without metadata or status noise" {
  default_run
  ((status == 0))
  local dir="$REPO/evidence/kubectl"
  [[ "$(jq -c '.[]' "$dir/clusterissuers.json")" == \
    $'{"name":"ingress-ca","spec":{"ca":{"secretName":"ingress-ca"}},"ready":true}\n{"name":"selfsigned","spec":{"selfSigned":{}},"ready":true}' ]]
  [[ "$(jq -c '.[] | [.namespace, .name, .spec.isCA, .spec.usages, .ready]' "$dir/certificates.json")" == \
    $'["cert-manager","ingress-ca",true,null,true]\n["cloudflared","ingress-ca-trust",null,["digital signature","client auth"],true]\n["gateway","listener-flux",null,["digital signature","server auth"],true]\n["gateway","listener-storefront",null,["digital signature","server auth"],true]' ]]
  run ! grep -e '"uid"' -e managedFields -e notAfter -e lastTransitionTime "$dir/clusterissuers.json" "$dir/certificates.json"
}

@test "every service account is reviewed for reading the ingress CA's key, and only the allowed ones are exported" {
  default_run
  ((status == 0))
  local readers="$REPO/evidence/kubectl/ingress-ca-key-readers.json"
  [[ "$(jq -c '.secret' "$readers")" == '{"namespace":"cert-manager","name":"ingress-ca"}' ]]
  [[ "$(jq '.serviceAccountsReviewed' "$readers")" -eq 72 ]]
  [[ "$(jq -r '.readers[] | "\(.serviceAccount) \(.verbs | join(","))"' "$readers" | tr '\n' ' ')" == \
    'cert-manager/cert-manager get,list,watch cert-manager/cert-manager-cainjector get,list,watch flux-system/flux-operator get,list,watch flux-system/helm-controller get,list,watch flux-system/kustomize-controller get,list,watch flux-system/notification-controller get,list,watch flux-system/source-controller get,list,watch istio-system/istio-reader-service-account get,list,watch istio-system/istiod get,list,watch kube-system/generic-garbage-collector get,list,watch kube-system/namespace-controller get,list,watch kube-system/resourcequota-controller list,watch kube-system/storage-version-migrator-controller list ' ]]
  local reviews="$BATS_TEST_TMPDIR/reviews.json"
  [[ "$(jq '.items | length' "$reviews")" -eq 216 ]]
  [[ "$(jq -c '.items[] | select(.spec.user == "system:serviceaccount:cloudflared:cloudflared") | .spec | [.groups, .resourceAttributes]' "$reviews")" == \
    $'[["system:serviceaccounts","system:serviceaccounts:cloudflared","system:authenticated"],{"namespace":"cert-manager","verb":"get","resource":"secrets","name":"ingress-ca"}]\n[["system:serviceaccounts","system:serviceaccounts:cloudflared","system:authenticated"],{"namespace":"cert-manager","verb":"list","resource":"secrets"}]\n[["system:serviceaccounts","system:serviceaccounts:cloudflared","system:authenticated"],{"namespace":"cert-manager","verb":"watch","resource":"secrets"}]' ]]
}

@test "the key readers are reviewed for the Secret the CA ClusterIssuer names, not a fixed name" {
  jq '(.items[] | select(.metadata.name == "ingress-ca") | .spec.ca.secretName) = "ingress-ca-key"' "$CANNED/clusterissuers.json" >"$CANNED/edited.json"
  mv "$CANNED/edited.json" "$CANNED/clusterissuers.json"
  run "$UNREDACTED"
  ((status == 0))
  [[ "$(jq -c '.secret' "$REPO/evidence/kubectl/ingress-ca-key-readers.json")" == '{"namespace":"cert-manager","name":"ingress-ca-key"}' ]]
}

@test "a missing CA ClusterIssuer fails the run instead of reviewing a guessed Secret" {
  echo '{"items": []}' >"$CANNED/clusterissuers.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"ingress-ca"* ]]
  [[ ! -e "$REPO/evidence/kubectl/ingress-ca-key-readers.json" ]]
}

@test "reviews in which cert-manager's controller cannot read the key fail the run: they did not ask the right question" {
  : >"$CANNED/ingress-ca-readers.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"cert-manager/cert-manager"* ]]
  [[ ! -e "$REPO/evidence/kubectl/ingress-ca-key-readers.json" ]]
}

@test "the key readers export names the namespaces whose service accounts must not read the key: the ingress path's and every team's" {
  default_run
  ((status == 0))
  [[ "$(jq -c '.mustNotRead' "$REPO/evidence/kubectl/ingress-ca-key-readers.json")" == '["cloudflared","flux-web","gateway","payments","storefront"]' ]]
}

@test "a service account on the ingress path or in a team namespace that can read the CA key fails the run, named" {
  local reader
  for reader in cloudflared:cloudflared gateway:gateway-istio storefront:default; do
    canned_ingress_ca
    echo "system:serviceaccount:$reader list" >>"$CANNED/ingress-ca-readers.txt"
    rm -rf "$REPO/evidence"
    run "$UNREDACTED"
    ((status != 0))
    [[ "$output" == *"${reader/://}"*"must not read"* ]]
    [[ ! -e "$REPO/evidence/kubectl/ingress-ca-key-readers.json" ]]
  done
}

@test "no Service of type LoadBalancer exists, and the Gateway's Service is ClusterIP with its listener port" {
  default_run
  ((status == 0))
  local services="$REPO/evidence/kubectl/load-balancer-services.json"
  [[ "$(jq -c '[.servicesReviewed, .loadBalancers]' "$services")" == '[15,[]]' ]]
  [[ "$(jq -c '.gatewayService' "$services")" == \
    '{"namespace":"gateway","name":"gateway-istio","type":"ClusterIP","ports":[{"name":"status-port","port":15021,"protocol":"TCP"},{"name":"flux","port":443,"protocol":"TCP"}]}' ]]
  run ! grep -e 172.20 -e '"uid"' "$services"
}

@test "a Service of type LoadBalancer anywhere fails the run and is named" {
  jq '.items += [{"metadata": {"name": "web", "namespace": "storefront"}, "spec": {"type": "LoadBalancer", "ports": [{"port": 80}]}}]' \
    "$CANNED/services.json" >"$CANNED/edited.json"
  mv "$CANNED/edited.json" "$CANNED/services.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"storefront/web"* ]]
  [[ ! -e "$REPO/evidence/kubectl/load-balancer-services.json" ]]
}

@test "each Gateway listener's handshake is recorded from inside the mesh: verified against the ingress CA alone, with its chain, and no client certificate asked" {
  default_run
  ((status == 0))
  local listeners="$REPO/evidence/ingress/gateway-listeners.json"
  [[ "$(jq -c '[.gateway, .programmed]' "$listeners")" == '["gateway/gateway",true]' ]]
  [[ "$(jq -r '.listeners[] | "\(.name) \(.hostname) \(.port) \(.curlExitCode) \(.verifiedAgainstIngressCaAlone) \(.clientCertificateRequested) \(.httpStatus)"' "$listeners")" == \
    $'flux flux.<test-domain> 443 0 true false 200\nstorefront storefront.<test-domain> 443 0 true false 404' ]]
  [[ "$(jq -c '.listeners[1].chain' "$listeners")" == \
    '[{"subject":"","issuer":"CN = ingress-ca","subjectAltName":"DNS:storefront.<test-domain>"}]' ]]
  local calls="$BATS_TEST_TMPDIR/ingress-probe-calls"
  grep -q -F -- "--cacert /etc/ingress-ca/ca.crt --connect-to storefront.$DOMAIN:443:gateway-istio.gateway.svc.cluster.local:443" "$calls"
  grep -q -F -- "https://flux.$DOMAIN/" "$calls"
  run ! grep -E -- ' (-k|--insecure) .*https://' "$calls"
}

@test "the in-mesh probe runs where cloudflared does: its namespace and label, the CA's certificate alone, PSA restricted" {
  default_run
  ((status == 0))
  local pod
  pod=$(jq -c 'select(.items?) | .items[] | select(.kind == "Pod" and .metadata.name == "ingress-probe")' "$KUBECTL_APPLIED")
  [[ "$(jq -c '[.metadata.namespace, .metadata.labels["app.kubernetes.io/name"], .spec.automountServiceAccountToken, .spec.securityContext.seccompProfile.type]' <<<"$pod")" == \
    '["cloudflared","cloudflared",false,"RuntimeDefault"]' ]]
  [[ "$(jq -c '.spec.volumes' <<<"$pod")" == '[{"name":"ingress-ca","secret":{"secretName":"ingress-ca-trust","items":[{"key":"ca.crt","path":"ca.crt"}]}}]' ]]
  [[ "$(jq -c '.spec.containers[0].volumeMounts' <<<"$pod")" == '[{"name":"ingress-ca","mountPath":"/etc/ingress-ca","readOnly":true}]' ]]
  [[ "$(jq -r '.spec.containers[0].image' <<<"$pod")" =~ @sha256:[0-9a-f]{64}$ ]]
  [[ ! -e "$KSTATE/Pod-ingress-probe.json" ]]
}

@test "an in-mesh probe that ztunnel does not redirect fails the run, and the probe pod is deleted" {
  STUB_UNMESHED=ingress-probe run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"cloudflared/ingress-probe is not redirected to ztunnel"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-listeners.json" ]]
  [[ ! -e "$KSTATE/Pod-ingress-probe.json" ]]
}

@test "a listener that asks for a client certificate fails the run" {
  STUB_CLIENT_CERT=1 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"flux.$DOMAIN"*"client certificate"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-listeners.json" ]]
  [[ ! -e "$KSTATE/Pod-ingress-probe.json" ]]
}

@test "a listener whose certificate does not verify against the ingress CA fails the run" {
  STUB_TLS_EXIT=60 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"flux.$DOMAIN"*"curl exit 60"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-listeners.json" ]]
}

@test "plain HTTP to the Gateway's listener port gets no HTTP answer, recorded with curl's exit code" {
  default_run
  ((status == 0))
  [[ "$(jq -c '.plainHttp' "$REPO/evidence/ingress/gateway-listeners.json")" == \
    '{"url":"http://gateway-istio.gateway.svc.cluster.local:443/","curlExitCode":56,"httpStatus":"000"}' ]]
}

@test "plain HTTP that gets through, or that fails on the name lookup, fails the run" {
  local exit_code
  for exit_code in 0 6; do
    rm -rf "$REPO/evidence"
    STUB_PLAIN_HTTP_EXIT=$exit_code run "$UNREDACTED"
    ((status != 0))
    [[ "$output" == *"plain HTTP"*"curl exit $exit_code"* ]]
    [[ ! -e "$REPO/evidence/ingress/gateway-listeners.json" ]]
  done
}

@test "storefront without a route is recorded twice: Access's redirect from outside, the Gateway's 404 from inside the mesh" {
  default_run
  ((status == 0))
  [[ "$(jq -c . "$REPO/evidence/ingress/storefront-without-route.json")" == \
    '{"hostname":"storefront.<test-domain>","fromOutside":{"httpStatus":302,"redirectsTo":"https://<access-team>.cloudflareaccess.com/cdn-cgi/access/login/storefront.<test-domain>"},"fromInsideTheMesh":{"httpStatus":404}}' ]]
  run ! grep -r -e k8sht-owner -e cafebabe -e eyJ "$REPO/evidence/ingress"
}

@test "a storefront that answers other than 404 from inside the mesh fails the run" {
  STUB_INSIDE_STATUS=200 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"storefront"*"200"*"404"* ]]
  [[ ! -e "$REPO/evidence/ingress/storefront-without-route.json" ]]
}

@test "an outside request to storefront that Access does not redirect to its login fails the run" {
  STUB_NO_ACCESS=storefront run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"storefront.$DOMAIN"*"Access"* ]]
  [[ ! -e "$REPO/evidence/ingress/storefront-without-route.json" ]]
}

@test "unauthenticated requests from the workstation to every published hostname are redirected to the Access login" {
  default_run
  ((status == 0))
  [[ "$(jq -c '.[]' "$REPO/evidence/ingress/access-redirects.json")" == \
    $'{"hostname":"flux.<test-domain>","httpStatus":302,"redirectsTo":"https://<access-team>.cloudflareaccess.com/cdn-cgi/access/login/flux.<test-domain>"}\n{"hostname":"storefront.<test-domain>","httpStatus":302,"redirectsTo":"https://<access-team>.cloudflareaccess.com/cdn-cgi/access/login/storefront.<test-domain>"}' ]]
  grep -q -x -F -- "-sS -o /dev/null --max-time 15 -w %{http_code} %{redirect_url} https://flux.$DOMAIN/" "$CURL_CALLS"
}

@test "a Flux UI hostname that Access does not redirect to its login fails the run" {
  STUB_NO_ACCESS=flux run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"flux.$DOMAIN"*"Access"* ]]
  [[ ! -e "$REPO/evidence/ingress/access-redirects.json" ]]
}

@test "the Flux UI's identity and the UI server's account are refused Secrets and ConfigMaps; the server impersonates only the UI's identity" {
  default_run
  ((status == 0))
  local access="$REPO/evidence/kubectl/flux-web-access-reviews.json"
  [[ "$(jq '.answers | length' "$access")" -eq 17 ]]
  [[ "$(jq -c '[.uiIdentity, .serverServiceAccount]' "$access")" == \
    '[{"user":"flux-web-anonymous","groups":["flux-web-readers"]},"flux-web/flux-web"]' ]]
  [[ "$(jq -r '.answers[] | select(.resource == "secrets" or .resource == "configmaps") | "\(.as) \(.verb) \(.resource) \(.allowed)"' "$access" | sort | tr '\n' ' ')" == \
    'server get configmaps false server get secrets false server list configmaps false server list secrets false server watch configmaps false server watch secrets false ui get configmaps false ui get secrets false ui list configmaps false ui list secrets false ui watch configmaps false ui watch secrets false ' ]]
  [[ "$(jq -r '.answers[] | select(.resource != "secrets" and .resource != "configmaps") | "\(.as) \(.verb) \(.resource) \(.name // "-") \(.allowed)"' "$access" | sort | tr '\n' ' ')" == \
    'server impersonate groups flux-web-readers true server impersonate groups system:masters false server impersonate users flux-web-anonymous true ui list kustomizations.kustomize.toolkit.fluxcd.io - true ui patch kustomizations.kustomize.toolkit.fluxcd.io - false ' ]]
  [[ "$(jq -c '[.items[] | select(.spec.user == "flux-web-anonymous") | .spec.groups] | unique' "$BATS_TEST_TMPDIR/reviews-flux-web.json")" == \
    '[["flux-web-readers","system:authenticated"]]' ]]
  [[ "$(jq -c '[.items[] | select(.spec.resourceAttributes.resource == "secrets") | .spec.resourceAttributes.namespace // ""] | unique' "$BATS_TEST_TMPDIR/reviews-flux-web.json")" == '[""]' ]]
}

@test "a Flux UI identity or server account that may read Secrets fails the run, named" {
  local who
  for who in flux-web-anonymous system:serviceaccount:flux-web:flux-web; do
    canned_flux_web
    echo "$who list secrets" >>"$CANNED/flux-web-allowed.txt"
    rm -rf "$REPO/evidence"
    run "$UNREDACTED"
    [[ "$output" == *"list secrets"*"allowed"* ]]
    [[ "$output" == *"list secrets"*"allowed"* ]]
    [[ ! -e "$REPO/evidence/kubectl/flux-web-access-reviews.json" ]]
  done
}

@test "a UI server that may impersonate system:masters fails the run: the chart's view role is back" {
  echo 'system:serviceaccount:flux-web:flux-web impersonate groups system:masters' >>"$CANNED/flux-web-allowed.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"impersonate groups system:masters"* ]]
  [[ ! -e "$REPO/evidence/kubectl/flux-web-access-reviews.json" ]]
}

@test "a UI identity that cannot list Kustomizations fails the run: the reviews did not ask about the bound identity" {
  sed -i '/^flux-web-anonymous list/d' "$CANNED/flux-web-allowed.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"list kustomizations.kustomize.toolkit.fluxcd.io"* ]]
  [[ ! -e "$REPO/evidence/kubectl/flux-web-access-reviews.json" ]]
}

@test "ztunnel's lines for the Gateway's calls to flux-web are recorded: HBONE, with both mesh identities, no addresses" {
  default_run
  ((status == 0))
  local mtls="$REPO/evidence/ingress/gateway-to-flux-web-mtls.json"
  [[ "$(jq -c . "$mtls")" == \
    '{"route":"flux.<test-domain>","httpStatusThroughGateway":200,"ztunnelLines":[{"direction":"inbound","srcIdentity":"spiffe://cluster.local/ns/gateway/sa/gateway-istio","dstIdentity":"spiffe://cluster.local/ns/flux-web/sa/flux-web","dstPort":15008,"appPort":9080}]}' ]]
  run ! grep -e '10\.0\.' "$mtls"
}

@test "a Gateway call to flux-web that ztunnel did not log fails the run" {
  STUB_DROP_ZTUNNEL='gateway-istio.*flux-web' run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"ztunnel"*"flux-web"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-to-flux-web-mtls.json" ]]
}

@test "a Flux UI that does not answer 200 through the Gateway fails the run" {
  STUB_FLUX_STATUS=503 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"flux.$DOMAIN"*"503"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-to-flux-web-mtls.json" ]]
}

@test "a pod outside the Gateway, where cloudflared runs, cannot reach the Flux UI, recorded with curl's exit code" {
  default_run
  ((status == 0))
  local outside="$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json"
  [[ "$(jq -r '.url' "$outside")" == http://flux-web.flux-web.svc.cluster.local:9080/ ]]
  [[ "$(jq -c '.calls[0]' "$outside")" == \
    '{"call":"a call from cloudflared'"'"'s position","from":"cloudflared/ingress-probe","curlExitCode":28,"result":"blocked","refusedBy":"network policy"}' ]]
}

@test "flux-web's own policies refuse a pod whose egress allows it: the AuthorizationPolicy while flux-web admits the pod, the ingress policy while it does not" {
  default_run
  ((status == 0))
  local outside="$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json"
  [[ "$(jq -r '.calls[1:][] | "\(.from) | \(.result) | \(.refusedBy) | \(.curlExitCode)"' "$outside")" == \
    $'k8sht-evidence-flux-web/flux-web-probe | refused | flux-web AuthorizationPolicy | 56\nk8sht-evidence-flux-web/flux-web-probe | blocked | flux-web ingress network policy | 28' ]]
  [[ "$(uniq "$BATS_TEST_TMPDIR/flux-web-probe-states" | paste -sd' ')" == 'not-allowed allowed' ]]
  [[ "$(jq -c '.calls[1] | [.attributable, .ztunnelLines]' "$outside")" == \
    '[true,[{"direction":"inbound","error":"connection closed due to policy rejection: allow policies exist, but none allowed"}]]' ]]
  run ! grep -e '10\.0\.' -e 43000 "$outside"
  grep -q -F -- "curl -sS -k -o /dev/null --max-time 5 http://flux-web.flux-web.svc.cluster.local:9080/" "$BATS_TEST_TMPDIR/flux-web-probe-calls"
}

@test "the flux-web probe runs meshed in a throwaway platform namespace whose egress allows only flux-web's mesh port, and flux-web admits it only for a while" {
  default_run
  ((status == 0))
  local applied
  applied=$(jq -c 'select(.items?) | .items[]' "$KUBECTL_APPLIED")
  [[ "$(jq -c 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-flux-web") | .metadata.labels' <<<"$applied")" == \
    '{"pod-security.kubernetes.io/enforce":"restricted","pod-security.kubernetes.io/enforce-version":"latest","k8s-hardening-test/namespace-type":"platform","k8s-hardening-test/owner":"platform-engineering","istio.io/dataplane-mode":"ambient"}' ]]
  [[ "$(jq -c 'select(.kind == "NetworkPolicy") | [.metadata.namespace, .spec]' <<<"$applied")" == \
    $'["k8sht-evidence-flux-web",{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"flux-web"}},"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"flux-web"}}}],"ports":[{"protocol":"TCP","port":15008}]}]}]\n["flux-web",{"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"flux-web"}},"policyTypes":["Ingress"],"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"k8sht-evidence-flux-web"}}}],"ports":[{"protocol":"TCP","port":15008}]}]}]' ]]
  local pod
  pod=$(jq -c 'select(.kind == "Pod" and .metadata.name == "flux-web-probe")' <<<"$applied")
  [[ "$(jq -c '[.metadata.namespace, .spec.automountServiceAccountToken, .spec.securityContext.runAsNonRoot, .spec.containers[0].securityContext.capabilities.drop]' <<<"$pod")" == \
    '["k8sht-evidence-flux-web",false,true,["ALL"]]' ]]
  [[ "$(jq -r '.spec.containers[0].image' <<<"$pod")" =~ @sha256:[0-9a-f]{64}$ ]]
  local leftover
  for leftover in "$KSTATE"/NetworkPolicy-* "$KSTATE"/*-flux-web-probe.json "$KSTATE"/*-k8sht-evidence-flux-web.json; do
    [[ ! -e "$leftover" ]]
  done
}

@test "a flux-web that answers the probe while it admits it fails the run: its AuthorizationPolicy did not hold" {
  STUB_FLUX_WEB_MESH_EXIT=0 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"flux-web"*"AuthorizationPolicy"*"curl exit 0"* ]]
  [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a temporary allowance that never gets the probe past the network layer fails the run instead of recording a wrong refusal" {
  STUB_FLUX_WEB_ALLOW_BROKEN=1 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"never got the probe past the network layer"* ]]
  [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a flux-web ingress policy that does not drop the probe before the allowance is applied fails the run" {
  STUB_FLUX_WEB_DROP_EXIT=56 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"flux-web's ingress network policy did not drop"*"curl exit 56"* ]]
  run ! grep -qx allowed "$BATS_TEST_TMPDIR/flux-web-probe-states"
  [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a flux-web probe that ztunnel does not redirect fails the run, and its namespace and allowance are deleted" {
  STUB_UNMESHED=flux-web-probe run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"k8sht-evidence-flux-web/flux-web-probe is not redirected to ztunnel"* ]]
  [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a refusal of the flux-web probe that ztunnel did not log is reported as not attributable, and does not fail the run" {
  STUB_DROP_ZTUNNEL='flux-web-probe' run "$UNREDACTED"
  ((status == 0))
  [[ "$output" == *"ztunnel logged no policy rejection"*"flux-web"* ]]
  [[ "$(jq -c '.calls[1] | [.attributable, .ztunnelLines]' "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json")" == '[false,[]]' ]]
}

@test "a pod outside the Gateway that reaches the Flux UI, or fails on the name lookup, fails the run" {
  local exit_code
  for exit_code in 0 6; do
    rm -rf "$REPO/evidence"
    STUB_OUTSIDE_EXIT=$exit_code run "$UNREDACTED"
    ((status != 0))
    [[ "$output" == *"flux-web"*"curl exit $exit_code"* ]]
    [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  done
}

@test "the flux-operator Deployment in flux-system serves no UI: no web port in the pod or the Service, web server port 0" {
  default_run
  ((status == 0))
  [[ "$(jq -c . "$REPO/evidence/kubectl/flux-operator-without-ui.json")" == \
    '{"deployment":"flux-system/flux-operator","containers":[{"name":"manager","webServerPort":"0","ports":[{"name":"http-metrics","containerPort":8080},{"name":"http","containerPort":8081}]}],"service":{"name":"flux-system/flux-operator","ports":[{"name":"http","port":8080}]}}' ]]
}

@test "a flux-operator that still serves the UI fails the run" {
  local variant
  for variant in deployment service; do
    canned_flux_web
    if [[ "$variant" == deployment ]]; then
      jq '.spec.template.spec.containers[0].env[2].value = "9080" | .spec.template.spec.containers[0].ports += [{"name": "http-web", "containerPort": 9080}]' \
        "$CANNED/deployment-flux-operator.json" >"$CANNED/edited.json"
      mv "$CANNED/edited.json" "$CANNED/deployment-flux-operator.json"
    else
      jq '.spec.ports += [{"name": "http-web", "port": 9080}]' "$CANNED/service-flux-operator.json" >"$CANNED/edited.json"
      mv "$CANNED/edited.json" "$CANNED/service-flux-operator.json"
    fi
    rm -rf "$REPO/evidence"
    run "$UNREDACTED"
    ((status != 0))
    [[ "$output" == *"flux-operator"*"UI"* ]]
    [[ ! -e "$REPO/evidence/kubectl/flux-operator-without-ui.json" ]]
  done
}

@test "a Certificate from the ingress-ca issuer in a team namespace is recorded as refused by restrict-ingress-ca-issuer" {
  default_run
  ((status == 0))
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json"
  [[ "$(jq -c '.[] | select(.case | startswith("a Certificate")) | .request | [.kind, .metadata.namespace, .spec.issuerRef]' "$rejections")" == \
    '["Certificate","storefront",{"group":"cert-manager.io","kind":"ClusterIssuer","name":"ingress-ca"}]' ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Certificate")) | .message' "$rejections")" == *'Policy restrict-ingress-ca-issuer failed: OWASP-K8S-2025 K07: '*'. Fix: '* ]]
}

@test "the review answers are read whether kubectl prints them one after another or as a List" {
  STUB_REVIEWS_AS_LIST=1 run "$UNREDACTED"
  ((status == 0))
  [[ "$(jq '.readers | length' "$REPO/evidence/kubectl/ingress-ca-key-readers.json")" -eq 13 ]]
}

@test "the Access application and its policies are exported: one-time PIN owner from the workstation over IPv4 and IPv6, nothing else" {
  default_run
  ((status == 0))
  local app="$REPO/evidence/cloudflare/access-application.json" policies="$REPO/evidence/cloudflare/access-policies.json"
  [[ "$(jq -c '.destinations | map(.uri)' "$app")" == '["flux.<test-domain>","storefront.<test-domain>"]' ]]
  [[ "$(jq -c '.policies' "$app")" == \
    '[{"name":"k8sht owner from the workstation","decision":"allow","precedence":1},{"name":"k8sht owner from the workstation over IPv6","decision":"allow","precedence":2}]' ]]
  [[ "$(jq -c '.allowedIdps' "$app")" == '[{"type":"onetimepin","name":""}]' ]]
  [[ "$(jq -c 'map(.name)' "$policies")" == '["k8sht owner from the workstation","k8sht owner from the workstation over IPv6"]' ]]
  [[ "$(jq -c '.[0] | keys' "$policies")" == '["decision","exclude","include","name","precedence","require"]' ]]
  [[ "$(jq -c 'map(.include)' "$policies")" == '[[{"email":{"email":"<owner-email>"}}],[{"email":{"email":"<owner-email>"}}]]' ]]
  [[ "$(jq -c '.[0].require' "$policies")" == '[{"ip":{"ip":"<workstation-ip>/32"}}]' ]]
  [[ "$(jq -c '.[1].require' "$policies")" == '[{"ip":{"ip":"<workstation-ipv6-prefix>::/64"}}]' ]]
  run ! grep -r -e "$DOMAIN" -e "$EMAIL" -e "$CF_ACCOUNT" -e "$IPV6_PREFIX" -e access-aud "$REPO/evidence"
}

@test "the cloudflared pod spec is exported with the token mounted as a file, and no environment or token argument" {
  default_run
  ((status == 0))
  local pod="$REPO/evidence/kubectl/cloudflared-pod.json"
  [[ "$(jq -c '.containers[0].args | index("--token-file")' "$pod")" == 6 ]]
  [[ "$(jq -cS '.containers[0].volumeMounts[0]' "$pod")" == '{"mountPath":"/etc/cloudflared/token","name":"tunnel-token","readOnly":true}' ]]
  [[ "$(jq -cS '.volumes[0]' "$pod")" == '{"name":"tunnel-token","secret":{"defaultMode":288,"secretName":"tunnel-token"}}' ]]
  [[ "$(jq -r '.ready' "$pod")" == true ]]
  [[ "$(jq -c '.containers[0] | has("env")' "$pod")" == false ]]
  run ! grep -e '"uid"' -e 'cvj4k' -e '10.0.58.209' "$pod"
}

@test "the cloudflared pod spec shows the ingress CA certificate mounted, and no private key" {
  default_run
  ((status == 0))
  local pod="$REPO/evidence/kubectl/cloudflared-pod.json"
  [[ "$(jq -c '.volumes[] | select(.name == "ingress-ca") | .secret | [.secretName, .items]' "$pod")" == \
    '["ingress-ca-trust",[{"key":"ca.crt","path":"ca.crt"}]]' ]]
}

@test "an absent cloudflared pod fails the run instead of writing an empty file" {
  echo '{"items": []}' >"$CANNED/cloudflared-pods.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"cloudflared"* ]]
}

@test "the tunnel's health as Cloudflare reports it is exported" {
  default_run
  ((status == 0))
  [[ "$(jq -c . "$REPO/evidence/cloudflare/tunnel-status.json")" == '{"status":"healthy"}' ]]
}

@test "the Cloudflare API token reaches curl through a config file and is never in the evidence" {
  default_run
  ((status == 0))
  [[ -s "$CURL_CALLS" ]]
  run ! grep -r "example-token" "$CURL_CALLS" "$REPO/evidence"
}

@test "a failed Cloudflare call fails the run and says so" {
  STUB_FAIL=curl run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"Authentication error"* && "$output" == *"collection failed"* ]]
}

@test "a missing Cloudflare API token is refused before anything is written" {
  unset CLOUDFLARE_API_TOKEN
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"CLOUDFLARE_API_TOKEN"* ]]
  [[ -z "$(files)" ]]
}

@test "an Access application that allows any login method but the one-time PIN alone fails the run, named" {
  local pin builtin idps
  pin=$(jq -c '[.result[] | select(.type == "onetimepin") | .id]' "$CANNED/cf-identity-providers.json")
  builtin=$(jq -c '[.result[] | select(.type == "cloudflare") | .id]' "$CANNED/cf-identity-providers.json")
  for idps in '[]' "$(jq -nc --argjson a "$pin" --argjson b "$builtin" '$a + $b')" "$builtin"; do
    canned_cloudflare
    jq --argjson idps "$idps" '(.result[] | select(.name == "k8sht published hostnames") | .allowed_idps) = $idps' "$CANNED/cf-apps.json" >"$CANNED/edited.json"
    mv "$CANNED/edited.json" "$CANNED/cf-apps.json"
    rm -rf "$REPO/evidence"
    run "$UNREDACTED"
    ((status != 0))
    [[ "$output" == *"one-time PIN"* ]]
    [[ ! -e "$REPO/evidence/cloudflare/access-application.json" ]]
  done
}

@test "an Access application missing from the account fails the run instead of writing an empty file" {
  echo '{"success": true, "result": []}' >"$CANNED/cf-apps.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"expected one Access application"* ]]
}

@test "the cluster export holds the endpoint configuration, encryptionConfig and logging" {
  default_run
  ((status == 0))
  local cluster="$REPO/evidence/aws/eks-cluster.json"
  [[ "$(jq -c .endpointAccess "$cluster")" == '{"endpointPrivateAccess":true,"endpointPublicAccess":true,"publicAccessCidrs":["<workstation-ip>/32"]}' ]]
  [[ "$(jq -r '.encryptionConfig[0].provider.keyArn' "$cluster")" == "arn:aws:kms:eu-central-1:<sandbox-account-id>:key/"* ]]
  [[ "$(jq -c '.logging.clusterLogging[0].types' "$cluster")" == '["api","audit","authenticator","controllerManager","scheduler"]' ]]
  [[ "$(jq -r '.. | strings' "$cluster")" != *vpc-091bb80a12a4a1d00* ]]
  [[ "$(jq -r '.. | strings' "$cluster")" != *ca-bundle* ]]
}

@test "the access entries export pairs each principal with its associated access policies" {
  default_run
  ((status == 0))
  local entries="$REPO/evidence/aws/eks-access-entries.json"
  [[ "$(jq -r '.[] | select(.principalArn | endswith("/k8sht-provisioner")) | .associatedAccessPolicies[] | "\(.policyArn) \(.accessScope.type)"' "$entries")" == \
    "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy cluster" ]]
  [[ "$(jq '.[] | select(.principalArn | contains("k8sht-it-security")) | .associatedAccessPolicies | length' "$entries")" -eq 0 ]]
  [[ "$(jq -r '.. | strings' "$entries")" != *associatedAt* && "$(cat "$entries")" != *2026-12-24T14* ]]
}

@test "the Argo CD capability export records its version and role mappings, and the role's associated access policies" {
  default_run
  ((status == 0))
  local capability="$REPO/evidence/aws/argocd-capability.json"
  grep -q -- "eks describe-capability --cluster-name k8sht --capability-name argocd" "$AWS_CALLS"
  grep -q -- "eks list-associated-access-policies --cluster-name k8sht --principal-arn arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-argocd-capability" "$AWS_CALLS"
  [[ "$(jq -r '"\(.capabilityName) \(.status) \(.version)"' "$capability")" == "argocd ACTIVE 3.5.4-eks-5" ]]
  [[ "$(jq -r '.roleArn' "$capability")" == "arn:aws:iam::<sandbox-account-id>:role/k8sht-session/k8sht-argocd-capability" ]]
  [[ "$(jq -r '.rbacRoleMappings[] | .role + " " + ([.identities[].id] | join(" "))' "$capability")" == \
    "VIEWER <storefront-lead-group-id> <platform-engineer-group-id> <storefront-developer-group-id> <payments-lead-group-id> <payments-developer-group-id> <it-security-group-id>" ]]
  [[ "$(jq -r '.accessPolicies[] | "\(.policyArn | split("/")[-1]) \(.accessScope.type)"' "$capability")" == \
    $'AmazonEKSArgoCDClusterPolicy cluster\nAmazonEKSArgoCDPolicy namespace' ]]
  [[ "$(cat "$capability")" != *"$IT_GROUP"* && "$(cat "$capability")" != *"$LEAD_GROUP"* && "$(cat "$capability")" != *associatedAt* ]]
  [[ "$(cat "$capability")" != *serverUrl* && "$(cat "$capability")" != *createdAt* ]]
}

# Stub, not recorded: no run has kept a DEGRADED or UPDATING answer, and none can be asked for; capture
# one when a session shows it. The next two tests use it. Shape: botocore 2.44.1 (CapabilityStatus, CapabilityHealth, CapabilityIssue).
@test "a DEGRADED Argo CD capability fails the run, naming its health issue, and writes no export for it" {
  jq '.capability.status = "DEGRADED"
    | .capability.health = {issues: [{code: "AccessDenied", message: "example denial on the argocd namespace"}]}' \
    "$CANNED/describe-capability.json" >"$CANNED/degraded.json"
  mv "$CANNED/degraded.json" "$CANNED/describe-capability.json"
  run "$UNREDACTED"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"the Argo CD capability is DEGRADED, not ACTIVE: AccessDenied: example denial on the argocd namespace"* ]]
  [[ ! -e "$REPO/evidence/aws/argocd-capability.json" ]]
}

@test "a capability that is not ACTIVE fails the run even without a health issue" {
  jq '.capability.status = "UPDATING"' "$CANNED/describe-capability.json" >"$CANNED/updating.json"
  mv "$CANNED/updating.json" "$CANNED/describe-capability.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"the Argo CD capability is UPDATING, not ACTIVE: no health issue is reported"* ]]
}

@test "the node role export lists its attached and inline policies" {
  default_run
  ((status == 0))
  local role="$REPO/evidence/aws/eks-node-role-policies.json"
  [[ "$(jq -r '.roleName' "$role")" == k8sht-eks-node ]]
  [[ "$(jq -c '[.attachedPolicies[].PolicyName]' "$role")" == '["AmazonEC2ContainerRegistryPullOnly","AmazonEKSWorkerNodeMinimalPolicy"]' ]]
  [[ "$(jq -c '.inlinePolicyNames' "$role")" == '[]' ]]
  grep -q -- "--role-name k8sht-eks-node" "$AWS_CALLS"
}

@test "the flow-log export holds the configuration of the cluster VPC's flow logs" {
  default_run
  ((status == 0))
  grep -q -- "--filter Name=resource-id,Values=vpc-091bb80a12a4a1d00" "$AWS_CALLS"
  [[ "$(jq -c '.[0] | {TrafficType, LogDestinationType, LogGroupName, FlowLogStatus}' "$REPO/evidence/aws/vpc-flow-logs.json")" == \
    '{"TrafficType":"ALL","LogDestinationType":"cloud-watch-logs","LogGroupName":"/k8sht-session/vpc-flow-logs","FlowLogStatus":"ACTIVE"}' ]]
}

@test "the manifest records the collection date, the commit SHA, the Kubernetes version and the tool versions" {
  default_run
  ((status == 0))
  local manifest="$REPO/evidence/manifest.json"
  [[ "$(jq -r .collectionDate "$manifest")" == "$(date -u +%Y-%m-%d)" ]]
  [[ "$(jq -r .commit "$manifest")" == "$(git -C "$REPO" rev-parse HEAD)" ]]
  [[ "$(jq -r .kubernetesVersion "$manifest")" == 1.37 ]]
  [[ "$(jq -r '.tools["aws-cli"]' "$manifest")" == 2.44.1 ]]
  [[ "$(jq -r '.tools.jq' "$manifest")" == "$(jq --version | sed 's/^jq-//')" ]]
  [[ "$(jq -r '.tools.kubescape' "$manifest")" == 4.0.21 ]]
  [[ "$(jq -r '.tools.kubectl' "$manifest")" == 1.37.4 ]]
  [[ "$(jq -r '.tools["kube-bench"]' "$manifest")" == 0.17.0 ]]
}

@test "the matrix header repeats the evidence date and the commit SHA" {
  default_run
  ((status == 0))
  grep -q -F "| Evidence date: | $(date -u +%Y-%m-%d) |" "$REPO/docs/coverage-matrix.md"
  grep -q -F "| Commit SHA: | \`$(git -C "$REPO" rev-parse HEAD)\` |" "$REPO/docs/coverage-matrix.md"
  # The committed matrix may already hold today's date, so the date line may or may not change.
  run ! bash -c "git -C '$REPO' diff -U0 docs/coverage-matrix.md | grep -E '^[-+]' | grep -v -E '^(\+\+\+|---) ' | grep -v -E '^[-+]\| (Evidence date|Commit SHA): \|'"
}

@test "a re-run overwrites the same paths, so a diff shows only what changed" {
  run "$UNREDACTED"
  ((status == 0))
  git -C "$REPO" add evidence docs
  git -C "$REPO" -c user.name=t -c user.email=t@example.com commit --quiet -m evidence
  local first
  first=$(files)
  canned_cluster '["api", "audit"]'
  run "$UNREDACTED"
  ((status == 0))
  [[ "$(files)" == "$first" ]]
  [[ "$(git -C "$REPO" diff --name-only)" == $'docs/coverage-matrix.md\nevidence/aws/eks-cluster.json\nevidence/manifest.json' ]]
}

@test "a failed AWS call fails the run and says so" {
  STUB_FAIL="eks list-access-entries" run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"AccessDenied"* ]]
  [[ "$output" == *"evidence"*"failed"* ]]
}

@test "the Kubescape export keeps per-control results under the tool's own IDs, without resource dumps" {
  default_run
  ((status == 0))
  grep -q -E "^scan framework cis-eks-t1.8.0 .*--kube-context k8sht" "$KUBESCAPE_CALLS"
  grep -q -- "--keep-local" "$KUBESCAPE_CALLS"
  grep -q -E -- "--controls-version v[0-9]+\.[0-9]+\.[0-9]+" "$KUBESCAPE_CALLS"
  local scan="$REPO/evidence/kubescape/cis-eks-t1.8.0.json"
  [[ "$(jq -c .framework "$scan")" == '{"name":"cis-eks-t1.8.0","version":"","complianceScore":42.46}' ]]
  [[ "$(jq -r '.controls[] | "\(.controlID) \(.status)"' "$scan")" == $'C-0172 skipped\nC-0228 failed\nC-0229 passed' ]]
  [[ "$(jq -r '.controls[] | select(.controlID == "C-0172") | .name' "$scan")" == "CIS-3.2.1 "* ]]
  [[ "$(jq -r '.controls[] | select(.controlID == "C-0172") | .info' "$scan")" == "missing: hostdata."*KubeletInfo ]]
  [[ "$(jq -r '.controls[] | select(.controlID == "C-0228") | .failedResources[]' "$scan")" == eks.amazonaws.com/v1/ClusterDescribe/k8sht ]]
  [[ "$(jq '.controls[] | select(.controlID == "C-0229") | .failedResources | length' "$scan")" -eq 0 ]]
  run ! grep -q -e PublicAccessCidrs -e CertificateAuthority -e subnet-0 "$scan"
}

@test "each persona group's reach is exported from kubectl auth can-i --list, run through impersonation" {
  default_run
  ((status == 0))
  grep -q -- "--context k8sht auth can-i --list --as=evidence-k8sht-platform-engineer --as-group=k8sht:platform-engineer" "$KUBECTL_CALLS"
  grep -q -- "--context k8sht auth can-i --list --as=platform-elevated --as-group=platform-elevated" "$KUBECTL_CALLS"
  local dir="$REPO/evidence/kubectl"
  for file in k8sht-platform-engineer k8sht-it-security k8sht-storefront-lead k8sht-storefront-developer \
    k8sht-payments-lead k8sht-payments-developer platform-elevated; do
    [[ -s "$dir/can-i-$file.json" ]]
  done
  [[ "$(jq -c '.[] | select(.resources == "nodes")' "$dir/can-i-k8sht-it-security.json")" == \
    '{"resources":"nodes","nonResourceURLs":[],"resourceNames":[],"verbs":["get","list","watch"]}' ]]
  [[ "$(jq -c '.[] | select(.nonResourceURLs[0] == "/healthz")' "$dir/can-i-k8sht-it-security.json")" == \
    '{"resources":"","nonResourceURLs":["/healthz"],"resourceNames":[],"verbs":["get"]}' ]]
  [[ "$(jq -c '.[] | select(.verbs[0] == "impersonate") | .resourceNames' "$dir/can-i-k8sht-platform-engineer.json")" == '["platform-elevated"]' ]]
  [[ "$(jq -c '[.[] | select(.resources == "*.*") | .verbs]' "$dir/can-i-platform-elevated.json")" == '[["*"]]' ]]
  [[ "$(jq 'length' "$dir/can-i-k8sht-payments-developer.json")" -eq 4 ]]
}

@test "a can-i answer with no rows fails the run instead of writing an empty file" {
  echo 'error: You must be logged in' >"$CANNED/can-i-k8sht-it-security.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ ! -e "$REPO/evidence/kubectl/can-i-k8sht-it-security.json" ]]
}

@test "the NodeClass and NodePool exports hold each object's spec, not its status or metadata noise" {
  default_run
  ((status == 0))
  grep -q -- "--context k8sht get nodeclasses.eks.amazonaws.com -o json" "$KUBECTL_CALLS"
  grep -q -- "--context k8sht get nodepools.karpenter.sh -o json" "$KUBECTL_CALLS"
  local classes="$REPO/evidence/kubectl/nodeclasses.json" pools="$REPO/evidence/kubectl/nodepools.json"
  [[ "$(jq -r '.[] | "\(.apiVersion) \(.kind) \(.name)"' "$classes")" == \
    $'eks.amazonaws.com/v1 NodeClass default\neks.amazonaws.com/v1 NodeClass k8sht' ]]
  [[ "$(jq -r '.[] | select(.name == "k8sht") | .spec.ephemeralStorage.kmsKeyID' "$classes")" == "arn:aws:kms:eu-central-1:<sandbox-account-id>:key/(per session)" ]]
  [[ "$(jq -c '.[] | select(.name == "k8sht") | .spec | [.subnetSelectorTerms, .securityGroupSelectorTerms]' "$classes")" == \
    '[[{"id":"(per session)"},{"id":"(per session)"}],[{"id":"(per session)"}]]' ]]
  run ! grep -q -e subnet-0 -e sg-0 -e a99f9c9e "$classes"
  [[ "$(jq -r '.[] | .name' "$pools")" == $'platform\nproduct\nsystem' ]]
  [[ "$(jq -cS '.[] | select(.name == "platform") | .spec.template.spec.taints' "$pools")" == \
    '[{"effect":"NoSchedule","key":"k8s-hardening-test/pool","value":"platform"}]' ]]
  run ! grep -q -e status -e uid -e managedFields -e resourceVersion "$classes" "$pools"
}

@test "the Kyverno webhook export shows each webhook's failure policy and the namespaces it excludes, for Kyverno's configurations only" {
  default_run
  ((status == 0))
  grep -q -- "--context k8sht get validatingwebhookconfigurations -o json" "$KUBECTL_CALLS"
  local webhooks="$REPO/evidence/kyverno/webhook-configuration.json"
  [[ "$(jq -r '.[].name' "$webhooks")" == $'kyverno-cel-exception-validating-webhook-cfg\nkyverno-exception-validating-webhook-cfg\nkyverno-global-context-validating-webhook-cfg\nkyverno-policy-validating-webhook-cfg\nkyverno-resource-validating-webhook-cfg' ]]
  local resource='.[] | select(.name == "kyverno-resource-validating-webhook-cfg") | .webhooks[]'
  [[ "$(jq -r "$resource"' | .failurePolicy' "$webhooks" | sort -u)" == Fail ]]
  [[ "$(jq -r "$resource"' | .name' "$webhooks" | grep -c '^ivpol[.]validate[.]kyverno[.]svc-fail-finegrained-require-team-image-')" == 4 ]]
  [[ "$(jq -c "$resource"' | select(.name == "vpol.validate.kyverno.svc-fail-493cb1a3") | .namespaceSelector.matchExpressions[0].values' "$webhooks")" == \
    '["kube-system","flux-system","kyverno"]' ]]
  run ! grep -q -e caBundle -e ca-bundle -e uid -e creationTimestamp -e managedFields "$webhooks"
}

@test "the policy report export keeps one result per policy, rule and resource, without report names, UIDs or timestamps" {
  default_run
  ((status == 0))
  grep -q -- "--context k8sht get policyreports.wgpolicyk8s.io,clusterpolicyreports.wgpolicyk8s.io --all-namespaces -o json" "$KUBECTL_CALLS"
  local reports="$REPO/evidence/kyverno/policy-reports.json"
  [[ "$(jq -c '.[] | select(.result == "skip")' "$reports")" == \
    '{"policy":"require-no-privilege-escalation","rule":"exception","result":"skip","scope":{"kind":"Pod","namespace":"istio-system","name":"ztunnel-98wl9"},"message":"rule is skipped due to policy exception: kyverno/istio-no-privilege-escalation","properties":{"exceptions":"istio-no-privilege-escalation","process":"background scan"}}' ]]
  [[ "$(jq -r '.[] | "\(.result) \(.scope.kind) \(.scope.namespace // "-")/\(.scope.name)"' "$reports")" == \
    $'pass Service default/kubernetes\nfail Service k8sht-evidence-kube-bench/exposed\npass Namespace -/default\npass Namespace -/default\nskip Pod istio-system/ztunnel-98wl9'$'\n'"$(printf 'pass Pod payments/payments-fcbf65bb6-vqvqc\n%.0s' 1 2 3 4)" ]]
  [[ "$(jq -r '.[] | select(.result == "fail") | .message' "$reports")" == \
    'OWASP-K8S-2025 K06: Service exposed has type NodePort. Fix: use type ClusterIP.' ]]
  run ! grep -q -e uid -e u8 -e timestamp -e ownerReferences -e a0z9 -e 34dc1457 "$reports"
}

@test "the dry-run export records each rejected request with the message the API server returned" {
  default_run
  ((status == 0))
  grep -q -- "--context k8sht apply --dry-run=server -f -" "$KUBECTL_CALLS"
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json"
  [[ "$(jq -r '.[] | .case' "$rejections")" == $'a Certificate from the ingress-ca issuer in a team namespace\na Deployment in default\na Deployment on the default ServiceAccount in a team namespace\na Deployment setting automountServiceAccountToken itself in a team namespace\na Deployment that opts out of the mesh in a team namespace\na Deployment tolerating the platform taint in a team namespace\na Deployment with an image from a disallowed registry in a team namespace\na Deployment with an image volume in a team namespace\na Deployment with an image without a digest in a team namespace\na Deployment with an image without attestations in a team namespace\na Deployment with the other team\'s image in a team namespace\na Deployment without allowPrivilegeEscalation in the kube-bench namespace\na Deployment without requests in a team namespace\na Namespace without a PSA level\na Namespace without a type and owner\na NodePort Service in default\na Pod with an image from an unlisted repository in a platform namespace\na hostPID Pod under another name in the kube-bench namespace\na privileged Pod in default\nan ApplicationNetworkPolicy named platform-egress in a team namespace\nan ApplicationNetworkPolicy with *.amazonaws.com in a team namespace\nan ApplicationNetworkPolicy with an AWS host and no Pod Identity opt-in in a team namespace\nan ApplicationNetworkPolicy with an ipBlock in a team namespace\nan ApplicationNetworkPolicy with the domain name * in a team namespace (rejected by the CRD schema)\nan ApplicationNetworkPolicy with the domain name *.com in a team namespace (rejected by the CRD schema)' ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a hostPID Pod")) | .message' "$rejections")" == *'Policy disallow-host-pid failed: CIS-EKSAM-1.1.0 4.2.2: '*'. Fix: remove hostPID'* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a hostPID Pod")) | .request | [.metadata.namespace, .metadata.name, .spec.hostPID]' "$rejections")" == '["k8sht-evidence-kube-bench","host-pid-probe",true]' ]]
  [[ "$(jq -c '.[] | select(.case == "a NodePort Service in default") | .request | [.kind, .metadata.namespace, .spec.type]' "$rejections")" == '["Service","default","NodePort"]' ]]
  [[ "$(jq -r '.[] | select(.case == "a NodePort Service in default") | .message' "$rejections")" == *'denied the request: Policy disallow-node-exposing-services failed: OWASP-K8S-2025 K06: '*'. Fix: use type ClusterIP'* ]]
  [[ "$(jq -r '.[] | select(.case == "a Namespace without a PSA level") | .message' "$rejections")" == *'Policy require-namespace-psa-level failed: OWASP-K8S-2025 K01: '*'. Fix: set the label'* ]]
  [[ "$(jq -r '.[] | select(.case == "a Namespace without a type and owner") | .message' "$rejections")" == *'Policy require-namespace-classification failed: OWASP-K8S-2025 K07: '*'. Fix: set both labels'* ]]
  [[ "$(jq -c '.[] | select(.case == "a Namespace without a PSA level") | .request.metadata.labels' "$rejections")" == '{"k8s-hardening-test/namespace-type":"platform","k8s-hardening-test/owner":"platform-engineering"}' ]]
  [[ "$(jq -c '.[] | select(.case == "a Namespace without a type and owner") | .request.metadata.labels | keys' "$rejections")" == '["pod-security.kubernetes.io/enforce","pod-security.kubernetes.io/enforce-version"]' ]]
  [[ "$(jq -r '.[] | select(.case == "a Deployment in default") | .message' "$rejections")" == *'Policy disallow-workloads-in-default failed: CIS-EKSAM-1.1.0 4.5.2: '*'. Fix: deploy it in a namespace'* ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Deployment without allow")) | .message' "$rejections")" == *'Policy require-no-privilege-escalation failed: CIS-EKSAM-1.1.0 4.2.5: '*'. Fix: set securityContext.allowPrivilegeEscalation to false'* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment without allow")) | .request | [.kind, .metadata.namespace, (.spec.template.spec.containers[0].securityContext | has("allowPrivilegeEscalation"))]' "$rejections")" == '["Deployment","k8sht-evidence-kube-bench",false]' ]]
  [[ ! -e "$KSTATE/Service-nodeport-service.json" ]]
}

@test "an image from an unlisted repository is recorded as refused in a platform namespace" {
  default_run
  ((status == 0))
  local case
  case=$(jq -c '.[] | select(.case == "a Pod with an image from an unlisted repository in a platform namespace")' "$REPO/evidence/kyverno/dry-run-rejections.json")
  [[ "$(jq -c '.request | [.kind, .metadata.namespace, .spec.containers[0].image]' <<<"$case")" == '["Pod","cert-manager","docker.io/library/busybox:1.37.0"]' ]]
  [[ "$(jq -r '.message' <<<"$case")" == *'Policy restrict-platform-image-repositories failed: CIS-EKSAM-1.1.0 5.1.4: '*'(docker.io/library/busybox:1.37.0). Fix: '* ]]
}

@test "each team pod rule is demonstrated by a Deployment in a team namespace that only that rule rejects" {
  default_run
  ((status == 0))
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json"
  [[ "$(jq -r '.[] | select(.case | endswith("in a team namespace")) | select(.request.kind == "Deployment") | .request.metadata.namespace' "$rejections" | sort -u)" == storefront ]]
  [[ "$(jq -r '.[] | select(.case == "a Deployment without requests in a team namespace") | .message' "$rejections")" == *'Policy require-team-pod-resources failed: OWASP-K8S-2025 K01: '*'. Fix: set resources.requests.cpu'* ]]
  [[ "$(jq -c '.[] | select(.case == "a Deployment without requests in a team namespace") | .request.spec.template.spec.containers[0] | has("resources")' "$rejections")" == false ]]
  [[ "$(jq -r '.[] | select(.case == "a Deployment on the default ServiceAccount in a team namespace") | .message' "$rejections")" == *'Policy disallow-team-default-service-account failed: CIS-EKSAM-1.1.0 4.1.5: '* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment on the default")) | .request.spec.template.spec | has("serviceAccountName")' "$rejections")" == false ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Deployment tolerating")) | .message' "$rejections")" == *'Policy disallow-team-platform-pool failed: OWASP-K8S-2025 K07: '* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment tolerating")) | .request.spec.template.spec.tolerations[0].key' "$rejections")" == '"k8s-hardening-test/pool"' ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Deployment setting")) | .message' "$rejections")" == *'Policy disallow-team-pod-token-mount failed: CIS-EKSAM-1.1.0 4.1.6: '* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment setting")) | .request.spec.template.spec.automountServiceAccountToken' "$rejections")" == true ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Deployment that opts out")) | .message' "$rejections")" == *'Policy disallow-mesh-opt-out failed: OWASP-K8S-2025 K07: '* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment that opts out")) | .request.spec.template | [.metadata.labels["istio.io/dataplane-mode"], .spec.serviceAccountName, (.spec.containers[0].resources | keys)]' "$rejections")" == '["none","evidence-probe",["limits","requests"]]' ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment that opts out")) | .request.metadata.labels // "none"' "$rejections")" == '"none"' ]]
}

@test "a missing digest, the other team's path and a disallowed registry are each recorded as refused in a team namespace" {
  default_run
  ((status == 0))
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json" toolbox
  toolbox=$(<"$BATS_TEST_DIRNAME/../teams/toolbox-image")
  team_case() {
    jq -c --arg case "a Deployment with $1 in a team namespace" '.[] | select(.case == $case)' "$rejections"
  }
  refused_for() {
    [[ "$(jq -r '.message' <<<"$1")" == *"Policy restrict-team-image-repositories failed: CIS-EKSAM-1.1.0 5.1.4: "*"$2"*'. Fix: '* ]]
    [[ "$(jq -r '.request.metadata.namespace' <<<"$1")" == storefront ]]
  }
  local untagged other foreign
  untagged=$(team_case "an image without a digest")
  [[ "$(jq -r '.message' <<<"$untagged")" == *"Policy require-team-image-vulnerability-scan failed: image ${toolbox%@*} does not have a digest" ]]
  [[ "$(jq -r '.request.spec.template.spec.containers[0].image' <<<"$untagged")" == "${toolbox%@*}" ]]
  other=$(team_case "the other team's image")
  refused_for "$other" "outside the path of team storefront"
  [[ "$(jq -r '.request.spec.template.spec.containers[0].image' <<<"$other")" == */payments/payments:main@sha256:* ]]
  foreign=$(team_case "an image from a disallowed registry")
  refused_for "$foreign" "outside the path of team storefront"
  [[ "$(jq -r '.request.spec.template.spec.containers[0].image' <<<"$foreign")" =~ ^docker\.io/.*@sha256:[0-9a-f]{64}$ ]]
}

@test "an image volume in a team namespace is recorded as refused, with an image the image rules admit" {
  default_run
  ((status == 0))
  local rejection toolbox
  toolbox=$(<"$BATS_TEST_DIRNAME/../teams/toolbox-image")
  rejection=$(jq -c '.[] | select(.case == "a Deployment with an image volume in a team namespace")' "$REPO/evidence/kyverno/dry-run-rejections.json")
  [[ "$(jq -r '.message' <<<"$rejection")" == *'Policy disallow-image-volumes failed: CIS-EKSAM-1.1.0 5.1.4: '* ]]
  [[ "$(jq -r '.request.metadata.namespace' <<<"$rejection")" == storefront ]]
  [[ "$(jq -r '.request.spec.template.spec.volumes[0].image.reference' <<<"$rejection")" == "$toolbox" ]]
}

# Stub, not recorded: live, an image policy answered 8 of 8 times; this is `kyverno apply`'s message.
@test "an untagged image refused by restrict-team-image-repositories instead of an image policy is accepted too" {
  local toolbox
  toolbox=$(<"$BATS_TEST_DIRNAME/../teams/toolbox-image")
  echo "Error from server: error when creating \"STDIN\": admission webhook \"vpol.validate.kyverno.svc-fail\" denied the request: Policy restrict-team-image-repositories failed: CIS-EKSAM-1.1.0 5.1.4: Deployment untagged-image-probe uses an image without a sha256 digest (${toolbox%@*}). Fix: append @sha256:<digest> of the published image to the reference." \
    >"$CANNED/rejection-Deployment-untagged-image-probe.txt"
  run "$UNREDACTED"
  ((status == 0))
}

@test "an untagged image refused for a reason that only mentions a digest fails the run" {
  cp "$CANNED/rejection-Deployment-other-team-image-probe.txt" "$CANNED/rejection-Deployment-untagged-image-probe.txt"
  grep -q digest "$CANNED/rejection-Deployment-untagged-image-probe.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"the dry-run 'a Deployment with an image without a digest in a team namespace' was rejected without"* ]]
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
}

@test "every other dry-run with a container in a team namespace names the attested toolbox, so image admission rejects none of them" {
  default_run
  ((status == 0))
  local images
  images=$(jq -r 'select((.metadata.namespace | IN("storefront", "payments")) and (.metadata.name | endswith("-image-probe") | not)) | (.spec.template.spec // .spec).containers[]?.image' "$KUBECTL_DRY_RUNS")
  [[ "$(wc -l <<<"$images")" -ge 5 ]]
  [[ "$(sort -u <<<"$images")" == "$(<"$BATS_TEST_DIRNAME/../teams/toolbox-image")" ]]
}

@test "each team's lead and developer are asked the same questions of both team namespaces, and the answers must match the tenancy contract" {
  default_run
  ((status == 0))
  local access="$REPO/evidence/kubectl/team-access.json"
  [[ "$(jq -r '[.[] | .persona] | unique | join(" ")' "$access")" == "payments-developer payments-lead storefront-developer storefront-lead" ]]
  [[ "$(jq -r '[.[] | .namespace] | unique | join(" ")' "$access")" == "payments storefront" ]]
  # Each persona is asked every question in each namespace.
  [[ "$(jq '[group_by(.persona + .namespace)[] | length] | unique | length' "$access")" -eq 1 ]]
  [[ "$(jq -c '[.[] | select(.persona == "payments-lead" and .namespace == "payments" and .allowed) | "\(.verb) \(.resource)"] | sort' "$access")" == \
    '["get deployments.apps","get pods","get pods/log","list configmaps","list deployments.apps","list pods","list services"]' ]]
  [[ "$(jq -c '[.[] | select(.namespace != .persona[0:(.persona | index("-"))] and .allowed)] | length' "$access")" -eq 0 ]]
  [[ "$(jq -c '[.[] | select(.resource == "secrets" and .allowed)] | length' "$access")" -eq 0 ]]
  [[ "$(jq -c '[.[] | select(.verb == "delete" or .verb == "create" or .verb == "patch") | select(.allowed)] | length' "$access")" -eq 0 ]]
  [[ "$(jq -c '[.items[] | .spec.groups] | unique | length' "$BATS_TEST_TMPDIR/reviews-team.json")" -eq 4 ]]
  [[ "$(jq -c '[.items[] | select(.spec.user == "evidence-k8sht-payments-lead") | .spec.groups] | unique' "$BATS_TEST_TMPDIR/reviews-team.json")" == '[["k8sht:payments:lead","system:authenticated"]]' ]]
}

@test "a team persona who can read Secrets, or read the other team's namespace, fails the run and writes no team access file" {
  echo "evidence-k8sht-storefront-lead storefront get secrets" >>"$CANNED/team-allowed.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"storefront-lead"*"secrets"* ]]
  [[ ! -e "$REPO/evidence/kubectl/team-access.json" ]]
  canned_team_access
  echo "evidence-k8sht-storefront-developer payments get pods" >>"$CANNED/team-allowed.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"storefront-developer"*"payments"* ]]
  [[ ! -e "$REPO/evidence/kubectl/team-access.json" ]]
}

@test "the privileged Pod in default is recorded with Pod Security Admission's own message, not Kyverno's" {
  default_run
  ((status == 0))
  local rejection
  rejection=$(jq -r '.[] | select(.case == "a privileged Pod in default") | .message' "$REPO/evidence/kyverno/dry-run-rejections.json")
  [[ "$rejection" == *'violates PodSecurity "restricted:latest": privileged (container "app" must not set securityContext.privileged=true)'* ]]
  [[ "$rejection" != *Kyverno* && "$rejection" != *"Policy "* ]]
  [[ "$(jq -r '.[] | select(.case == "a privileged Pod in default") | .request.spec.containers[0].securityContext.privileged' "$REPO/evidence/kyverno/dry-run-rejections.json")" == true ]]
}

@test "each rejected ApplicationNetworkPolicy shape is recorded against the team namespace, under the policy that rejects it" {
  default_run
  ((status == 0))
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json"
  [[ "$(jq -r '.[] | select(.case | startswith("an ApplicationNetworkPolicy")) | .request | "\(.apiVersion) \(.kind) \(.metadata.namespace)"' "$rejections" | sort -u)" == \
    'networking.k8s.aws/v1alpha1 ApplicationNetworkPolicy storefront' ]]
  [[ "$(jq -c '.[] | select(.case | contains("an ipBlock")) | .request.spec.egress' "$rejections")" == '[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]' ]]
  [[ "$(jq -c '.[] | select(.case | contains("domain name * ")) | .request.spec.egress' "$rejections")" == '[{"to":[{"domainNames":["*"]}]}]' ]]
  [[ "$(jq -r '.[] | select(.case | contains("domain name * ")) | .case' "$rejections")" == *'(rejected by the CRD schema)' ]]
  [[ "$(jq -r '.[] | select(.case | contains("domain name * ")) | .message' "$rejections")" == 'The ApplicationNetworkPolicy "anp-star" is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value: "*"'*'in body should match'* ]]
  [[ "$(jq -r '.[] | select(.case | contains("*.com")) | .case' "$rejections")" == *'(rejected by the CRD schema)' ]]
  [[ "$(jq -r '.[] | select(.case | contains("*.com")) | .message' "$rejections")" == *'is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value: "*.com"'* ]]
  [[ "$(jq -r '.[] | select(.case | contains("*.amazonaws.com")) | .message' "$rejections")" == *'Policy restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08: '*'. Fix: ask platform engineering'* ]]
  [[ "$(jq -r '.[] | select(.case | contains("no Pod Identity opt-in")) | .message' "$rejections")" == *'Policy restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08: '* ]]
  [[ "$(jq -r '.[] | select(.case | contains("platform-egress")) | .message' "$rejections")" == *'Policy disallow-anp-platform-name failed: OWASP-K8S-2025 K07: '*'. Fix: rename it'* ]]
}

@test "an ApplicationNetworkPolicy shape rejected by another check than the case names fails the run and names the case" {
  cat >"$CANNED/rejection-ApplicationNetworkPolicy-anp-ipblock.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy restrict-anp-domain-names failed: OWASP-K8S-2025 K07: ApplicationNetworkPolicy anp-ipblock has domain names that are neither an exact host nor a *. prefix on a registrable domain: *. Fix: name the exact host.
TEXT
  run "$UNREDACTED"
  ((status != 0))
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
  [[ "$output" == *"'an ApplicationNetworkPolicy with an ipBlock in a team namespace'"*"Policy disallow-anp-ipblock failed"* ]]
}

@test "a dry-run the API server admits fails the run and writes no rejection file" {
  rm "$CANNED/rejection-Service-nodeport-service.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
  [[ "$output" == *"was admitted"* ]]
}

@test "a dry-run rejected by another control than the case names fails the run and names the case" {
  # Another policy's webhook denying the Deployment first is what the first live run (2026-12-08)
  # found, but nobody kept that answer and its wording is not the policy's current one.
  # Stub, not recorded: hand-written; capture at the next session.
  cat >"$CANNED/rejection-Deployment-web-in-default.txt" <<'TEXT'
Error from server: error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-no-privilege-escalation failed: CIS-EKSAM-1.1.0 4.2.5: Deployment web-in-default has a container that does not set allowPrivilegeEscalation to false. Fix: set it.
TEXT
  run "$UNREDACTED"
  ((status != 0))
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
  [[ "$output" == *"'a Deployment in default'"*"CIS-EKSAM-1.1.0 4.5.2"* ]]
}

@test "every dry-run that fails is named in one run, before any probe pod or scan starts" {
  rm "$CANNED/rejection-Service-nodeport-service.txt" "$CANNED/rejection-Deployment-image-volume-probe.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"the dry-run 'a NodePort Service in default' was admitted"* ]]
  [[ "$output" == *"the dry-run 'a Deployment with an image volume in a team namespace' was admitted"* ]]
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
  [[ ! -s "$KUBECTL_APPLIED" ]]
  [[ ! -e "$KUBESCAPE_CALLS" ]]
}

@test "a failed dry-run in the kube-bench namespace fails the run too" {
  rm "$CANNED/rejection-Pod-host-pid-probe.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"the dry-run 'a hostPID Pod under another name in the kube-bench namespace' was admitted"* ]]
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
}

@test "the node probe records each pool's node: its private subnet, network interface and no public IP" {
  default_run
  ((status == 0))
  local probe="$REPO/evidence/node-probe/nodes.json"
  [[ "$(jq -r '.[] | "\(.pool) \(.nodePool) \(.subnet.name) \(.subnet.mapPublicIpOnLaunch) \(.publicIp)"' "$probe")" == \
    $'platform platform k8sht-session-private-b false null\nproduct product k8sht-session-private-b false null' ]]
  [[ "$(jq -c '[.[] | .networkInterfaces[]]' "$probe")" == \
    '[{"inNodeSubnet":true,"publicIp":null},{"inNodeSubnet":true,"publicIp":null}]' ]]
  run ! grep -q -e i-0 -e subnet-0 -e eni-0 "$probe"
  [[ "$(jq -c '[.[] | .nodeExternalIps]' "$probe")" == '[[],[]]' ]]
  grep -q -- "--instance-ids i-0platform" "$AWS_CALLS"
}

@test "the probe pods meet PSA restricted, run an image pinned by digest and tolerate the platform taint only where needed" {
  default_run
  ((status == 0))
  local applied
  applied=$(jq -c '.items[]' "$KUBECTL_APPLIED")
  [[ "$(jq -r 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-probe") | .metadata.labels["pod-security.kubernetes.io/enforce"]' <<<"$applied")" == restricted ]]
  [[ "$(jq -r 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-probe") | .metadata.labels | "\(.["k8s-hardening-test/namespace-type"]) \(.["k8s-hardening-test/owner"])"' <<<"$applied")" == "platform platform-engineering" ]]
  local pods
  pods=$(jq -c 'select(.kind == "Pod" and .metadata.namespace == "k8sht-evidence-probe")' <<<"$applied")
  [[ "$(jq -r '.spec.nodeSelector["karpenter.sh/nodepool"]' <<<"$pods")" == $'platform\nproduct' ]]
  [[ "$(jq -c 'select(.spec.nodeSelector["karpenter.sh/nodepool"] == "platform") | .spec.tolerations' <<<"$pods")" == \
    '[{"key":"k8s-hardening-test/pool","operator":"Equal","value":"platform","effect":"NoSchedule"}]' ]]
  [[ "$(jq -c 'select(.spec.nodeSelector["karpenter.sh/nodepool"] == "product") | .spec.tolerations // []' <<<"$pods")" == '[]' ]]
  # The restricted profile's pod and container fields (kubernetes.io, Pod Security Standards).
  jq -e -s 'all(.[];
      .spec.securityContext.runAsNonRoot == true
      and .spec.securityContext.seccompProfile.type == "RuntimeDefault"
      and all(.spec.containers[];
        (.image | test("@sha256:[0-9a-f]{64}$"))
        and .securityContext.allowPrivilegeEscalation == false
        and .securityContext.capabilities.drop == ["ALL"]))' <<<"$pods"
}

@test "the probe leaves no namespace or pod behind" {
  default_run
  ((status == 0))
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a failed Kubescape scan fails the run and writes no scan file" {
  STUB_FAIL=kubescape run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"failed to load framework"* ]]
  [[ ! -e "$REPO/evidence/kubescape/cis-eks-t1.8.0.json" ]]
}

# Kubescape v4.0.21 learns the cloud provider from the nodes' providerID, and on a cluster without
# nodes it skips the whole EKS framework (seen live on 2026-12-06).
@test "the scan runs while the probe pods stand, and leaves the probe's namespace out" {
  default_run
  ((status == 0))
  [[ "$(cat "$BATS_TEST_TMPDIR/pods-at-scan")" -eq 2 ]]
  grep -q -E -- "^scan framework .*--exclude-namespaces k8sht-evidence-probe( |$)" "$KUBESCAPE_CALLS"
  grep -q -E -- "^scan framework .*--exclude-controls C-0222,C-0223( |$)" "$KUBESCAPE_CALLS"
}

# Kubescape describes the cluster through the AWS SDK's default credentials; without them, the
# controls that need the description (C-0227, C-0228, C-0229 and others) were skipped live.
@test "the scan describes the cluster as the provisioner" {
  unset AWS_PROFILE AWS_REGION
  run "$UNREDACTED"
  ((status == 0))
  [[ "$(cat "$BATS_TEST_TMPDIR/aws-at-scan")" == "k8sht-provisioner eu-central-1" ]]
}

# Seen live on 2026-12-06: a scan that exits 0 but reports "Kubescape did not scan any resources",
# with no framework in the report. Stub, not recorded: nobody kept that report.
@test "a Kubescape report without the framework's results fails the run and writes no scan file" {
  echo '{"summaryDetails":{"frameworks":[],"controls":{}},"results":[]}' >"$BATS_TEST_TMPDIR/empty-scan.json"
  STUB_KUBESCAPE_REPORT="$BATS_TEST_TMPDIR/empty-scan.json" run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"cis-eks-t1.8.0"* ]]
  [[ ! -e "$REPO/evidence/kubescape/cis-eks-t1.8.0.json" ]]
}

@test "kube-bench's node checks are written per check, without remediation or the node's config" {
  default_run
  ((status == 0))
  local bench="$REPO/evidence/kube-bench/eks-1.8.0-node.json"
  [[ "$(jq -c .benchmark "$bench")" == '{"id":"3","version":"eks-1.8.0","text":"Worker Nodes"}' ]]
  [[ "$(jq -r '.checks[] | "\(.id) \(.status)"' "$bench")" == $'3.1.1 PASS\n3.2.9 FAIL' ]]
  [[ "$(jq -r '.checks[] | select(.id == "3.2.9") | .expected' "$bench")" == *RotateKubeletServerCertificate* ]]
  [[ "$(jq -c .totals "$bench")" == '{"total_pass":12,"total_fail":1,"total_warn":0,"total_info":0}' ]]
  run ! grep -q -e providerID -e Remediation "$bench"
}

@test "kube-bench runs once, privileged only in its own namespace, on a probe node, from an image pinned by digest" {
  default_run
  ((status == 0))
  local applied
  applied=$(jq -c '.items[]' "$KUBECTL_APPLIED")
  [[ "$(jq -r 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-kube-bench") | .metadata.labels["pod-security.kubernetes.io/enforce"]' <<<"$applied")" == privileged ]]
  [[ "$(jq -r 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-kube-bench") | .metadata.labels | "\(.["k8s-hardening-test/namespace-type"]) \(.["k8s-hardening-test/owner"])"' <<<"$applied")" == "platform platform-engineering" ]]
  local job
  job=$(jq -c 'select(.kind == "Job")' <<<"$applied")
  [[ "$(jq -r .metadata.namespace <<<"$job")" == k8sht-evidence-kube-bench ]]
  [[ "$(jq -r '.spec.template.spec.nodeSelector["kubernetes.io/hostname"]' <<<"$job")" == i-0product ]]
  [[ "$(jq -r '.spec.template.spec.containers[0].image' <<<"$job")" == docker.io/aquasec/kube-bench:v0.17.0@sha256:* ]]
  [[ "$(jq -c '.spec.template.spec.containers[0].command' <<<"$job")" == '["kube-bench","run","--targets","node","--benchmark","eks-1.8.0","--json"]' ]]
  jq -e 'all(.spec.template.spec.containers[0].volumeMounts[]; .readOnly == true)' <<<"$job" >/dev/null
  [[ "$(jq -r .spec.backoffLimit <<<"$job")" == 0 ]]
}

@test "the kubelet config of the kube-bench node is written without what differs per node" {
  default_run
  ((status == 0))
  local config="$REPO/evidence/kube-bench/kubelet-config.json"
  [[ "$(jq -c '{serverTLSBootstrap, featureGates, anonymous: .authentication.anonymous}' "$config")" == \
    '{"serverTLSBootstrap":true,"featureGates":{"DynamicResourceAllocation":true,"MutableCSINodeAllocatableCount":true},"anonymous":{"enabled":false}}' ]]
  [[ "$(jq -c '[has("providerID"), has("maxPods"), has("kubeReserved")]' "$config")" == '[false,false,false]' ]]
}

@test "a failed kube-bench run still deletes its namespace and the probe's, and fails the run" {
  STUB_FAIL="kubectl logs" run "$UNREDACTED"
  ((status != 0))
  [[ -z "$(ls "$KSTATE")" ]]
  [[ ! -e "$REPO/evidence/kube-bench/eks-1.8.0-node.json" ]]
}

@test "a failed probe still deletes its pods and namespace, and fails the run" {
  STUB_FAIL="kubectl wait" run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"timed out waiting"* ]]
  [[ "$output" == *"evidence"*"failed"* ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

# Stub, not recorded: the probes' curl exit statuses are hand-written, as no run kept a blocked call's;
# the node's `DENY` lines and ztunnel's refusal are recordings (test/fixtures/README.md).

@test "a denied probe with matching DENY lines is recorded as blocked and attributable, without addresses" {
  default_run
  ((status == 0))
  local probe="$REPO/evidence/network-policy/segmentation-probe.json"
  [[ "$(jq -r '.[] | "\(.call) | \(.result) | \(.refusedBy) | \(.attributable) | \(.curlExitCode)"' "$probe")" == \
    $'a call to a host no policy allows | blocked | network policy | true | 28\na call to a pod in a platform namespace | blocked | network policy | true | 28\na call to a pod in another team namespace | blocked | network policy | true | 28\na call to a pod in another team namespace, with the network policy opened | refused | mesh AuthorizationPolicy | true | 56\na call to the instance metadata service | blocked | network policy | true | 28' ]]
  [[ "$(jq -c '.[] | select(.call | endswith("another team namespace")) | [.port, .networkPort, .nodeDenyLines]' "$probe")" == '[8080,15008,[{"proto":"TCP","destPort":15008,"verdict":"DENY"}]]' ]]
  [[ "$(jq -c '.[] | select(.call | endswith("metadata service")) | [.destination, .nodeDenyLines[0].destPort]' "$probe")" == '["169.254.169.254",80]' ]]
  run ! grep -q -e 10.0.1.50 -e 10.0.2.60 -e 10.0.3.70 -e 104.20.26.136 "$probe"
}

@test "with the network policy opened, the mesh's refusal is attributed to the AuthorizationPolicy from ztunnel's log" {
  default_run
  ((status == 0))
  local probe="$REPO/evidence/network-policy/segmentation-probe.json"
  [[ "$(jq -c '.[] | select(.refusedBy == "mesh AuthorizationPolicy") | .ztunnelLines' "$probe")" == \
    '[{"direction":"inbound","error":"connection closed due to policy rejection: allow policies exist, but none allowed"}]' ]]
  run ! grep -q -e 10.0.7.7 -e 42388 "$probe"
  # ztunnel's log is read with a selector, so every line of every pod (a selector's default is 10).
  grep -q -- 'logs -n istio-system -l app=ztunnel --tail=-1' "$KUBECTL_CALLS"
}

@test "a refusal ztunnel did not log is reported as not attributable to the AuthorizationPolicy, and does not fail the run" {
  STUB_DROP_ZTUNNEL='policy rejection' run "$UNREDACTED"
  ((status == 0))
  [[ "$output" == *"ztunnel logged no policy rejection for it"* ]]
  [[ "$(jq -c '.[] | select(.refusedBy == "mesh AuthorizationPolicy") | [.attributable, .ztunnelLines]' "$REPO/evidence/network-policy/segmentation-probe.json")" == '[false,[]]' ]]
}

@test "a probe pod that ztunnel does not redirect fails the run before anything is written for the probe" {
  STUB_UNMESHED=1 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"is not redirected to ztunnel"* ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "the mesh's PeerAuthentication and AuthorizationPolicys are exported with their specs, without server-set metadata" {
  default_run
  ((status == 0))
  [[ "$(jq -c '.[] | [.namespace, .name, .spec]' "$REPO/evidence/kubectl/peerauthentications.json")" == '["istio-system","default",{"mtls":{"mode":"STRICT"}}]' ]]
  [[ "$(jq -c '[.[] | [.namespace, .name, .spec]]' "$REPO/evidence/kubectl/authorizationpolicies.json")" == \
    '[["flux-web","flux-web-from-gateway",{"action":"ALLOW","rules":[{"from":[{"source":{"principals":["cluster.local/ns/gateway/sa/gateway-istio"]}}],"to":[{"operation":{"ports":["9080"]}}]}]}],["payments","platform-allow-nothing",{}],["storefront","platform-allow-nothing",{}]]' ]]
  run ! grep -q -e uid -e managedFields -e status "$REPO/evidence/kubectl/peerauthentications.json" "$REPO/evidence/kubectl/authorizationpolicies.json"
}

@test "a probe call that succeeds fails the run, says which, and writes no probe file" {
  STUB_REACH=169.254.169.254 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"'a call to the instance metadata service' unexpectedly succeeded"* ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
  [[ ! -e "$REPO/evidence/network-policy/admin-rule-ordering.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a call that fails with a refusal, an empty reply or a receive failure is blocked, with its exit code recorded" {
  local code
  for code in 7 52 56; do
    STUB_REACH=:8080 STUB_REACH_EXIT=$code run "$UNREDACTED"
    ((status == 0))
    [[ "$(jq -r '.[] | select(.call == "a call to a pod in another team namespace") | "\(.result) \(.curlExitCode)"' "$REPO/evidence/network-policy/segmentation-probe.json")" == "blocked $code" ]]
  done
}

@test "a call that gets an answer fails the run, says it succeeded, and writes no probe file" {
  STUB_REACH=:8080 STUB_REACH_EXIT=0 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"'a call to a pod in another team namespace' unexpectedly succeeded (curl exit 0"* ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
}

@test "a failed name lookup is not taken for a blocked call" {
  STUB_REACH=:8080 STUB_REACH_EXIT=6 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"'a call to a pod in another team namespace' did not fail as a blocked call does (curl exit 6"* ]]
}

@test "a probe that fails with no DENY line is reported as not attributable, and the others stay attributed" {
  STUB_DROP_DENY='169.254.169.254\|Src IP: 10.0.1.50 Src Port: 37486' run "$UNREDACTED"
  ((status == 0))
  [[ "$output" == *"'a call to the instance metadata service' failed but the node logged no DENY line"* ]]
  [[ "$output" == *"'a call to a pod in another team namespace' failed but the node logged no DENY line"* ]]
  local probe="$REPO/evidence/network-policy/segmentation-probe.json"
  [[ "$(jq -r '.[] | "\(.call | split(" ") | last) \(.attributable) \(.nodeDenyLines | length)"' "$probe")" == $'allows true 1\nnamespace true 1\nnamespace false 0\nopened true 0\nservice false 0' ]]
}

@test "the DENY lines are read from the probe's node in the platform-labelled, privileged evidence namespace" {
  default_run
  ((status == 0))
  [[ "$(wc -l <"$BATS_TEST_TMPDIR/debug-calls")" -eq 1 ]]
  grep -q -e 'debug node/i-0product -n k8sht-evidence-netpol --profile=sysadmin' "$BATS_TEST_TMPDIR/debug-calls"
  grep -q -- '-n k8sht-evidence-netpol delete pod node-debugger-i-0product-v4vbr' "$BATS_TEST_TMPDIR/debug-deleted"
  local namespace
  namespace=$(jq -c 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-netpol") | .metadata.labels' <<<"$(jq -c '.items[]' "$KUBECTL_APPLIED")")
  [[ "$namespace" == '{"pod-security.kubernetes.io/enforce":"privileged","pod-security.kubernetes.io/enforce-version":"latest","k8s-hardening-test/namespace-type":"platform","k8s-hardening-test/owner":"platform-engineering"}' ]]
}

@test "the probe runs as a token-less ServiceAccount of its own, removed with it, never as the default one" {
  default_run
  ((status == 0))
  [[ "$(jq -r '.items[] | select(.kind == "Pod" and (.metadata.namespace | IN("storefront", "payments"))) | .spec.serviceAccountName' "$KUBECTL_APPLIED")" == evidence-probe ]]
  [[ "$(jq -r '.items[] | select(.kind == "ServiceAccount") | "\(.metadata.namespace)/\(.metadata.name) \(.automountServiceAccountToken)"' "$KUBECTL_APPLIED")" == \
    "storefront/evidence-probe false" ]]
  grep -q -- "--context k8sht delete serviceaccount evidence-probe -n storefront" "$KUBECTL_CALLS"
}

@test "the probe is the attested toolbox in storefront, meeting PSA restricted on the product pool, and the only pod the run starts in a team namespace" {
  default_run
  ((status == 0))
  local pods
  pods=$(jq -c '.items[] | select(.kind == "Pod" and (.metadata.namespace | IN("storefront", "payments")))' "$KUBECTL_APPLIED")
  [[ "$(jq -r '"\(.metadata.namespace)/\(.metadata.name)"' <<<"$pods")" == storefront/netpol-probe ]]
  [[ "$(jq -r '.spec.containers[].image' <<<"$pods")" == "$(<"$BATS_TEST_DIRNAME/../teams/toolbox-image")" ]]
  jq -e '.spec.nodeSelector["karpenter.sh/nodepool"] == "product"
      and .spec.automountServiceAccountToken == false
      and .spec.securityContext.runAsNonRoot == true
      and .spec.securityContext.runAsUser == 65532
      and .spec.securityContext.seccompProfile.type == "RuntimeDefault"
      and all(.spec.containers[];
        .securityContext.allowPrivilegeEscalation == false
        and .securityContext.capabilities.drop == ["ALL"])' <<<"$pods" >/dev/null
}

@test "the probe calls the payments Deployment's pod, which the run leaves in place" {
  default_run
  ((status == 0))
  grep -q -- "exec netpol-probe -n storefront -- curl .* http://10.0.2.60:8080/" "$KUBECTL_CALLS"
  run ! grep -e "delete pod payments-" -e "delete deployment" -e "netpol-target" "$KUBECTL_CALLS"
}

@test "a payments pod that ztunnel does not redirect fails the run before anything is written for the probe" {
  STUB_UNMESHED=payments run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"payments/payments-fcbf65bb6-vqvqc is not redirected to ztunnel"* ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
}

@test "a toolbox image that is not named by digest fails the run before it touches the cluster" {
  echo "ghcr.io/quantumdancer/k8s-hardening-test/storefront/toolbox:main" >"$REPO/teams/toolbox-image"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"teams/toolbox-image"* ]]
  [[ ! -s "$KUBECTL_CALLS" ]]
}

@test "the Admin rules are exported as the cluster holds them, the platform's only, without status or metadata noise" {
  default_run
  ((status == 0))
  local rules="$REPO/evidence/kubectl/clusternetworkpolicies.json"
  [[ "$(jq -r '.[].name' "$rules")" == $'platform-dns\nplatform-flux-bootstrap\nplatform-pass\nplatform-pod-identity\nplatform-team-to-platform' ]]
  [[ "$(jq -c '.[] | select(.name == "platform-team-to-platform") | [.spec.priority, .spec.egress[0].action]' "$rules")" == '[40,"Deny"]' ]]
  run ! grep -q -e uid -e managedFields -e status -e other-controllers-rule "$rules"
}

@test "the ordering experiment applies an Accept at priority 5 and a Deny at priority 6, and records that the Deny came first" {
  default_run
  ((status == 0))
  local policies
  policies=$(jq -c '.items[] | select(.kind == "ClusterNetworkPolicy") | [.metadata.name, .spec.priority, .spec.egress[0].action, (.spec.ingress // [] | length)]' "$KUBECTL_APPLIED")
  [[ "$policies" == $'["evidence-ordering-accept",5,"Accept",1]\n["evidence-ordering-deny",6,"Deny",0]' ]]
  [[ "$(jq -c '.items[] | select(.kind == "ClusterNetworkPolicy") | .spec.egress[0].ports' "$KUBECTL_APPLIED" | sort -u)" == '[{"portNumber":{"protocol":"TCP","port":15008}}]' ]]
  local ordering="$REPO/evidence/network-policy/admin-rule-ordering.json"
  [[ "$(jq -c '[.evaluatedFirst, .callWithAcceptAlone.curlExitCode, .callWithBoth.curlExitCode]' "$ordering")" == '["Deny",56,28]' ]]
}

@test "the ordering experiment records an agent that orders by priority alone" {
  STUB_ACCEPT_FIRST=1 run "$UNREDACTED"
  ((status == 0))
  local ordering="$REPO/evidence/network-policy/admin-rule-ordering.json"
  [[ "$(jq -c '[.evaluatedFirst, .callWithBoth.curlExitCode, .callWithBoth.reached]' "$ordering")" == '["Accept",56,true]' ]]
  [[ "$(jq -r .reading "$ordering")" == *"the Accept won"*"got through the network layer"* ]]
  [[ "$(jq -r .reading "$ordering")" != *"still refused"* ]]
}

@test "the mesh's refusal is recognised by any exit code that is not a network drop, and the code is recorded" {
  local code
  for code in 7 52 56; do
    STUB_MESH_EXIT=$code run "$UNREDACTED"
    ((status == 0))
    [[ "$(jq -r '.[] | select(.refusedBy == "mesh AuthorizationPolicy") | .curlExitCode' "$REPO/evidence/network-policy/segmentation-probe.json")" == "$code" ]]
    [[ "$(jq -r '[.callWithAcceptAlone.curlExitCode, .evaluatedFirst] | @csv' "$REPO/evidence/network-policy/admin-rule-ordering.json")" == "$code,\"Deny\"" ]]
  done
}

@test "an Accept that lets the call succeed fails the ordering experiment: the mesh refused nothing" {
  STUB_MESH_EXIT=0 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"the mesh did not refuse it (curl exit 0"* ]]
  [[ ! -e "$REPO/evidence/network-policy/admin-rule-ordering.json" ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
}

@test "an Accept that never lets the probe through fails the ordering experiment instead of recording a wrong answer" {
  STUB_ORDER_BROKEN=1 run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"Accept never let the probe reach the target"* ]]
  [[ ! -e "$REPO/evidence/network-policy/admin-rule-ordering.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a run that fails during the segmentation section still deletes its pods, the ordering rules and the namespaces" {
  STUB_FAIL="kubectl exec" run "$UNREDACTED"
  ((status != 0))
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "an Access application without the IPv4 owner policy fails the run, and one without the IPv6 policy is exported with the IPv4 one alone" {
  jq '(.result[].policies) |= map(select(.name != "k8sht owner from the workstation over IPv6"))' "$CANNED/cf-apps.json" >"$CANNED/edited.json"
  cp "$CANNED/cf-apps.json" "$CANNED/cf-apps-full.json"
  mv "$CANNED/edited.json" "$CANNED/cf-apps.json"
  run "$UNREDACTED"
  ((status == 0))
  [[ "$(jq -c 'map(.name)' "$REPO/evidence/cloudflare/access-policies.json")" == '["k8sht owner from the workstation"]' ]]
  jq '(.result[].policies) |= map(select(.name != "k8sht owner from the workstation"))' "$CANNED/cf-apps-full.json" >"$CANNED/cf-apps.json"
  rm -rf "$REPO/evidence"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"k8sht owner from the workstation"* ]]
  [[ ! -e "$REPO/evidence/cloudflare/access-policies.json" ]]
}

@test "both Applications are exported with the digest they synced and their sync and health, without churn fields" {
  default_run
  ((status == 0))
  local apps="$REPO/evidence/kubectl/argocd-applications.json"
  grep -q -- "--context k8sht get applications.argoproj.io -n argocd -o json" "$KUBECTL_CALLS"
  [[ "$(jq -r '.[] | "\(.name) \(.project) \(.syncStatus) \(.healthStatus) \(.source.repoURL) \(.source.targetRevision) \(.syncedDigest)"' "$apps")" == \
    "payments payments Synced Healthy oci://ghcr.io/quantumdancer/k8s-hardening-test-team-payments feat-increment-7-admission $(cat "$CANNED/digest-payments.txt")"$'\n'"storefront storefront Synced Healthy oci://ghcr.io/quantumdancer/k8s-hardening-test-team-storefront feat-increment-7-admission $(cat "$CANNED/digest-storefront.txt")" ]]
  [[ "$(cat "$apps")" != *resourceVersion* && "$(cat "$apps")" != *reconciledAt* ]]
}

@test "an Application that is not Synced and Healthy fails the run, named, and writes no file" {
  jq '(.items[] | select(.metadata.name == "storefront").status.sync.status) = "OutOfSync"
      | (.items[] | select(.metadata.name == "payments").status.health.status) = "Progressing"' "$CANNED/applications.json" >"$CANNED/applications.tmp"
  mv "$CANNED/applications.tmp" "$CANNED/applications.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"storefront"*"OutOfSync"* && "$output" == *"payments"*"Progressing"* ]]
  [[ ! -e "$REPO/evidence/kubectl/argocd-applications.json" ]]
}

@test "a missing team Application fails the run instead of writing one row" {
  jq '.items |= map(select(.metadata.name == "payments"))' "$CANNED/applications.json" >"$CANNED/applications.tmp"
  mv "$CANNED/applications.tmp" "$CANNED/applications.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"storefront"* ]]
  [[ ! -e "$REPO/evidence/kubectl/argocd-applications.json" ]]
}

@test "each synced digest is verified with cosign against the publish workflow's identity, and the result is exported" {
  default_run
  ((status == 0))
  for team in storefront payments; do
    grep -q -- "^verify ghcr.io/quantumdancer/k8s-hardening-test-team-$team@$(cat "$CANNED/digest-$team.txt") " "$COSIGN_CALLS"
  done
  grep -q -- "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$COSIGN_CALLS"
  grep -qF -- "--certificate-identity-regexp ^https://github[.]com/QuantumDancer/k8s-hardening-test/[.]github/workflows/publish[.]yml@refs/heads/" "$COSIGN_CALLS"
  local verified="$REPO/evidence/cosign/team-artifacts.json"
  [[ "$(jq -r '.[] | "\(.team) \(.digest)"' "$verified")" == \
    "payments $(cat "$CANNED/digest-payments.txt")"$'\n'"storefront $(cat "$CANNED/digest-storefront.txt")" ]]
  [[ "$(jq -r '[.[] | "\(.verifiedIdentity) \(.verifiedIssuer)"] | unique[]' "$verified")" == \
    '^https://github[.]com/QuantumDancer/k8s-hardening-test/[.]github/workflows/publish[.]yml@refs/heads/.+$ https://token.actions.githubusercontent.com' ]]
  [[ "$(jq -r '.[0] | has("signedBy")' "$verified")" == false ]]
}

@test "a team artifact digest that cosign cannot verify fails the run, and writes no signature file" {
  STUB_FAIL=cosign run "$UNREDACTED"
  ((status != 0))
  [[ ! -e "$REPO/evidence/cosign/team-artifacts.json" ]]
}

@test "the AppProject specs are exported without metadata noise, with the group IDs as placeholders" {
  default_run
  ((status == 0))
  local projects="$REPO/evidence/kubectl/argocd-appprojects.json"
  [[ "$(jq -r '.[].name' "$projects")" == $'payments\nstorefront' ]]
  [[ "$(jq -c '.[] | select(.name == "storefront") | .spec.roles | map({name, groups})' "$projects")" == \
    '[{"name":"lead","groups":["<storefront-lead-group-id>","<platform-engineer-group-id>"]},{"name":"developer","groups":["<storefront-developer-group-id>"]},{"name":"auditor","groups":["<it-security-group-id>"]}]' ]]
  [[ "$(jq -c '.[0].spec.sourceNamespaces' "$projects")" == '["argocd"]' ]]
  [[ "$(cat "$projects")" != *"$LEAD_GROUP"* && "$(cat "$projects")" != *resourceVersion* && "$(cat "$projects")" != *uid* ]]
}

@test "the capability's reach is reviewed as the group Flux wrote, and recorded: allowlisted kinds in team namespaces, nothing else" {
  default_run
  ((status == 0))
  grep -q -- "--context k8sht get configmap flux-runtime-info -n flux-system -o json" "$KUBECTL_CALLS"
  [[ "$(jq -c '.items[0].spec | [.user, .groups]' "$BATS_TEST_TMPDIR/reviews-capability.json")" == '["evidence-argocd-capability",["k8sht:argocd","system:authenticated"]]' ]]
  local access="$REPO/evidence/kubectl/argocd-capability-access.json"
  [[ "$(jq -r '.[] | select(.namespace == "payments" and .verb == "create" and .resource == "deployments.apps") | .allowed' "$access")" == true ]]
  [[ "$(jq -r '.[] | select(.namespace == "payments" and .verb == "create" and .resource == "secrets") | .allowed' "$access")" == false ]]
  [[ "$(jq -r '.[] | select(.namespace == "storefront" and .resource == "rolebindings.rbac.authorization.k8s.io") | .allowed' "$access")" == false ]]
  [[ "$(jq -r '.[] | select(.namespace == "kube-system" and .resource == "deployments.apps") | .allowed' "$access")" == false ]]
  [[ "$(jq -r '.[] | select(.namespace == "storefront" and .resource == "applications.argoproj.io") | .allowed' "$access")" == false ]]
  [[ "$(jq -r '.[] | select(.namespace == "all" and .verb == "list" and .resource == "deployments.apps") | .allowed' "$access")" == true ]]
  [[ "$(jq -r '.[] | select(.namespace == "all" and .verb == "list" and .resource == "secrets") | .allowed' "$access")" == false ]]
}

@test "a capability that may write a forbidden kind, or cannot write an allowlisted one, fails the run, named" {
  echo "payments create secrets" >>"$CANNED/capability-allowed.txt"
  grep -v '^storefront create jobs.batch$' "$CANNED/capability-allowed.txt" >"$CANNED/capability-allowed.tmp"
  mv "$CANNED/capability-allowed.tmp" "$CANNED/capability-allowed.txt"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"create secrets in payments is allowed"* && "$output" == *"create jobs.batch in storefront is refused"* ]]
  [[ ! -e "$REPO/evidence/kubectl/argocd-capability-access.json" ]]
}

@test "each team's lead and developer are refused the platform namespaces, recorded" {
  default_run
  ((status == 0))
  local access="$REPO/evidence/kubectl/team-platform-access.json"
  [[ "$(jq -r '[.[] | .namespace] | unique | join(",")' "$access")" == "argocd,flux-system,kube-system" ]]
  [[ "$(jq -r '[.[] | .allowed] | unique | join(",")' "$access")" == false ]]
  [[ "$(jq -r '[.[] | .persona] | unique | join(",")' "$access")" == "payments-developer,payments-lead,storefront-developer,storefront-lead" ]]
}

@test "payments' caller identity is exported from its log: the payments role, the account redacted, the session name left out" {
  default_run
  ((status == 0))
  grep -q -- "--context k8sht wait --for=condition=Available deployment/payments -n payments" "$KUBECTL_CALLS"
  grep -q -- "--context k8sht logs payments-fcbf65bb6-vqvqc -n payments" "$KUBECTL_CALLS"
  local identity="$REPO/evidence/aws/pod-identity-caller-identity.json"
  [[ "$(jq -r '"\(.deployment) \(.serviceAccount) \(.role) \(.arn)"' "$identity")" == \
    "payments/payments payments k8sht-payments-payments arn:aws:sts::<sandbox-account-id>:assumed-role/k8sht-payments-payments/<session>" ]]
  run ! grep -e "$ACCOUNT" -e eks-k8sht-payments -e role-unique-id "$identity"
}

# Stub, not recorded: every live log has held the line; this log is hand-written.
@test "a log without a caller identity line fails the run, saying how to get a fresh one, and writes no file" {
  echo '{"level":"INFO","msg":"something else"}' >"$CANNED/payments.log"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"payments-fcbf65bb6-vqvqc holds no 'caller identity' line"* ]]
  [[ "$output" == *"delete pod -l app=payments -n payments"* ]]
  [[ ! -e "$REPO/evidence/aws/pod-identity-caller-identity.json" ]]
}

# Stub, not recorded: no live call of the service has failed for good (capture at the next one).
@test "a failed identity call in the log fails the run with the service's error, and writes no file" {
  echo '{"level":"ERROR","msg":"caller identity","error":"get identity: get credentials: failed to refresh"}' >"$CANNED/payments.log"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"failed to refresh"* ]]
  [[ "$output" == *"delete pod -l app=payments -n payments"* ]]
  [[ ! -e "$REPO/evidence/aws/pod-identity-caller-identity.json" ]]
}

@test "a payments pod that called as another role fails the run and writes no file" {
  sed -i 's|assumed-role/k8sht-payments-payments|assumed-role/k8sht-node|' "$CANNED/payments.log"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"k8sht-payments-payments"* ]]
  [[ ! -e "$REPO/evidence/aws/pod-identity-caller-identity.json" ]]
}

@test "without a ready payments pod the run fails instead of reading a terminating one's log" {
  jq '.items[0].metadata.deletionTimestamp = "2026-12-23T12:00:00Z"' "$CANNED/payments-pods.json" >"$CANNED/payments-pods.tmp"
  mv "$CANNED/payments-pods.tmp" "$CANNED/payments-pods.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"no ready payments pod"* ]]
  [[ ! -e "$REPO/evidence/aws/pod-identity-caller-identity.json" ]]
}

@test "the running images are scanned beside the run, and the manifest names the tools" {
  default_run
  ((status == 0))
  [[ "$(jq -r '.images[].usedBy[]' "$REPO/evidence/trivy/images.json")" == cloudflared/cloudflared ]]
  [[ "$(jq -r '.[].status' "$REPO/evidence/cosign/platform-images.json")" == unsigned ]]
  [[ "$(jq -r '"\(.tools.trivy) \(.tools.cosign)"' "$REPO/evidence/manifest.json")" == "0.77.0 3.1.6" ]]
}

@test "a scan that did not run fails the evidence run before the manifest is written" {
  STUB_FAIL=trivy run "$UNREDACTED"
  ((status != 0))
  [[ "$output" == *"the scan of docker.io/cloudflare/cloudflared@sha256:"*"did not run"* ]]
  [[ ! -e evidence/manifest.json ]]
}

@test "a team image without attestations is recorded as refused, and the running payments pod's four passes as admitted" {
  default_run
  ((status == 0))
  local rejection
  rejection=$(jq -c '.[] | select(.case == "a Deployment with an image without attestations in a team namespace")' "$REPO/evidence/kyverno/dry-run-rejections.json")
  [[ "$(jq -r '.message' <<<"$rejection")" == *"signed by publish-image.yml on main"* ]]
  [[ "$(jq -r '.request.spec.template.spec.containers[0].image' <<<"$rejection")" == \
    */storefront/toolbox@sha256:7397697879a8aefe88a3aeee25c0184f5cee79a5111a06da3f57cadd14f0dd49 ]]
  local record="$REPO/evidence/kyverno/team-image-attestations.json"
  [[ "$(jq -r '.pod' "$record")" == payments/payments-fcbf65bb6-vqvqc ]]
  [[ "$(jq -r '.policies[] | "\(.policy) \(.result)"' "$record")" == "require-team-image-provenance pass
require-team-image-sbom pass
require-team-image-test-result pass
require-team-image-vulnerability-scan pass" ]]
  [[ "$(jq '.attestations | length' "$record")" == 5 ]]
  [[ "$(jq -r '.attestations[0].predicateType' "$record")" == https://slsa.dev/provenance/v1 ]]
}

@test "a payments pod that the background scan has not passed against all four policies fails the run" {
  jq '(.items[].results) |= map(select(.policy != "require-team-image-sbom"))' "$CANNED/policy-reports.json" \
    >"$CANNED/policy-reports.tmp" && mv "$CANNED/policy-reports.tmp" "$CANNED/policy-reports.json"
  run "$UNREDACTED"
  ((status != 0))
  [[ $output == *"has not passed require-team-image-sbom"* ]]
  [ ! -e "$REPO/evidence/kyverno/team-image-attestations.json" ]
}

add_unreported_policy() {
  jq --argjson rules "$1" --argjson selector "${2:-null}" --argjson background "${3:-true}" \
    '.items += [{metadata: {name: "restrict-ingress-ca-issuer"}, spec: {evaluation: {background: {enabled: $background}},
      matchConstraints: ({resourceRules: $rules} + if $selector then {namespaceSelector: $selector} else {} end)}}]' \
    "$CANNED/policies.json" >"$CANNED/policies.tmp" && mv "$CANNED/policies.tmp" "$CANNED/policies.json"
}

CERTIFICATE_RULES='[{"apiGroups": ["cert-manager.io"], "resources": ["certificates", "certificaterequests"]}]'

@test "a policy that matches objects of the cluster and has no background result fails the run, named" {
  add_unreported_policy "$CERTIFICATE_RULES" \
    '{"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["kube-system"]}]}'
  run "$UNREDACTED"
  ((status != 0))
  [[ $output == *"no background result"*"restrict-ingress-ca-issuer"* ]]
}

@test "a policy without a background result passes the run when the cluster holds nothing it matches, or its scans are off" {
  add_unreported_policy "$CERTIFICATE_RULES" \
    '{"matchExpressions": [{"key": "k8s-hardening-test/namespace-type", "operator": "In", "values": ["absent"]}]}'
  add_unreported_policy "$CERTIFICATE_RULES" null false
  add_unreported_policy '[{"apiGroups": [""], "resources": ["namespaces"]}]' \
    '{"matchLabels": {"k8s-hardening-test/namespace-type": "absent"}}'
  # Past Linux's 128 KiB cap on one argument, which a live cluster's reports exceed.
  jq '.items[0].results[0].message = ("x" * 200000)' "$CANNED/policy-reports.json" >"$CANNED/policy-reports.tmp" &&
    mv "$CANNED/policy-reports.tmp" "$CANNED/policy-reports.json"
  run "$UNREDACTED"
  ((status == 0))
}

@test "a Namespace policy selects by the Namespace's own labels" {
  add_unreported_policy '[{"apiGroups": [""], "resources": ["namespaces"]}]' \
    '{"matchLabels": {"k8s-hardening-test/namespace-type": "team"}}'
  run "$UNREDACTED"
  ((status != 0))
  [[ $output == *"no background result"*"restrict-ingress-ca-issuer"* ]]
}
