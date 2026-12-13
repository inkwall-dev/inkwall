#!/usr/bin/env bash
# Copyright 2026 The Inkwall Authors
# SPDX-License-Identifier: Apache-2.0

# End-to-end test of operator milestone O2 on the kind cluster (#26): a
# WAFPolicy applied in the cluster is enforced by an engine, which takes it
# from the operator. Needs the operator installed (make kind-operator, which
# make kind-e2e runs first). KEEP=1 leaves the test's objects in place;
# SKIP_BUILD=1 uses the engine image already loaded (make kind-e2e: by
# kind-operator).
set -euo pipefail

cd "$(dirname "$0")/../.."
# The versions under test (#393).
# shellcheck source=hack/versions.env
. hack/versions.env

CLUSTER=${KIND_CLUSTER:-inkwall}
IMAGE=${IMAGE:-inkwall-engine:dev}
OPERATOR_NS=inkwall-system
CHART=${CHART:-deploy/helm/inkwall}
NS=inkwall-e2e
HOST=e2e.example.com
PORT=${E2E_PORT:-18480}
TRAEFIK_PORT=${E2E_TRAEFIK_PORT:-18080}
TRAEFIK_NS=traefik-e2e
TRAEFIK_HOST=traefik.e2e.example.com
ROUTE_HOST=route.e2e.example.com
HTTPROUTE_HOST=httproute.e2e.example.com
KUBECTL=(kubectl --context "kind-$CLUSTER")
SQLI='/?id=1%27%20OR%20%271%27%3D%271'

. hack/kind/lib.sh

code() {
  curl -s -o /dev/null -w '%{http_code}' -H "Host: $HOST" "http://127.0.0.1:$PORT$1" || true
}
status_is() { [[ $(code "$2") == "$1" ]]; }

condition() {
  "${KUBECTL[@]}" -n "$NS" get wafpolicy app -o jsonpath="{.status.conditions[?(@.type==\"$1\")].$2}" 2>/dev/null
}
enforced_by_all() { [[ $(condition Enforced reason) == Enforced && $(condition Enforced message) == every\ engine\ runs\ bundle\ * ]]; }

engine_pod() { "${KUBECTL[@]}" -n "$NS" get pods -l app=e2e -o jsonpath='{.items[0].metadata.name}'; }
restarts() { "${KUBECTL[@]}" -n "$NS" get pods -l app=e2e -o jsonpath='{.items[0].status.containerStatuses[?(@.name=="inkwall-engine")].restartCount}'; }

policy() {
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata:
  name: app
  namespace: $NS
spec:
  targetRefs: [{kind: Ingress, name: app}]
  mode: $1
YAML
}

if ! "${KUBECTL[@]}" -n "$OPERATOR_NS" get deployment/inkwall-operator >/dev/null 2>&1; then
  echo "the operator is not installed: run make kind-operator first" >&2
  exit 1
fi

# The engine image with bundle mode.
if [[ ${SKIP_BUILD:-} != 1 ]]; then
  docker build --target engine -t "$IMAGE" .
  kind load docker-image "$IMAGE" --name "$CLUSTER"
fi

# The trust ConfigMap: the operator's CA and the bundle public keys, all
# public, copied into the app's namespace (app_trust), as someone who sets
# up an engine by hand does; the operator keeps it for the proxies it
# injects.
"${KUBECTL[@]}" create namespace "$NS" --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
trust=$(mktemp -d)
# cp_cleanup undoes the control plane section, also when it fails midway:
# a GitOps InkwallConfig left behind would change the next run.
cp_cleanup() {
  if [[ -n ${cp_ca:-} ]]; then rm -f "$cp_ca"; fi
  if [[ -n ${snap:-} ]]; then rm -f "$snap"; fi
  "${KUBECTL[@]}" delete inkwallconfig default --ignore-not-found >/dev/null 2>&1 || true
  # The control plane's policies, if a Managed run stopped midway: out of
  # Managed mode (once the webhook sees it) anyone may delete them.
  for _ in $(seq 20); do
    "${KUBECTL[@]}" delete wafpolicies,wafrulesets,clusterwafrulesets,wafiplists -A -l inkwall.dev/source=saas >/dev/null 2>&1 && break
    sleep 0.5
  done
  "${KUBECTL[@]}" -n "$OPERATOR_NS" delete secret inkwall-control-plane-identity --ignore-not-found >/dev/null 2>&1 || true
  "${KUBECTL[@]}" delete namespace inkwall-cp-stub --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
cleanup() {
  if [[ -n ${pf:-} ]]; then kill "$pf" 2>/dev/null || true; fi
  if [[ ${KEEP:-} != 1 ]]; then cp_cleanup; fi
  if [[ -n ${tpf:-} ]]; then kill "$tpf" 2>/dev/null || true; fi
  rm -rf "$trust"
  if [[ ${KEEP:-} != 1 ]]; then
    if [[ ${crs_created:-} == true ]]; then "${KUBECTL[@]}" delete clusterwafruleset owasp-crs-v4 --ignore-not-found >/dev/null 2>&1 || true; fi
    "${KUBECTL[@]}" delete namespace "$NS" --wait=false >/dev/null 2>&1 || true
    "${KUBECTL[@]}" -n "$OPERATOR_NS" delete role,rolebinding inkwall-e2e-bundle-reader >/dev/null 2>&1 || true
    helm --kube-context "kind-$CLUSTER" -n "$TRAEFIK_NS" uninstall traefik-e2e >/dev/null 2>&1 || true
    "${KUBECTL[@]}" delete namespace "$TRAEFIK_NS" --wait=false >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
app_trust() {
  "${KUBECTL[@]}" -n "$OPERATOR_NS" get secret inkwall-operator-webhook-tls -o jsonpath='{.data.ca\.crt}' | base64 -d >"$trust/ca.crt"
  "${KUBECTL[@]}" -n "$OPERATOR_NS" get secret inkwall-bundle-signing-key -o jsonpath='{.data.ed25519\.pub}' | base64 -d >"$trust/ed25519.pub"
  "${KUBECTL[@]}" -n "$OPERATOR_NS" get secret inkwall-bundle-signing-key -o jsonpath='{.data.trusted-keys\.pub}' | base64 -d >"$trust/trusted-keys.pub"
  # A Secret written before key rotation has one key, as the operator assumes.
  if [[ ! -s $trust/trusted-keys.pub ]]; then cp "$trust/ed25519.pub" "$trust/trusted-keys.pub"; fi
  "${KUBECTL[@]}" -n "$NS" create configmap inkwall-trust --from-file="$trust/ca.crt" --from-file="$trust/ed25519.pub" \
    --from-file="$trust/trusted-keys.pub" --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
}
app_trust

"${KUBECTL[@]}" -n "$NS" delete wafpolicy app --ignore-not-found >/dev/null
# The app's standalone engine runs IMAGE: with make IMAGES=ghcr:<version>,
# the published one, which hack/kind/operator.sh loaded into kind.
sed "s|image: inkwall-engine:dev|image: $IMAGE|" hack/kind/e2e.yaml | "${KUBECTL[@]}" apply -f - >/dev/null
"${KUBECTL[@]}" -n "$NS" rollout restart deployment/app >/dev/null
"${KUBECTL[@]}" -n "$NS" rollout status deployment/app --timeout=120s >/dev/null
eventually "one engine pod" bash -c "[[ \$(${KUBECTL[*]} -n $NS get pods -l app=e2e --no-headers | wc -l) == 1 ]]"

"${KUBECTL[@]}" -n "$NS" port-forward svc/app "$PORT:8480" >/dev/null 2>&1 &
pf=$!
eventually "engine reachable" status_is 200 /

echo "== no policy"
others=$("${KUBECTL[@]}" get wafpolicy -A --no-headers 2>/dev/null | wc -l)
if [[ $others == 0 ]]; then
  eventually "an attack passes: no policy covers the route" status_is 200 "$SQLI"
else
  # Another policy may cover every host (an Ingress without a host).
  echo "skip  $others other WAFPolicy objects in the cluster may cover this host"
fi

echo "== a policy in block mode"
policy Block
pod=$(engine_pod)
eventually "the engine blocks the attack" status_is 403 "$SQLI"
check "a benign request passes" status_is 200 /products/42
eventually "the policy is Enforced by the engine" enforced_by_all

echo "== a policy change, without restarting the engine"
policy Detect
eventually "detect mode lets the attack through" status_is 200 "$SQLI"
same_pod() { [[ $(engine_pod) == "$pod" && $(restarts) == 0 ]]; }
check "same engine pod, no restart" same_pod
policy Block
eventually "block mode again" status_is 403 "$SQLI"

# shellcheck source=hack/kind/explain-e2e.sh
. hack/kind/explain-e2e.sh
# shellcheck source=hack/kind/mcp-e2e.sh
. hack/kind/mcp-e2e.sh

# A rule set placed before the CRS (#423): it sets tx.allowed_methods, which
# the CRS's initialisation (REQUEST-901) only defaults when it is unset, to
# let PUT through. After the CRS (the default) it comes too late: rule
# 911100 has denied the method. Before it, PUT passes, as with the
# standalone engine's --rules-before-crs; the engine applies each bundle
# without a restart.
echo "== a rule set placed before the CRS (placement: BeforeCRS)"
crs_created=false
if ! "${KUBECTL[@]}" get clusterwafruleset owasp-crs-v4 >/dev/null 2>&1; then
  crs_created=true
  "${KUBECTL[@]}" apply --server-side -f operator/config/samples/clusterwafruleset.yaml >/dev/null
fi
"${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFRuleSet
metadata: {name: methods, namespace: $NS}
spec:
  source:
    seclang: |
      SecAction "id:100100,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT'"
YAML
# placed_policy [PLACEMENT]: the policy, in Block mode, with the built-in
# CRS and the rule set after it, bound with PLACEMENT (unset: none).
placed_policy() {
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata:
  name: app
  namespace: $NS
spec:
  targetRefs: [{kind: Ingress, name: app}]
  mode: Block
  ruleSets:
    - ref: {kind: ClusterWAFRuleSet, name: owasp-crs-v4}
    - ref: {kind: WAFRuleSet, name: methods}
${1:+      placement: $1}
YAML
}
put_is() { [[ $(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Host: $HOST" "http://127.0.0.1:$PORT/api/items/1" || true) == "$1" ]]; }
# enforced_now: every engine runs the bundle of this generation of the policy.
enforced_now() {
  enforced_by_all && [[ $(condition Enforced observedGeneration) == $("${KUBECTL[@]}" -n "$NS" get wafpolicy app -o jsonpath='{.metadata.generation}') ]]
}
pod=$(engine_pod)
check "without the rule set, PUT gets 403 (CRS 911100)" put_is 403
placed_policy
eventually "the rule set bound without a placement: Enforced" enforced_now
check "loaded after the CRS (the default), it comes too late: PUT gets 403" put_is 403
placed_policy AfterCRS
eventually "placement: AfterCRS: Enforced" enforced_now
check "PUT still gets 403" put_is 403
placed_policy BeforeCRS
eventually "placement: BeforeCRS: the CRS reads the rule set's tx.allowed_methods, PUT passes" put_is 200
# The engine applies the bundle before the operator records that it runs it.
eventually "Enforced by the engine" enforced_now
check "an attack still gets 403" status_is 403 "$SQLI"
check "a benign request passes" status_is 200 /products/42
check "same engine pod, no restart" same_pod
policy Block
eventually "the rule set unbound: PUT gets 403 again" put_is 403
"${KUBECTL[@]}" -n "$NS" delete wafruleset methods --ignore-not-found >/dev/null
if $crs_created; then
  "${KUBECTL[@]}" delete clusterwafruleset owasp-crs-v4 --ignore-not-found >/dev/null
  crs_created=false
fi

# The chart README's suspend switch (#299), as documented: doc_block runs
# the sh block after the README's "<!-- e2e: NAME" comment, kubectl pointed
# at this cluster. On a fresh install there is no InkwallConfig, which the
# commands must not need.
README=deploy/helm/inkwall/README.md
doc_block() {
  local block
  block=$(awk -v m="<!-- e2e: $1 " 'index($0, m) == 1 { f = 1; next } f && /^```sh$/ { p = 1; next } p && /^```$/ { exit } p' "$README")
  if [[ -z $block ]]; then
    echo "no block \"e2e: $1\" in $README" >&2
    return 1
  fi
  (
    # shellcheck disable=SC2317,SC2329 # the block calls it
    kubectl() { command kubectl --context "kind-$CLUSTER" "$@"; }
    eval "$block"
  )
}
suspended_is() { [[ $(doc_block suspended) == *'"status":"'$1'"'* ]]; }
policy_suspended() { [[ $(condition Enforced reason) == Suspended && $(condition Ready reason) == Suspended ]]; }
echo "== suspending inspection, without an InkwallConfig to start with"
if "${KUBECTL[@]}" get inkwallconfig default >/dev/null 2>&1; then
  echo "skip  an InkwallConfig exists: the documented commands are tested on a fresh install"
else
  check "the README's suspend command works without an InkwallConfig" doc_block suspend
  eventually "every request passes while suspended" status_is 200 "$SQLI"
  eventually "the policy reports it: Enforced and Ready False, reason Suspended" policy_suspended
  eventually "the README's check shows Suspended True" suspended_is True
  check "the README's resume command works" doc_block resume
  eventually "blocking again once resumed" status_is 403 "$SQLI"
  eventually "the policy is Enforced again" enforced_by_all
  eventually "the README's check shows Suspended False" suspended_is False
  "${KUBECTL[@]}" delete inkwallconfig default >/dev/null
  eventually "still blocking without the InkwallConfig" status_is 403 "$SQLI"
fi

echo "== operator down"
# A policy blocks: proxy pods must not start without the engine (#51).
pod_webhook_policy() {
  "${KUBECTL[@]}" get mutatingwebhookconfiguration inkwall-operator-mutating -o jsonpath='{.webhooks[?(@.name=="pods.waf.inkwall.dev")].failurePolicy}'
}
fails() { [[ $(pod_webhook_policy) == "$1" ]]; }
eventually "the Pod webhook fails closed (a policy blocks)" fails Fail
# proxy_pod [EXTRA_LABELS [KUBECTL_ARGS...]]: creates a Traefik pod (dry run).
proxy_pod() {
  local extra=${1:-}
  shift || true
  "${KUBECTL[@]}" apply --dry-run=server "$@" -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: traefik-check
  namespace: $NS
  labels: {app.kubernetes.io/name: traefik${extra:+, $extra}}
spec:
  containers: [{name: traefik, image: traefik:$TRAEFIK_VERSION}]
YAML
}
"${KUBECTL[@]}" -n "$OPERATOR_NS" scale deployment/inkwall-operator --replicas=0 >/dev/null
eventually "operator stopped" bash -c "[[ -z \$(${KUBECTL[*]} -n $OPERATOR_NS get pods -l app.kubernetes.io/component=operator -o name) ]]"
check "the engine still blocks without the operator" status_is 403 "$SQLI"
check "benign traffic unaffected" status_is 200 /products/42
# Refused by the webhook itself, not for another reason.
refused() {
  local out
  out=$(proxy_pod 2>&1) && return 1
  grep -q "failed calling webhook" <<<"$out"
}
eventually "a new proxy pod is refused without the operator" refused
# The way out: a pod labeled to opt out skips the webhook and starts.
opted_out() { proxy_pod 'waf.inkwall.dev/inject: "false"' >/dev/null 2>&1; }
check "a proxy pod labeled to opt out starts without the operator" opted_out
# A new pod, with no cached bundle, while the operator is down: it reads the
# bundle Secret (#40).
"${KUBECTL[@]}" -n "$NS" rollout restart deployment/app >/dev/null
"${KUBECTL[@]}" -n "$NS" rollout status deployment/app --timeout=120s >/dev/null
eventually "the old engine pod is gone" bash -c "[[ \$(${KUBECTL[*]} -n $NS get pods -l app=e2e --no-headers | wc -l) == 1 ]]"
kill "$pf" 2>/dev/null || true
"${KUBECTL[@]}" -n "$NS" port-forward svc/app "$PORT:8480" >/dev/null 2>&1 &
pf=$!
eventually "a new engine pod blocks without the operator (bundle Secret)" status_is 403 "$SQLI"
secret_logged() { "${KUBECTL[@]}" -n "$NS" logs deployment/app -c inkwall-engine | grep "bundle applied from the Secret" >/dev/null; }
check "it took the bundle from the Secret" secret_logged
"${KUBECTL[@]}" -n "$OPERATOR_NS" scale deployment/inkwall-operator --replicas=2 >/dev/null
"${KUBECTL[@]}" -n "$OPERATOR_NS" rollout status deployment/inkwall-operator --timeout=180s >/dev/null
eventually "Enforced again once the operator is back" enforced_by_all

echo "== the policy deleted"
"${KUBECTL[@]}" -n "$NS" delete wafpolicy app >/dev/null
eventually "enforcement stops" status_is 200 "$SQLI"
blocking=$("${KUBECTL[@]}" get wafpolicy -A -o jsonpath='{.items[?(@.spec.mode=="Block")].metadata.name}' 2>/dev/null)
if [[ -z $blocking ]]; then
  eventually "the Pod webhook fails open again (no policy blocks)" fails Ignore
else
  echo "skip  other policies block: $blocking"
fi

# Through Traefik (#27): a Traefik installed with nothing about Inkwall gets
# the engine injected, and a policy on an Ingress it serves is wired,
# enforced in Traefik's pod and Ready.
tcode() {
  curl -s -o /dev/null -w '%{http_code}' -H "Host: $TRAEFIK_HOST" "http://127.0.0.1:$TRAEFIK_PORT$1" || true
}
tstatus_is() { [[ $(tcode "$2") == "$1" ]]; }
tcondition() {
  "${KUBECTL[@]}" -n "$NS" get wafpolicy web -o jsonpath="{.status.conditions[?(@.type==\"$1\")].$2}" 2>/dev/null
}
ready() { [[ $(tcondition Ready status) == True ]]; }
wired() {
  [[ $("${KUBECTL[@]}" -n "$NS" get ingress web -o jsonpath='{.metadata.annotations.traefik\.ingress\.kubernetes\.io/router\.middlewares}') == *inkwall-waf@kubernetescrd* ]]
}
unwired() { ! wired; }
# Running pods (not terminating) and their init containers, one per line.
traefik_pods() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik \
    -o jsonpath='{range .items[*]}{.metadata.deletionTimestamp}|{.spec.initContainers[*].name}{"\n"}{end}' | grep '^|'
}
# Every running Traefik pod has the engine, first.
traefik_injected() {
  local pods
  pods=$(traefik_pods) && ! grep -qv '^|inkwall-engine' <<<"$pods"
}
no_engine() { traefik_pods >/dev/null && ! traefik_pods | grep inkwall-engine >/dev/null; }
# traefik_answers: something answers on the port-forward to Traefik.
traefik_answers() { curl -s -o /dev/null -m 5 "http://127.0.0.1:$TRAEFIK_PORT/"; }
# forward_traefik (re)starts the port-forward to Traefik, and waits for it.
forward_traefik() {
  if [[ -n ${tpf:-} ]]; then kill "$tpf" 2>/dev/null || true; fi
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" port-forward svc/traefik-e2e "$TRAEFIK_PORT:80" >/dev/null 2>&1 &
  tpf=$!
  for _ in $(seq 20); do
    traefik_answers && return 0
    sleep 0.5
  done
}
# traefik_forwarded restarts the port-forward to Traefik if it's gone: it
# can die while Traefik's engine restarts, and take the checks after it
# with it (#211).
traefik_forwarded() {
  kill -0 "$tpf" 2>/dev/null && traefik_answers && return 0
  echo "      the port-forward to Traefik was gone: restarted"
  forward_traefik
}
# restart_traefik replaces Traefik's pods, and the port-forward to them.
restart_traefik() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" rollout restart deployment/traefik-e2e >/dev/null
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" rollout status deployment/traefik-e2e --timeout=180s >/dev/null
  forward_traefik
}
web_policy() {
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata:
  name: web
  namespace: $NS
spec:
  targetRefs: [$1]
  mode: Block
YAML
}
# held POLICY: the operator's finalizer holds it.
held() {
  [[ $("${KUBECTL[@]}" -n "$NS" get wafpolicy "$1" -o jsonpath='{.metadata.finalizers}' 2>/dev/null) == *waf.inkwall.dev/unwire* ]]
}
policy_gone() { ! "${KUBECTL[@]}" -n "$NS" get wafpolicy "$1" >/dev/null 2>&1; }
no_middleware() {
  ! "${KUBECTL[@]}" -n "$NS" get middlewares.traefik.io inkwall-waf inkwall-waf-body inkwall-waf-auth -o name 2>/dev/null | grep . >/dev/null
}
stop_operator() {
  "${KUBECTL[@]}" -n "$OPERATOR_NS" scale deployment/inkwall-operator --replicas=0 >/dev/null
  eventually "operator stopped" bash -c "[[ -z \$(${KUBECTL[*]} -n $OPERATOR_NS get pods -l app.kubernetes.io/component=operator -o name) ]]"
}
start_operator() {
  "${KUBECTL[@]}" -n "$OPERATOR_NS" scale deployment/inkwall-operator --replicas=2 >/dev/null
  "${KUBECTL[@]}" -n "$OPERATOR_NS" rollout status deployment/inkwall-operator --timeout=180s >/dev/null
}

echo "== through Traefik"
# The Gateway API's CRDs (standard channel), for Traefik's Gateway API
# provider (traefik-e2e-values.yaml). Left installed, as Traefik's CRDs are.
# Its provider serves nothing until it watches every kind it knows,
# BackendTLSPolicies and TLSRoutes included: on a cluster without their
# CRDs (a fresh one, as in CI) it waits for ever. TLSRoute's hostnames
# rule uses CEL's isIP: before Kubernetes 1.31 (the local kind node) there
# is none, and the isIP rules are left out.
gateway_crds=https://raw.githubusercontent.com/kubernetes-sigs/gateway-api/$GATEWAY_API_VERSION/config/crd/standard
crd_filter=.
if (($("${KUBECTL[@]}" version -o json | jq -r '.serverVersion.minor' | tr -dc 0-9) < 31)); then
  crd_filter='walk(if type == "object" and has("x-kubernetes-validations")
    then .["x-kubernetes-validations"] |= map(select(.rule | contains("isIP") | not)) else . end)'
fi
for kind in backendtlspolicies gatewayclasses gateways grpcroutes httproutes listenersets referencegrants tcproutes tlsroutes udproutes; do
  "${KUBECTL[@]}" create --dry-run=client -o json -f "$gateway_crds/gateway.networking.k8s.io_$kind.yaml" | jq "$crd_filter" |
    "${KUBECTL[@]}" apply --server-side --force-conflicts -f - >/dev/null
done
helm --kube-context "kind-$CLUSTER" upgrade --install traefik-e2e traefik --repo https://traefik.github.io/charts \
  --version "$TRAEFIK_CHART_VERSION" --namespace "$TRAEFIK_NS" --create-namespace --values hack/kind/traefik-e2e-values.yaml >/dev/null
# Restarted: pods from an earlier run may predate this operator (or an
# uninstall).
"${KUBECTL[@]}" -n "$TRAEFIK_NS" rollout restart deployment/traefik-e2e >/dev/null
"${KUBECTL[@]}" -n "$TRAEFIK_NS" rollout status deployment/traefik-e2e --timeout=180s >/dev/null
eventually "Traefik's pod has the injected engine" traefik_injected
"${KUBECTL[@]}" apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: $NS
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
        - name: web
          image: traefik/whoami:$WHOAMI_VERSION
          # --verbose logs each request: the engine-down check looks for one.
          args: ["--port", "8080", "--verbose"]
---
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: $NS
spec:
  selector: {app: web}
  ports: [{name: http, port: 8080}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: $NS
spec:
  ingressClassName: traefik-e2e
  rules:
    - host: $TRAEFIK_HOST
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {service: {name: web, port: {number: 8080}}}
YAML
"${KUBECTL[@]}" -n "$NS" rollout status deployment/web --timeout=120s >/dev/null
forward_traefik
eventually "Traefik serves the app" tstatus_is 200 /
check "no policy yet: the attack passes through Traefik" tstatus_is 200 "$SQLI"

web_policy "{kind: Ingress, name: web}"
eventually "the operator wired the Ingress" wired
eventually "the engine in Traefik's pod blocks the attack" tstatus_is 403 "$SQLI"
check "benign traffic passes through Traefik" tstatus_is 200 /products/42
eventually "the policy is Ready" ready
# Bodies (#625): a Buffering Middleware bounds them, then ForwardAuth sends
# them whole, with no limit of its own (Traefik allocates that limit for
# every request).
chained() {
  [[ $("${KUBECTL[@]}" -n "$NS" get middlewares.traefik.io inkwall-waf -o jsonpath='{.spec.chain.middlewares[*].name}') == "inkwall-waf-body inkwall-waf-auth" &&
    $("${KUBECTL[@]}" -n "$NS" get middlewares.traefik.io inkwall-waf-auth -o jsonpath='{.spec.forwardAuth.maxBodySize} {.spec.forwardAuth.forwardBody}') == "-1 true" &&
    $("${KUBECTL[@]}" -n "$NS" get middlewares.traefik.io inkwall-waf-body -o jsonpath='{.spec.buffering.maxRequestBodyBytes} {.spec.buffering.disableResponseBuffer}') == "10485761 true" ]]
}
check "the Middleware bounds the body, then calls the engine" chained
# tpost_is CODE CURL_ARGS...: a POST through Traefik gets CODE.
tpost_is() {
  local want=$1
  shift
  [[ $(curl -s -o /dev/null -w '%{http_code}' -H "Host: $TRAEFIK_HOST" "$@" "http://127.0.0.1:$TRAEFIK_PORT/" || true) == "$want" ]]
}
check "an attack in a POST body is blocked through Traefik" tpost_is 403 --data 'q=<script>alert(1)</script>'
check "an attack in a chunked POST body is blocked through Traefik" tpost_is 403 -H 'Transfer-Encoding: chunked' --data 'q=<script>alert(1)</script>'
check "a body over 10 MiB gets 413 from Traefik" tpost_is 413 -H 'Content-Type: text/plain' --data-binary @<(head -c $((11 << 20)) /dev/zero)
# Security events (#91): the engine sends what it blocked to the operator.
events_received() {
  local pod n total=0
  for pod in $("${KUBECTL[@]}" -n "$OPERATOR_NS" get pods -l app.kubernetes.io/component=operator -o name); do
    n=$("${KUBECTL[@]}" get --raw "/api/v1/namespaces/$OPERATOR_NS/pods/${pod#pod/}:8080/proxy/metrics" |
      sed -n 's/^inkwall_operator_events_received_total \([0-9.e+]*\)$/\1/p')
    total=$(awk -v a="$total" -v b="${n:-0}" 'BEGIN { print a + b }')
  done
  awk -v t="$total" 'BEGIN { exit !(t >= 1) }'
}
eventually "the operator received the engine's security events" events_received

# The engine unreachable (#168): Traefik's ForwardAuth has no failure
# setting, and answers 500 itself, without forwarding the request, whatever
# the policy's mode (0002 §7.3). The engine is stopped twice (or more, if
# the kubelet restarted it already), so the kubelet waits 10 s or more
# before restarting it: refused connections, not a hang (a hung
# engine gets the same 500 after Traefik's fixed 30 s timeout, not tested
# here, for time).
echo "== Traefik with its engine down"
# traefik_engine_ctr: the running engine container in Traefik's pod, on its
# kind node (a Docker container named after the node).
traefik_node() { "${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik -o jsonpath='{.items[0].spec.nodeName}'; }
traefik_engine_ctr() {
  docker exec "$(traefik_node)" crictl ps --no-trunc -q --name inkwall-engine --label "io.kubernetes.pod.namespace=$TRAEFIK_NS"
}
# crictl's requests time out after 2 s by default, and a busy node can take
# longer to stop a container (#418): give them 30 s.
stop_traefik_engine() {
  local id
  id=$(traefik_engine_ctr)
  # shellcheck disable=SC2086 # one ID per line, each its own argument
  [[ -n $id ]] && docker exec "$(traefik_node)" crictl --timeout=30s stop -t 0 $id
}
# stop_running_engine: stops the engine, waiting up to 60 s for one to stop
# if it is restarting (no running container yet), and retrying a stop that
# failed; succeeds once a container it stopped has exited. On a failure,
# $stop_err says why.
stop_running_engine() {
  local id node out end=$((SECONDS + 60))
  stop_err="no running engine container within 60 s"
  while ((SECONDS < end)); do
    node=$(traefik_node) && id=$(traefik_engine_ctr) || id=
    if [[ -n $id ]]; then
      # shellcheck disable=SC2086 # one ID per line, each its own argument
      if out=$(docker exec "$node" crictl --timeout=30s stop -t 0 $id 2>&1) &&
        ! grep -qxF "${id%%$'\n'*}" <<<"$(traefik_engine_ctr)"; then
        return 0
      fi
      stop_err="crictl stop: ${out:-the container still runs}"
    fi
    sleep 0.5
  done
  return 1
}
engine_back() { [[ -n $(traefik_engine_ctr) ]]; }
engine_down() { [[ -z $(traefik_engine_ctr) ]]; }
# engine_stopped: the engine is down, stopped once more if the kubelet has
# restarted it already.
engine_stopped() {
  stop_traefik_engine >/dev/null 2>&1 || true
  engine_down
}
# down_answer PATH: the body, status and time of Traefik's answer.
down_answer() {
  curl -s -m 10 -w '|%{http_code}|%{time_total}' -H "Host: $TRAEFIK_HOST" "http://127.0.0.1:$TRAEFIK_PORT$1" || true
}
# fails_closed PATH: 500 at once, with Traefik's empty body.
fails_closed() {
  local a
  a=$(down_answer "$1")
  [[ $a == "|500|"* ]] && awk -v t="${a##*|}" 'BEGIN { exit !(t < 1) }'
}
# app_saw MARK: the app (whoami --verbose) logged a request with MARK.
app_saw() {
  local log
  log=$("${KUBECTL[@]}" -n "$NS" logs deployment/web) && grep "$1" >/dev/null <<<"$log"
}
never_reached_app() {
  "${KUBECTL[@]}" -n "$NS" logs deployment/web >/dev/null && ! app_saw "$1"
}
traefik_unready() { ! traefik_ready; }
traefik_ready() {
  [[ $("${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik \
    -o jsonpath='{.items[0].status.conditions[?(@.type=="Ready")].status}') == True ]]
}
stop_traefik_engine >/dev/null 2>&1 || true
eventually "the engine restarted once" engine_back
traefik_forwarded
eventually "the engine is down" engine_stopped
down_id=engine-down-$RANDOM
check "engine down: benign traffic fails closed (500) at once" fails_closed "/$down_id"
check "engine down: the attack fails closed (500) at once" fails_closed "/$down_id$SQLI"
check "engine down: the requests never reach the app" never_reached_app "$down_id"
# The engine's readiness is the pod's: a Service stops sending Traefik's pod
# new connections, but Traefik serves those it gets (here, a port-forward).
eventually "engine down: Traefik's pod is not ready" traefik_unready
traefik_forwarded
eventually "the engine is back: it blocks the attack" tstatus_is 403 "$SQLI"
check "the engine is back: benign traffic passes" tstatus_is 200 "/$down_id-back"
check "the engine is back: requests reach the app" app_saw "$down_id-back"
eventually "the engine is back: Traefik's pod is ready" traefik_ready
# restart_never_allows: the engine stopped once more; attacks through
# Traefik, back to back, until it blocks them again (a run of 403s). While
# it restarts, each is refused (500) or blocked, never let through. On a
# failure, $why says which way: an attack let through (200), or no run of
# 403s (000: no answer), with the codes seen, in runs.
restart_never_allows() {
  local c down=false n=0 end=$((SECONDS + 90)) t0=${EPOCHREALTIME/./} codes=() counts=() ats=()
  why=
  stop_running_engine || {
    why="couldn't stop the engine: $stop_err"
    return 1
  }
  while ((SECONDS < end)); do
    c=$(tcode "$SQLI")
    if ((${#codes[@]} == 0)) || [[ $c != "${codes[-1]}" ]]; then
      codes+=("$c") counts+=(0) ats+=("$(since "$t0")")
    fi
    ((++counts[-1]))
    if [[ $c == 200 ]]; then
      why="an attack got 200, $(since "$t0") s after the stop; codes: $(code_runs)"
      return 1
    fi
    if [[ $c == 403 ]]; then
      $down && ((++n >= 100)) && return 0
    else
      down=true n=0
      if [[ $c == 000 ]]; then traefik_forwarded >/dev/null; fi
    fi
  done
  why="no run of 100 403s within 90 s; codes: $(code_runs)"
  return 1
}
# since T0: the seconds since T0 (in microseconds), to a tenth.
since() {
  local us=$((${EPOCHREALTIME/./} - $1))
  printf '%d.%d' $((us / 1000000)) $((us / 100000 % 10))
}
# code_runs: restart_never_allows's last runs of codes: CODE xCOUNT at SECONDS.
code_runs() {
  local i out=
  for ((i = ${#codes[@]} > 10 ? ${#codes[@]} - 10 : 0; i < ${#codes[@]}; i++)); do
    out+="${out:+, }${codes[i]} x${counts[i]} at ${ats[i]} s"
  done
  echo "$out"
}
check "the engine restarts: no attack passes before it blocks again" restart_never_allows
if [[ -n $why ]]; then echo "      $why"; fi
traefik_forwarded
eventually "the engine restarted: Traefik's pod is ready" traefik_ready

# The client IP behind a load balancer (#120): Traefik's web entry point
# takes the PROXY protocol from the pod network only (traefik-e2e-values.yaml).
# A pod there stands in for the load balancer; the port-forward, from
# 127.0.0.1, is an untrusted source. Each request carries its own request ID,
# to find its security event in the engine's log.
echo "== client IP through the PROXY protocol"
LB_IP=203.0.113.50 # documentation range (RFC 5737)
"${KUBECTL[@]}" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: lb
  namespace: $NS
spec:
  containers:
    - name: curl
      image: curlimages/curl:8.11.1 # --haproxy-clientip needs curl 8.2+
      command: ["sleep", "3600"]
YAML
"${KUBECTL[@]}" -n "$NS" wait --for=condition=Ready pod/lb --timeout=120s >/dev/null
pp_id=e2e-pp-$RANDOM
# lb_attack ID [CURL_ARGS...]: the attack through Traefik's Service, sent
# from the load balancer's pod.
lb_attack() {
  local id=$1
  shift
  "${KUBECTL[@]}" -n "$NS" exec lb -- curl -s -o /dev/null -w '%{http_code}' -H "Host: $TRAEFIK_HOST" \
    -H "X-Request-Id: $id" "$@" "http://traefik-e2e.$TRAEFIK_NS.svc$SQLI" || true
}
# event_ip ID: the client IP of the security event for request ID.
event_ip() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" logs deployment/traefik-e2e -c inkwall-engine |
    grep -F '"msg":"security event"' | grep -F "\"request_id\":\"$1\"" |
    sed -n 's/.*"client_ip":"\([^"]*\)".*/\1/p' | tail -1
}
event_ip_is() { [[ $(event_ip "$1") == "$2" ]]; }
# pp_check DESCRIPTION ID WANT: the event for ID has client IP WANT.
pp_check() {
  eventually "$1" event_ip_is "$2" "$3"
  event_ip_is "$2" "$3" || echo "      client IP: '$(event_ip "$2")', want $3"
}
is_403() { [[ $1 == 403 ]]; }
check "a PROXY header from the load balancer: the attack is blocked" \
  is_403 "$(lb_attack "$pp_id-a" --haproxy-protocol --haproxy-clientip "$LB_IP")"
pp_check "its security event has the PROXY header's client IP" "$pp_id-a" "$LB_IP"
check "with a client-sent X-Forwarded-For too: blocked" \
  is_403 "$(lb_attack "$pp_id-b" --haproxy-protocol --haproxy-clientip "$LB_IP" -H 'X-Forwarded-For: 6.6.6.6')"
pp_check "the client's X-Forwarded-For doesn't change the client IP" "$pp_id-b" "$LB_IP"
check "no PROXY header from the load balancer: blocked" is_403 "$(lb_attack "$pp_id-c")"
lb_ip=$("${KUBECTL[@]}" -n "$NS" get pod lb -o jsonpath='{.status.podIP}')
pp_check "its event has the load balancer's own IP" "$pp_id-c" "$lb_ip"
# From the port-forward, outside trustedIPs: Traefik reads the header but
# ignores its address.
untrusted=$(curl -s -o /dev/null -w '%{http_code}' --haproxy-protocol --haproxy-clientip "$LB_IP" \
  -H "Host: $TRAEFIK_HOST" -H "X-Request-Id: $pp_id-d" "http://127.0.0.1:$TRAEFIK_PORT$SQLI" || true)
check "a PROXY header from an untrusted source: blocked" is_403 "$untrusted"
pp_check "its address is ignored: the event has the real peer (127.0.0.1)" "$pp_id-d" 127.0.0.1

# Rate limits through Traefik (#705), from two clients the PROXY protocol
# names: past its burst a client gets 429 with Retry-After, another client
# and another path don't, the engine logs the limit's event; in Detect
# mode the requests pass and are logged.
echo "== rate limits through Traefik"
web_current() {
  [[ $(tcondition Enforced status) == True &&
    $(tcondition Enforced observedGeneration) == $("${KUBECTL[@]}" -n "$NS" get wafpolicy web -o jsonpath='{.metadata.generation}') ]]
}
# limited CLIENT PATH: "status retry-after" of a request from CLIENT.
limited() {
  "${KUBECTL[@]}" -n "$NS" exec lb -- curl -s -o /dev/null -w '%{http_code} %header{retry-after}' \
    --haproxy-protocol --haproxy-clientip "$1" -H "Host: $TRAEFIK_HOST" -H "X-Request-Id: $3" \
    "http://traefik-e2e.$TRAEFIK_NS.svc$2" || true
}
limit_event() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" logs deployment/traefik-e2e -c inkwall-engine |
    grep -F '"msg":"security event"' | grep -F '"reason":"rate-limit"' | grep -F "\"client_ip\":\"$1\"" | grep -F "\"action\":\"$2\"" >/dev/null
}
rl_id=e2e-rl-$RANDOM
"${KUBECTL[@]}" -n "$NS" patch wafpolicy web --type merge \
  -p '{"spec":{"rateLimits":[{"name":"e2e","requests":1,"period":"1h","burst":3,"match":{"paths":["/limited/*"]}}]}}' >/dev/null
eventually "a rate limit on the policy is Enforced" web_current
rl_ok=true
for i in 1 2 3; do
  [[ $(limited 198.51.100.10 "/limited/$i" "$rl_id-$i") == "200 " ]] || rl_ok=false
done
check "a client's burst of 3 passes" "$rl_ok"
rl_over=$(limited 198.51.100.10 /limited/4 "$rl_id-4")
over_429() { [[ $rl_over == "429 "359[0-9] || $rl_over == "429 3600" ]]; }
check "the 4th gets 429 with Retry-After of about an hour" over_429
[[ $rl_over == 429* ]] || echo "      got: $rl_over"
check "another client still passes" bash -c "[[ \"$(limited 198.51.100.11 /limited/1 "$rl_id-5")\" == '200 ' ]]"
check "a path the limit doesn't name still passes" bash -c "[[ \"$(limited 198.51.100.10 /other "$rl_id-6")\" == '200 ' ]]"
eventually "the engine logs the limit's event (rate-limit, deny)" limit_event 198.51.100.10 deny
"${KUBECTL[@]}" -n "$NS" patch wafpolicy web --type json \
  -p '[{"op":"add","path":"/spec/rateLimits/0/mode","value":"Detect"}]' >/dev/null
eventually "the limit in Detect mode is Enforced" web_current
check "in Detect mode, a client over the limit passes" bash -c "[[ \"$(limited 198.51.100.12 /limited/1 x)$(limited 198.51.100.12 /limited/2 x)$(limited 198.51.100.12 /limited/3 x)$(limited 198.51.100.12 /limited/4 "$rl_id-7")\" == '200 200 200 200 ' ]]"
eventually "and is logged (rate-limit, log)" limit_event 198.51.100.12 log
"${KUBECTL[@]}" -n "$NS" patch wafpolicy web --type json -p '[{"op":"remove","path":"/spec/rateLimits"}]' >/dev/null
eventually "the policy without limits is Enforced" web_current
check "without limits, the limited client passes again" bash -c "[[ \"$(limited 198.51.100.10 /limited/5 "$rl_id-8")\" == '200 ' ]]"

# Geo blocking (#724, design 0011 §10) through Traefik, from clients the
# PROXY protocol names: a tiny database maps 198.51.100.0/24 to XA and
# 203.0.113.0/24 to XB, loaded from a Secret. Without a database the
# policy says so and geo is skipped; with it XA is denied with geo-deny and
# XB passes; a new database flips them with no engine restart; Detect logs.
echo "== geo blocking through Traefik"
geo_dir=$(mktemp -d)
# Built now, or a day later: an older one would be Stale, past 30 days.
geo_now=$(date +%s)
geo_db() { go run ./operator/internal/geo/mmdbtest/mmdbgen -epoch "$1" "198.51.100.0/24=$2" "203.0.113.0/24=$3" >"$geo_dir/db.mmdb"; }
geo_secret() {
  "${KUBECTL[@]}" -n "$OPERATOR_NS" create secret generic e2e-geo-db --from-file=db="$geo_dir/db.mmdb" \
    --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
}
geo_loaded() {
  [[ $("${KUBECTL[@]}" get inkwallconfig default -o jsonpath='{.status.conditions[?(@.type=="GeoDatabaseReady")].reason}') == Loaded ]]
}
geo_table() { "${KUBECTL[@]}" get inkwallconfig default -o jsonpath='{.status.geo.sha256}'; }
geo_event() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" logs deployment/traefik-e2e -c inkwall-engine |
    grep -F '"msg":"security event"' | grep -F '"reason":"geo-deny"' | grep -F "\"client_ip\":\"$1\"" |
    grep -F "\"country\":\"$2\"" | grep -F "\"action\":\"$3\"" >/dev/null
}
engine_restarts() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik -o jsonpath='{range .items[*]}{.status.initContainerStatuses[?(@.name=="inkwall-engine")].restartCount}{.status.containerStatuses[?(@.name=="inkwall-engine")].restartCount}{" "}{end}'
}
geo_status() { [[ $(limited "$1" /geo "$2" | cut -d' ' -f1) == "$3" ]]; }
"${KUBECTL[@]}" -n "$NS" patch wafpolicy web --type merge -p '{"spec":{"geo":{"deny":["XA"]}}}' >/dev/null
geo_unavailable() { [[ $(tcondition Enforced reason) == GeoDatabaseUnavailable ]]; }
eventually "without a database, the policy is GeoDatabaseUnavailable" geo_unavailable
check "and geo is skipped: XA passes" geo_status 198.51.100.7 e2e-geo-0 200
geo_db "$geo_now" XA XB
geo_secret
restarts_before=$(engine_restarts)
# The cluster may have no InkwallConfig yet: one made here goes after.
geo_made_config=false
if ! "${KUBECTL[@]}" get inkwallconfig default >/dev/null 2>&1; then
  printf 'apiVersion: waf.inkwall.dev/v1alpha1\nkind: InkwallConfig\nmetadata: {name: default}\nspec: {}\n' | "${KUBECTL[@]}" apply -f - >/dev/null
  geo_made_config=true
fi
"${KUBECTL[@]}" patch inkwallconfig default --type merge \
  -p '{"spec":{"geo":{"database":{"secretRef":{"name":"e2e-geo-db","key":"db"}}}}}' >/dev/null
eventually "the database is Loaded" geo_loaded
first_table=$(geo_table)
eventually "the policy with geo is Enforced" web_current
eventually "XA (198.51.100.7) gets 403" geo_status 198.51.100.7 e2e-geo-1 403
check "XB (203.0.113.7) passes" geo_status 203.0.113.7 e2e-geo-2 200
eventually "the engine logs geo-deny with the country" geo_event 198.51.100.7 XA deny
# A new database, the countries swapped: no restart.
geo_db "$((geo_now + 1))" XB XA
geo_secret
eventually "the new database flips them: XA (now 203.0.113.7) gets 403" geo_status 203.0.113.7 e2e-geo-3 403
check "and 198.51.100.7 (now XB) passes" geo_status 198.51.100.7 e2e-geo-4 200
no_restart() { [[ $(engine_restarts) == "$restarts_before" ]]; }
check "with no engine restart" no_restart
new_table() { [[ -n $(geo_table) && $(geo_table) != "$first_table" ]]; }
check "the status names the new table" new_table
"${KUBECTL[@]}" -n "$NS" patch wafpolicy web --type merge -p '{"spec":{"geo":{"mode":"Detect"}}}' >/dev/null
eventually "geo in Detect mode is Enforced" web_current
eventually "in Detect mode, XA passes" geo_status 203.0.113.7 e2e-geo-5 200
eventually "and is logged (geo-deny, log)" geo_event 203.0.113.7 XA log
"${KUBECTL[@]}" -n "$NS" patch wafpolicy web --type json -p '[{"op":"remove","path":"/spec/geo"}]' >/dev/null
if $geo_made_config; then
  "${KUBECTL[@]}" delete inkwallconfig default >/dev/null
else
  "${KUBECTL[@]}" patch inkwallconfig default --type json -p '[{"op":"remove","path":"/spec/geo"}]' >/dev/null
fi
"${KUBECTL[@]}" -n "$OPERATOR_NS" delete secret e2e-geo-db >/dev/null
eventually "the policy without geo is Enforced" web_current
rm -rf "$geo_dir"
"${KUBECTL[@]}" -n "$NS" delete pod lb --wait=false >/dev/null

# A custom denial through Traefik (#725): the policy's denyResponse is the
# body Traefik copies to the client, with the 403 and the request ID in it;
# without it, the engine's own body again.
echo "== custom denial through Traefik"
dr_id=e2e-dr-$RANDOM
"${KUBECTL[@]}" -n "$NS" patch wafpolicy web --type merge \
  -p '{"spec":{"denyResponse":{"contentType":"text/html","body":"<h1>Blocked by e2e</h1><p>{{request_id}}</p>"}}}' >/dev/null
eventually "a policy with a denyResponse is Enforced" web_current
dr_answer() {
  curl -s -w '\n%{http_code} %header{content-type}' -H "Host: $TRAEFIK_HOST" -H "X-Request-Id: $1" \
    "http://127.0.0.1:$TRAEFIK_PORT$SQLI" || true
}
dr_got=$(dr_answer "$dr_id")
custom_denial() { [[ $dr_got == "<h1>Blocked by e2e</h1><p>$dr_id</p>"$'\n'"403 text/html; charset=utf-8" ]]; }
check "an attack gets the policy's page, 403, with its request ID" custom_denial
custom_denial || echo "      got: $dr_got"
"${KUBECTL[@]}" -n "$NS" patch wafpolicy web --type json -p '[{"op":"remove","path":"/spec/denyResponse"}]' >/dev/null
eventually "the policy without a denyResponse is Enforced" web_current
check "without it, the engine's own body again" bash -c "[[ \"\$(curl -s -H 'Host: $TRAEFIK_HOST' 'http://127.0.0.1:$TRAEFIK_PORT$SQLI')\" == Forbidden ]]"
# The InkwallConfig's default, for a policy without its own: in the bundle,
# so no pod restarts.
dr_created_config=false
"${KUBECTL[@]}" get inkwallconfig default >/dev/null 2>&1 || dr_created_config=true
"${KUBECTL[@]}" apply --server-side --field-manager=e2e-deny-response -f - >/dev/null <<'YAML'
apiVersion: waf.inkwall.dev/v1alpha1
kind: InkwallConfig
metadata: {name: default}
spec:
  engine:
    denyResponse: {contentType: text/plain, body: "Blocked by the e2e default: {{request_id}}"}
YAML
default_denial() {
  [[ $(dr_answer "$dr_id-default") == "Blocked by the e2e default: $dr_id-default"$'\n'"403 text/plain; charset=utf-8" ]]
}
eventually "the InkwallConfig's default denial reaches Traefik's clients" default_denial
if $dr_created_config; then
  "${KUBECTL[@]}" delete inkwallconfig default >/dev/null
else
  "${KUBECTL[@]}" patch inkwallconfig default --type json -p '[{"op":"remove","path":"/spec/engine/denyResponse"}]' >/dev/null
fi
eventually "without the default, the engine's own body again" bash -c "[[ \"\$(curl -s -H 'Host: $TRAEFIK_HOST' 'http://127.0.0.1:$TRAEFIK_PORT$SQLI')\" == Forbidden ]]"

# Signing key rotation (#41), requested on the InkwallConfig with two
# engines connected: Traefik's, whose trust ConfigMap the operator keeps,
# and the app's, whose ConfigMap this test keeps (app_trust). The operator
# signs with the new key only once both trust it, and retires the old key
# once both run a bundle it signed: no engine rejects a bundle or restarts.
echo "== signing key rotation"
# eventually_within SECONDS DESCRIPTION COMMAND...: the kubelet takes a
# minute or so to update a mounted ConfigMap (10 s or so on a cluster from
# hack/kind/cluster.yaml, where make kind-e2e shortens the operator's
# --signing-key-grace to match).
eventually_within() {
  local secs=$1 what=$2
  shift 2
  for _ in $(seq $((secs * 2))); do
    if "$@" >/dev/null 2>&1; then
      ok "$what"
      return 0
    fi
    sleep 0.5
  done
  fail "$what"
}
key_secret() { "${KUBECTL[@]}" -n "$OPERATOR_NS" get secret inkwall-bundle-signing-key -o jsonpath="$1"; }
phase_is() { [[ $(key_secret '{.metadata.annotations.waf\.inkwall\.dev/rotation-phase}') == "$1" ]]; }
trusted_keys() { key_secret '{.data.trusted-keys\.pub}' | base64 -d; }
trusted_count_is() { [[ $(trusted_keys | wc -c) == $(($1 * 32)) ]]; }
signed_with() {
  [[ $("${KUBECTL[@]}" -n "$OPERATOR_NS" get secret inkwall-bundle -o jsonpath='{.metadata.annotations.waf\.inkwall\.dev/key-id}') == "$1" ]]
}
# An engine in NAMESPACE reports trusting KEY_ID (the replicas' reports).
reports_key() {
  "${KUBECTL[@]}" -n "$OPERATOR_NS" get configmaps -l waf.inkwall.dev/engines=true -o jsonpath='{.items[*].data.engines\.json}' |
    grep -o '{[^{}]*}' | grep "\"podNamespace\":\"$1\"" | grep "\"$2\"" >/dev/null
}
engine_logs() {
  "${KUBECTL[@]}" -n "$NS" logs deployment/app -c inkwall-engine
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" logs deployment/traefik-e2e -c inkwall-engine
}
no_rejection() { ! engine_logs | grep '"bundle rejected"' >/dev/null; }
traefik_engine() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik \
    -o jsonpath='{range .items[*]}{.metadata.name}/{.status.initContainerStatuses[?(@.name=="inkwall-engine")].restartCount}{"\n"}{end}'
}
same_engines() { [[ $(engine_pod)/$(restarts) == "$app_engine/0" && $(traefik_engine) == "$traefik_before" ]]; }
app_engine=$(engine_pod)
traefik_before=$(traefik_engine)
old_key=$(key_secret '{.data.key-id}' | base64 -d)
created_config=false
if ! "${KUBECTL[@]}" get inkwallconfig default >/dev/null 2>&1; then
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: InkwallConfig
metadata: {name: default}
YAML
  created_config=true
fi
"${KUBECTL[@]}" annotate inkwallconfig default --overwrite "waf.inkwall.dev/rotate-signing-key=e2e-$(date +%s)" >/dev/null
published() { phase_is Publishing && trusted_count_is 2; }
eventually "the new key is published" published
new_key=$(trusted_keys | tail -c 32 | sha256sum | cut -c1-16)
eventually_within 180 "Traefik's engine reloads its keys and reports the new one" reports_key "$TRAEFIK_NS" "$new_key"
check "the old key still signs: the app's engine doesn't trust the new one" signed_with "$old_key"
not_reported() { reports_key "$NS" "$old_key" && ! reports_key "$NS" "$new_key"; }
check "the app's engine reports only the old key" not_reported
app_trust
eventually_within 180 "the new key signs once every engine trusts it" signed_with "$new_key"
retired() { phase_is "" && trusted_count_is 1 && [[ $(trusted_keys | sha256sum | cut -c1-16) == "$new_key" ]]; }
eventually_within 180 "the old key is retired" retired
app_trust
check "no engine rejected a bundle" no_rejection
check "neither engine restarted" same_engines
eventually "the engine in Traefik's pod still blocks the attack" tstatus_is 403 "$SQLI"
eventually "the policy is still Ready" ready
if $created_config; then "${KUBECTL[@]}" delete inkwallconfig default >/dev/null; fi

# Automatic rollout (#376): with spec.engine.rollout Automatic, a new
# engine image replaces Traefik's two pods one at a time, through the
# Eviction API, while a client in the cluster keeps sending the attack
# through Traefik's Service: every answer is the engine's 403, none the
# app's 200. A PodDisruptionBudget that allows no eviction pauses the
# rollout, and the InkwallConfig says so.
echo "== automatic engine rollout"
engine_images() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik \
    -o jsonpath='{range .items[*]}{.spec.initContainers[?(@.name=="inkwall-engine")].image}{"\n"}{end}' | sort -u
}
chart_image=$(engine_images)
# traefik_runs_one IMAGE: Traefik's pods, but those terminating, run the
# engine IMAGE.
traefik_runs_one() {
  [[ $("${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik \
    -o jsonpath='{range .items[*]}{.metadata.deletionTimestamp}|{.spec.initContainers[?(@.name=="inkwall-engine")].image}{"\n"}{end}' |
    sed -n 's/^|//p' | sort -u) == "$1" ]]
}
ROLLOUT_IMAGE=${chart_image%:*}:rollout
docker tag "$chart_image" "$ROLLOUT_IMAGE"
kind load docker-image "$ROLLOUT_IMAGE" --name "$CLUSTER" >/dev/null
"${KUBECTL[@]}" -n "$TRAEFIK_NS" scale deployment/traefik-e2e --replicas=2 >/dev/null
"${KUBECTL[@]}" -n "$TRAEFIK_NS" rollout status deployment/traefik-e2e --timeout=180s >/dev/null
pdb() {
  "${KUBECTL[@]}" apply -f - >/dev/null <<YAML
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: traefik-e2e, namespace: $TRAEFIK_NS}
spec:
  $1
  selector: {matchLabels: {app.kubernetes.io/name: traefik}}
YAML
}
pdb "minAvailable: 1"
"${KUBECTL[@]}" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: rollout-client, namespace: $NS}
spec:
  containers:
    - name: curl
      image: curlimages/curl:8.11.1
      command: ["sh", "-c", "while true; do curl -s -o /dev/null -m 5 -w '%{http_code}\\\\n' -H 'Host: $TRAEFIK_HOST' 'http://traefik-e2e.$TRAEFIK_NS.svc$SQLI'; sleep 0.2; done"]
YAML
"${KUBECTL[@]}" -n "$NS" wait --for=condition=Ready pod/rollout-client --timeout=120s >/dev/null
created_config=false
if ! "${KUBECTL[@]}" get inkwallconfig default >/dev/null 2>&1; then
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: InkwallConfig
metadata: {name: default}
YAML
  created_config=true
fi
traefik_runs() { [[ $(engine_images) == "$1" && $("${KUBECTL[@]}" -n "$TRAEFIK_NS" get deployment traefik-e2e -o jsonpath='{.status.readyReplicas}') == 2 ]]; }
rollout_condition() {
  "${KUBECTL[@]}" get inkwallconfig default -o jsonpath="{.status.conditions[?(@.type==\"EngineRollout\")].$1}"
}
rollout_is() { [[ $(rollout_condition reason) == "$1" && $(rollout_condition message) == *"$2"* ]]; }
"${KUBECTL[@]}" patch inkwallconfig default --type=merge \
  -p "{\"spec\":{\"engine\":{\"image\":\"$ROLLOUT_IMAGE\",\"rollout\":\"Automatic\"}}}" >/dev/null
eventually "the rollout starts" rollout_is RollingOut "$ROLLOUT_IMAGE"
eventually_within 300 "both Traefik pods replaced with the new engine" traefik_runs "$ROLLOUT_IMAGE"
eventually_within 120 "and the rollout is done" rollout_is Done "$ROLLOUT_IMAGE"
answers() { "${KUBECTL[@]}" -n "$NS" logs rollout-client; }
never_uninspected() { ! answers | matches -x 200; }
mostly_blocked() {
  local all blocked
  all=$(answers | wc -l)
  blocked=$(answers | grep -cx 403 || true)
  echo "      $blocked of $all answers were the engine's 403"
  ((all > 50 && blocked * 100 >= all * 98))
}
check "no request reached the app uninspected during the rollout" never_uninspected
check "traffic kept flowing: at least 98% of the answers were 403" mostly_blocked
# A PodDisruptionBudget that allows no eviction: paused, and said.
pdb "maxUnavailable: 0"
"${KUBECTL[@]}" patch inkwallconfig default --type=json -p '[{"op":"remove","path":"/spec/engine/image"}]' >/dev/null
eventually_within 120 "a PodDisruptionBudget refusing evictions pauses the rollout" rollout_is Paused "disruption budget"
check "and no Traefik pod was replaced" traefik_runs "$ROLLOUT_IMAGE"
pdb "minAvailable: 1"
eventually_within 300 "the budget relaxed, the pods get the chart's engine" traefik_runs "$chart_image"
eventually_within 120 "and the rollout is done" rollout_is Done "$chart_image"
"${KUBECTL[@]}" -n "$NS" delete pod rollout-client --wait=false >/dev/null
"${KUBECTL[@]}" -n "$TRAEFIK_NS" delete pdb traefik-e2e >/dev/null
"${KUBECTL[@]}" patch inkwallconfig default --type=json -p '[{"op":"remove","path":"/spec/engine/rollout"}]' >/dev/null
if $created_config; then "${KUBECTL[@]}" delete inkwallconfig default >/dev/null; fi
"${KUBECTL[@]}" -n "$TRAEFIK_NS" scale deployment/traefik-e2e --replicas=1 >/dev/null
"${KUBECTL[@]}" -n "$TRAEFIK_NS" rollout status deployment/traefik-e2e --timeout=180s >/dev/null
forward_traefik
eventually "the engine in Traefik's pod still blocks the attack" tstatus_is 403 "$SQLI"

# An older engine pinned in spec.engine.image (#536): it gets only the flags
# its release knows, so its pod starts and blocks, without the settings it
# would exit on; the InkwallConfig's EngineConfigured condition, and an
# Event, name them. Unpinned, the chart's engine gets them all again.
echo "== an older engine pinned in spec.engine.image"
OLD_ENGINE=ghcr.io/inkwall-dev/inkwall-engine:${OLD_ENGINE_VERSION:-0.4.1}
docker pull -q "$OLD_ENGINE" >/dev/null
kind load docker-image "$OLD_ENGINE" --name "$CLUSTER" >/dev/null
created_config=false
if ! "${KUBECTL[@]}" get inkwallconfig default >/dev/null 2>&1; then
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: InkwallConfig
metadata: {name: default}
YAML
  created_config=true
fi
engine_configured() {
  "${KUBECTL[@]}" get inkwallconfig default -o jsonpath="{.status.conditions[?(@.type==\"EngineConfigured\")].$1}"
}
engine_configured_is() { [[ $(engine_configured reason) == "$1" && $(engine_configured message) == *"$2"* ]]; }
engine_event() {
  "${KUBECTL[@]}" get events -A --field-selector reason=EngineTooOld,involvedObject.kind=InkwallConfig -o jsonpath='{.items[*].message}' |
    grep -F spec.engine.jsonDenials
}
traefik_engine_args() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik \
    -o jsonpath='{range .items[*]}{.metadata.deletionTimestamp}|{.spec.initContainers[?(@.name=="inkwall-engine")].args}{"\n"}{end}' |
    grep -v '^[^|]'
}
restart_traefik_ready() {
  "${KUBECTL[@]}" -n "$TRAEFIK_NS" rollout restart deployment/traefik-e2e >/dev/null
  if "${KUBECTL[@]}" -n "$TRAEFIK_NS" rollout status deployment/traefik-e2e --timeout=180s >/dev/null; then
    ok "$1"
  else
    fail "$1"
  fi
}
"${KUBECTL[@]}" patch inkwallconfig default --type=merge \
  -p "{\"spec\":{\"engine\":{\"image\":\"$OLD_ENGINE\",\"jsonDenials\":true,\"logLevel\":\"Debug\"}}}" >/dev/null
eventually "EngineConfigured says the pinned engine is too old for the settings" \
  engine_configured_is EngineTooOld "spec.engine.logLevel, spec.engine.jsonDenials"
eventually "and a Warning Event says so" engine_event
restart_traefik_ready "Traefik's new pod, with the $OLD_ENGINE engine, is ready"
check "Traefik's pod runs the pinned engine" traefik_runs_one "$OLD_ENGINE"
no_new_flags() { ! traefik_engine_args | grep -E -- '--json-denials|--log-level'; }
check "its engine is injected without --json-denials and --log-level" no_new_flags
forward_traefik
eventually "the pinned engine blocks the attack" tstatus_is 403 "$SQLI"
"${KUBECTL[@]}" patch inkwallconfig default --type=json -p '[{"op":"remove","path":"/spec/engine/image"}]' >/dev/null
eventually "unpinned, EngineConfigured is True" engine_configured_is Configured "every spec.engine setting"
restart_traefik_ready "Traefik's new pod, with the chart's engine, is ready"
check "Traefik's pod runs the chart's engine" traefik_runs_one "$chart_image"
new_flags() { traefik_engine_args | grep -- '--json-denials' | grep -- '--log-level=debug'; }
check "with --json-denials and --log-level" new_flags
"${KUBECTL[@]}" patch inkwallconfig default --type=json \
  -p '[{"op":"remove","path":"/spec/engine/jsonDenials"},{"op":"remove","path":"/spec/engine/logLevel"}]' >/dev/null
if $created_config; then "${KUBECTL[@]}" delete inkwallconfig default >/dev/null; fi
restart_traefik_ready "Traefik restarted with the engine settings as before"
forward_traefik
eventually "the engine in Traefik's pod blocks the attack" tstatus_is 403 "$SQLI"

# Deleted while the operator is down (#81): the finalizer keeps the policy,
# and the route wired, until the operator is back and unwires it.
check "the policy is held by the unwire finalizer" held web
stop_operator
"${KUBECTL[@]}" -n "$NS" delete wafpolicy web --wait=false >/dev/null
terminating() { [[ -n $("${KUBECTL[@]}" -n "$NS" get wafpolicy web -o jsonpath='{.metadata.deletionTimestamp}' 2>/dev/null) ]]; }
check "deleted while the operator is down: the policy waits" terminating
check "and the Ingress stays wired" wired
start_operator
eventually "unwired once the operator is back" unwired
eventually "then the policy is gone" policy_gone web
eventually "the attack passes again" tstatus_is 200 "$SQLI"

# A Traefik IngressRoute (#79): its routes get the operator's Middleware
# first, the user's own kept, and lose it when the policy goes.
rget() { curl -s -H "Host: $ROUTE_HOST" "http://127.0.0.1:$TRAEFIK_PORT$1" || true; }
rcode() {
  curl -s -o /dev/null -w '%{http_code}' -H "Host: $ROUTE_HOST" "http://127.0.0.1:$TRAEFIK_PORT$1" || true
}
rstatus_is() { [[ $(rcode "$2") == "$1" ]]; }
route_middlewares() {
  "${KUBECTL[@]}" -n "$NS" get ingressroutes.traefik.io web -o jsonpath='{.spec.routes[*].middlewares[*].name}|{.metadata.annotations.waf\.inkwall\.dev/wired}'
}
route_wired() { [[ $(route_middlewares) == "inkwall-waf e2e-header|inkwall-waf" ]]; }
route_unwired() { [[ $(route_middlewares) == "e2e-header|" ]]; }
# whoami echoes the request headers: the user's Middleware still applies.
user_middleware() { rget /products/42 | grep '^X-E2e: route' >/dev/null; }
rready() {
  [[ $("${KUBECTL[@]}" -n "$NS" get wafpolicy web-route -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}') == True ]]
}

echo "== an IngressRoute through Traefik"
"${KUBECTL[@]}" apply -f - >/dev/null <<YAML
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: e2e-header
  namespace: $NS
spec:
  headers:
    customRequestHeaders: {X-E2E: route}
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: web
  namespace: $NS
spec:
  ingressClassName: traefik-e2e
  entryPoints: [web]
  routes:
    - kind: Rule
      match: Host(\`$ROUTE_HOST\`) && PathPrefix(\`/\`)
      middlewares: [{name: e2e-header}]
      services: [{name: web, port: 8080}]
YAML
eventually "Traefik serves the IngressRoute" rstatus_is 200 /
check "no policy yet: the attack passes through the IngressRoute" rstatus_is 200 "$SQLI"
"${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata:
  name: web-route
  namespace: $NS
spec:
  targetRefs: [{group: traefik.io, kind: IngressRoute, name: web}]
  mode: Block
YAML
eventually "the operator wired the IngressRoute, first, keeping the user's Middleware" route_wired
eventually "the engine blocks the attack on the IngressRoute" rstatus_is 403 "$SQLI"
check "benign traffic passes the IngressRoute" rstatus_is 200 /products/42
check "the user's Middleware still applies" user_middleware
eventually "the IngressRoute's policy is Ready" rready
"${KUBECTL[@]}" -n "$NS" delete wafpolicy web-route >/dev/null
eventually "the IngressRoute is unwired when the policy is deleted, the user's Middleware kept" route_unwired
eventually "the attack passes the IngressRoute again" rstatus_is 200 "$SQLI"

# An HTTPRoute served by Traefik's Gateway API provider (#125): its rules get
# an ExtensionRef filter to the operator's Middleware first, the user's
# filters kept; with a sectionName, only that rule; and lose it when the
# policy goes.
hcode() {
  curl -s -o /dev/null -w '%{http_code}' -H "Host: $HTTPROUTE_HOST" "http://127.0.0.1:$TRAEFIK_PORT$1" || true
}
hstatus_is() { [[ $(hcode "$2") == "$1" ]]; }
hroute_filters() {
  "${KUBECTL[@]}" -n "$NS" get httproutes.gateway.networking.k8s.io web \
    -o jsonpath='{range .spec.rules[*]}{.filters[*].type}/{.filters[*].extensionRef.name}{"|"}{end}{.metadata.annotations.waf\.inkwall\.dev/wired}'
}
# Each rule's filter types/ExtensionRef names, then the marker.
hroute_wired() { [[ $(hroute_filters) == "ExtensionRef RequestHeaderModifier/inkwall-waf|ExtensionRef/inkwall-waf|inkwall-waf" ]]; }
hroute_admin_wired() { [[ $(hroute_filters) == "RequestHeaderModifier/|ExtensionRef/inkwall-waf|inkwall-waf" ]]; }
hroute_unwired() { [[ $(hroute_filters) == "RequestHeaderModifier/|/|" ]]; }
user_filter() { curl -s -H "Host: $HTTPROUTE_HOST" "http://127.0.0.1:$TRAEFIK_PORT/products/42" | grep '^X-E2e: httproute' >/dev/null; }
hpolicy() {
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata:
  name: web-httproute
  namespace: $NS
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: web$1}]
  mode: Block
YAML
}
hready() {
  [[ $("${KUBECTL[@]}" -n "$NS" get wafpolicy web-httproute -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}') == True ]]
}

echo "== an HTTPRoute through Traefik's Gateway API provider"
"${KUBECTL[@]}" apply -f - >/dev/null <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: web
  namespace: $NS
spec:
  parentRefs: [{name: traefik-e2e, namespace: $TRAEFIK_NS}]
  hostnames: [$HTTPROUTE_HOST]
  rules:
    - name: app
      filters:
        - type: RequestHeaderModifier
          requestHeaderModifier: {set: [{name: X-E2E, value: httproute}]}
      backendRefs: [{name: web, port: 8080}]
    - name: admin
      matches: [{path: {type: PathPrefix, value: /admin}}]
      backendRefs: [{name: web, port: 8080}]
YAML
# Traefik programs its Gateway, and accepts the route, once its provider runs.
gateway_programmed() {
  [[ $("${KUBECTL[@]}" -n "$TRAEFIK_NS" get gateways.gateway.networking.k8s.io traefik-e2e \
    -o jsonpath='{.status.conditions[?(@.type=="Programmed")].status}') == True ]]
}
eventually "Traefik programs its Gateway" gateway_programmed
eventually "Traefik serves the HTTPRoute" hstatus_is 200 /
check "no policy yet: the attack passes through the HTTPRoute" hstatus_is 200 "$SQLI"
hpolicy ""
eventually "the operator wired the HTTPRoute's rules, first, keeping the user's filter" hroute_wired
eventually "the engine blocks the attack on the HTTPRoute" hstatus_is 403 "$SQLI"
check "benign traffic passes the HTTPRoute" hstatus_is 200 /products/42
check "the user's filter still applies" user_filter
eventually "the HTTPRoute's policy is Ready" hready
hpolicy ", sectionName: admin"
eventually "narrowed to the admin rule: only it is wired" hroute_admin_wired
eventually "the attack passes the other rule" hstatus_is 200 "$SQLI"
check "the admin rule blocks it" hstatus_is 403 "/admin$SQLI"
"${KUBECTL[@]}" -n "$NS" delete wafpolicy web-httproute >/dev/null
eventually "the HTTPRoute is unwired when the policy is deleted, the user's filter kept" hroute_unwired
eventually "the attack passes the HTTPRoute again" hstatus_is 200 "/admin$SQLI"

# Traefik deployed with other labels (#50): InkwallConfig names them, the
# operator restarts with them, and their pods get the engine.
injected() {
  [[ $(proxy_pod "$1" -o jsonpath='{.spec.initContainers[0].name}' 2>/dev/null) == inkwall-engine ]]
}
not_injected() { proxy_pod "$1" >/dev/null 2>&1 && ! injected "$1"; }
selector_is() {
  [[ $("${KUBECTL[@]}" get mutatingwebhookconfiguration inkwall-operator-mutating \
    -o jsonpath='{.webhooks[?(@.name=="pods.waf.inkwall.dev")].objectSelector.matchLabels}') == "$1" ]]
}
# eventually_long DESCRIPTION COMMAND...: like eventually, for up to 2
# minutes (the replicas restart up to --selector-restart-max-delay apart:
# 30 s by default, 2 s with make kind-e2e).
eventually_long() {
  local what=$1
  shift
  for _ in $(seq 240); do
    if "$@" >/dev/null 2>&1; then
      ok "$what"
      return 0
    fi
    sleep 0.5
  done
  fail "$what"
}
echo "== custom proxy labels"
if "${KUBECTL[@]}" get inkwallconfig default >/dev/null 2>&1; then
  echo "skip  an InkwallConfig exists; not changing its integrations"
else
  web_policy "{kind: Ingress, name: web}"
  eventually "a policy blocks through Traefik" tstatus_is 403 "$SQLI"
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: InkwallConfig
metadata:
  name: default
spec:
  integrations:
  - controller: traefik
    selector: {matchLabels: {app.kubernetes.io/component: edge-proxy}}
YAML
  eventually_long "the Pod webhook follows the InkwallConfig's selector" selector_is '{"app.kubernetes.io/component":"edge-proxy"}'
  eventually_long "a pod with the custom labels gets the engine" injected "app.kubernetes.io/component: edge-proxy"
  check "the default labels alone no longer match" not_injected ""
  # Traefik's pods aren't selected any more: new ones would get no engine
  # (#81), so the route is unwired, and served uninspected.
  eventually_long "Traefik's pods not selected: the Ingress is unwired" unwired
  eventually "the route is served, uninspected" tstatus_is 200 "$SQLI"
  "${KUBECTL[@]}" delete inkwallconfig default >/dev/null
  eventually_long "back to the default selector" selector_is '{"app.kubernetes.io/name":"traefik"}'
  "${KUBECTL[@]}" -n "$OPERATOR_NS" rollout status deployment/inkwall-operator --timeout=180s >/dev/null
  eventually_long "the InkwallConfig deleted, Traefik's pods selected again: wired" wired
  eventually "blocking again" tstatus_is 403 "$SQLI"
  "${KUBECTL[@]}" -n "$NS" delete wafpolicy web --wait >/dev/null
  eventually "unwired when the policy is deleted" unwired
fi

# The optional control plane (#88): a stub in the cluster (never a real one),
# the operator trusting its CA through the chart (#89), enrollment with a
# one-time token, the primary stream, and the token refused a second time.
# With the Managed section below, this is the O6 exit (0004 §11): a GitOps
# mirror (an applied WAFPolicy reaches the stub Enforced) and a Managed
# round-trip (the stub's policy blocks in Traefik, comes back Enforced, and
# kubectl edit is refused).
echo "== control plane (stub): GitOps mirror"
CP_NS=inkwall-cp-stub
CP_HOST=stub.$CP_NS.svc
CP_TOKEN=e2e-token-$RANDOM
docker build -q -f hack/kind/stub.Dockerfile -t inkwall-cp-stub:dev . >/dev/null
kind load docker-image inkwall-cp-stub:dev --name "$CLUSTER" >/dev/null
"${KUBECTL[@]}" create namespace "$CP_NS" --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
"${KUBECTL[@]}" apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: stub, namespace: $CP_NS}
spec:
  selector: {matchLabels: {app: cp-stub}}
  template:
    metadata: {labels: {app: cp-stub}}
    spec:
      containers:
        - name: stub
          image: inkwall-cp-stub:dev
          imagePullPolicy: Never
          args: ["--host=$CP_HOST", "--token=$CP_TOKEN", "--accept-events", "--accept-request-stats"]
          ports: [{containerPort: 8443}, {containerPort: 8080}]
---
apiVersion: v1
kind: Service
metadata: {name: stub, namespace: $CP_NS}
spec:
  selector: {app: cp-stub}
  ports: [{name: grpc, port: 8443}, {name: admin, port: 8080}]
YAML
"${KUBECTL[@]}" -n "$CP_NS" rollout status deployment/stub --timeout=120s >/dev/null
# Through the API server's service proxy: no local port to collide with.
stub_get() { "${KUBECTL[@]}" get --raw "/api/v1/namespaces/$CP_NS/services/stub:admin/proxy/$1"; }
stub_stats() { stub_get stats; }
eventually "the stub control plane serves" stub_stats
cp_ca=$(mktemp)
stub_get ca.crt >"$cp_ca"

helm --kube-context "kind-$CLUSTER" upgrade inkwall "$CHART" --namespace "$OPERATOR_NS" --reuse-values \
  --set-file controlPlane.caBundle="$cp_ca" --set controlPlane.enrollmentToken="$CP_TOKEN" >/dev/null
"${KUBECTL[@]}" -n "$OPERATOR_NS" rollout status deployment/inkwall-operator --timeout=180s >/dev/null
"${KUBECTL[@]}" apply -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: InkwallConfig
metadata: {name: default}
spec:
  mode: GitOps
  controlPlane:
    endpoint: grpcs://$CP_HOST:8443
    enrollmentSecretRef: {name: inkwall-enrollment, namespace: $OPERATOR_NS}
YAML
cp_reason() {
  "${KUBECTL[@]}" get inkwallconfig default -o jsonpath='{.status.conditions[?(@.type=="ControlPlaneConnected")].reason}'
}
cp_is() { [[ $(cp_reason) == "$1" ]]; }
eventually_long "the cluster enrolls and connects (ControlPlaneConnected)" cp_is Connected
identity() { "${KUBECTL[@]}" -n "$OPERATOR_NS" get secret inkwall-control-plane-identity >/dev/null 2>&1; }
check "its certificate is stored" identity
primary_hello() { stub_stats | grep '"STREAM_ROLE_PRIMARY CLUSTER_MODE_GITOPS' >/dev/null; }
check "the stub got a primary Hello in GitOps mode" primary_hello
beats() { [[ $(stub_stats | sed -n 's/.*"heartbeats":\([0-9]*\).*/\1/p') -ge 1 ]]; }
eventually "heartbeats arrive" beats
# State sync (#90): the leader reports the cluster, and every change
# within seconds; it never writes the objects.
state_has() { stub_stats | grep -F "\"$1\"" >/dev/null; }
eventually "the stub got the cluster state (InkwallConfig)" state_has "InkwallConfig /default"
last_state() { stub_stats | sed -n "s/.*\"lastState\":{[^}]*\"$1\":\([0-9]*\).*/\1/p"; }
engines_seen() { [[ $(last_state engines) -ge 1 && $(last_state podsWithEngine) -ge 1 && $(last_state bundleVersion) -ge 1 ]]; }
# The operator just restarted: its engines reconnect and are reported again
# within seconds, and the change is sent.
eventually "the state has the engines, Traefik pods with the engine and the bundle" engines_seen ||
  echo "      stub stats: $(stub_stats)"
"${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata:
  name: cp-sync
  namespace: $NS
spec:
  # No such Ingress: the policy changes nothing, it only has to be reported.
  targetRefs: [{kind: Ingress, name: cp-sync}]
  mode: Detect
YAML
eventually "a new WAFPolicy reaches the control plane" state_has "WAFPolicy $NS/cp-sync"
"${KUBECTL[@]}" -n "$NS" delete wafpolicy cp-sync --wait >/dev/null
state_lacks() { ! state_has "$1"; }
eventually "and so does its deletion" state_lacks "WAFPolicy $NS/cp-sync"
# The IP lists too (#577).
"${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFIPList
metadata:
  name: cp-sync
  namespace: $NS
spec:
  entries: [{cidr: 203.0.113.0/24}]
YAML
eventually "a new WAFIPList reaches the control plane" state_has "WAFIPList $NS/cp-sync"
"${KUBECTL[@]}" -n "$NS" delete wafiplist cp-sync --wait >/dev/null
eventually "and so does its deletion" state_lacks "WAFIPList $NS/cp-sync"
# Events (#92): an attack blocked in Traefik reaches the control plane, on
# the events streams of the operator's replicas.
"${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata:
  name: web
  namespace: $NS
spec:
  targetRefs: [{kind: Ingress, name: web}]
  mode: Block
YAML
eventually "a policy blocks through Traefik" tstatus_is 403 "$SQLI"
# enforced_in_state NAME: the stub's last ClusterState has the policy
# Enforced=True.
enforced_in_state() {
  stub_stats | sed -n 's/.*"enforced":\[\([^]]*\)\].*/\1/p' | grep -F "\"WAFPolicy $NS/$1\"" >/dev/null
}
eventually "the mirror shows it Enforced to the stub" enforced_in_state web
events_stream() { stub_stats | grep '"STREAM_ROLE_EVENTS CLUSTER_MODE_GITOPS' >/dev/null; }
eventually "the replicas opened events streams" events_stream
stub_events() { [[ $(stub_stats | sed -n 's/.*"events":\([0-9]*\).*/\1/p') -ge 1 ]]; }
eventually "the blocked attack reaches the control plane as a security event" stub_events
# Request counts (#119): the engines count per policy, the replicas sum
# them and send them on their events streams.
# policy_requests NAME FIELD: the stub's count of FIELD for the policy.
policy_requests() {
  stub_stats | sed -n "s|.*\"$NS/$1\":{\([^}]*\)}.*|\1|p" | sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p"
}
counted() { [[ $(policy_requests web denied) -ge 1 && $(policy_requests web timed) -ge 1 ]]; }
eventually "the blocked attack is counted, with its latency, in the policy's request counts" counted ||
  echo "      stub stats: $(stub_stats)"
# Export to SIEMs (#723): a Collector and an HTTP sink get the events the
# stub control plane gets.
# shellcheck source=hack/kind/export-e2e.sh
. hack/kind/export-e2e.sh
"${KUBECTL[@]}" -n "$NS" delete wafpolicy web --wait >/dev/null

# Managed mode (#93, #94): the stub's policies are written as CRDs labelled
# inkwall.dev/source: saas, enforced, acknowledged and reported Enforced;
# no one else may change them, a refused snapshot changes nothing, and a
# snapshot without a policy deletes it.
echo "== control plane (stub): Managed mode"
"${KUBECTL[@]}" patch inkwallconfig default --type=merge -p '{"spec":{"mode":"Managed"}}' >/dev/null
managed_hello() { stub_stats | grep '"STREAM_ROLE_PRIMARY CLUSTER_MODE_MANAGED' >/dev/null; }
eventually "the operator reconnects in Managed mode" managed_hello
snap=$(mktemp)
# send_snapshot VERSION: sends the YAML list on stdin as that snapshot.
send_snapshot() {
  cat >"$snap"
  "${KUBECTL[@]}" create --raw "/api/v1/namespaces/$CP_NS/services/stub:admin/proxy/snapshot?version=$1" -f "$snap" >/dev/null
}
acked() { stub_stats | grep -E "\"acks\":\[([0-9]+,)*$1[],]" >/dev/null; }
nacked() { stub_stats | grep "\"$1: " >/dev/null; }
# The policy denies an IP list the snapshot carries too (#577): a
# documentation prefix, so the test's requests aren't in it.
managed_policy() {
  cat <<YAML
- apiVersion: waf.inkwall.dev/v1alpha1
  kind: WAFPolicy
  metadata: {name: managed, namespace: $NS}
  spec:
    targetRefs: [{kind: Ingress, name: web}]
    mode: Block
    ipLists: {deny: [managed]}
- apiVersion: waf.inkwall.dev/v1alpha1
  kind: WAFIPList
  metadata: {name: managed, namespace: $NS}
  spec:
    entries: [{cidr: 203.0.113.0/24}]
YAML
}
managed_policy | send_snapshot 1
eventually "the stub's snapshot is acknowledged (PolicyAck)" acked 1
saas_label() { [[ $("${KUBECTL[@]}" -n "$NS" get "$1" managed -o jsonpath='{.metadata.labels.inkwall\.dev/source}') == saas ]]; }
check "its policy is written, labelled inkwall.dev/source: saas" saas_label wafpolicy
check "and its IP list" saas_label wafiplist
eventually "the IP list is in the ClusterState" state_has "WAFIPList $NS/managed"
eventually "Traefik blocks the attack under the stub's policy" tstatus_is 403 "$SQLI"
eventually "the stub gets it back Enforced in the ClusterState" enforced_in_state managed
# guarded COMMAND...: the webhook refuses it, naming the control plane.
guarded() {
  local out
  out=$("$@" 2>&1) && return 1
  grep -q "come from the control plane" <<<"$out"
}
check "kubectl edit of the policy is refused" guarded env KUBE_EDITOR="sed -i 's/mode: Block/mode: Detect/'" "${KUBECTL[@]}" -n "$NS" edit wafpolicy managed
check "kubectl patch of the policy is refused" guarded "${KUBECTL[@]}" -n "$NS" patch wafpolicy managed --type=merge -p '{"spec":{"mode":"Detect"}}'
check "removing its label is refused" guarded "${KUBECTL[@]}" -n "$NS" label wafpolicy managed inkwall.dev/source-
check "deleting it is refused" guarded "${KUBECTL[@]}" -n "$NS" delete wafpolicy managed --wait=false
check "kubectl patch of its IP list is refused" guarded "${KUBECTL[@]}" -n "$NS" patch wafiplist managed --type=merge -p '{"spec":{"entries":[{"cidr":"0.0.0.0/0"}]}}'
check "deleting its IP list is refused" guarded "${KUBECTL[@]}" -n "$NS" delete wafiplist managed --wait=false
forged() {
  "${KUBECTL[@]}" apply -f - <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata: {name: forged, namespace: $NS, labels: {inkwall.dev/source: saas}}
spec: {targetRefs: [{kind: Ingress, name: web}]}
YAML
}
check "creating one labelled saas is refused" guarded forged
still_block() { [[ $("${KUBECTL[@]}" -n "$NS" get wafpolicy managed -o jsonpath='{.spec.mode}') == Block ]]; }
check "the policy is unchanged" still_block
# All or nothing: one object the webhook refuses (an unclean path) refuses
# the snapshot, and the policy in force stays.
{
  managed_policy
  cat <<YAML
- apiVersion: waf.inkwall.dev/v1alpha1
  kind: WAFPolicy
  metadata: {name: broken, namespace: $NS}
  spec:
    targetRefs: [{kind: Ingress, name: web}]
    skip: {paths: ["/a/../b"]}
YAML
} | send_snapshot 2
eventually "a snapshot with a bad object is refused (PolicyNack)" nacked 2
no_broken() { ! "${KUBECTL[@]}" -n "$NS" get "$1" broken >/dev/null 2>&1; }
check "nothing of it is written" no_broken wafpolicy
check "the policy in force stays" tstatus_is 403 "$SQLI"
# An IP list the webhook refuses (an address the schema's pattern lets
# through, the engine's parser doesn't): checked as the webhook does.
{
  managed_policy
  cat <<YAML
- apiVersion: waf.inkwall.dev/v1alpha1
  kind: WAFIPList
  metadata: {name: broken, namespace: $NS}
  spec:
    entries: [{cidr: 300.0.0.0/8}]
YAML
} | send_snapshot 3
eventually "a snapshot with a bad IP list is refused (PolicyNack)" nacked 3
check "nothing of it is written" no_broken wafiplist
echo '[]' | send_snapshot 4
eventually "an empty snapshot is acknowledged" acked 4
no_managed() { ! "${KUBECTL[@]}" -n "$NS" get "$1" managed >/dev/null 2>&1; }
eventually "and deletes the stub's policy" no_managed wafpolicy
eventually "and its IP list" no_managed wafiplist
eventually "the attack passes again" tstatus_is 200 "$SQLI"

# A restarted operator without its certificate (lost, say) can only enroll
# again: the token is used, so the stub refuses it. A running stream keeps
# its certificate in memory, hence the restart.
"${KUBECTL[@]}" -n "$OPERATOR_NS" delete secret inkwall-control-plane-identity --ignore-not-found >/dev/null
"${KUBECTL[@]}" -n "$OPERATOR_NS" rollout restart deployment/inkwall-operator >/dev/null
"${KUBECTL[@]}" -n "$OPERATOR_NS" rollout status deployment/inkwall-operator --timeout=180s >/dev/null
eventually_long "a used token is refused (EnrollmentTokenRejected)" cp_is EnrollmentTokenRejected

cp_cleanup
eventually "back to Standalone: the InkwallConfig is gone" bash -c "[[ -z \$(${KUBECTL[*]} get inkwallconfig default -o name 2>/dev/null) ]]"

# Injection off (#81): new Traefik pods get no engine, so the operator
# unwires the routes and releases the policies; on again, it wires them.
pprogrammed() {
  "${KUBECTL[@]}" -n "$NS" get wafpolicy web -o jsonpath='{.status.conditions[?(@.type=="Programmed")].reason}' 2>/dev/null
}
programmed_is() { [[ $(pprogrammed) == "$1" ]]; }
no_pod_webhook() { ! "${KUBECTL[@]}" get mutatingwebhookconfiguration inkwall-operator-mutating >/dev/null 2>&1; }
not_held() { ! held web; }
inject() {
  helm --kube-context "kind-$CLUSTER" upgrade inkwall "$CHART" --namespace "$OPERATOR_NS" --reuse-values \
    --set injection.enabled="$1" >/dev/null
  "${KUBECTL[@]}" -n "$OPERATOR_NS" rollout status deployment/inkwall-operator --timeout=180s >/dev/null
}
echo "== injection off"
both="{kind: Ingress, name: web}, {group: traefik.io, kind: IngressRoute, name: web}, {group: gateway.networking.k8s.io, kind: HTTPRoute, name: web}"
web_policy "$both"
eventually "wired" wired
eventually "the IngressRoute wired" route_wired
eventually "the HTTPRoute wired" hroute_wired
eventually "blocking" tstatus_is 403 "$SQLI"
inject false
check "the Pod webhook is removed" no_pod_webhook
eventually "the Ingress is unwired" unwired
eventually "the IngressRoute is unwired, the user's Middleware kept" route_unwired
eventually "the HTTPRoute is unwired, the user's filter kept" hroute_unwired
eventually "the Middleware is deleted" no_middleware
eventually "the policy is released from the finalizer" not_held
eventually "Programmed=False (InjectionDisabled)" programmed_is InjectionDisabled
eventually "the route is served, uninspected" tstatus_is 200 "$SQLI"
check "so is the IngressRoute" rstatus_is 200 "$SQLI"
check "and the HTTPRoute" hstatus_is 200 "$SQLI"
restart_traefik
eventually "a new Traefik pod has no engine" no_engine
eventually "and serves the route, uninspected" tstatus_is 200 "$SQLI"
check "and the IngressRoute" rstatus_is 200 "$SQLI"
inject true
# The Pod webhook, created again, injects once it has its CA and fails
# closed (a policy blocks): a pod created before would start without the
# engine (fail open).
pod_webhook_ready() {
  [[ -n $("${KUBECTL[@]}" get mutatingwebhookconfiguration inkwall-operator-mutating -o jsonpath='{.webhooks[0].clientConfig.caBundle}') ]] &&
    fails Fail
}
eventually "the Pod webhook is back, failing closed" pod_webhook_ready
restart_traefik
eventually "injection on again: Traefik's pod has the engine" traefik_injected
eventually "wired again" wired
eventually "the IngressRoute wired again" route_wired
eventually "the HTTPRoute wired again" hroute_wired
eventually "held again" held web
eventually "blocking again" tstatus_is 403 "$SQLI"

# The monitoring kit (#381): with the Prometheus Operator's CRDs (as
# kube-prometheus-stack installs them; left installed), the chart creates
# the ServiceMonitor, PodMonitor, PrometheusRule and dashboard, the API
# server accepts them, and the endpoints they point at serve Inkwall's
# metrics. No Prometheus runs here: the API server's proxy reads them.
echo "== the monitoring kit"
PROM_OPERATOR=v0.85.0
for crd in servicemonitors podmonitors prometheusrules; do
  "${KUBECTL[@]}" apply --server-side -f "https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/$PROM_OPERATOR/example/prometheus-operator-crd/monitoring.coreos.com_$crd.yaml" >/dev/null
done
"${KUBECTL[@]}" wait --for condition=Established --timeout=60s crd/servicemonitors.monitoring.coreos.com crd/podmonitors.monitoring.coreos.com crd/prometheusrules.monitoring.coreos.com >/dev/null
monitoring_values() {
  helm --kube-context "kind-$CLUSTER" upgrade inkwall "$CHART" --namespace "$OPERATOR_NS" --reuse-values --wait --timeout 5m \
    --set "metrics.serviceMonitor.enabled=$1" --set "metrics.podMonitor.enabled=$1" \
    --set "metrics.prometheusRule.enabled=$1" --set "metrics.dashboard.enabled=$1" >/dev/null
}
if monitoring_values true; then
  ok "helm upgrade with the monitoring kit"
else
  fail "helm upgrade with the monitoring kit"
fi
monitors() {
  "${KUBECTL[@]}" -n "$OPERATOR_NS" get servicemonitor/inkwall-operator podmonitor/inkwall-operator-engines \
    prometheusrule/inkwall configmap/inkwall-operator-dashboard >/dev/null
}
check "the ServiceMonitor, PodMonitor, PrometheusRule and dashboard exist" monitors
raw_metrics() { "${KUBECTL[@]}" get --raw "$1" 2>/dev/null; }
operator_metrics() {
  raw_metrics "/api/v1/namespaces/$OPERATOR_NS/services/inkwall-operator-metrics:8080/proxy/metrics" | matches '^inkwall_operator_bundle_version '
}
eventually "the operator's metrics Service serves its metrics" operator_metrics
engine_metrics() {
  local pod
  pod=$("${KUBECTL[@]}" -n "$TRAEFIK_NS" get pods -l app.kubernetes.io/name=traefik --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
  raw_metrics "/api/v1/namespaces/$TRAEFIK_NS/pods/$pod:9480/proxy/metrics" | matches '^inkwall_bundle_applied_timestamp_seconds '
}
eventually "an engine's inkwall-admin port, the PodMonitor's, serves its metrics" engine_metrics
no_monitors() {
  [[ -z $("${KUBECTL[@]}" -n "$OPERATOR_NS" get servicemonitor,podmonitor,prometheusrule -o name) ]]
}
if monitoring_values false; then
  check "turned off, the chart deletes them" no_monitors
else
  fail "helm upgrade without the monitoring kit"
fi

# Uninstall (#68): the operator unwires the routes before it goes, so a
# Traefik pod started afterwards, without the engine, still serves them.
echo "== uninstall"
web_policy "$both"
eventually "wired again before the uninstall" wired
eventually "the IngressRoute wired again before the uninstall" route_wired
eventually "blocking before the uninstall" tstatus_is 403 "$SQLI"
eventually "blocking on the IngressRoute before the uninstall" rstatus_is 403 "$SQLI"
eventually "blocking on the HTTPRoute before the uninstall" hstatus_is 403 "$SQLI"
if helm --kube-context "kind-$CLUSTER" uninstall inkwall --namespace "$OPERATOR_NS" --wait --timeout 5m >/dev/null; then
  ok "helm uninstall (with the unwire hook)"
else
  fail "helm uninstall"
fi
check "the Ingress is unwired" unwired
check "the IngressRoute is unwired, the user's Middleware kept" route_unwired
check "the HTTPRoute is unwired, the user's filter kept" hroute_unwired
check "the Middleware is deleted" no_middleware
kept() { "${KUBECTL[@]}" -n "$NS" get wafpolicy web >/dev/null 2>&1; }
check "the WAFPolicy is kept" kept
check "released from the finalizer: deleting it won't wait for an operator" not_held
check "Programmed=False (Unwired)" programmed_is Unwired
pready() {
  "${KUBECTL[@]}" -n "$NS" get wafpolicy web -o jsonpath='{.status.conditions[?(@.type=="Ready")].status} {.status.conditions[?(@.type=="Ready")].reason}' 2>/dev/null
}
ready_unwired() { [[ $(pready) == "False Unwired" ]]; }
check "Ready=False (Unwired)" ready_unwired
# #260: nothing the operator created is left but the kept Secrets. The engine
# reports go with their replica's pod (garbage collection), hence eventually.
no_managed_configmaps() {
  local left
  left=$("${KUBECTL[@]}" get configmap -A -l app.kubernetes.io/managed-by=inkwall-operator -o name) && [[ -z $left ]]
}
eventually "no ConfigMap managed by the operator is left (trust, engine reports)" no_managed_configmaps
no_grant() {
  [[ -z $("${KUBECTL[@]}" -n "$OPERATOR_NS" get role,rolebinding inkwall-bundle-reader --ignore-not-found -o name) ]]
}
check "the bundle grant is deleted" no_grant
no_lease() {
  [[ -z $("${KUBECTL[@]}" -n "$OPERATOR_NS" get lease inkwall-operator.waf.inkwall.dev --ignore-not-found -o name) ]]
}
check "the leader Lease is deleted" no_lease
restart_traefik
eventually "a new Traefik pod has no engine" no_engine
eventually "the route still answers after the uninstall (uninspected)" tstatus_is 200 "$SQLI"
check "so does the IngressRoute" rstatus_is 200 "$SQLI"
check "and the HTTPRoute" hstatus_is 200 "$SQLI"
"${KUBECTL[@]}" -n "$NS" delete wafpolicy web --ignore-not-found --timeout=30s >/dev/null || true
check "and it is deleted without the operator" policy_gone web

if [[ $failures -gt 0 ]]; then
  echo "$failures check(s) failed; engine logs:"
  "${KUBECTL[@]}" -n "$NS" logs deployment/app -c inkwall-engine --tail=40 || true
  exit 1
fi
echo "e2e: all checks passed"
