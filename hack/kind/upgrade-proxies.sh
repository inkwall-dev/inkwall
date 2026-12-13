# Copyright 2026 The Inkwall Authors
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
# shellcheck disable=SC2154 # FROM_VERSION, NS, ENGINE_IMAGE, ...: upgrade.sh's

# The upgrade test's other proxies (#727), sourced by hack/kind/upgrade.sh
# after its settings: the HAProxy Kubernetes Ingress Controller (an
# Ingress), Istio's ingress gateway (an Istio Gateway and a VirtualService)
# and raw Envoy in bundle mode (examples/raw-envoy), set up as their
# end-to-end tests do (hack/kind/proxies.sh). Each has a WAFPolicy in Block
# mode from the release on, and gets an attack blocked and a benign request
# passing before the upgrade, after it, after the rollback and after the
# upgrade again; a second probe pod, probe-proxies, sends both to each of
# them all through the upgrade, the rollback and the proxies' restarts,
# with the gap limits of Traefik's (see upgrade.sh).
#
# The HAProxy controller and Istio's ingress gateway get the engine from
# the Pod webhook: they keep the old one through the upgrade, and are
# restarted onto the new one with Traefik, as docs/upgrading.md says (and
# onto the release's after the rollback). Raw Envoy's engine is the user's:
# the release's through the upgrade and the rollback (an older engine on a
# newer operator, then on its own), the checkout's after the upgrade again.
#
# UPGRADE_HAPROXY=0, UPGRADE_ISTIO_INGRESS=0 and UPGRADE_RAW_ENVOY=0 leave
# one out; so does a FROM_VERSION before the release that added it
# (PROXY_SINCE), which says so.

HAPROXY_NS=haproxy-upgrade
HAPROXY_CLASS=haproxy-upgrade
HAPROXY_HOST=haproxy.upgrade.example.com
# The controller's release: 3.2, wired through backend config snippets,
# which every release wires (3.4's Backend custom resource is new in 0.7.0,
# #753), as make kind-e2e-haproxy-snippets.
HAPROXY_UPGRADE_TAG=${HAPROXY_UPGRADE_TAG:-3.2.20}
ISTIO_INGRESS_NS=istio-ingress-upgrade
VS_HOST=vs.upgrade.example.com
# The sample's namespace and host.
RAW_NS=raw-envoy
RAW_HOST=app.example.com

# The release that added each, and whether this run tests it.
declare -A PROXY_SINCE=([haproxy]=0.4.0 [istio-ingress]=0.4.0 [raw-envoy]=0.4.0)
declare -A PROXY_NAME=([haproxy]="the HAProxy Kubernetes Ingress Controller" [istio-ingress]="Istio's ingress gateway" [raw-envoy]="raw Envoy")
declare -A PROXY_ENV=([haproxy]=UPGRADE_HAPROXY [istio-ingress]=UPGRADE_ISTIO_INGRESS [raw-envoy]=UPGRADE_RAW_ENVOY)
proxies=()
for p in haproxy istio-ingress raw-envoy; do
  var=${PROXY_ENV[$p]}
  if [[ ${!var:-1} == 0 ]]; then
    echo "skip ${PROXY_NAME[$p]}: $var=0"
  elif [[ $(printf '%s\n' "${PROXY_SINCE[$p]}" "$FROM_VERSION" | sort -V | head -1) != "${PROXY_SINCE[$p]}" ]]; then
    echo "skip ${PROXY_NAME[$p]}: $FROM_VERSION predates it (${PROXY_SINCE[$p]})"
  else
    proxies+=("$p")
  fi
done
has_proxy() { [[ " ${proxies[*]} " == *" $1 "* ]]; }
# The namespaces whose pods the Pod webhook injects.
proxies_namespaces() {
  if has_proxy haproxy; then printf ',%s' "$HAPROXY_NS"; fi
  if has_proxy istio-ingress; then printf ',%s' "$ISTIO_INGRESS_NS"; fi
}
proxies_work=$(mktemp -d)

# Where each proxy runs: its namespace, its pods' label selector, its
# Service, the Service's port name, its route's host, its WAFPolicy.
proxy_ns() { case $1 in haproxy) echo "$HAPROXY_NS" ;; istio-ingress) echo "$ISTIO_INGRESS_NS" ;; raw-envoy) echo "$RAW_NS" ;; esac; }
proxy_selector() {
  case $1 in
  haproxy) echo app.kubernetes.io/name=kubernetes-ingress ;;
  istio-ingress) echo istio=ingressgateway ;;
  raw-envoy) echo app.kubernetes.io/name=raw-envoy ;;
  esac
}
proxy_service() { case $1 in haproxy) echo haproxy-kubernetes-ingress ;; istio-ingress) echo istio-ingressgateway ;; raw-envoy) echo envoy ;; esac; }
proxy_port_name() { case $1 in istio-ingress) echo http2 ;; *) echo http ;; esac; }
proxy_host() { case $1 in haproxy) echo "$HAPROXY_HOST" ;; istio-ingress) echo "$VS_HOST" ;; raw-envoy) echo "$RAW_HOST" ;; esac; }
proxy_deployment() { case $1 in haproxy) echo haproxy-kubernetes-ingress ;; istio-ingress) echo istio-ingressgateway ;; raw-envoy) echo envoy ;; esac; }
proxy_policy() { case $1 in raw-envoy) echo app ;; *) echo web ;; esac; }
# The proxies the Pod webhook injects (restarted onto a new engine).
injected_proxy() { [[ $1 != raw-envoy ]]; }

# proxy_ip PROXY: its Service's ClusterIP:port, through the API server (as
# traefik_ip). proxy_pod PROXY: a ready pod's IP:port behind it (as
# traefik_pod), for the probe's direct request.
proxy_ip() {
  local ns svc
  ns=$(proxy_ns "$1") svc=$(proxy_service "$1")
  "${KUBECTL[@]}" -n "$ns" get service "$svc" -o jsonpath="{.spec.clusterIP}:{.spec.ports[?(@.name==\"$(proxy_port_name "$1")\")].port}"
}
proxy_pod() {
  local slices ip port
  slices=("${KUBECTL[@]}" -n "$(proxy_ns "$1")" get endpointslices -l "kubernetes.io/service-name=$(proxy_service "$1")")
  ip=$("${slices[@]}" -o jsonpath='{range .items[*].endpoints[?(@.conditions.ready==true)]}{.addresses[0]}{"\n"}{end}' | sed -n 1p)
  port=$("${slices[@]}" -o jsonpath="{range .items[*].ports[?(@.name==\"$(proxy_port_name "$1")\")]}{.port}{\"\\n\"}{end}" | sed -n 1p)
  if [[ -n $ip && -n $port ]]; then echo "$ip:$port"; fi
}
# proxy_code PROXY PATH: one request from the probe pod to its Service.
proxy_code() {
  "${KUBECTL[@]}" -n "$NS" exec probe -- curl -s -o /dev/null -m 5 -w '%{http_code}' -H "Host: $(proxy_host "$1")" "http://$(proxy_ip "$1")$2" || true
}
# proxy_answer PROXY PATH: proxy_code, tried again while no answer came
# (000: the Service's endpoints still list a pod a restart is replacing),
# up to 6 times; any answer is the verdict, so an attack let through is
# never retried away.
proxy_answer() {
  local code i
  for ((i = 0; i < 6; i++)); do
    code=$(proxy_code "$1" "$2")
    [[ $code == 000 || -z $code ]] || break
    sleep 1
  done
  echo "$code"
}
proxy_is() { [[ $(proxy_answer "$2" "$3") == "$1" ]]; }
# proxy_engine PROXY: its pods' engine image (the native sidecar the Pod
# webhook injects, or the sample's), one per pod not being deleted.
proxy_engine() {
  "${KUBECTL[@]}" -n "$(proxy_ns "$1")" get pods -l "$(proxy_selector "$1")" \
    -o jsonpath='{range .items[*]}{.metadata.deletionTimestamp}|{.spec.initContainers[?(@.name=="inkwall-engine")].image}{"\n"}{end}' |
    sed -n 's/^|//p'
}
proxy_engine_is() { [[ $(proxy_engine "$1" | sort -u) == "$2" ]]; }

# proxies_before_inkwall: Istio before the release, as Envoy Gateway, so
# rbac.integrations auto grants it (networking.istio.io).
proxies_before_inkwall() {
  if ! has_proxy istio-ingress; then return; fi
  echo "== Istio $ISTIO_VERSION"
  gateway_api_install "$proxies_work/gateway-api.yaml"
  istio_install
  ok "Istio installed"
}

# proxies_setup: each proxy and its route, after the release (whose Pod
# webhook gives the injected ones its engine), with the app behind it.
proxies_setup() {
  local p ns
  for p in haproxy istio-ingress; do
    has_proxy "$p" || continue
    ns=$(proxy_ns "$p")
    "${KUBECTL[@]}" create namespace "$ns" --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
    "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: $ns}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
        - name: web
          image: traefik/whoami:$WHOAMI_VERSION
          args: ["--port", "8080"]
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: $ns}
spec:
  selector: {app: web}
  ports: [{name: http, port: 8080}]
YAML
  done
  if has_proxy haproxy; then
    echo "== the HAProxy Kubernetes Ingress Controller $HAPROXY_UPGRADE_TAG"
    "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: $HAPROXY_NS}
spec:
  ingressClassName: $HAPROXY_CLASS
  rules:
    - host: $HAPROXY_HOST
      http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 8080}}}}]}
YAML
    haproxy_install "$HAPROXY_NS" "$HAPROXY_CLASS" "$HAPROXY_UPGRADE_TAG"
    ok "the HAProxy controller installed"
  fi
  if has_proxy istio-ingress; then
    echo "== Istio's ingress gateway"
    istio_ingress_install "$ISTIO_INGRESS_NS"
    "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: networking.istio.io/v1
kind: Gateway
metadata: {name: ingress, namespace: $ISTIO_INGRESS_NS}
spec:
  selector: {istio: ingressgateway}
  servers: [{port: {number: 80, name: http, protocol: HTTP}, hosts: ["*"]}]
---
apiVersion: networking.istio.io/v1
kind: VirtualService
metadata: {name: web, namespace: $ISTIO_INGRESS_NS}
spec:
  hosts: [$VS_HOST]
  gateways: [ingress]
  http: [{name: web, route: [{destination: {host: web, port: {number: 8080}}}]}]
YAML
    ok "Istio's ingress gateway installed"
  fi
  if has_proxy raw-envoy; then
    # The sample, as raw-envoy-e2e.sh applies it, with the release's
    # engine, as its kustomization says ("the engine of your operator's
    # release"), and its WAFPolicy in Block mode.
    echo "== raw Envoy, the $FROM_VERSION engine"
    raw_envoy_kustomization "$proxies_work" "ghcr.io/inkwall-dev/inkwall-engine:$FROM_VERSION"
    raw_envoy_trust "$RAW_NS" "$proxies_work"
    "${KUBECTL[@]}" apply -k "$proxies_work" >/dev/null
    "${KUBECTL[@]}" -n "$RAW_NS" rollout status deployment/envoy --timeout=180s >/dev/null
    "${KUBECTL[@]}" -n "$RAW_NS" rollout status deployment/app --timeout=120s >/dev/null
    ok "raw Envoy runs, the engine next to it"
  fi

  # The probe of these proxies: while /tmp/run exists, each round sends,
  # in parallel, the requests /tmp/targets lists ("NAME WANT HOST PATH
  # SERVICE POD": an attack, 403, and a benign request, 200, per proxy),
  # each to the proxy's Service's ClusterIP and to one of its pods (POD,
  # for #348, as Traefik's direct request), and logs "uptime NAME WANT
  # CODE CONNECT/TOTAL DIRECT" per request; the next round starts 0.2 s
  # after the slowest one ends.
  "${KUBECTL[@]}" -n "$NS" create configmap probe-proxies --from-file=probe.sh=/dev/stdin --dry-run=client -o yaml <<'SH' |
trap 'exit 0' TERM
c() { curl -s -o /dev/null -m 2 -w "$4" -H "Host: $1" "http://$2$3"; }
while true; do
  if [ -e /tmp/run ]; then
    read -r up _ </proc/uptime
    i=0
    while read -r name want host path svc pod; do
      [ -n "$pod" ] || continue
      i=$((i + 1))
      {
        r=$(c "$host" "$svc" "$path" '%{http_code} %{time_connect}/%{time_total}')
        d=$(c "$host" "$pod" "$path" '%{http_code}')
        echo "$up $name $want $r $d" >/tmp/r.$i
      } &
    done </tmp/targets
    wait
    cat /tmp/r.* >>/tmp/probe.log 2>/dev/null
    rm -f /tmp/r.*
  fi
  sleep 0.2
done
SH
    "${KUBECTL[@]}" apply --server-side -f - >/dev/null
  "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: probe-proxies, namespace: $NS}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: curl
      image: curlimages/curl:8.11.1
      command: ["sh", "/probe/probe.sh"]
      volumeMounts: [{name: probe, mountPath: /probe}]
  volumes: [{name: probe, configMap: {name: probe-proxies}}]
YAML
}

# proxies_protect: each route served, then protected by a policy in Block
# mode (raw Envoy's, the sample's, came with it), on the release's engine.
proxies_protect() {
  local p
  "${KUBECTL[@]}" -n "$NS" wait --for=condition=Ready pod/probe-proxies --timeout=120s >/dev/null
  for p in "${proxies[@]}"; do
    if [[ $p != raw-envoy ]]; then
      eventually "${PROXY_NAME[$p]} serves its route" proxy_is 200 "$p" /
      check "${PROXY_NAME[$p]}, no policy yet: the attack passes" proxy_is 200 "$p" "$SQLI"
    fi
  done
  if has_proxy haproxy; then
    "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata: {name: web, namespace: $HAPROXY_NS}
spec:
  targetRefs: [{kind: Ingress, name: web}]
  mode: Block
YAML
  fi
  if has_proxy istio-ingress; then
    "${KUBECTL[@]}" apply --server-side -f - >/dev/null <<YAML
apiVersion: waf.inkwall.dev/v1alpha1
kind: WAFPolicy
metadata: {name: web, namespace: $ISTIO_INGRESS_NS}
spec:
  targetRefs: [{group: networking.istio.io, kind: VirtualService, name: web}]
  mode: Block
YAML
  fi
  for p in "${proxies[@]}"; do
    eventually "${PROXY_NAME[$p]}'s pods have the $FROM_VERSION engine" proxy_engine_is "$p" "ghcr.io/inkwall-dev/inkwall-engine:$FROM_VERSION"
  done
  # Programmed only once the operator's probe has proven the filter on
  # every pod: one 403 through the Service shows only one pod, and each
  # controller pod reloads on its own, seconds apart, so the probe that
  # starts next could reach a pod that serves the route unfiltered yet.
  for p in "${proxies[@]}"; do
    [[ $p != raw-envoy ]] || continue
    eventually "${PROXY_NAME[$p]}'s policy is Accepted, Programmed and Ready" proxy_policy_programmed "$p"
  done
  proxies_verdicts "$FROM_VERSION" eventually
}

# proxy_policy_programmed PROXY: the policy web in the proxy's namespace is
# Accepted, Programmed and Ready.
proxy_policy_programmed() {
  local c
  c=$("${KUBECTL[@]}" -n "$(proxy_ns "$1")" get wafpolicy web \
    -o jsonpath='{range .status.conditions[?(@.type=="Accepted")]}{.status}{end}/{range .status.conditions[?(@.type=="Programmed")]}{.status}{end}/{range .status.conditions[?(@.type=="Ready")]}{.status}{end}' 2>/dev/null) || return 1
  [[ $c == True/True/True ]]
}

# proxies_verdicts WHEN [check|eventually]: on each proxy's route, the
# attack is blocked and a benign request passes.
proxies_verdicts() {
  local p how=${2:-check}
  for p in "${proxies[@]}"; do
    "$how" "${PROXY_NAME[$p]}, $1: the attack is blocked" proxy_is 403 "$p" "$SQLI"
    "$how" "${PROXY_NAME[$p]}, $1: benign traffic passes" proxy_is 200 "$p" /products/42
  done
}

# proxies_restart ENGINE: the injected proxies restarted, as the upgrade
# guide says, onto ENGINE.
proxies_restart() {
  local p
  for p in "${proxies[@]}"; do
    injected_proxy "$p" || continue
    "${KUBECTL[@]}" -n "$(proxy_ns "$p")" rollout restart "deployment/$(proxy_deployment "$p")" >/dev/null
  done
  for p in "${proxies[@]}"; do
    injected_proxy "$p" || continue
    "${KUBECTL[@]}" -n "$(proxy_ns "$p")" rollout status "deployment/$(proxy_deployment "$p")" --timeout=180s >/dev/null
    eventually "${PROXY_NAME[$p]}'s pods have the engine $1" proxy_engine_is "$p" "$1"
  done
}

# raw_envoy_engine ENGINE: raw Envoy's engine set to ENGINE, by its user.
raw_envoy_engine() {
  has_proxy raw-envoy || return 0
  "${KUBECTL[@]}" -n "$RAW_NS" set image deployment/envoy "inkwall-engine=$1" >/dev/null
  "${KUBECTL[@]}" -n "$RAW_NS" rollout status deployment/envoy --timeout=180s >/dev/null
  eventually "raw Envoy's pod has the engine $1" proxy_engine_is raw-envoy "$1"
}

# proxies_probe_start: the probe, on each proxy's Service and a ready pod.
proxies_probe_start() {
  local p ip pod targets=
  ((${#proxies[@]})) || return 0
  for p in "${proxies[@]}"; do
    ip=$(proxy_ip "$p")
    pod=$(proxy_pod "$p")
    if [[ -z $ip || -z $pod ]]; then
      fail "probe: no ClusterIP or no ready endpoint for ${PROXY_NAME[$p]}"
      continue
    fi
    targets+="$p-attack 403 $(proxy_host "$p") $SQLI $ip $pod
$p-benign 200 $(proxy_host "$p") /products/42 $ip $pod
"
  done
  "${KUBECTL[@]}" -n "$NS" exec -i probe-proxies -- sh -c 'cat >/tmp/targets; rm -f /tmp/probe.log; touch /tmp/run' <<<"$targets"
}

# proxies_probe_stop NAME MAX_INJECTED MAX_RAW: stops the probe and checks
# what it saw, as probe_stop: no attack through, and no gap over
# MAX_INJECTED seconds (HAProxy, Istio's ingress gateway) or MAX_RAW (raw
# Envoy). A request that never connected to the Service while the one sent
# straight to the pod got its verdict is the cluster's miss (#348), not a
# gap; more than 3 of a kind fail all the same.
proxies_probe_stop() {
  local name=$1 max=$2 max_raw=$3 log summary rc
  ((${#proxies[@]})) || return 0
  "${KUBECTL[@]}" -n "$NS" exec probe-proxies -- rm -f /tmp/run
  sleep 4
  log=$("${KUBECTL[@]}" -n "$NS" exec probe-proxies -- cat /tmp/probe.log 2>/dev/null || true)
  summary=$(awk -v max="$max" -v max_raw="$max_raw" '
    NF >= 6 {
      k = $2; want = $3; code = $4; split($5, t, "/")
      if (!(k in n)) { order[++kinds] = k; n[k] = 0 }
      last[k] = $1
      if (code == "000" && t[1] + 0 == 0 && t[2] + 0 >= 1.9 && $6 == want) { miss[k]++; next }
      n[k]++
      if (code == want) {
        if (start[k] != "") { g = $1 - start[k]; if (g > gap[k]) gap[k] = g; start[k] = "" }
        next
      }
      bad[k]++
      if (want == 403 && code ~ /^2/) through[k]++
      if (start[k] == "") start[k] = $1
    }
    END {
      for (i = 1; i <= kinds; i++) {
        k = order[i]
        limit = k ~ /^raw-envoy-/ ? max_raw : max
        if (start[k] != "") { g = last[k] - start[k] + 0.2; if (g > gap[k]) gap[k] = g }
        printf "%s: %d requests, %d without the right verdict, %d attacks through, longest gap %.1fs, %d never connected to the Service (the pod answered directly)\n",
          k, n[k], bad[k], through[k], gap[k], miss[k]
        if (through[k] > 0) fail = 1
        if (miss[k] > 3) fail = 1
        if (bad[k] > 0 && gap[k] > limit + 0.0001) fail = 1
        if (n[k] < 10) { print "too few requests: is the probe running?"; fail = 1 }
      }
      if (kinds == 0) { print "no probe traffic"; fail = 1 }
      exit fail
    }' <<<"$log") && rc=0 || rc=$?
  # shellcheck disable=SC2001 # a prefix on every line
  sed 's/^/      /' <<<"$summary"
  awk '$3 != $4' <<<"$log" | head -20 | sed 's/^/        /' || true
  if [[ $rc == 0 ]]; then
    ok "$name, the other proxies: no attack got through, no gap over ${max}s (raw Envoy: ${max_raw}s)"
  else
    fail "$name, the other proxies: an attack got through, a gap over ${max}s (raw Envoy: ${max_raw}s), or no probe traffic"
    local p
    for p in "${proxies[@]}"; do
      echo "      ${PROXY_NAME[$p]}, last 2 minutes:"
      "${KUBECTL[@]}" -n "$(proxy_ns "$p")" logs -l "$(proxy_selector "$p")" --all-containers --prefix --since=2m 2>&1 |
        tail -60 | sed 's/^/      /' || true
    done
  fi
}

# proxies_uninstalled: after helm uninstall, the injected proxies' routes
# are unwired: served, uninspected. (Raw Envoy's engine keeps enforcing its
# last bundle: its envoy.yaml is the user's.)
proxies_uninstalled() {
  local p
  for p in "${proxies[@]}"; do
    injected_proxy "$p" || continue
    eventually "${PROXY_NAME[$p]}'s route is served (uninspected)" proxy_is 200 "$p" "$SQLI"
  done
}

# proxies_cleanup: what proxies_setup created, on a cluster the test
# didn't create.
proxies_cleanup() {
  if has_proxy raw-envoy; then
    "${KUBECTL[@]}" delete -k "$proxies_work" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
  if has_proxy haproxy; then
    "${HELM[@]}" -n "$HAPROXY_NS" uninstall haproxy --wait >/dev/null 2>&1 || true
    "${KUBECTL[@]}" delete namespace "$HAPROXY_NS" --wait=false >/dev/null 2>&1 || true
    "${KUBECTL[@]}" delete ingressclass "$HAPROXY_CLASS" --ignore-not-found >/dev/null 2>&1 || true
  fi
  if has_proxy istio-ingress; then
    "${HELM[@]}" -n "$ISTIO_INGRESS_NS" uninstall istio-ingressgateway --wait >/dev/null 2>&1 || true
    "${KUBECTL[@]}" delete namespace "$ISTIO_INGRESS_NS" --wait=false >/dev/null 2>&1 || true
    if $istio_installed; then
      "${HELM[@]}" -n "$ISTIO_NS" uninstall istiod --wait >/dev/null 2>&1 || true
      "${HELM[@]}" -n "$ISTIO_NS" uninstall istio-base --wait >/dev/null 2>&1 || true
      "${KUBECTL[@]}" delete namespace "$ISTIO_NS" --wait=false >/dev/null 2>&1 || true
    fi
  fi
  rm -rf "$proxies_work"
}
