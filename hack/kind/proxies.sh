# Copyright 2026 The Inkwall Authors
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
# shellcheck disable=SC2034 # gateway_api_installed, istio_installed: read by the sourcing scripts

# The proxies' setup, shared by their end-to-end tests and the upgrade test
# (hack/kind/haproxy-e2e.sh, istio-e2e.sh, raw-envoy-e2e.sh, upgrade.sh),
# sourced after hack/versions.env, with KUBECTL and HELM set:
#
#   haproxy_install NS CLASS TAG [HELM_FLAGS...]
#   gateway_api_install FILE; istio_install; istio_ingress_install NS
#   raw_envoy_kustomization DIR IMAGE; raw_envoy_trust NS DIR

HAPROXY_REPO=https://haproxytech.github.io/helm-charts
ISTIO_REPO=https://blob.istio.io/istio-release/charts
ISTIO_NS=istio-system

# haproxy_install NS CLASS TAG [HELM_FLAGS...]: the HAProxy Kubernetes
# Ingress Controller from its chart, release haproxy in NS: two replicas of
# release TAG, ingress class CLASS, a ClusterIP Service.
haproxy_install() {
  local ns=$1 class=$2 tag=$3
  shift 3
  "${HELM[@]}" upgrade --install haproxy kubernetes-ingress --repo "$HAPROXY_REPO" --version "$HAPROXY_CHART_VERSION" \
    --namespace "$ns" --set controller.image.tag="$tag" --set controller.replicaCount=2 \
    --set controller.ingressClass="$class" --set controller.ingressClassResource.name="$class" \
    --set controller.service.type=ClusterIP "$@" --wait --timeout 5m >/dev/null
}

# gateway_api_install FILE: the Gateway API's standard CRDs
# (GATEWAY_API_VERSION), unless installed already (as by another test);
# gateway_api_installed=true when this installed them, from FILE.
gateway_api_installed=false
gateway_api_install() {
  if ! "${KUBECTL[@]}" get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1; then
    curl -fsSL "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml" >"$1"
    gateway_api_installed=true
    "${KUBECTL[@]}" apply --server-side --force-conflicts -f "$1" >/dev/null
  fi
}

# istio_install: Istio (ISTIO_VERSION) from its base and istiod charts (the
# Gateway API implementation and Istio's own API, no mesh), unless istiod
# runs already; istio_installed=true when this installed it.
istio_installed=false
istio_install() {
  if ! "${KUBECTL[@]}" -n "$ISTIO_NS" get deployment/istiod >/dev/null 2>&1; then
    istio_installed=true
    "${HELM[@]}" upgrade --install istio-base base --repo "$ISTIO_REPO" --version "$ISTIO_VERSION" \
      --namespace "$ISTIO_NS" --create-namespace --wait --timeout 5m >/dev/null
    "${HELM[@]}" upgrade --install istiod istiod --repo "$ISTIO_REPO" --version "$ISTIO_VERSION" \
      --namespace "$ISTIO_NS" --set pilot.resources.requests.cpu=100m --set pilot.resources.requests.memory=256Mi \
      --wait --timeout 5m >/dev/null
  fi
}

# istio_ingress_install NS: an ingress gateway from Istio's gateway chart,
# release istio-ingressgateway in NS: pods labelled istio=ingressgateway,
# which the Pod webhook injects when NS is a proxy namespace, behind a
# ClusterIP Service.
istio_ingress_install() {
  "${HELM[@]}" upgrade --install istio-ingressgateway gateway --repo "$ISTIO_REPO" --version "$ISTIO_VERSION" \
    --namespace "$1" --set service.type=ClusterIP --wait --timeout 5m >/dev/null
}

# raw_envoy_kustomization DIR IMAGE: DIR/kustomization.yaml, the
# examples/raw-envoy sample with the engine IMAGE and one Envoy replica.
raw_envoy_kustomization() {
  cat >"$1/kustomization.yaml" <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [$(realpath --relative-to="$1" examples/raw-envoy)]
images: [{name: ghcr.io/inkwall-dev/inkwall-engine, newName: ${2%:*}, newTag: ${2##*:}}]
replicas: [{name: envoy, count: 1}]
YAML
}

# raw_envoy_trust NS DIR: the inkwall-trust ConfigMap in NS, as
# docs/raw-envoy.md creates it: the operator's CA and the bundle keys (from
# a release before trusted-keys.pub, its ed25519.pub), written to DIR.
raw_envoy_trust() {
  local ns=$1 dir=$2 key=(get secret inkwall-bundle-signing-key -o)
  "${KUBECTL[@]}" create namespace "$ns" --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
  "${KUBECTL[@]}" -n inkwall-system get secret inkwall-operator-webhook-tls -o jsonpath='{.data.ca\.crt}' | base64 -d >"$dir/ca.crt"
  "${KUBECTL[@]}" -n inkwall-system "${key[@]}" jsonpath='{.data.trusted-keys\.pub}' | base64 -d >"$dir/trusted-keys.pub"
  if [[ ! -s $dir/trusted-keys.pub ]]; then
    "${KUBECTL[@]}" -n inkwall-system "${key[@]}" jsonpath='{.data.ed25519\.pub}' | base64 -d >"$dir/trusted-keys.pub"
  fi
  "${KUBECTL[@]}" -n "$ns" create configmap inkwall-trust --from-file="$dir/ca.crt" --from-file="$dir/trusted-keys.pub" \
    --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
}
