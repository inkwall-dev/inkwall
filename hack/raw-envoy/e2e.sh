#!/usr/bin/env bash
# Copyright 2026 The Inkwall Authors
# SPDX-License-Identifier: Apache-2.0

# End-to-end test of raw Envoy with the engine's ext_proc adapter (#283), in
# Docker: plain Envoy, the engine next to it (sharing its network namespace
# and a socket volume, as a sidecar in a pod) and an app. It runs Envoy with
# the samples of examples/raw-envoy, after checking them with Envoy's
# --mode validate:
#
#   - envoy.yaml, block mode over a Unix socket: an attack in the query or
#     the body gets 403, a benign request 200, a body over the engine's
#     limit 413, the route the filter is off for passes an attack, a
#     client-sent X-Forwarded-For doesn't become the client IP, a hung
#     engine's requests are rejected after message_timeout, and with the
#     engine down Envoy answers 503 (failure_mode_allow: false,
#     status_on_error), until it is back.
#   - envoy-detect.yaml, detect mode over loopback TCP (observability_mode):
#     an attack passes and is logged, and with the engine down requests pass
#     (failure_mode_allow: true).
#   - Response inspection (#274), both samples with Envoy sending the
#     responses as docs/raw-envoy.md shows: an app response that leaks a SQL
#     error is replaced with 403 in block mode (--inspect-responses), and
#     logged as a response event in detect mode; a clean one passes.
#   - Streamed responses event by event (#323, --response-streams inspect):
#     an app (a second Envoy, answering Server-Sent Events) streams a clean
#     stream, which passes whole, and one with an event leaking a SQL
#     error, whose stream is reset before the leak reaches the client in
#     block mode; the event is logged with its index.
#   - gRPC streams one message at a time (#315, --grpc-streams per-message):
#     the app is hack/grpcecho, a gRPC server, and Envoy speaks HTTP/2 to
#     it. A client stream whose third message carries an attack is denied
#     after the first two reach the server, never the third; a
#     bidirectional call (each message waits for the server's echo) passes,
#     where a buffered body would stall it; one with an attack in a later
#     message is cut there, the server never getting it.
#   - gRPC server messages (#317, --inspect-responses --response-streams
#     inspect): a server stream whose third message leaks a SQL error is
#     cut before it, the client getting the first two; a leak in the
#     call's status message is replaced by the engine's denial when the
#     server answers with nothing else (trailers-only), and ends the call
#     when it comes in the trailers after a message.
#   - The Go memory limit (#537): the engine under docker run --memory, with
#     neither MEMORY_LIMIT nor GOMEMLIMIT, sets 90% of its cgroup's limit;
#     MEMORY_LIMIT takes precedence, GOMEMLIMIT leaves it to the runtime.
#
# The Kubernetes sample (kustomization.yaml) is rendered with kubectl, when
# kubectl is installed. SKIP_BUILD=1 uses the engine image already built
# (IMAGE); KEEP=1 leaves the containers.
set -euo pipefail

cd "$(dirname "$0")/../.."
# The versions under test (#393).
# shellcheck source=hack/versions.env
. hack/versions.env

IMAGE=${IMAGE:-inkwall-engine:dev}
# The Envoy the samples are written and tested for; kubernetes.yaml names it
# too, and the test checks that they agree.
ENVOY_IMAGE=envoyproxy/envoy:$ENVOY_VERSION
APP_IMAGE=traefik/whoami:$WHOAMI_VERSION
PORT=${RAW_ENVOY_PORT:-18190}
ADMIN_PORT=$((PORT + 1))
EXAMPLES=$PWD/examples/raw-envoy
NAME=${RAW_ENVOY_NAME:-inkwall-raw-envoy-e2e}
HOST=app.example.com
SQLI='id=1%27%20OR%20%271%27%3D%271'

failures=0
ok() { printf 'ok    %s\n' "$1"; }
fail() {
  printf 'FAIL  %s\n' "$1"
  failures=$((failures + 1))
}
check() {
  local what=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi
}
# eventually DESCRIPTION COMMAND...: retries for up to 30s.
eventually() {
  local what=$1
  shift
  for _ in $(seq 60); do
    if "$@" >/dev/null 2>&1; then
      ok "$what"
      return 0
    fi
    sleep 0.5
  done
  fail "$what"
}

code() {
  curl -s -o /dev/null -w '%{http_code}' -H "Host: $HOST" "$@" || true
}
get_is() { [[ $(code "http://127.0.0.1:$PORT$2") == "$1" ]]; }
post_is() { [[ $(code -X POST --data "$3" "http://127.0.0.1:$PORT$2") == "$1" ]]; }
ready() { [[ $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$ADMIN_PORT/readyz") == 200 ]]; }
# event PATH: the engine's last security event for PATH.
event() { docker logs "$NAME-engine" 2>/dev/null | grep '"security event"' | grep -F "\"path\":\"$1\"" | tail -1; }
event_has() { event "$1" | grep -F "$2" >/dev/null; }

cleanup() {
  if [[ ${KEEP:-} == 1 ]]; then return; fi
  docker rm -f "$NAME-engine" "$NAME-envoy" "$NAME-app" "$NAME-sse" "$NAME-grpc" "$NAME-memlimit" >/dev/null 2>&1 || true
  docker volume rm "$NAME-socket" >/dev/null 2>&1 || true
  docker network rm "$NAME" >/dev/null 2>&1 || true
  [[ -z ${RESPONSES:-} ]] || rm -rf "$RESPONSES"
}
trap cleanup EXIT
cleanup

if [[ ${PULL_IMAGES:-} == 1 ]]; then
  docker pull -q "$IMAGE" >/dev/null
elif [[ ${SKIP_BUILD:-} != 1 ]]; then
  docker build --target engine -t "$IMAGE" .
fi
docker pull -q "$ENVOY_IMAGE" >/dev/null
docker pull -q "$APP_IMAGE" >/dev/null

# The samples.
for f in "$EXAMPLES"/envoy*.yaml; do
  check "Envoy accepts $(basename "$f")" \
    docker run --rm -v "$EXAMPLES:/cfg:ro" "$ENVOY_IMAGE" --mode validate -c "/cfg/$(basename "$f")"
done
check "kubernetes.yaml runs $ENVOY_IMAGE" grep -qF "image: $ENVOY_IMAGE" "$EXAMPLES/kubernetes.yaml"
# docs/raw-envoy.md shows envoy.yaml whole, after a marker comment.
guide_copy() {
  awk '/^<!-- examples\/raw-envoy\/envoy.yaml:/ {m = 1; next} m == 1 && /^```yaml$/ {m = 2; next} m == 2 && /^```$/ {exit} m == 2' docs/raw-envoy.md
}
check "docs/raw-envoy.md shows envoy.yaml as it is" diff <(guide_copy) "$EXAMPLES/envoy.yaml"
if command -v kubectl >/dev/null; then
  check "kustomization.yaml renders" kubectl kustomize "$EXAMPLES"
else
  echo "skip  kustomization.yaml renders (no kubectl)"
fi

docker network create "$NAME" >/dev/null
# The socket directory: an emptyDir in a pod; here a volume the engine's user
# (65532, as Envoy) may write to.
docker volume create "$NAME-socket" >/dev/null
docker run --rm --entrypoint chown -v "$NAME-socket:/s" "$ENVOY_IMAGE" 65532:65532 /s
docker run -d --name "$NAME-app" --network "$NAME" --network-alias app "$APP_IMAGE" --port 80 >/dev/null

# start_envoy CONFIG: Envoy with a sample, as the engine's user, owning the
# network namespace the engine joins (so the engine can stop alone).
start_envoy() {
  docker rm -f "$NAME-engine" "$NAME-envoy" >/dev/null 2>&1 || true
  docker run -d --name "$NAME-envoy" --network "$NAME" --user 65532:65532 \
    -p "127.0.0.1:$PORT:8080" -p "127.0.0.1:$ADMIN_PORT:9480" \
    -v "$NAME-socket:/var/run/inkwall" -v "$EXAMPLES:/cfg:ro" \
    "$ENVOY_IMAGE" -c "/cfg/$1" >/dev/null
}
# start_engine ARGS...: the engine's ext-proc adapter, next to Envoy.
start_engine() {
  docker rm -f "$NAME-engine" >/dev/null 2>&1 || true
  docker run -d --name "$NAME-engine" --network "container:$NAME-envoy" --read-only --tmpfs /tmp \
    -v "$NAME-socket:/var/run/inkwall" "$IMAGE" ext-proc --trusted-proxies=127.0.0.1/32,::1/128 "$@" >/dev/null
  eventually "the engine is ready" ready
}

echo "== block mode, Unix socket (envoy.yaml)"
start_envoy envoy.yaml
start_engine --listen=unix:/var/run/inkwall/extproc.sock --mode=block
eventually "a benign request: 200" get_is 200 /
check "an attack in the query: 403" get_is 403 "/?$SQLI"
check "an attack in the body: 403" post_is 403 /form "q=1%27%20OR%20%271%27%3D%271"
check "a benign body: 200" post_is 200 /form "q=hello"
# Over the engine's --max-body-bytes (64 KiB), under Envoy's buffer: in block
# mode the engine denies it uninspected (--oversize-body auto).
big="q=$(head -c 100000 /dev/zero | tr '\0' a)"
check "a body over the engine's limit: 413" post_is 413 /form "$big"
check "an attack on the route the filter is off for: 200" get_is 200 "/healthz?$SQLI"
spoofed=$(code -H 'X-Forwarded-For: 203.0.113.7' "http://127.0.0.1:$PORT/client-ip?$SQLI")
check "an attack with a client-sent X-Forwarded-For: 403" test "$spoofed" = 403
eventually "the attack's event is a deny" event_has /client-ip '"action":"deny"'
ip=$(event /client-ip | sed -n 's/.*"client_ip":"\([^"]*\)".*/\1/p')
check "its client IP is Envoy's peer ($ip), not the header's or loopback" \
  test -n "$ip" -a "$ip" != 203.0.113.7 -a "$ip" != 127.0.0.1

# A hung engine: Envoy gives up after message_timeout and rejects the
# request (failure_mode_allow: false), whatever its status.
docker pause "$NAME-engine" >/dev/null
hung=$(code --max-time 10 "http://127.0.0.1:$PORT/?$SQLI")
check "engine hung: an attack is rejected with a 5xx ($hung)" test "${hung:0:1}" = 5
docker unpause "$NAME-engine" >/dev/null
eventually "engine unpaused: a benign request gets 200" get_is 200 /

docker stop -t 5 "$NAME-engine" >/dev/null
check "engine down: a benign request gets 503 (failure_mode_allow: false)" get_is 503 /
check "engine down: an attack gets 503" get_is 503 "/?$SQLI"
docker start "$NAME-engine" >/dev/null
eventually "engine back: a benign request gets 200" get_is 200 /
check "engine back: an attack gets 403" get_is 403 "/?$SQLI"

echo "== detect mode, loopback (envoy-detect.yaml)"
start_envoy envoy-detect.yaml
start_engine --listen=127.0.0.1:9003 --mode=detect
eventually "a benign request: 200" get_is 200 /
check "an attack in the query: 200" get_is 200 "/detect?$SQLI"
eventually "the attack is logged (action log)" event_has /detect '"action":"log"'
check "an attack in the body: 200" post_is 200 /detect-body "q=1%27%20OR%20%271%27%3D%271"
eventually "the body attack is logged" event_has /detect-body '"action":"log"'
docker stop -t 5 "$NAME-engine" >/dev/null
check "engine down: a benign request gets 200 (failure_mode_allow: true)" get_is 200 /
check "engine down: an attack gets 200" get_is 200 "/?$SQLI"

# responses_config SAMPLE: SAMPLE with Envoy sending the responses, as
# "Response inspection" in docs/raw-envoy.md shows: the headers, and the
# body (BUFFERED_PARTIAL, or STREAMED, the only mode observability_mode
# allows), with mode_override allowed.
RESPONSES=$(mktemp -d)
chmod 755 "$RESPONSES"
responses_config() {
  local body=BUFFERED_PARTIAL
  grep -q 'observability_mode: true' "$EXAMPLES/$1" && body=STREAMED
  sed -e 's/response_header_mode: SKIP/response_header_mode: SEND/' \
    -e "s/response_body_mode: NONE/response_body_mode: $body/" \
    -e 's/^\( *\)request_attributes:/\1allow_mode_override: true\n&/' \
    "$EXAMPLES/$1" >"$RESPONSES/$1"
  chmod 644 "$RESPONSES/$1"
  grep -q "response_body_mode: $body" "$RESPONSES/$1" && grep -q allow_mode_override "$RESPONSES/$1"
}
# The app (whoami) echoes the request's headers in a text/plain body: this
# one makes it leak a MySQL error, which the request rules don't mind.
LEAK='X-Debug: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version'
leak_is() { [[ $(code -H "$LEAK" "http://127.0.0.1:$PORT$2") == "$1" ]]; }
body_lacks() { ! curl -s -H "Host: $HOST" -H "$LEAK" "http://127.0.0.1:$PORT$1" | grep -F 'SQL syntax' >/dev/null; }

echo "== responses, block mode (envoy.yaml, --inspect-responses)"
for f in envoy.yaml envoy-detect.yaml; do
  check "$f sending responses: written" responses_config "$f"
  check "Envoy accepts $f sending responses" \
    docker run --rm -v "$RESPONSES:/cfg:ro" "$ENVOY_IMAGE" --mode validate -c "/cfg/$f"
done
EXAMPLES=$RESPONSES start_envoy envoy.yaml
start_engine --listen=unix:/var/run/inkwall/extproc.sock --mode=block --inspect-responses
eventually "a clean response: 200" get_is 200 /
check "a response leaking a SQL error: 403" leak_is 403 /leak
check "its body is replaced" body_lacks /leak
eventually "the leak's event is a response deny" event_has /leak '"phase":"response"'
check "the event is a deny" event_has /leak '"action":"deny"'
check "a leak on the route the filter is off for: 200" leak_is 200 /healthz
check "an attack in the query is still 403" get_is 403 "/?$SQLI"

echo "== responses, detect mode (envoy-detect.yaml, --inspect-responses)"
EXAMPLES=$RESPONSES start_envoy envoy-detect.yaml
start_engine --listen=127.0.0.1:9003 --mode=detect --inspect-responses
eventually "a clean response: 200" get_is 200 /
check "a response leaking a SQL error: 200" leak_is 200 /detect-leak
eventually "the leak is logged as a response event" event_has /detect-leak '"phase":"response"'
check "the event is a log" event_has /detect-leak '"action":"log"'
# Streamed responses (#323): the app is now a second Envoy answering
# Server-Sent Events itself (direct_response), the main one sending the
# responses as above; the engine inspects each event.
echo "== streamed responses, block mode (--response-streams inspect)"
docker rm -f "$NAME-app" >/dev/null
cat >"$RESPONSES/sse-app.yaml" <<'YAML'
static_resources:
  listeners:
    - address:
        socket_address: {address: 0.0.0.0, port_value: 80}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: sse
                route_config:
                  virtual_hosts:
                    - name: sse
                      domains: ["*"]
                      response_headers_to_add:
                        - header: {key: content-type, value: text/event-stream}
                          append_action: OVERWRITE_IF_EXISTS_OR_ADD
                      routes:
                        - match: {prefix: /sse-leak}
                          direct_response:
                            status: 200
                            body: {inline_string: "data: hello\n\ndata: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version\n\n"}
                        - match: {prefix: /}
                          direct_response:
                            status: 200
                            body: {inline_string: "data: hello\n\ndata: world\n\n"}
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
YAML
chmod 644 "$RESPONSES/sse-app.yaml"
docker run -d --name "$NAME-sse" --network "$NAME" --network-alias app --user 0:0 \
  -v "$RESPONSES:/cfg:ro" "$ENVOY_IMAGE" -c /cfg/sse-app.yaml >/dev/null
EXAMPLES=$RESPONSES start_envoy envoy.yaml
start_engine --listen=unix:/var/run/inkwall/extproc.sock --mode=block --inspect-responses --response-streams=inspect
sse() { curl -sN --max-time 10 -H "Host: $HOST" "http://127.0.0.1:$PORT$1" || true; }
clean_stream() { [[ $(sse /sse) == $'data: hello\n\ndata: world' ]]; }
eventually "a clean stream passes whole" clean_stream
leak_cut() { ! sse /sse-leak | grep -F 'SQL syntax' >/dev/null; }
check "a stream with a leaking event: the leak never reaches the client" leak_cut
eventually "the leaking event is logged as a response deny" event_has /sse-leak '"phase":"response"'
check "with its index in the stream" event_has /sse-leak '"stream_event":2'

# gRPC streams one message at a time (#315): the app is now hack/grpcecho,
# built here (test only, never released) and run in the engine's image
# (distroless, static), behind Envoy's sample with HTTP/2 to the app and
# allow_mode_override, which the engine's mode_override needs.
echo "== gRPC streams, one message at a time (--grpc-streams per-message)"
docker rm -f "$NAME-sse" >/dev/null
mkdir -p "$RESPONSES/grpc"
CGO_ENABLED=0 go build -trimpath -o "$RESPONSES/grpc/grpcecho" ./hack/grpcecho
chmod 755 "$RESPONSES/grpc" "$RESPONSES/grpc/grpcecho"
docker run -d --name "$NAME-grpc" --network "$NAME" --network-alias app --entrypoint /grpc/grpcecho \
  -v "$RESPONSES/grpc:/grpc:ro" "$IMAGE" serve -listen :80 >/dev/null
# grpc_config: envoy.yaml with allow_mode_override, and HTTP/2 to the app.
grpc_config() {
  sed -e 's/^\( *\)request_attributes:/\1allow_mode_override: true\n&/' \
    -e '/^      type: STRICT_DNS$/a\      typed_extension_protocol_options:\n        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions\n          explicit_http_config:\n            http2_protocol_options: {}' \
    "$EXAMPLES/envoy.yaml" >"$RESPONSES/envoy-grpc.yaml"
  chmod 644 "$RESPONSES/envoy-grpc.yaml"
  grep -q allow_mode_override "$RESPONSES/envoy-grpc.yaml" && grep -q http2_protocol_options: "$RESPONSES/envoy-grpc.yaml"
}
check "envoy.yaml for gRPC: written" grpc_config
check "Envoy accepts envoy.yaml for gRPC" \
  docker run --rm -v "$RESPONSES:/cfg:ro" "$ENVOY_IMAGE" --mode validate -c /cfg/envoy-grpc.yaml
EXAMPLES=$RESPONSES start_envoy envoy-grpc.yaml
start_engine --listen=unix:/var/run/inkwall/extproc.sock --mode=block --grpc-messages=inspect --grpc-streams=per-message
GRPC_SQLI="1' OR '1'='1' -- "
# grpcecho_out CALL MESSAGE...: what the client prints (the messages it got
# back, then the call's status code).
grpcecho_out() { "$RESPONSES/grpc/grpcecho" "$1" -authority "$HOST" "127.0.0.1:$PORT" "${@:2}" 2>/dev/null || true; }
collect_ok() { [[ $(grpcecho_out collect hello world again) == $'3 messages\nOK' ]]; }
eventually "a clean client stream passes: 3 messages, OK" collect_ok
collect_denied() { [[ $(grpcecho_out collect one two "$GRPC_SQLI" four) == PermissionDenied ]]; }
check "a client stream with an attack in its third message: PermissionDenied" collect_denied
server_got() { docker logs "$NAME-grpc" 2>&1 | grep -F "got: $1" >/dev/null; }
check "the messages before it reached the server" server_got two
never_got() { ! docker logs "$NAME-grpc" 2>&1 | grep -F -e "$GRPC_SQLI" -e 'got: four' >/dev/null; }
check "the attack, and what followed it, never did" never_got
eventually "the denied message is logged with its index" event_has /inkwall.test.Echo/Collect '"stream_event":3'
# A bidirectional call: the client sends each message only after the
# server's echo of the last, so it never ends its side first. Buffered,
# Envoy would hold the call until the client's timeout.
chat_ok() { [[ $(grpcecho_out chat hello world) == $'echo: hello\necho: world\nOK' ]]; }
check "a bidirectional call passes, message by message" chat_ok
chat_cut() {
  local out
  out=$(grpcecho_out chat hi "$GRPC_SQLI" after)
  [[ ${out%%$'\n'*} == 'echo: hi' && $out != *OK && $out != *"echo: $GRPC_SQLI"* ]]
}
check "a bidirectional call with an attack in a later message: cut there" chat_cut
check "the server never got that attack, nor what followed" never_got
eventually "the bidirectional call's attack is logged" event_has /inkwall.test.Echo/Chat '"stream_event":2'

# gRPC server messages (#317): the same app, Envoy sending the responses
# too (as "Response inspection" in docs/raw-envoy.md shows), and the engine
# inspecting each message of a response, and its status message.
echo "== gRPC server messages (--inspect-responses --response-streams inspect)"
sed -e 's/response_header_mode: SKIP/response_header_mode: SEND/' -e 's/response_body_mode: NONE/response_body_mode: BUFFERED_PARTIAL/' \
  "$RESPONSES/envoy-grpc.yaml" >"$RESPONSES/envoy-grpc-responses.yaml"
chmod 644 "$RESPONSES/envoy-grpc-responses.yaml"
check "Envoy accepts envoy.yaml for gRPC sending responses" \
  docker run --rm -v "$RESPONSES:/cfg:ro" "$ENVOY_IMAGE" --mode validate -c /cfg/envoy-grpc-responses.yaml
EXAMPLES=$RESPONSES start_envoy envoy-grpc-responses.yaml
start_engine --listen=unix:/var/run/inkwall/extproc.sock --mode=block --inspect-responses --response-streams=inspect
GRPC_LEAK="You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
# stream_all PARTS: what the client prints of a server stream, its status
# message (stderr) too.
stream_all() { "$RESPONSES/grpc/grpcecho" stream -authority "$HOST" "127.0.0.1:$PORT" "$1" 2>&1 || true; }
stream_ok() { [[ $(grpcecho_out stream 'hello|world') == $'hello\nworld\nOK' ]]; }
eventually "a clean server stream passes whole" stream_ok
stream_cut() {
  local out
  out=$(stream_all "hello|world|$GRPC_LEAK|after")
  [[ $out == $'hello\nworld\n'* && $out != *'SQL syntax'* && $out != *after* && $out != *$'\nOK' ]]
}
check "a server stream leaking in its third message: cut before it" stream_cut
eventually "the leaking message is logged as a response deny, message 3" event_has /inkwall.test.Echo/Stream '"stream_event":3'
status_only_denied() {
  local out
  out=$(stream_all "status:$GRPC_LEAK")
  [[ $out == *PermissionDenied && $out != *'SQL syntax'* ]]
}
check "a status message leaking, trailers-only: replaced by the denial" status_only_denied
status_cut() {
  local out
  out=$(stream_all "hello|status:$GRPC_LEAK")
  [[ $out == hello$'\n'* && $out != *'SQL syntax'* && $out != *$'\nOK' ]]
}
check "a status message leaking in the trailers: the call ends without it" status_cut

# The Go memory limit (#537, "Memory limit" in docs/standalone-proxy.md):
# the engine in a plain container, with docker run --memory and neither
# MEMORY_LIMIT nor GOMEMLIMIT, reads its cgroup's limit (Docker's private
# cgroup namespace: cgroup v2's /sys/fs/cgroup/memory.max, v1's
# /sys/fs/cgroup/memory/memory.limit_in_bytes) and sets 90% of it.
echo "== the Go memory limit from the container's cgroup"
# memlimit_line DOCKER_ARGS...: the engine's "Go memory limit set" line
# ("none" when it logged none) once it has started, in a container of its
# own with DOCKER_ARGS.
memlimit_line() {
  docker rm -f "$NAME-memlimit" >/dev/null 2>&1 || true
  docker run -d --name "$NAME-memlimit" --network "$NAME" --read-only --tmpfs /tmp "$@" \
    "$IMAGE" ext-proc --listen=127.0.0.1:9003 --mode=block >/dev/null
  for _ in $(seq 60); do
    if docker logs "$NAME-memlimit" 2>&1 | grep -F '"msg":"inkwall-engine ext-proc started"' >/dev/null; then
      docker logs "$NAME-memlimit" 2>&1 | grep -F '"msg":"Go memory limit set"' || echo none
      return
    fi
    sleep 0.5
  done
  echo "not started"
  docker logs --tail 20 "$NAME-memlimit" 2>&1 || true
}
# memlimit_is BYTES FROM LINE: LINE sets BYTES, read from FROM (an extended
# regular expression).
memlimit_is() {
  local bytes='"bytes":'"$1"'[,}]' from='"from":"'"$2"'"'
  [[ $3 =~ $bytes && $3 =~ $from ]]
}
cgroup_line=$(memlimit_line --memory 256m)
# 90% of 256 MiB, as memlimit.Detect rounds it.
check "docker run --memory 256m: 90% of it, from the cgroup's memory.max (v2) or memory.limit_in_bytes (v1)" \
  memlimit_is 241591905 '/sys/fs/cgroup/(memory\.max|memory/memory\.limit_in_bytes)' "$cgroup_line"
env_line=$(memlimit_line --memory 256m -e MEMORY_LIMIT=536870912)
check "with MEMORY_LIMIT too: 90% of MEMORY_LIMIT, the cgroup's limit not read" memlimit_is 483183819 MEMORY_LIMIT "$env_line"
check "with GOMEMLIMIT: the runtime's, none set" test "$(memlimit_line --memory 256m -e GOMEMLIMIT=200MiB)" == none
check "no limit at all: none set" test "$(memlimit_line)" == none
if ((failures > 0)); then
  echo "-- the engine's lines: $cgroup_line | $env_line"
fi
docker rm -f "$NAME-memlimit" >/dev/null 2>&1 || true

if ((failures > 0)); then
  echo "$failures check(s) failed"
  docker logs --tail 50 "$NAME-envoy" 2>&1 || true
  docker logs --tail 50 "$NAME-engine" 2>&1 || true
  exit 1
fi
echo "all checks passed"
