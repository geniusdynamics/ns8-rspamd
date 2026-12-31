#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Uses the real module configs and pinned engines. Only the test gateway
# binds localhost; neither engine publishes any port.
base=$(mktemp -d "${TMPDIR:-/tmp}/rspamd-test.XXXXXXXX")
pod="rspamd-test-${base##*.}"
worker="$pod-worker"
bayes="$pod-bayes"
cleanup() {
    if [[ -n "${gateway_pid:-}" ]]; then kill "$gateway_pid" 2>/dev/null || true; fi
    if [[ -n "${fixture_pid:-}" ]]; then kill "$fixture_pid" 2>/dev/null || true; fi
    podman pod rm --force --ignore "$pod" >/dev/null
    rm -rf -- "$base"
}
trap cleanup EXIT
mkdir "$base/worker" "$base/rules"
chmod 0777 "$base/worker"
chmod 0755 "$base/rules"
cat > "$base/rules/multimap.conf" <<'EOF'
CI_SPAM {
  type = "header";
  header = "X-Scanner-CI";
  map = "/etc/rspamd/rules/spam.map";
  score = 50;
}
CI_HAM {
  type = "header";
  header = "X-Scanner-CI";
  map = "/etc/rspamd/rules/ham.map";
  score = -50;
}
EOF
printf '%s\n' reject-this-fixture > "$base/rules/spam.map"
printf '%s\n' allow-this-fixture > "$base/rules/ham.map"

podman pod create --name "$pod" --network none >/dev/null
podman run -d --name "$bayes" --pod "$pod" \
    -v "$base/worker:/run/scanner:z" docker.io/valkey/valkey:9.2.2-alpine \
    valkey-server --bind 127.0.0.1 --unixsocket /run/scanner/bayes.sock --unixsocketperm 666 >/dev/null
podman run -d --name "$worker" --pod "$pod" --image-volume=ignore \
    -v "$base/worker:/run/scanner:z" -v "$base/rules:/etc/rspamd/rules:ro,Z" \
    -v "$PWD/imageroot/etc/rspamd/local.d:/etc/rspamd/local.d:ro,Z" \
    -v "$PWD/imageroot/etc/rspamd/override.d:/etc/rspamd/override.d:ro,Z" \
    docker.io/rspamd/rspamd:4.3.5 >/dev/null

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj /CN=rspamd.test -addext subjectAltName=DNS:rspamd.test -days 1 \
    -out "$base/ca.pem" -keyout "$base/test.key" 2>/dev/null
cat "$base/ca.pem" "$base/test.key" > "$base/server.pem"
chmod 0600 "$base/server.pem"
printf '%s\n' '{"max_bytes":10485760,"av_mode":"off","av_uuids":[],"tls_name":"rspamd.test"}' > "$base/policy.json"
wire=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
verifier=$(printf '%s' "$wire" | sha256sum | cut -d' ' -f1)
printf '{"test":{"verifier":"%s"}}\n' "$verifier" > "$base/grants.json"
printf 'Password: %s\n' "$wire" > "$base/request-headers"
(cd gateway && GOMAXPROCS=2 "${GO:-go}" build -o "$base/gateway" .)
port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
"$base/gateway" "$base" "127.0.0.1:$port" "$base/worker" &
gateway_pid=$!

for _ in $(seq 1 20); do
    if jq -e '.ready' "$base/status.json" >/dev/null 2>&1; then break; fi
    sleep 1
done
if ! jq -e '.ready' "$base/status.json"; then
    podman logs "$worker" >&2
    exit 1
fi

scan() {
    curl --silent --show-error --max-time 4 --noproxy '*' \
        --cacert "$base/ca.pem" --resolve "rspamd.test:$port:127.0.0.1" \
        --header 'Content-Type: application/octet-stream' --data-binary "@tests/fixtures/$1.eml" \
        "${@:2}" "https://rspamd.test:$port/checkv2"
}
assert_av_mode() {
    local values
    values=$(awk 'tolower($0) ~ /^x-ns8-av-mode:/ {
        sub(/^[^:]*:[ \t]*/, ""); sub(/\r$/, ""); print
    }' "$base/response-headers")
    [[ "$values" == "$1" ]]
}
scan clean --fail --header @"$base/request-headers" \
    --header 'X-NS8-AV-Mode: required' --dump-header "$base/response-headers" |
    tee /dev/stderr | jq -e '.action == "no action" and .is_skipped == false'
assert_av_mode ''
scan spam --fail --header @"$base/request-headers" | tee /dev/stderr | jq -e '.action == "reject" and .is_skipped == false'
[[ $(scan clean -o /dev/null -w '%{http_code}') == 401 ]]

# Exercise the complete HTTPS AV -> real worker chain independently of
# FreshClam availability and without putting malware in the repository.
umask 077
uuid=17116568-6b6a-4cca-9a54-65740fa658ab
mkdir "$base/av"
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$base/av-fixture-token"
python3 tests/fixtures/clamav_stub.py "$base" &
fixture_pid=$!
for _ in $(seq 1 10); do
    if [[ -s "$base/av-port" ]]; then break; fi
    sleep 1
done
jq -n --rawfile token "$base/av-fixture-token" --rawfile ca "$base/ca.pem" \
    '{tls_name:"rspamd.test",token:$token,ca:$ca}' > "$base/av/$uuid.json"
jq -n --arg uuid "$uuid" --argjson port "$(cat "$base/av-port")" \
    '{expires:"2099-01-01T00:00:00Z",endpoints:{($uuid):{host:"127.0.0.1",port:$port,tls_name:"rspamd.test",max_bytes:10485760}}}' > "$base/discovery.json"
jq --arg uuid "$uuid" '.av_mode="required" | .av_uuids=[$uuid]' "$base/policy.json" > "$base/policy.new"
mv "$base/policy.new" "$base/policy.json"
scan clean --fail --header @"$base/request-headers" --dump-header "$base/response-headers" |
    jq -e '.action == "no action"'
assert_av_mode required
scan spam --fail --header @"$base/request-headers" --dump-header "$base/response-headers" |
    jq -e '.action == "reject" and .score == 0'
assert_av_mode required
kill "$fixture_pid"
wait "$fixture_pid" || true
fixture_pid=
[[ $(scan clean --header @"$base/request-headers" --dump-header "$base/response-headers" \
    -o /dev/null -w '%{http_code}') == 503 ]]
assert_av_mode ''
jq '.av_mode="off" | .av_uuids=[]' "$base/policy.json" > "$base/policy.new"
mv "$base/policy.new" "$base/policy.json"

podman exec "$bayes" valkey-cli --raw SAVE | grep -qx OK
podman exec "$bayes" test -f /data/dump.rdb
podman stop "$bayes" >/dev/null
[[ $(scan clean --header @"$base/request-headers" -o /dev/null -w '%{http_code}') == 503 ]]
