#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
image=$1
work=$2
cd "$work"
name=rspamd.ns8-ci.test
modules=()
repo=
cleanup() {
    status=$?
    if ((status)); then
        for id in "${modules[@]}"; do
            runagent -m "$id" systemctl --user status rspamd.service rspamd-gateway.service --no-pager >&2 || true
            runagent -m "$id" podman ps -a >&2 || true
            journalctl -t "agent@$id" --no-pager -n 35 >&2 || true
        done
    fi
    for id in "${modules[@]}"; do
        if [[ -n $(owner "$id") ]]; then
            remove-module --no-preserve "$id" >/dev/null || status=1
            [[ $(redis-cli --raw EXISTS "module/$id/srv/tcp/rspamd-scan") == 0 ]] || status=1
        fi
    done
    if [[ -n "$repo" ]]; then
        api cluster/remove-backup-repository "{\"id\":\"$repo\"}" >/dev/null || status=1
    fi
    sed -i '/ # rspamd-ci-fixture$/d' /etc/hosts
    rm -rf -- "$work"
    exit "$status"
}
trap cleanup EXIT
trap 'printf "Lifecycle failed at line %s\n" "$LINENO" >&2' ERR

api() { api-cli run "$1" --data "$2"; }
install() {
    local request
    request=$(jq -cn --arg image "$image" '{image:$image,node:1}')
    api cluster/add-module "$request" | jq -er '.module_id'
}
cfg() { api "module/$1/get-configuration" '{}'; }
owner() { redis-cli --raw HGET cluster/module_uuid "$1"; }
local_secret() { runagent -m "$1" scanner-control secrets "$2"; }

provider=$(install)
modules+=("$provider")
first=$(install)
modules+=("$first")
second=$(install)
modules+=("$second")
uuid=$(owner "$provider")
mesh=$(redis-cli --raw HGET node/1/vpn ip_address)
printf '%s %s # rspamd-ci-fixture\n' "$mesh" "$name" >> /etc/hosts

config=$(cfg "$provider")
jq -e '.ready == false and .endpoint == "" and .consumers == []' <<<"$config"
[[ $(redis-cli --raw EXISTS "module/$provider/srv/tcp/rspamd-scan") == 0 ]]
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$name" -addext "subjectAltName=DNS:$name" -days 1 -out ca.pem -keyout tls.key 2>/dev/null
jq -n --rawfile certificate ca.pem --rawfile private_key tls.key --rawfile ca ca.pem \
    '{certificate:$certificate,private_key:$private_key,ca:$ca}' | local_secret "$provider" tls

api "module/$provider/configure-module" \
    "{\"tls_name\":\"$name\",\"max_bytes\":10485760,\"av_mode\":\"off\",\"av_uuids\":[],\"activate_tls\":true}"
port=$(redis-cli --raw HGET "module/$provider/srv/tcp/rspamd-scan" port)
[[ -n "$port" ]]
[[ $(redis-cli --raw HGET "module/$provider/srv/tcp/rspamd-scan" host) == "$mesh" ]]
[[ $(redis-cli --raw HGET "module/$provider/srv/tcp/rspamd-scan" module_uuid) == "$uuid" ]]
ss -ltnH "( sport = :$port )" | grep -F "$mesh:$port"
! ss -ltnH "( sport = :11333 or sport = :11334 or sport = :6379 )" | grep -E "($mesh:|0\.0\.0\.0:|\*:)(11333|11334)"

grant() {
    local consumer=$1 target=$2 header=$3 digest
    openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$header.token"
    { printf 'Password: '; cat "$header.token"; printf '\n'; } > "$header"
    digest=$(sha256sum "$header.token" | cut -d' ' -f1)
    printf '{"consumer_module_id":"%s","consumer_module_uuid":"%s","token_sha256":"%s"}\n' \
        "$consumer" "$(owner "$consumer")" "$digest" | local_secret "$target" authorize
}

scan() {
    curl --silent --show-error --noproxy '*' --max-time 5 --cacert ca.pem \
        --header 'Content-Type: application/octet-stream' --data-binary @clean.eml \
        "$@" "https://$name:$port/checkv2"
}
code() { scan -o /dev/null -w '%{http_code}' "$@"; }
ready() {
    for _ in $(seq 1 40); do
        if cfg "$1" | jq -e '.ready and .worker_ready' >/dev/null; then return; fi
        sleep 2
    done
    return 1
}
ready "$provider"
[[ $(code) == 401 ]]
printf 'Password: invalid\n' > wrong.h
[[ $(code --header @wrong.h) == 401 ]]
grant "$first" "$provider" first.h
grant "$second" "$provider" second.h
scan --fail --header @first.h | jq -e '.is_skipped == false and (.score | type == "number")'
[[ $(code --header @second.h) == 200 ]]
grant "$first" "$provider" rotated.h
[[ $(code --header @first.h) == 401 ]]
[[ $(code --header @rotated.h) == 200 ]]
[[ $(code --header @second.h) == 200 ]]
printf '{"consumer_module_uuid":"%s"}\n' "$(owner "$first")" | local_secret "$provider" revoke
[[ $(code --header @rotated.h) == 401 ]]
[[ $(code --header @second.h) == 200 ]]
cfg "$provider" | jq -e '.consumers | length == 1 and all(.[]; has("verifier") | not)'
runagent -m "$provider" export-metrics | grep '^rspamd_ready 1$'
runagent -m "$provider" podman exec rspamd-bayes valkey-cli SET ci:restore persistent >/dev/null

echo Testing forced in-place update
api cluster/update-module "$(jq -cn --arg id "$provider" --arg image "$image" \
    '{module_url:$image,instances:[$id],force:true}')"
ready "$provider"
[[ $(redis-cli --raw HGET "module/$provider/srv/tcp/rspamd-scan" port) == "$port" ]]
[[ $(code --header @rotated.h) == 401 ]]
[[ $(code --header @second.h) == 200 ]]
[[ $(runagent -m "$provider" podman exec rspamd-bayes valkey-cli --raw GET ci:restore) == persistent ]]

echo Testing clone isolation
clone=$(api cluster/clone-module "{\"module\":\"$provider\",\"node\":1,\"replace\":false}" | jq -er '.module_id')
modules+=("$clone")
[[ $(owner "$clone") != "$uuid" ]]
cfg "$clone" | jq -e '.consumers == [] and .endpoint == "" and .ready == false'
[[ $(redis-cli --raw EXISTS "module/$clone/srv/tcp/rspamd-scan") == 0 ]]
ready "$provider"

echo Testing snapshot restore without inherited grants
backup_url=$(api cluster/list-cluster-backup-endpoints '{}' | jq -er '.endpoints[0].url')
repo=$(api cluster/add-backup-repository "$(jq -cn --arg url "$backup_url" \
    '{name:"rspamd-fixture",provider:"cluster",url:$url,password:"",parameters:{}}')" | jq -er '.id')
job=$(api cluster/add-backup "{\"name\":\"rspamd-fixture\",\"repository\":\"$repo\",\"schedule\":\"daily\",\"retention\":1,\"instances\":[\"$provider\"],\"enabled\":true}" | jq -er 'select(type == "number" and . >= 1)')
api cluster/run-backup "{\"id\":$job}"
snapshot=""
for _ in $(seq 1 45); do
    if snapshot=$(api cluster/read-backup-snapshots "{\"repository\":\"$repo\",\"path\":\"rspamd/$uuid\"}" | jq -er '.[-1].id'); then break; fi
    sleep 2
done
[[ -n "$snapshot" ]]
remove-module --no-preserve "$provider"
[[ $(redis-cli --raw EXISTS "module/$provider/srv/tcp/rspamd-scan") == 0 ]]
restored=$(api cluster/restore-module "{\"repository\":\"$repo\",\"path\":\"rspamd/$uuid\",\"snapshot\":\"$snapshot\",\"node\":1,\"replace\":false}" | jq -er '.module_id')
modules+=("$restored")
ready "$restored"
port=$(redis-cli --raw HGET "module/$restored/srv/tcp/rspamd-scan" port)
[[ $(code --header @second.h) == 401 ]]
[[ $(runagent -m "$restored" podman exec rspamd-bayes valkey-cli --raw GET ci:restore) == persistent ]]
grant "$second" "$restored" restored.h
[[ $(code --header @restored.h) == 200 ]]
echo Scanner lifecycle passed
