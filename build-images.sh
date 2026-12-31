#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

image="${REPOBASE:-ghcr.io/geniusdynamics}/rspamd"
module=$(buildah from scratch)
builder=""
node=""
cleanup() {
    buildah rm "$module"
    if [[ -n "$builder" ]]; then buildah rm "$builder"; fi
    if [[ -n "$node" ]]; then buildah rm "$node"; fi
}
trap cleanup EXIT

# Keep the compiled gateway on the module host. Only the two pinned engines
# need containers; the worker socket is private to the module user.
builder=$(buildah from docker.io/library/golang:1.27.4)
buildah copy "$builder" gateway /src
buildah run --workingdir /src --env CGO_ENABLED=0 "$builder" \
    go build -trimpath -o /out/rspamd-scan-gateway .
buildah copy --from "$builder" "$module" /out/rspamd-scan-gateway /imageroot/bin/

node=$(buildah from -v "$PWD:/usr/src:Z" docker.io/library/node:26.13.1-slim)
buildah run --workingdir /usr/src/ui --env NODE_OPTIONS=--openssl-legacy-provider "$node" \
    sh -c 'npm exec --yes --package=corepack@0.36.0 -- corepack yarn install --immutable &&
           npm exec --yes --package=corepack@0.36.0 -- corepack yarn build'
buildah add "$module" imageroot /imageroot
buildah add "$module" ui/dist /ui
buildah config --entrypoint=/ \
    --label="org.nethserver.authorizations=node:portsadm" \
    --label="org.nethserver.tcp-ports-demand=1" \
    --label="org.nethserver.rootfull=0" \
    --label="org.nethserver.min-core=3.20.1" \
    --label="org.nethserver.volumes=rspamd-bayes" \
    --label="org.nethserver.images=docker.io/rspamd/rspamd:4.3.5 docker.io/valkey/valkey:9.2.2-alpine" \
    "$module"
buildah commit "$module" "$image"

if [[ -n "${CI:-}" ]]; then
    printf 'images=%s\n' "${image,,}" >> "$GITHUB_OUTPUT"
else
    printf 'Built %s\n' "$image"
fi
