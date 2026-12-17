#!/usr/bin/env bash
# Собирает образ rpf:jazzy. Если задан HTTPS_PROXY и есть свой CA, передаёт их в сборку.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
ca="${RPF_EXTRA_CA:-}"
: > "$here/docker/extra-ca.crt"
if [ -n "$ca" ] && [ -f "$ca" ]; then cp "$ca" "$here/docker/extra-ca.crt"; fi
args=()
for v in HTTPS_PROXY HTTP_PROXY https_proxy http_proxy NO_PROXY no_proxy; do
  if [ -n "${!v:-}" ]; then args+=(--build-arg "$v=${!v}"); fi
done
docker build --network host "${args[@]}" -t rpf:jazzy "$here/docker"
: > "$here/docker/extra-ca.crt"
