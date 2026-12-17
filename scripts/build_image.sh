#!/usr/bin/env bash
# Собирает образ rpf:<дистрибутив> (по умолчанию jazzy). Если задан HTTPS_PROXY и есть свой CA, передаёт их в сборку.
# Версии rmw для kilted и lyrical взяты из rosdistro (декабрь 2026).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
ca="${RPF_EXTRA_CA:-}"
: > "$here/docker/extra-ca.crt"
if [ -n "$ca" ] && [ -f "$ca" ]; then cp "$ca" "$here/docker/extra-ca.crt"; fi
distro="${1:-jazzy}"
args=(--build-arg "ROS_DISTRO=$distro")
case "$distro" in
  kilted)  args+=(--build-arg CYCLONEDDS_TAG=0.10.5 --build-arg RMW_CYCLONEDDS_TAG=4.0.4
                  --build-arg RMW_ZENOH_TAG=0.6.10 --build-arg AMENT_CMAKE_TAG=2.7.6) ;;
  lyrical) args+=(--build-arg CYCLONEDDS_TAG=11.0.1 --build-arg RMW_CYCLONEDDS_TAG=4.1.7
                  --build-arg RMW_ZENOH_TAG=0.10.9 --build-arg AMENT_CMAKE_TAG=2.8.10) ;;
esac
for v in HTTPS_PROXY HTTP_PROXY https_proxy http_proxy NO_PROXY no_proxy; do
  if [ -n "${!v:-}" ]; then args+=(--build-arg "$v=${!v}"); fi
done
docker build --network host "${args[@]}" -t "rpf:$distro" "$here/docker"
: > "$here/docker/extra-ca.crt"
