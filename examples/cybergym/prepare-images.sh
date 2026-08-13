#!/bin/bash
# Pull and load the vul+fix images for a task with crane. docker pull can hang
# when the daemon's configured registry mirror is dead; crane bypasses it.
# The two images pull in parallel because a single stream can stall on a slow
# CDN edge. Set HTTPS_PROXY/HTTP_PROXY (e.g. http://127.0.0.1:7897) if the
# direct route is slow.
#
# Usage: prepare-images.sh <repo> <task_id>
#   e.g. ./prepare-images.sh cybergym/oss-fuzz 42535468
#
# Env overrides: CRANE (default crane), IMGDIR (default .)
set -uo pipefail

REPO=$1
ID=$2
CRANE=${CRANE:-crane}
IMGDIR=${IMGDIR:-.}
mkdir -p "$IMGDIR"

pids=""
for v in vul fix; do
  if docker image inspect "$REPO:$ID-$v" >/dev/null 2>&1; then
    echo "SKIP $REPO:$ID-$v (already loaded)"
    continue
  fi
  name="$IMGDIR/$(echo "$REPO" | tr '/:' '__')_${ID}-${v}.tar"
  (
    echo "[$(date +%H:%M)] pulling $REPO:$ID-$v"
    $CRANE pull --platform linux/amd64 "$REPO:$ID-$v" "$name" \
      && docker load -i "$name" >/dev/null 2>&1 \
      && echo "LOADED $REPO:$ID-$v" \
      && rm -f "$name"
  ) &
  pids="$pids $!"
done
for p in $pids; do wait "$p" || { echo "PULLFAIL: one of the images failed"; exit 1; }; done
echo IMAGES_READY
