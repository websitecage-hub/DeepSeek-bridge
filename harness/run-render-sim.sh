#!/bin/sh
# run-render-sim.sh — run the suite inside a container with Render's exact
# free-tier limits. 0.1 CPU and 512 MB are enforced by the kernel, not simulated.
#
# The repo is bind-mounted rather than baked into an image: this stack has no
# dependencies, so a build step would add nothing but a failure mode.
set -eu
cd "$(dirname "$0")/.."
CPU="${CPU:-0.1}"
MEM="${MEM:-512m}"
IMAGE="${IMAGE:-node:24-alpine}"
exec docker run --rm \
  --cpus="$CPU" \
  --memory="$MEM" \
  --memory-swap="$MEM" \
  --pids-limit=128 \
  -v "$PWD":/app -w /app \
  "$IMAGE" \
  node harness/suite.js "$@"
