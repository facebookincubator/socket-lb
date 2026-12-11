#!/usr/bin/env bash

# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the GPL v2 license found in the
# LICENSE file in the root directory of this source tree.

set -euo pipefail

TAKEOVER_SERVER="$1"
TAKEOVER_PATH="socket_lb_takeover_test_$$"
OLD_LOG=""
NEW_LOG=""
OLD_PID=""
rc=""

# shellcheck disable=SC2317 # Invoked indirectly by the EXIT trap.
cleanup() {
  rc=$?
  set +e
  if [[ -n "$OLD_PID" ]] && kill -0 "$OLD_PID" 2>/dev/null; then
    kill "$OLD_PID" 2>/dev/null
    wait "$OLD_PID" 2>/dev/null
  fi
  rm -f "$OLD_LOG" "$NEW_LOG"
  exit "$rc"
}
for signal in 1 2 3 13 15; do
  eval "trap 'exit $((signal + 128))' $signal"
done
trap cleanup EXIT

PORT=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.bind(("::", 0)); print(s.getsockname()[1]); s.close()')
OLD_LOG=$(mktemp)
NEW_LOG=$(mktemp)

"$TAKEOVER_SERVER" \
  --mode=old \
  --port="$PORT" \
  --takeover_path="$TAKEOVER_PATH" \
  --timeout_ms=500 \
  --logtostderr \
  >"$OLD_LOG" 2>&1 &
OLD_PID=$!

NEW_SUCCEEDED=0
for _ in $(seq 1 50); do
  if ! kill -0 "$OLD_PID" 2>/dev/null; then
    break
  fi
  if "$TAKEOVER_SERVER" \
      --mode=new \
      --port="$PORT" \
      --takeover_path="$TAKEOVER_PATH" \
      --timeout_ms=500 \
      --logtostderr \
      >"$NEW_LOG" 2>&1; then
    NEW_SUCCEEDED=1
    break
  fi
  sleep 0.1
done

if [[ "$NEW_SUCCEEDED" -ne 1 ]]; then
  echo "The new process never received the listening socket" >&2
  cat "$OLD_LOG" "$NEW_LOG" >&2
  exit 1
fi

for _ in $(seq 1 50); do
  if ! kill -0 "$OLD_PID" 2>/dev/null; then
    wait "$OLD_PID"
    OLD_PID=""
    exit 0
  fi
  sleep 0.1
done

echo "The old process did not exit after takeover confirmation" >&2
cat "$OLD_LOG" "$NEW_LOG" >&2
exit 1
