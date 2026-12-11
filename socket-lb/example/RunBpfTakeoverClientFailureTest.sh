#!/usr/bin/env bash

# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the GPL v2 license found in the
# LICENSE file in the root directory of this source tree.

set -euo pipefail

BPF_TAKEOVER_EXAMPLE="$1"

if "$BPF_TAKEOVER_EXAMPLE" \
  --mode=client \
  --port=0 \
  --client_duration_sec=1 \
  --logtostderr; then
  echo "Client mode unexpectedly succeeded without a server" >&2
  exit 1
else
  CLIENT_RC=$?
fi

if [[ "$CLIENT_RC" -ne 1 ]]; then
  echo "Client mode exited with $CLIENT_RC instead of 1" >&2
  exit 1
fi
