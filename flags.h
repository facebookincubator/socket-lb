/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <gflags/gflags.h>

DECLARE_bool(sklb_dont_pin_bpf_maps);
DECLARE_bool(sklb_find_bpf_maps_by_name);
DECLARE_bool(sklb_enable_bpf_batch_ops);
DECLARE_bool(set_rlimit_memlock);
DECLARE_uint64(takeover_timeout);
