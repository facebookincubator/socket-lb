/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include "socket-lb/flags.h"

#include <gflags/gflags.h>
DEFINE_bool(
    sklb_dont_pin_bpf_maps,
    false,
    "Disable BPF map pinning at the configured path.");
DEFINE_bool(
    sklb_find_bpf_maps_by_name,
    false,
    "Allow fallback to host-wide BPF map lookup by name. This is unsafe in "
    "shared environments and should only be used when map names are known to "
    "be unique.");
DEFINE_bool(
    sklb_enable_bpf_batch_ops,
    false,
    "If specified, sklb uses batch ops to update bpf maps on supported kernels.");

DEFINE_bool(set_rlimit_memlock, true, "Set rlimit for memlock");

DEFINE_uint64(
    takeover_timeout,
    15,
    "seconds to wait for confirmation from new process");
