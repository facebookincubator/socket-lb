/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

// Key for the wildcard VIP sockmap — just the VIP IP address, no port.
struct sk_lookup_key {
  union {
    __be32 vip_addr;
    __be32 vip6_addr[4]; /* 16 bytes */
  };
};

// Stats for keeping track of SK_LOOKUP events.
struct sk_lookup_stats {
  __u64 packets_redirected;
  __u64 packets_missed;
  __u64 assign_errors;
  __u64 cidr_redirected;
};
