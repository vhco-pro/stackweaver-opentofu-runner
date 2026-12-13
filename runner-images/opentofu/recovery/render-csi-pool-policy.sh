#!/bin/sh
# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
set -eu

# Write a node-specific AppArmor policy for the requested immutable slot names.
# The node administrator compiles and loads the resulting policy.
if [ "$#" -lt 2 ]; then
  printf '%s\n' 'Usage: render-csi-pool-policy.sh PROFILE_PREFIX slot-NN [slot-NN ...]' >&2
  exit 2
fi
prefix=$1
shift
case "$prefix" in
  ''|*[!a-z0-9-]*|-*|*-) exit 2 ;;
esac
[ "${#prefix}" -le 96 ] || exit 2
slots=' '
for slot; do
  case "$slot" in slot-0[0-9]|slot-1[0-9]|slot-2[0-3]) ;; *) exit 2 ;; esac
  case "$slots" in *" $slot "*) exit 2 ;; esac
  slots="$slots$slot "
done
packaged=$(dirname "$0")/stackweaver-recovery-oci
awk -v prefix="$prefix" -v slots="$slots" '
BEGIN {
  count = split(slots, slot, " ")
  root = "/var/lib/stackweaver-recovery/pool/"
  libexec = "/usr/local/libexec/stackweaver-recovery/pool/"
}
/^profile stackweaver-oci-engine / { profiles = 1 }
profiles { body = body $0 "\n"; next }
/@\{SW_OCI_ENGINE\} mrPx ->/ {
  for (i = 1; i <= count; i++) {
    name = slot[i]
    printf "  %s%s/tofu mrPx -> %s-supervisor//&%s-%s-engine,\n", libexec, name, prefix, prefix, name
    printf "  %s%s/work/**/.opentofu-data-*/providers/**/terraform-provider-* mrix,\n", root, name
  }
  next
}
/deny @\{SW_OCI_ENGINE\} x/ {
  print "  deny " libexec "**/tofu x,"
}
{ gsub(/stackweaver-oci-/, prefix "-"); print }
END {
  for (i = 1; i <= count; i++) {
    policy = body
    name = slot[i]
    gsub(/@\{SW_OCI_WORK\}/, root name "/work", policy)
    gsub(/@\{SW_OCI_ENGINE\}/, libexec name "/tofu", policy)
    gsub(/stackweaver-oci-engine/, prefix "-" name "-engine", policy)
    gsub(/stackweaver-oci-descendant/, prefix "-" name "-descendant", policy)
    gsub(/stackweaver-oci-supervisor/, prefix "-supervisor", policy)
    print policy
  }
}
' "$packaged"
