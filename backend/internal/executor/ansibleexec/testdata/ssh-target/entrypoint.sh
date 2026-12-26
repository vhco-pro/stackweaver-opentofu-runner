#!/bin/sh
# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
# entrypoint.sh su|sudo: how conn may escalate on this host.
set -eu
case "${1:-}" in
  su) ;;
  sudo) echo 'conn ALL=(ALL) ALL' > /etc/sudoers.d/conn && chmod 0440 /etc/sudoers.d/conn ;;
  *) echo "usage: entrypoint.sh su|sudo" >&2; exit 2 ;;
esac
exec /usr/sbin/sshd -D -e
