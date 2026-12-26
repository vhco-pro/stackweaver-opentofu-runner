# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
#
# The managed host of the engine tests (engine_integration_test.go). `make test-ansible-engine` builds
# it and starts it twice on a private network: as `su`, where conn may not use sudo and becomes another
# account only with that account's password, and as `sudo`, where conn's own password lets it sudo.
#
# The passwords below are test values that open nothing else.
FROM debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

# acl lets Ansible hand a module file from one unprivileged account to another.
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server python3 sudo acl \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd \
    && for user in conn app ops; do useradd --create-home --shell /bin/bash "$user" && echo "$user:$user-pass" | chpasswd; done

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["sh", "/entrypoint.sh"]
