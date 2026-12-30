#!/usr/bin/env bash
# Normalise `sshd -T` so key matches work on OpenSSH 10.0 and 10.6 alike.
# Sourced by deploy/verify.sh and by test/sshd_t_verify.sh — not executed.
#
# OpenSSH 10.0 prints keywords lowercase (`pubkeyauthentication yes`).
# OpenSSH 10.6 prints them CamelCase (`PubkeyAuthentication yes`). Keywords
# are case-insensitive; arguments are case-sensitive, so only the first
# field is lowercased. Values such as `/bin/false` and `127.0.0.1:443`
# stay exact.
sshd_t_norm() {
  awk '{ $1 = tolower($1); print }'
}
