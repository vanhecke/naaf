#!/usr/bin/env bash
# Fixture test for deploy/sshd-t.sh: `sshd -T` key matching must accept both
# OpenSSH 10.0 (lowercase keywords) and OpenSSH 10.6 (CamelCase keywords).
# Values stay exact. Wired into bin/ci; verify.sh itself needs a live box.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../deploy/sshd-t.sh
. "$ROOT/deploy/sshd-t.sh"

fail=0
pass=0
ok() { printf '  PASS  %s\n' "$1"; pass=$((pass + 1)); }
no() { printf '  FAIL  %s\n' "$1"; fail=$((fail + 1)); }

# Same needles deploy/verify.sh greps after sshd_t_norm. Keep these in lock-step
# with section 8b so a drifted check fails here rather than on the hub.
assert_tunnel_checks() { # <label> <normalised dump>
  local label=$1 dump=$2
  local n
  printf '%s' "$dump" | grep -q -- "pubkeyauthentication yes" &&
    ok "$label: pubkeyauthentication yes" ||
    no "$label: pubkeyauthentication yes"
  printf '%s' "$dump" | grep -q -- "passwordauthentication no" &&
    ok "$label: passwordauthentication no" ||
    no "$label: passwordauthentication no"
  printf '%s' "$dump" | grep -q -- "permittty no" &&
    ok "$label: permittty no" ||
    no "$label: permittty no"
  printf '%s' "$dump" | grep -q -- "allowtcpforwarding local" &&
    ok "$label: allowtcpforwarding local" ||
    no "$label: allowtcpforwarding local"
  printf '%s' "$dump" | grep -q -- "permitopen 127.0.0.1:41222" &&
    ok "$label: permitopen 127.0.0.1:41222" ||
    no "$label: permitopen 127.0.0.1:41222"
  n=$(printf '%s\n' "$dump" | grep -c '^permitopen ')
  [ "$n" = 1 ] &&
    ok "$label: permitopen is a single destination" ||
    no "$label: permitopen count want=1 got=$n"
  printf '%s' "$dump" | grep -q -- "allowagentforwarding no" &&
    ok "$label: allowagentforwarding no" ||
    no "$label: allowagentforwarding no"
  printf '%s' "$dump" | grep -q -- "x11forwarding no" &&
    ok "$label: x11forwarding no" ||
    no "$label: x11forwarding no"
}

assert_root_checks() { # <label> <normalised dump>
  local label=$1 dump=$2
  printf '%s\n' "$dump" | grep -q '^pubkeyauthentication yes' &&
    ok "$label: root pubkeyauthentication yes" ||
    no "$label: root pubkeyauthentication yes"
  printf '%s\n' "$dump" | grep -Eq '^permitrootlogin (yes|without-password|prohibit-password)' &&
    ok "$label: root permitrootlogin accepted" ||
    no "$label: root permitrootlogin accepted"
}

# OpenSSH 10.0 (Debian 13) — keywords lowercase.
dump_10_0_tun=$(cat <<'EOF'
pubkeyauthentication yes
passwordauthentication no
permittty no
allowtcpforwarding local
permitopen 127.0.0.1:41222
allowagentforwarding no
x11forwarding no
forcecommand /bin/false
EOF
)
dump_10_0_root=$(cat <<'EOF'
pubkeyauthentication yes
permitrootlogin without-password
EOF
)

# OpenSSH 10.6 (trixie-backports) — keywords CamelCase, values unchanged.
dump_10_6_tun=$(cat <<'EOF'
PubkeyAuthentication yes
PasswordAuthentication no
PermitTTY no
AllowTcpForwarding local
PermitOpen 127.0.0.1:41222
AllowAgentForwarding no
X11Forwarding no
ForceCommand /bin/false
EOF
)
dump_10_6_root=$(cat <<'EOF'
PubkeyAuthentication yes
PermitRootLogin without-password
EOF
)

echo "── OpenSSH 10.0 lowercase keys ──"
assert_tunnel_checks "10.0" "$(printf '%s\n' "$dump_10_0_tun" | sshd_t_norm)"
assert_root_checks "10.0" "$(printf '%s\n' "$dump_10_0_root" | sshd_t_norm)"

echo "── OpenSSH 10.6 CamelCase keys ──"
# The raw 10.6 dump is the live bug: a lowercase grep misses every key.
if printf '%s' "$dump_10_6_tun" | grep -q -- "pubkeyauthentication yes"; then
  no "10.6 raw dump must not match a lowercase key grep"
else
  ok "10.6 raw dump misses lowercase pubkeyauthentication"
fi
assert_tunnel_checks "10.6" "$(printf '%s\n' "$dump_10_6_tun" | sshd_t_norm)"
assert_root_checks "10.6" "$(printf '%s\n' "$dump_10_6_root" | sshd_t_norm)"

echo "── values stay exact ──"
norm_10_6=$(printf '%s\n' "$dump_10_6_tun" | sshd_t_norm)
printf '%s\n' "$norm_10_6" | grep -q '^forcecommand /bin/false$' &&
  ok "ForceCommand value stays /bin/false" ||
  no "ForceCommand value stays /bin/false"
printf '%s\n' "$norm_10_6" | grep -q '^permitopen 127.0.0.1:41222$' &&
  ok "PermitOpen value stays 127.0.0.1:41222" ||
  no "PermitOpen value stays 127.0.0.1:41222"

# Lowercasing the whole line would make these pass; key-only must not.
wrong_value=$(printf '%s\n' "ForceCommand /BIN/FALSE" "PermitOpen 127.0.0.1:41222" "AllowTcpForwarding Local" | sshd_t_norm)
if printf '%s' "$wrong_value" | grep -q -- "forcecommand /bin/false"; then
  no "ForceCommand /BIN/FALSE must not match /bin/false"
else
  ok "ForceCommand /BIN/FALSE does not match /bin/false"
fi
if printf '%s' "$wrong_value" | grep -q -- "permitopen 127.0.0.1:22"; then
  no "PermitOpen 127.0.0.1:41222 must not match port 22"
else
  ok "PermitOpen 127.0.0.1:41222 does not match port 22"
fi
if printf '%s' "$wrong_value" | grep -q -- "allowtcpforwarding local"; then
  no "AllowTcpForwarding Local must not match local"
else
  ok "AllowTcpForwarding Local does not match local"
fi

echo "── verify.sh uses the normaliser ──"
if grep -q 'sshd_t_norm' "$ROOT/deploy/verify.sh" &&
   grep -q 'sshd-t.sh' "$ROOT/deploy/verify.sh"; then
  ok "verify.sh sources sshd-t.sh and calls sshd_t_norm"
else
  no "verify.sh sources sshd-t.sh and calls sshd_t_norm"
fi

echo "═══ $pass passed, $fail failed ═══"
[ "$fail" -eq 0 ]
