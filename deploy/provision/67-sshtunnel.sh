#!/usr/bin/env bash
# Optional WireGuard-over-SSH transport. No-op unless NAAF_SSHTUNNEL_ENABLED=1.
# Depends on wstunnel: the client SSH-forwards to 127.0.0.1:$NAAF_WSTUNNEL_PORT
# and naaf-wstunnel unwraps the datagrams. Does not touch /etc/nftables.conf —
# tcp/22 is already open.
#
# sshd changes are a drop-in only. Validate with sshd -t before reload, reload
# (never restart), and roll the drop-in back if either step fails, so a bad
# file cannot lock root out.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=00-lib.sh
source "$DIR/00-lib.sh"
require_root

: "${NAAF_SSHTUNNEL_ENABLED:=0}"
: "${NAAF_SSHTUNNEL_USER:=naaf-tunnel}"
: "${NAAF_WSTUNNEL_ENABLED:=0}"
: "${NAAF_WSTUNNEL_PORT:=443}"

DROPIN=/etc/ssh/sshd_config.d/98-naaf-sshtunnel.conf
AUTH_CMD=/usr/local/sbin/naaf-authorized-keys
USER_NAME="$NAAF_SSHTUNNEL_USER"

reload_sshd() {
  sshd -t || return 1
  # reload, never restart: restart drops every live session, including the
  # one running this deploy.
  systemctl reload ssh
}

install_dropin() {
  local tmp bak=""
  tmp="$(mktemp)"
  cat >"$tmp" <<EOF
# Managed by deploy/provision/67-sshtunnel.sh. Do not edit by hand.
# Restricted tunnel user: local forwards to the loopback wstunnel port only.
Match User $USER_NAME
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication yes
    AuthorizedKeysFile none
    AuthorizedKeysCommand $AUTH_CMD %u %t %k
    AuthorizedKeysCommandUser $NAAF_USER
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:$NAAF_WSTUNNEL_PORT
    PermitListen none
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    PermitTunnel no
    PermitUserRC no
    ForceCommand /bin/false
    GatewayPorts no
EOF
  if [ -f "$DROPIN" ]; then
    bak="$(mktemp)"
    cp -a "$DROPIN" "$bak"
  fi
  install -o root -g root -m 0644 "$tmp" "$DROPIN"
  rm -f "$tmp"
  if ! reload_sshd; then
    log "sshd rejected the tunnel drop-in — rolling back"
    if [ -n "$bak" ]; then
      mv "$bak" "$DROPIN"
    else
      rm -f "$DROPIN"
    fi
    reload_sshd || true
    die "sshd -t or reload failed after writing $DROPIN — drop-in rolled back"
  fi
  [ -n "$bak" ] && rm -f "$bak"
  return 0
}

remove_dropin() {
  [ -f "$DROPIN" ] || return 0
  local bak
  bak="$(mktemp)"
  cp -a "$DROPIN" "$bak"
  rm -f "$DROPIN"
  if ! reload_sshd; then
    log "sshd reload failed after removing the tunnel drop-in — restoring it"
    mv "$bak" "$DROPIN"
    reload_sshd || true
    die "sshd -t or reload failed after removing $DROPIN — drop-in restored"
  fi
  rm -f "$bak"
}

if [ "$NAAF_SSHTUNNEL_ENABLED" != "1" ]; then
  log "NAAF_SSHTUNNEL_ENABLED is not 1 — skipping the SSH tunnel transport"
  remove_dropin
  if [ -x "$AUTH_CMD" ]; then
    log "removing $AUTH_CMD"
    rm -f "$AUTH_CMD"
  fi
  # The user stays: deleting a system account that sshd may still mention is
  # how a disable path becomes a lockout. The drop-in is gone, so the user
  # cannot authenticate.
  exit 0
fi

if [ "$NAAF_WSTUNNEL_ENABLED" != "1" ]; then
  die "NAAF_SSHTUNNEL_ENABLED=1 needs NAAF_WSTUNNEL_ENABLED=1 — the SSH transport forwards to the hub wstunnel listener"
fi

case "$NAAF_WSTUNNEL_PORT" in
  "" | *[!0-9]*) die "NAAF_WSTUNNEL_PORT must be numeric, got '$NAAF_WSTUNNEL_PORT'" ;;
esac
case "$USER_NAME" in
  "" | *[!a-z0-9_-]* | [!a-z_]* ) die "NAAF_SSHTUNNEL_USER is malformed: '$USER_NAME'" ;;
esac

log "restricted tunnel user $USER_NAME"
getent group "$USER_NAME" >/dev/null || addgroup --system "$USER_NAME"
getent passwd "$USER_NAME" >/dev/null ||
  adduser --system --ingroup "$USER_NAME" --home /var/empty --no-create-home \
    --shell /usr/sbin/nologin --disabled-password "$USER_NAME"
# Keep the account locked and the shell nologin even on a re-run that found
# an existing user.
usermod --shell /usr/sbin/nologin --home /var/empty "$USER_NAME"
passwd -l "$USER_NAME" >/dev/null

log "installing $AUTH_CMD"
install -o root -g root -m 0755 "$REPO_ROOT/bin/naaf-authorized-keys" "$AUTH_CMD"

log "installing $DROPIN"
install_dropin

log "SSH tunnel transport enabled: $USER_NAME may forward only to 127.0.0.1:$NAAF_WSTUNNEL_PORT"
