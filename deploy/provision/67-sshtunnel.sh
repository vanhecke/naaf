#!/usr/bin/env bash
# Optional WireGuard-over-SSH transport. No-op unless NAAF_SSHTUNNEL_ENABLED=1.
# The client SSH-forwards to 127.0.0.1:$NAAF_SSHTUNNEL_RELAY_PORT, where
# naaf-udp2tcp (tcp2udp) unwraps Mullvad udp-over-tcp frames onto the kernel
# WireGuard listener. Does not touch /etc/nftables.conf — tcp/22 is already
# open, and the relay binds loopback only.
#
# sshd changes are a drop-in only. Validate with sshd -t before reload, reload
# (never restart), and roll the drop-in back if either step fails, so a bad
# file cannot lock root out.
#
# The relay binary is built from a pinned git tag whose commit SHA is asserted
# after checkout. GitHub's generated source archives are not byte-stable, so a
# pinned sha256 of the tarball would be a time bomb — the same reason
# 60-certs.sh pins acme.sh by tag AND commit. There is no GitHub release asset
# to fetch the way 65-wstunnel fetches wstunnel.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=00-lib.sh
source "$DIR/00-lib.sh"
require_root

: "${NAAF_SSHTUNNEL_ENABLED:=0}"
: "${NAAF_SSHTUNNEL_USER:=naaf-tunnel}"
: "${NAAF_SSHTUNNEL_RELAY_PORT:=41222}"
: "${NAAF_UDP2TCP_VERSION:=0.4.0}"
: "${NAAF_LISTEN_PORT:=51820}"

DROPIN=/etc/ssh/sshd_config.d/98-naaf-sshtunnel.conf
AUTH_CMD=/usr/local/sbin/naaf-authorized-keys
USER_NAME="$NAAF_SSHTUNNEL_USER"
UNIT=/etc/systemd/system/naaf-udp2tcp.service
TCP2UDP=/usr/local/bin/tcp2udp
UDP2TCP=/usr/local/bin/udp2tcp
# Annotated tag v0.4.0 peeled to this commit. Bump both with the version.
UDP2TCP_COMMIT=458100e8abfa51c54c076b523096d694691600b9

tmp="" unit_tmp=""
cleanup() {
  [ -n "$tmp" ] && rm -rf "$tmp"
  [ -n "$unit_tmp" ] && rm -f "$unit_tmp"
  return 0
}
trap cleanup EXIT

reload_sshd() {
  sshd -t || return 1
  # reload, never restart: restart drops every live session, including the
  # one running this deploy.
  systemctl reload ssh
}

install_dropin() {
  local tmpf bak=""
  tmpf="$(mktemp)"
  cat >"$tmpf" <<EOF
# Managed by deploy/provision/67-sshtunnel.sh. Do not edit by hand.
# Restricted tunnel user: local forwards to the loopback udp-over-tcp relay only.
Match User $USER_NAME
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication yes
    AuthorizedKeysFile none
    AuthorizedKeysCommand $AUTH_CMD %u %t %k
    AuthorizedKeysCommandUser $NAAF_USER
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:$NAAF_SSHTUNNEL_RELAY_PORT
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
  install -o root -g root -m 0644 "$tmpf" "$DROPIN"
  rm -f "$tmpf"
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

stop_relay() {
  systemctl disable --now naaf-udp2tcp 2>/dev/null || true
  if [ -f "$UNIT" ]; then
    log "removing $UNIT"
    rm -f "$UNIT"
    systemctl daemon-reload
  fi
}

install_udp2tcp() {
  local ver="$NAAF_UDP2TCP_VERSION"
  [ -n "$ver" ] || die "NAAF_UDP2TCP_VERSION is empty — pin a version, it is not resolved"
  case "$ver" in
    *[!0-9A-Za-z._-]*) die "NAAF_UDP2TCP_VERSION is malformed: '$ver'" ;;
  esac

  # grep -w so 0.4.0 does not also accept a future 0.4.01. clap's --version
  # prints `tcp2udp 0.4.0`.
  if [ -x "$TCP2UDP" ] && "$TCP2UDP" --version 2>/dev/null | grep -qw "$ver"; then
    log "$("$TCP2UDP" --version) already installed"
    return 0
  fi

  export DEBIAN_FRONTEND=noninteractive
  if ! command -v cargo >/dev/null || ! command -v rustc >/dev/null; then
    log "installing cargo and rustc to build udp-over-tcp $ver"
    apt-get update
    apt-get install -y --no-install-recommends cargo rustc
  fi
  command -v cargo >/dev/null || die "cargo is not on PATH after install"
  command -v git >/dev/null || die "git is required to fetch udp-over-tcp"

  tmp="$(mktemp -d)"
  log "cloning mullvad/udp-over-tcp v$ver"
  git clone --depth 1 --branch "v$ver" \
    https://github.com/mullvad/udp-over-tcp.git "$tmp/src"
  local got
  got="$(git -C "$tmp/src" rev-parse HEAD)"
  [ "$got" = "$UDP2TCP_COMMIT" ] ||
    die "udp-over-tcp v$ver resolved to $got, not the pinned $UDP2TCP_COMMIT — refusing to build"

  log "building tcp2udp and udp2tcp (release, --features clap)"
  # --locked uses the crate's Cargo.lock. --features clap is required: both
  # bins set required-features = ["clap"] in Cargo.toml. The README documents
  # the CLI, not an install line.
  (cd "$tmp/src" && cargo build --release --locked --features clap --bins)
  [ -x "$tmp/src/target/release/tcp2udp" ] || die "cargo did not produce tcp2udp"
  [ -x "$tmp/src/target/release/udp2tcp" ] || die "cargo did not produce udp2tcp"
  install -o root -g root -m 0755 "$tmp/src/target/release/tcp2udp" "$TCP2UDP"
  install -o root -g root -m 0755 "$tmp/src/target/release/udp2tcp" "$UDP2TCP"
  "$TCP2UDP" --version 2>/dev/null | grep -qw "$ver" ||
    die "installed tcp2udp is not version $ver"
  log "$("$TCP2UDP" --version)"
}

if [ "$NAAF_SSHTUNNEL_ENABLED" != "1" ]; then
  log "NAAF_SSHTUNNEL_ENABLED is not 1 — skipping the SSH tunnel transport"
  stop_relay
  remove_dropin
  if [ -x "$AUTH_CMD" ]; then
    log "removing $AUTH_CMD"
    rm -f "$AUTH_CMD"
  fi
  # The user stays: deleting a system account that sshd may still mention is
  # how a disable path becomes a lockout. The drop-in is gone, so the user
  # cannot authenticate. The binaries stay too, same as wstunnel's.
  exit 0
fi

case "$NAAF_SSHTUNNEL_RELAY_PORT" in
  "" | *[!0-9]*) die "NAAF_SSHTUNNEL_RELAY_PORT must be numeric, got '$NAAF_SSHTUNNEL_RELAY_PORT'" ;;
esac
[ "$NAAF_SSHTUNNEL_RELAY_PORT" -ge 1 ] && [ "$NAAF_SSHTUNNEL_RELAY_PORT" -le 65535 ] ||
  die "NAAF_SSHTUNNEL_RELAY_PORT '$NAAF_SSHTUNNEL_RELAY_PORT' is out of range"
case "$NAAF_LISTEN_PORT" in
  "" | *[!0-9]*) die "NAAF_LISTEN_PORT must be numeric, got '$NAAF_LISTEN_PORT'" ;;
esac
case "$USER_NAME" in
  "" | *[!a-z0-9_-]* | [!a-z_]* ) die "NAAF_SSHTUNNEL_USER is malformed: '$USER_NAME'" ;;
esac

# A relay sitting on a port the box already uses is a silent outage: sshd
# would forward into the wrong listener, or the unit would fail to bind.
for clash in 22 53 443 1080 8080 51820 18443; do
  if [ "$NAAF_SSHTUNNEL_RELAY_PORT" = "$clash" ]; then
    die "NAAF_SSHTUNNEL_RELAY_PORT=$clash clashes with a port this box already uses"
  fi
done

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

install_udp2tcp

# Prefer the live WireGuard port from the database: that is where the kernel
# actually listens. Fall back to naaf.conf when the DB is not readable yet.
LISTEN_PORT="$NAAF_LISTEN_PORT"
if [ -r "$NAAF_DB" ]; then
  db_port="$(sqlite3 "$NAAF_DB" 'select listen_port from settings' 2>/dev/null || true)"
  [ -n "$db_port" ] && LISTEN_PORT="$db_port"
fi
case "$LISTEN_PORT" in
  "" | *[!0-9]*) die "listen_port '$LISTEN_PORT' is not numeric" ;;
esac

log "installing $UNIT"
unit_tmp="$(mktemp)"
# `|` as the sed delimiter, not `#`. A `#` anywhere in a replacement makes sed
# reinterpret the tail of the expression as flags.
sed -e "s|__NAAF_SSHTUNNEL_RELAY_PORT__|$NAAF_SSHTUNNEL_RELAY_PORT|g" \
    -e "s|__NAAF_LISTEN_PORT__|$LISTEN_PORT|g" \
    "$REPO_ROOT/deploy/naaf-udp2tcp.service" >"$unit_tmp"
grep -q '__NAAF_' "$unit_tmp" && die "unsubstituted placeholder left in the rendered naaf-udp2tcp.service"
install -o root -g root -m 0644 "$unit_tmp" "$UNIT"

systemctl daemon-reload
systemctl enable naaf-udp2tcp
systemctl restart naaf-udp2tcp
systemctl --no-pager --lines=0 status naaf-udp2tcp || true

log "installing $DROPIN"
install_dropin

log "SSH tunnel transport enabled: $USER_NAME may forward only to 127.0.0.1:$NAAF_SSHTUNNEL_RELAY_PORT"
