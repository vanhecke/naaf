# Naaf — WireGuard over SSH

Naaf clients normally dial the hub over raw UDP. The [wstunnel
transport](WSTUNNEL.md) covers networks that pass only tcp/443. This transport
covers the other hole: a network that passes **only tcp/22**, or one that
blocks or DPI's the TLS WebSocket, while still keeping a *split* tunnel
alongside another VPN.

It adds two client config flavors, `split-ssh` and `split-ssh-nodns`, and the
server side they need: a restricted tunnel-only SSH user, a loopback
`tcp2udp` relay, off by default.

SSH `-L` forwards only TCP, so a UDP↔TCP framer runs on both ends.
[Mullvad udp-over-tcp](https://github.com/mullvad/udp-over-tcp) length-prefixes
datagrams (unlike socat) and runs unprivileged. The client runs `udp2tcp`;
the hub runs `tcp2udp`. wstunnel is not involved. The `split-ws` flavors
still use wstunnel and are unchanged.

The SSH transport does **not** depend on wstunnel.

---

## 1. The packet path

```
wg-quick up laptop-ssh.conf
  │
  ├─ PreUp:  ssh -N -L 127.0.0.1:18443:127.0.0.1:<relay port>
  │            naaf-tunnel@<hub>
  │                 │
  │                 │  SSH, outbound tcp/22
  │                 ▼
  │            sshd on the hub, Match User naaf-tunnel
  │            permitopen 127.0.0.1:<relay port> only
  │                 │
  ├─ PreUp:  udp2tcp  ── binds 127.0.0.1:51820/udp
  │            dials 127.0.0.1:18443/tcp
  │                 │
  └─ WireGuard  Endpoint = 127.0.0.1:51820
                                            │
                     length-prefixed datagrams inside the SSH forward
                                            │
                                            ▼
       naaf-udp2tcp.service on the hub  (tcp2udp, loopback via sshd)
                                            │
                     plain UDP to 127.0.0.1:<listen_port>
                                            │
                                            ▼
                        the kernel's own WireGuard listener
```

Everything the tunnel carries is unchanged: `AllowedIPs`, DNS, extra routes and
the preshared key are exactly what the plain `split` flavor emits. What changes
is only how the datagrams travel.

Three ports appear in that diagram and they are unrelated. The client's local
SSH forward is `18443` (`SSH_LOCAL_PORT`). The client's local UDP relay is
`51820` (`WS_LOCAL_PORT`). The hub's tcp2udp listener is
`NAAF_SSHTUNNEL_RELAY_PORT` (default 41222) and is reached only as `127.0.0.1`
through the SSH session.

---

## 2. Turning it on

Server side, in `naaf.conf`:

```
NAAF_SSHTUNNEL_ENABLED=1
NAAF_SSHTUNNEL_USER=naaf-tunnel
NAAF_SSHTUNNEL_RELAY_PORT=41222
NAAF_UDP2TCP_VERSION=0.4.0
```

The defaults for the last two keys are already those values. An existing
`naaf.conf` that predates them picks the defaults up; `40-app.sh` also
appends missing keys on deploy.

```sh
./deploy.sh
```

A plain full deploy is the simple path. **`./deploy.sh --step 67-sshtunnel` on
its own is not enough**: `--step` neither syncs the repo nor reinstalls
`naaf.conf`. The long way:

```sh
./deploy.sh --sync
./deploy.sh --step 67-sshtunnel
./deploy.sh --verify
```

**Everything is off unless the flag is 1.** The restricted user, the sshd
drop-in, the AuthorizedKeysCommand, the relay unit, and the two client flavors
appear together or not at all. tcp/22 is already open in the base firewall;
this feature never writes `/etc/nftables.conf`. The relay binds `127.0.0.1`
only.

The sshd change is a drop-in at `/etc/ssh/sshd_config.d/98-naaf-sshtunnel.conf`.
Provisioning runs `sshd -t` before `systemctl reload ssh` (never restart) and
rolls the drop-in back if either step fails, so a bad file cannot lock root
out.

Once it is up, a client's page (`/clients/<id>`) grows two more downloads —
**Split over SSH** and **Split over SSH, no DNS**. Each client that should
use them needs an SSH **public** key pasted on that same page. Naaf never
generates or stores the private key.

### Turning it off

Set `NAAF_SSHTUNNEL_ENABLED=0` and deploy. The drop-in is removed (again with
`sshd -t` and reload), the AuthorizedKeysCommand is removed, the relay unit
is stopped, and the flavors stop being offered. The system user is left in
place, locked, with `/usr/sbin/nologin` — deleting an account sshd may still
mention is how a disable path becomes a lockout. Client SSH public keys stay
in the database so an off/on cycle does not force every client to paste again.

### What a deploy changes on the box

| | enabled | disabled (the default) |
|---|---|---|
| packages | `cargo` and `rustc` if they are not already present, to build the pinned udp-over-tcp tag | — |
| user | `naaf-tunnel` (system, nologin, locked, home `/var/empty`) | left in place, unused |
| sshd | drop-in `98-naaf-sshtunnel.conf` | drop-in removed |
| command | `/usr/local/sbin/naaf-authorized-keys` | removed |
| units | `naaf-udp2tcp.service` (`tcp2udp` on loopback) | unit stopped and removed |
| binaries | `/usr/local/bin/tcp2udp`, `/usr/local/bin/udp2tcp` | left in place |
| firewall | unchanged | unchanged |

`67-sshtunnel.sh` clones `mullvad/udp-over-tcp` at tag `v$NAAF_UDP2TCP_VERSION`
and refuses to build unless `HEAD` is the commit pinned in that script.
GitHub's generated source archives are not byte-stable, so the pin is the
commit SHA, the same shape `60-certs.sh` uses for acme.sh. There is no
GitHub release asset to checksum the way `65-wstunnel` does for wstunnel.
Version **0.4.0** is the pin: 0.5.0 needs rustc 1.87, and Debian 13 ships
1.85.

---

## 3. The client

### 3.1 Install `ssh` and `udp2tcp`

The config will not come up without both. OpenSSH's `ssh` is already on
macOS and on a typical Linux install.

The udp-over-tcp README documents the CLI flags, not an install line.
`Cargo.toml` builds the `udp2tcp` binary only with `--features clap`:

```sh
cargo install --git https://github.com/mullvad/udp-over-tcp --tag v0.4.0 --features clap --bin udp2tcp --locked
```

**For wg-quick, install it where root can see it**, and check
`sudo udp2tcp --version`. wg-quick runs hooks as root.

The macOS WireGuard app rejects `PreUp`/`PostDown`. That path is
user-level: run `ssh` and `udp2tcp` as yourself, no sudo, and import a
config with those lines removed. The client page prints the two commands.
See §3.3.

**Windows is not supported.** The hooks are POSIX shell.

### 3.2 Generate a key and paste the public half

On the client, as the user who will run `wg-quick` (the private key is then
copied to a root-only path):

```sh
ssh-keygen -t ed25519 -f ./naaf-sshtunnel -C 'laptop naaf ssh tunnel'
```

Paste `naaf-sshtunnel.pub` into the client's detail page. Then install the
**private** key where the hook looks for it:

```sh
sudo install -o root -g root -m 0600 ./naaf-sshtunnel /etc/wireguard/naaf-sshtunnel
```

The path is a constant (`SSH_IDENTITY` in `lib/naaf/config_builder.rb`).
wg-quick runs as root, so a key in `~/.ssh` is invisible to the hook.

For the GUI-app path, keep the private key where your user can read it
(the client page example uses `~/.ssh/naaf-sshtunnel`).

Revoking is: clear the field on the client page, or disable or delete the
client. `AuthorizedKeysCommand` reads the database on every login, so the
**next** SSH attempt fails. SQLite stays the source of truth; there is no
`authorized_keys` file to edit.

Revoking a key does **not** kill an SSH session that is already established.
sshd authenticated that session when it started; removing the key only
stops a new login. Disabling the client removes its WireGuard peer on the
next apply, and that is what actually cuts tunnel traffic. A lost laptop
should be disabled (or deleted) as well as having the interface taken down
if you still control it.

### 3.3 wg-quick(8), or the GUI app with the transport started by hand

The ssh flavors emit `PreUp` and `PostDown`, same as the ws flavors.
`GET /clients/:id/qr/split-ssh` returns **404 even when the transport is
enabled**. Use `sudo wg-quick up ./name-ssh.conf`.

The macOS WireGuard app can import the same file after `PreUp` and
`PostDown` are removed, provided `ssh -N -L …` and `udp2tcp …` are already
running as the user. The client page prints those two commands. They
contain no private key.

Download names: `-ssh.conf` and `-sshnd.conf`, hostname truncated so the
stem fits wg-quick's 15-character limit.

### 3.4 What the config actually contains

A rendered `split-ssh` (endpoint host `vpn.example.com`):

```ini
[Interface]
PrivateKey = …
Address = 10.8.0.2/32
DNS = 10.8.0.1
MTU = 1280
PreUp = … guards: ssh, udp2tcp, identity file, no live tunnel …
PreUp = umask 077; printf … pinned host key … >known_hosts; nohup ssh -N -T -o StrictHostKeyChecking=yes … -L 127.0.0.1:18443:127.0.0.1:41222 naaf-tunnel@vpn.example.com >…
PreUp = umask 077; nohup udp2tcp --udp-listen 127.0.0.1:51820 --tcp-forward 127.0.0.1:18443 >…
PostDown = … reap udp2tcp …
PostDown = … reap ssh …

[Peer]
PublicKey = …
PresharedKey = …
Endpoint = 127.0.0.1:51820
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
```

`split-ssh-nodns` is the same file without the `DNS =` line.

The SSH hook uses:

- `-N -T` — no remote command, no tty
- `BatchMode=yes` — fail rather than prompt
- `IdentitiesOnly=yes` and `-i /etc/wireguard/naaf-sshtunnel`
- `ExitOnForwardFailure=yes` — a refused forward is a failed `PreUp`
- `StrictHostKeyChecking=yes` and `HostKeyAlgorithms=ssh-ed25519`
- `KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com`
- a dedicated known-hosts file, rewritten on every `up` from the pin in the config
- `ServerAliveInterval=25` so a quiet tunnel is not dropped by a middlebox

The local forward is pinned to `127.0.0.1`. A bind on `0.0.0.0` would make
the laptop an open relay into the hub.

### 3.4a Host key pinning

The ssh flavors do **not** use trust-on-first-use. These configs exist for
hostile networks; accepting whatever key answers on first connect, and
again after every reboot (`/var/run` is tmpfs on Linux), would pin the
attacker.

At render time the hub reads its own ed25519 host public key from
`/etc/ssh/ssh_host_ed25519_key.pub`. That file is world-readable, so the
`naaf` user can read it. The type and blob are embedded in the `PreUp`
that starts ssh. That hook writes two `known_hosts` lines — the endpoint
host, and `[host]:22` — into `/var/run/naaf-sshtunnel-known_hosts` with
`umask 077`, then runs ssh with `StrictHostKeyChecking=yes`.

If the host key file cannot be read at render time, the download is a
**500** with the message in `journalctl -u naaf`. There is no fallback to
TOFU.

**Rotating the hub host key is a fleet-wide reissue of every ssh config.**
The pin is baked into the file the client downloaded. After
`ssh-keygen -A` or a restore onto a new box that minted new host keys,
every `split-ssh` / `split-ssh-nodns` client must download again. Plain
`split` and the `ws` flavors are unaffected.

### 3.4b Post-quantum key exchange

The client `PreUp` sets `KexAlgorithms` to hybrid post-quantum methods
only, so ssh refuses a classical key exchange. That list needs OpenSSH
**9.0 or newer** for sntrup (`sntrup761x25519-sha512`) and **9.9 or
newer** for mlkem (`mlkem768x25519-sha256`). OpenSSH rejects a
`KexAlgorithms` list that names a method it does not know, so a client
whose `ssh` predates mlkem needs 9.9. This is client-side only:
`KexAlgorithms` is not permitted inside a `Match` block, and the hub
sshd drop-in is unchanged.

Host and user keys stay **ed25519**. The hub may run OpenSSH 10.6 from
trixie-backports, which has an `ssh-mldsa44-ed25519` host key, while the
split-ssh pin stays ed25519 for client compatibility. The pin in §3.4a
and the key you paste in §3.2 are that algorithm.

WireGuard's own post-quantum layer is the **preshared key** already
emitted on every flavor, including `split-ssh`. The SSH KEX restriction
covers the outer tcp/22 session; the PSK covers the inner tunnel.

### 3.5 Guards, pidfiles, one tunnel at a time

The first `PreUp` refuses, loudly, and tears the half-built interface down,
when:

- `ssh` or `udp2tcp` is missing from root's `PATH`
- `/etc/wireguard/naaf-sshtunnel` is missing
- the SSH pidfile names a live `ssh`
- the udp2tcp pidfile names a live `udp2tcp`
- the wstunnel pidfile names a live `wstunnel` (same local `51820`)

The last three are the same constraint the ws flavors have: one local
`51820`, and now one local `18443`. A `split-ws` and a `split-ssh` cannot
be up together on one machine. A stale pidfile is not a collision.

`PostDown` reaps udp2tcp first, then ssh, and removes both pidfiles. After
`wg-quick down`, `pgrep -a udp2tcp` and `pgrep -af 'ssh -N'` should come
back empty of these processes.

Logs, truncated on every `up`:

```
/var/log/naaf-sshtunnel.log
/var/log/naaf-udp2tcp.log
```

Pidfiles:

```
/var/run/naaf-sshtunnel-18443.pid
/var/run/naaf-udp2tcp-51820.pid
```

`/var/run`, not `/run` — macOS has no `/run`. `%i` / `%I` never appear in a
hook, for the same reason as the ws flavors.

### 3.6 MTU

Every ssh config carries `MTU = 1280`. The outer path is TCP (SSH).
udp-over-tcp adds a 2-byte length prefix per datagram. An oversized MTU
costs efficiency, never connectivity. The Settings MTU field does not
move these configs.

---

## 4. Server side: the restricted user

`naaf-tunnel` is a system user with `/usr/sbin/nologin`, a locked password,
and home `/var/empty`. The drop-in `Match User` block sets:

- public-key only
- `AuthorizedKeysFile none`
- `AuthorizedKeysCommand /usr/local/sbin/naaf-authorized-keys`
- `AuthorizedKeysCommandUser naaf` (the uid that already owns `naaf.db`)
- `AllowTcpForwarding local`
- `PermitOpen 127.0.0.1:<relay port>`
- no tty, no X11, no agent forwarding, no tun
- `ForceCommand /bin/false`

The AuthorizedKeysCommand prints, for every **enabled** client with an
`ssh_pubkey`:

```
restrict,port-forwarding,permitopen="127.0.0.1:<port>",command="/bin/false" ssh-ed25519 AAAA…
```

A disabled client, a deleted client, or a client with no key produces no
line. The helper's four-command vocabulary is unchanged: sshd reads the
database as the `naaf` user, and nothing new is asked of `naaf-helper`.

`naaf-udp2tcp.service` runs `tcp2udp --tcp-listen 127.0.0.1:<relay port>
--udp-forward 127.0.0.1:<listen_port>` as a DynamicUser. It faces no public
port.

---

## 5. Why there is no full-tunnel ssh flavor

`AllowedIPs = 0.0.0.0/0`, or any route covering the hub's public address,
would capture `ssh`'s own TCP session to the hub. Same hazard as wstunnel,
same audit: `ConfigBuilder` refuses those routes for the ssh flavors (a 500
on the download) and warns for plain `split`. [`WSTUNNEL.md` §5](WSTUNNEL.md).

---

## 6. Checking it

`./deploy.sh --verify` section 8b. With the flag on it asserts: the relay
unit is active and listens only on `127.0.0.1:<relay port>`, the user
exists with nologin and a locked password, the drop-in and the
AuthorizedKeysCommand are installed, `sshd -t` passes, the effective
config for `naaf-tunnel` permits only `127.0.0.1:<relay port>`, a live
`ssh naaf-tunnel@127.0.0.1` cannot get a shell, and root SSH is still
accepted. With the flag off it asserts the drop-in is absent and the
relay is not running. In both branches, the base firewall still allows
tcp/22.

By hand, from a client:

```sh
sudo wg-quick up ./laptop-ssh.conf
sudo wg show                       # a handshake within ~5 s
ping -c3 10.8.0.1
sudo tail /var/log/naaf-sshtunnel.log
sudo tail /var/log/naaf-udp2tcp.log
sudo wg-quick down ./laptop-ssh.conf
```

---

## 7. Things that will bite you

- **`--step 67-sshtunnel` does not sync or install `naaf.conf`.** Start with
  `./deploy.sh --sync`.
- **The private key is not in `~/.ssh` for wg-quick.** The hook runs as root
  and reads `/etc/wireguard/naaf-sshtunnel`.
- **No public key on the client row** → the download is a 500. Paste the
  key on `/clients/<id>`.
- **One tunnel at a time per machine**, and a ws config counts. §3.5.
- **An extra route that covers the server's public IP, or any `/0`, makes
  the ssh config refuse to render.** §5.
- **Revoking a key does not kill an established SSH session.** The next
  login fails. Disabling the client removes its WireGuard peer, which is
  what cuts traffic. §3.2.
- **Rotating the hub SSH host key reissues every ssh config.** §3.4a.
- **A missing `/etc/ssh/ssh_host_ed25519_key.pub` makes the ssh download a
  500.** There is no TOFU fallback.
- **The client `ssh` must speak a hybrid PQ KEX.** OpenSSH 9.0+ for
  sntrup, 9.9+ for mlkem. An older client fails the handshake. §3.4b.
- **This feature never opens a port and never writes `/etc/nftables.conf`.**
  If tcp/22 is unreachable, the problem is the same SSH path root already
  uses.
- **Debian 13's rustc is 1.85.** The hub builds udp-over-tcp 0.4.0. Do not
  bump `NAAF_UDP2TCP_VERSION` to 0.5.0 without also bumping the commit pin
  and providing a compiler that can build it.
