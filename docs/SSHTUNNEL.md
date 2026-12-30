# Naaf — WireGuard over SSH

Naaf clients normally dial the hub over raw UDP. The [wstunnel
transport](WSTUNNEL.md) covers networks that pass only tcp/443. This transport
covers the other hole: a network that passes **only tcp/22**, or one that
blocks or DPI's the TLS WebSocket, while still keeping a *split* tunnel
alongside another VPN.

It adds two client config flavors, `split-ssh` and `split-ssh-nodns`, and the
server side they need: a restricted tunnel-only SSH user, off by default.

The design reuses the audited wstunnel path. The client opens an SSH local
forward to the hub's loopback, then runs the same local wstunnel client the
`ws` flavors use, pointed at the forwarded port. Datagram framing stays
wstunnel's; nothing here is a raw UDP-to-TCP bridge.

The SSH transport **depends on wstunnel being enabled**. Provisioning refuses
the combination, and a `split-ssh` download is a 500 until both flags are on.

---

## 1. The packet path

```
wg-quick up laptop-ssh.conf
  │
  ├─ PreUp:  ssh -N -L 127.0.0.1:18443:127.0.0.1:<wstunnel port>
  │            naaf-tunnel@<hub>
  │                 │
  │                 │  SSH, outbound tcp/22
  │                 ▼
  │            sshd on the hub, Match User naaf-tunnel
  │            permitopen 127.0.0.1:<wstunnel port> only
  │                 │
  ├─ PreUp:  wstunnel client  ── binds 127.0.0.1:51820/udp
  │            dials wss://127.0.0.1:18443
  │                 │
  └─ WireGuard  Endpoint = 127.0.0.1:51820
                                            │
                     TLS WebSocket inside the SSH forward
                                            │
                                            ▼
       naaf-wstunnel.service on the hub  (loopback via sshd)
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
SSH forward is `18443` (`SSH_LOCAL_PORT`). The client's local wstunnel relay is
`51820` (`WS_LOCAL_PORT`). The hub's wstunnel listener is `NAAF_WSTUNNEL_PORT`
(default 443) and is reached only as `127.0.0.1` through the SSH session — the
public tcp/443 path is not used.

TLS still runs. The client dials `wss://127.0.0.1:18443` and presents the real
endpoint (or `NAAF_WSTUNNEL_SNI`) as SNI, so certificate verification means the
same thing it means for `split-ws`. See [`WSTUNNEL.md` §6–7](WSTUNNEL.md).

---

## 2. Turning it on

Server side, in `naaf.conf`:

```
NAAF_WSTUNNEL_ENABLED=1
NAAF_SSHTUNNEL_ENABLED=1
NAAF_SSHTUNNEL_USER=naaf-tunnel
```

```sh
./deploy.sh
```

A plain full deploy is the simple path. **`./deploy.sh --step 67-sshtunnel` on
its own is not enough**, for the same reasons `--step 65-wstunnel` is not:
`--step` neither syncs the repo nor reinstalls `naaf.conf`, and 67 refuses to
run unless wstunnel is already enabled. The long way:

```sh
./deploy.sh --sync
for s in 20-system 60-certs 65-wstunnel 67-sshtunnel; do ./deploy.sh --step $s; done
./deploy.sh --verify
```

**Everything is off unless the flag is 1.** The restricted user, the sshd
drop-in, the AuthorizedKeysCommand, and the two client flavors appear together
or not at all. tcp/22 is already open in the base firewall; this feature never
writes `/etc/nftables.conf`.

The sshd change is a drop-in at `/etc/ssh/sshd_config.d/98-naaf-sshtunnel.conf`.
Provisioning runs `sshd -t` before `systemctl reload ssh` (never restart) and
rolls the drop-in back if either step fails, so a bad file cannot lock root
out.

Once it is up, a client's page (`/clients/<id>`) grows two more downloads —
**Split over SSH** and **Split over SSH, no DNS**. Each client that should
use them needs an SSH **public** key pasted on that same page. Naaf never
generates or stores the private key.

If `NAAF_SSHTUNNEL_ENABLED=1` but wstunnel is off, `/clients` shows a red
banner and the flavors are not offered.

### Turning it off

Set `NAAF_SSHTUNNEL_ENABLED=0` and deploy. The drop-in is removed (again with
`sshd -t` and reload), the AuthorizedKeysCommand is removed, and the flavors
stop being offered. The system user is left in place, locked, with
`/usr/sbin/nologin` — deleting an account sshd may still mention is how a
disable path becomes a lockout. Client SSH public keys stay in the database
so an off/on cycle does not force every client to paste again.

### What a deploy changes on the box

| | enabled | disabled (the default) |
|---|---|---|
| packages | none beyond what the box already has (`openssh-server`, `sqlite3`) | — |
| user | `naaf-tunnel` (system, nologin, locked, home `/var/empty`) | left in place, unused |
| sshd | drop-in `98-naaf-sshtunnel.conf` | drop-in removed |
| command | `/usr/local/sbin/naaf-authorized-keys` | removed |
| units | none | — |
| firewall | unchanged | unchanged |

---

## 3. The client

### 3.1 Install `ssh` and `wstunnel`

The config will not come up without both. OpenSSH's `ssh` is already on
macOS and on a typical Linux install. `wstunnel` is the same binary and the
same version the `ws` flavors need — [`WSTUNNEL.md` §3.1](WSTUNNEL.md).

**Install both where root can see them**, and check `sudo ssh -V` and
`sudo wstunnel --version`. wg-quick runs hooks as root.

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

### 3.3 wg-quick(8) only — there is no QR

The ssh flavors emit `PreUp` and `PostDown`, same as the ws flavors.
`GET /clients/:id/qr/split-ssh` returns **404 even when the transport is
enabled**. Use `sudo wg-quick up ./name-ssh.conf`.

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
PreUp = … guards: ssh, wstunnel, identity file, no live tunnel …
PreUp = umask 077; printf … pinned host key … >known_hosts; nohup ssh -N -T -o StrictHostKeyChecking=yes … naaf-tunnel@vpn.example.com >…
PreUp = umask 077; nohup wstunnel client -P <prefix> --tls-sni-override vpn.example.com -L 'udp://127.0.0.1:51820:…' wss://127.0.0.1:18443 >…
PostDown = … reap wstunnel …
PostDown = … reap ssh …

[Peer]
PublicKey = …
PresharedKey = …
Endpoint = 127.0.0.1:51820
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
```

`split-ssh-nodns` is the same file without the `DNS =` line.

`--dns-resolver` is omitted: wstunnel dials `127.0.0.1`, and `ssh` resolved
the hub in `PreUp`, before `set_dns`. The deadlock [`WSTUNNEL.md` §3.3](WSTUNNEL.md)
describes cannot form on this path.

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

- `ssh` or `wstunnel` is missing from root's `PATH`
- `/etc/wireguard/naaf-sshtunnel` is missing
- the SSH pidfile names a live `ssh`
- the wstunnel pidfile names a live `wstunnel`

The last two are the same constraint the ws flavors have: one local `51820`,
and now one local `18443`. A `split-ws` and a `split-ssh` cannot be up
together on one machine. A stale pidfile is not a collision.

`PostDown` reaps wstunnel first, then ssh, and removes both pidfiles. After
`wg-quick down`, `pgrep -a wstunnel` and `pgrep -af 'ssh -N'` should come
back empty of these processes.

Logs, truncated on every `up`:

```
/var/log/naaf-sshtunnel.log
/var/log/naaf-wstunnel.log
```

Pidfiles:

```
/var/run/naaf-sshtunnel-18443.pid
/var/run/naaf-wstunnel-51820.pid
```

`/var/run`, not `/run` — macOS has no `/run`. `%i` / `%I` never appear in a
hook, for the same reason as the ws flavors.

### 3.6 MTU

Every ssh config carries `MTU = 1280`, the same constant as the ws flavors.
The outer path is TCP (SSH), so an oversized MTU costs efficiency, never
connectivity. The Settings MTU field does not move these configs.

---

## 4. Server side: the restricted user

`naaf-tunnel` is a system user with `/usr/sbin/nologin`, a locked password,
and home `/var/empty`. The drop-in `Match User` block sets:

- public-key only
- `AuthorizedKeysFile none`
- `AuthorizedKeysCommand /usr/local/sbin/naaf-authorized-keys`
- `AuthorizedKeysCommandUser naaf` (the uid that already owns `naaf.db`)
- `AllowTcpForwarding local`
- `PermitOpen 127.0.0.1:<wstunnel port>`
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

---

## 5. Why there is no full-tunnel ssh flavor

`AllowedIPs = 0.0.0.0/0`, or any route covering the hub's public address,
would capture `ssh`'s own TCP session to the hub. Same hazard as wstunnel,
same audit: `ConfigBuilder` refuses those routes for the ssh flavors (a 500
on the download) and warns for plain `split`. [`WSTUNNEL.md` §5](WSTUNNEL.md).

---

## 6. Checking it

`./deploy.sh --verify` section 8b. With the flag on it asserts: wstunnel is
also on, the user exists with nologin and a locked password, the drop-in and
the AuthorizedKeysCommand are installed, `sshd -t` passes, the effective
config for `naaf-tunnel` permits only `127.0.0.1:<wstunnel port>`, a live
`ssh naaf-tunnel@127.0.0.1` cannot get a shell, and root SSH is still
accepted. With the flag off it asserts the drop-in is absent. In both
branches, the base firewall still allows tcp/22.

By hand, from a client:

```sh
sudo wg-quick up ./laptop-ssh.conf
sudo wg show                       # a handshake within ~5 s
ping -c3 10.8.0.1
sudo tail /var/log/naaf-sshtunnel.log
sudo tail /var/log/naaf-wstunnel.log
sudo wg-quick down ./laptop-ssh.conf
```

---

## 7. Things that will bite you

- **wstunnel must be enabled.** The SSH path forwards to its loopback port.
  Enabling SSH alone is refused.
- **`--step 67-sshtunnel` does not sync or install `naaf.conf`.** Start with
  `./deploy.sh --sync`.
- **The private key is not in `~/.ssh`.** The hook runs as root and reads
  `/etc/wireguard/naaf-sshtunnel`.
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
