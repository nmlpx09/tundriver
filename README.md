# tnet

Linux kernel module that creates a virtual network interface encapsulating IPv4 packets over encrypted UDP tunnels.

## Architecture

```
┌─────────────┐     ┌─────────────┐
│   Client    │     │   Server    │
│             │     │             │
│  tnet0      │◄───►│  tnet0      │
│  10.0.3.2   │ UDP │  10.0.3.1   │
│             │     │  NAT/MASQ   │
└─────────────┘     └─────────────┘
```

- **Client mode**: sends tunnel traffic to a fixed `dest_ip:dest_port`
- **Server mode**: dynamically maps client inner IPv4 addresses to their return addresses (IPS rhashtable, RCU-protected lookup; entries persist for module lifetime). The lookup key is the last IPv4 octet, so clients must have distinct last octets; the default setup uses `10.0.3.0/24`.

### Data flow

```
tx: ndo_start_xmit → skb_orphan → ptr_ring_produce_bh → queue_work_on(cpu)
         worker: ptr_ring_consume_batched_bh → ensure_writable + linearize → strip eth → validate IPv4 → encrypt (ChaCha20-Poly1305: nonce+tag in headroom) → resolve peer → UDP send

rx: UDP recv (encap_rcv) → ptr_ring_produce_bh → queue_work_on(cpu)
         worker: ptr_ring_consume_batched_bh → validate length → ensure_writable + linearize → strip UDP header → decrypt (ChaCha20-Poly1305: verify tag, strip nonce+tag from headroom) → validate IPv4 → add eth header → netif_receive_skb_list
```

TX is asynchronous: `ndo_start_xmit` enqueues skbs into a bounded `ptr_ring` with separate producer and consumer locks and schedules a per-CPU worker via `queue_work_on`. Workers drain the ring in batches (`BATCH`), encrypt, resolve the peer (server: IPS lookup; client: static endpoint), and send via `udp_tunnel_xmit_skb`. Round-robin CPU distribution parallelises encryption across cores.

RX is workqueue-based: the UDP `encap_rcv` callback enqueues skbs into a `ptr_ring` and schedules a per-CPU worker via `queue_work_on`. Workers drain the ring in batches (`BATCH`), decrypt, and push up via `netif_receive_skb_list`.

Encryption and decryption operate in place on writable, linear skbs using
ChaCha20-Poly1305 (RFC 8439). The UDP payload layout is
`nonce[12] | tag[16] | ciphertext`; both endpoints must use the same packet
format and shared key. The `key=` module parameter is hashed with SHA-256 to
derive the 256-bit ChaCha20 key. A fresh random 96-bit nonce is drawn per
packet, so nonces do not repeat under the birthday bound (≈2⁴⁸ messages per
key). Authentication must succeed before a received packet is delivered to the
network stack.

## Build & Install

Requires kernel headers installed (`/lib/modules/$(uname -r)/build`). **Requires a 64-bit system** — `WRITE_ONCE` on `__be64` is non-atomic on 32-bit.

The source uses recent kernel networking APIs, including `dev_dstats_*` and
`net_device::lltx`. It does not build unchanged against Linux 6.8 headers.
A minimum supported kernel version and a compatibility matrix have not yet
been established; check that the module builds for the target kernel before
installation.

The setup scripts require root privileges and `modprobe`, `ip`, and `awk`.
Server setup also uses `sysctl` and `iptables`.

### Makefile targets

| Target                 | Description |
|------------------------|-------------|
| `make client`          | Build `tnet.ko` in client mode |
| `make server`          | Build `tnet.ko` in server mode (`SERVER=1`) |
| `make install_module`  | Install built `tnet.ko` to `/lib/modules/$(uname -r)/extra/` + `depmod` (build first) |
| `make install_client`  | Install `client.sh` as `/usr/bin/tun` |
| `make install_server`  | Install `server.sh` as `/usr/bin/tun` |
| `make install_modprobe`| Install `tnet.conf` as `/etc/modprobe.d/tnet.conf` (mode 0600) |
| `make install_service` | Install `tunnel.service` as a systemd unit |
| `make uninstall`       | Remove `/usr/bin/tun`, systemd unit, modprobe config and the module from `/lib/modules`, run `depmod` |
| `make clean`           | Remove build artifacts |

### Variables

| Variable  | Default               | Description                    |
|-----------|-----------------------|--------------------------------|
| `KVER`    | `$(uname -r)`         | Target kernel version          |
| `DESTDIR` | (empty)               | Prefix for script, config and service installation; does not redirect module installation |

### SIMD cipher

The AEAD is ChaCha20-Poly1305 (RFC 8439) regardless of the selected
implementation. The kernel crypto driver is chosen at compile time by
the `CRYPT_USE_SIMD` define (`constants.h`):

- defined (default) — `rfc7539(chacha20-simd,poly1305-simd)` (SIMD-accelerated)
- undefined — `rfc7539(chacha20,poly1305)` (generic software)

SIMD is enabled by default via `ccflags-y += -DCRYPT_USE_SIMD` in the
`Makefile`. To build with the generic implementation instead, remove
(or comment out) that line:

```make
# ccflags-y += -DCRYPT_USE_SIMD
```

then build normally. The on-wire format (nonce/tag layout, SHA-256 key
derivation) is identical in both cases, so a SIMD endpoint is
interoperable with a non-SIMD one. Use the generic variant if the
target CPU lacks the relevant SIMD extensions or if the kernel was
built without them.

### Recommended workflow

Build as user, then install as root:

```bash
# client
make client && sudo make install_module && sudo make install_modprobe && sudo make install_client
# server
make server && sudo make install_module && sudo make install_modprobe && sudo make install_server
```

Choose the client or server workflow for each host. Configure
`/etc/modprobe.d/tnet.conf` as described below before connecting.
`make install_modprobe` overwrites that file with the repository template;
do not rerun it over a configured file without preserving your settings.

## Module Parameters

| Parameter   | Type   | Permissions | Description             |
|-------------|--------|-------------|-------------------------|
| `dest_ip`   | charp  | 0           | Destination IP (client) |
| `dest_port` | int    | 0           | Destination UDP port (client) |
| `src_port`  | int    | 0           | Source UDP port (server) |
| `key`       | charp  | 0           | Encryption key          |

**Client** uses `dest_ip`, `dest_port`, `key`. `src_port` optionally selects its
local UDP port; the default `0` lets the kernel choose one. **Server** uses
`src_port`, `key` (`dest_ip`/`dest_port` are unused for server transmission).

Both setup scripts call `modprobe tnet` without module parameters. Configure
the endpoint, port and key in `/etc/modprobe.d/tnet.conf`; `modprobe` passes
those options to the module when loading it.

## Key management

The shared key is stored in plain text in `/etc/modprobe.d/tnet.conf`, together
with the other module options. Keep this file owned by root with mode `0600`.
The scripts do not read `/etc/tnet/key` or regenerate the modprobe configuration.

```bash
# after make install_modprobe, on each host:
sudo chown root:root /etc/modprobe.d/tnet.conf
sudo chmod 600 /etc/modprobe.d/tnet.conf
sudoedit /etc/modprobe.d/tnet.conf
```

For a client, use a line of this form, replacing the placeholders:

```text
options tnet dest_ip=<SERVER_IPV4> dest_port=<SERVER_UDP_PORT> key=<SHARED_KEY>
```

For the server:

```text
options tnet src_port=<SERVER_UDP_PORT> key=<SHARED_KEY>
```

Use the same key on both endpoints. Editing the configuration does not change
an already loaded module. To rotate the key, disconnect both endpoints with
`tun d`, update their configurations, then reconnect with `tun c`.

## Routing

Routing setup differs between client and server. Both are applied by the
`tun c` / `tun d` wrapper installed from `client.sh` / `server.sh`.

### Client

The client uses fwmark + a separate routing table to avoid the routing loop
(tunnel's own UDP packets must egress the physical NIC, not the tunnel):

- **`FWMARK 0x6e74`** — set on the kernel UDP socket (`sk->sk_mark`) and on
  each TX skb (`skb->mark`), so route lookup and netfilter/reroute both see it
- **Table `51821`** — contains `default dev tnet0` (all tunnel traffic)
- **`ip rule not fwmark 0x6e74 table 51821 priority 200`** — unmarked traffic
  → tunnel; marked traffic (tunnel's own UDP) → main table → physical NIC
- **LAN exclusion** — directly-connected subnets are auto-detected via
  `ip -o route show scope link` and excluded with
  `ip rule to <subnet> table main priority 100` (evaluated before the fwmark
  rule), so local network traffic bypasses the tunnel

```
ip rule (client):
  priority 100:  to 192.168.1.0/24  lookup main     ← LAN bypass
  priority 200:  not fwmark 0x6e74  lookup 51821    ← tunnel for internet
  (default fallthrough to main table for marked traffic)
```

No `dest_ip` route exception is needed — the fwmark handles de-looping. The
client script auto-detects LAN subnets at connect time, adapting to any
network (home `192.168.x.x`, corp `10.x.x.x`, etc.).

Disconnect recomputes the LAN subnet list rather than saving the rules added
at connect time. If routes change while connected, check for leftover rules
with `ip rule show`. Table `51821` and rule priorities `100` and `200` must be
coordinated with any existing policy routing configuration.

### Server

The server script enables IPv4 forwarding and adds a NAT masquerade rule.
It does not install a separate routing table or policy routing rules:

- `sysctl net.ipv4.ip_forward=1`
- `iptables -t nat -A POSTROUTING -s 10.0.3.0/24 -o <out_device> -j MASQUERADE`

`<out_device>` is auto-detected as the interface used to reach `1.1.1.1`.
Disconnect removes the NAT rule but does not restore the previous
`net.ipv4.ip_forward` value. The script does not add firewall forwarding rules;
the host firewall must allow the intended traffic.

## Firewall

`server.v4` and `proxy.v4` are example `iptables`-save rulesets for hardening
the server and a forwarding proxy in front of it. They are **not** loaded by
the setup scripts — install them manually with
`iptables-restore < server.v4` (or `proxy.v4`) on the relevant host.

Both rulesets set a default-drop policy on `INPUT`/`OUTPUT` and normalize the
forwarded TTL to 64 in `mangle` (`-A FORWARD -j TTL --ttl-set 64`), which
hides the tunnel hop from downstream observers.

`server.v4` contains only static hardening rules — its `nat` table is empty
(policies only). The MASQUERADE rule for tunneled clients is added dynamically
by `tun c` (via `server.sh`) on top of whatever `nat` policy is already in
place, so the intended workflow is: restore `server.v4` first, then run
`tun c`. Restoring `server.v4` does **not** duplicate the MASQUERADE rule.

### `server.v4` (server host)

Default policies: `INPUT DROP`, `FORWARD DROP`, `OUTPUT DROP` (deny by
default); `nat` table empty (MASQUERADE added separately by `tun c`).

| Table  | Rule | Purpose |
|--------|------|---------|
| mangle | `FORWARD -j TTL --ttl-set 64` | Normalize forwarded TTL to 64 |
| filter | `INPUT -p udp --dport 69 -m state --state NEW,ESTABLISHED -j ACCEPT` | Allow inbound tnet UDP (`69` = `<SERVER_UDP_PORT>`) |
| filter | `INPUT -p tcp --dport 22 -m state --state NEW,ESTABLISHED -j ACCEPT` | Allow inbound SSH for administration |
| filter | `FORWARD -s 10.0.3.0/24 -j ACCEPT` and `FORWARD -d 10.0.3.0/24 -j ACCEPT` | Permit forwarding to/from the tunnel subnet |
| filter | `OUTPUT -p udp --sport 69 -m state --state ESTABLISHED -j ACCEPT` | Allow tnet UDP replies |
| filter | `OUTPUT -p tcp --sport 22 -m state --state ESTABLISHED -j ACCEPT` | Allow SSH replies |

Adjust `--dport 69`, `--sport 69`, and the `10.0.3.0/24` subnet to match your
`src_port` and tunnel subnet.

### `proxy.v4` (front-end proxy / relay)

A host that receives client UDP on a public port and DNATs it to the server.
It does not terminate the tunnel — it is a stateless UDP forwarder; the
AEAD-encrypted payload is unwrapped only by the real server. Clients point
`dest_ip`/`dest_port` at the proxy's public IP and the proxy's listening
port (e.g. `443`).

Default policies: `INPUT DROP`, `FORWARD ACCEPT`, `OUTPUT DROP`.

| Table  | Rule | Purpose |
|--------|------|---------|
| mangle | `FORWARD -j TTL --ttl-set 64` | Normalize forwarded TTL to 64 |
| filter | `INPUT -p tcp --dport 22 -m state --state NEW,ESTABLISHED -j ACCEPT` | Allow inbound SSH for administration |
| filter | `OUTPUT -p tcp --sport 22 -m state --state ESTABLISHED -j ACCEPT` | Allow SSH replies |
| filter | `FORWARD ACCEPT` (default) | Let DNAT'd UDP pass through to the server |
| nat    | `PREROUTING -p udp --dport 443 -j DNAT --to-destination <server_ip>` | Forward client UDP/443 to the server |
| nat    | `POSTROUTING -j MASQUERADE` | SNAT forwarded traffic so replies come back through the proxy |

`<server_ip>` is the tnet server's reachable address. The DNAT keeps the
destination port unchanged, so the server's `src_port` (and its INPUT
allow-rule) must also be `443` — or append `:<port>` to
`--to-destination` to remap it (e.g. `--to-destination <server_ip>:69` to
match the example `server.v4`).

## Usage

After `make install_module` + `make install_modprobe` + `make install_client` /
`make install_server` + [key setup](#key-management):

### Client

```bash
sudo tun c   # connect
sudo tun d   # disconnect
```

### Server

```bash
sudo tun c   # connect
sudo tun d   # disconnect
```

### systemd (server)

After `make install_service`:

```bash
systemctl daemon-reload    # reload systemd
systemctl start tunnel     # tun c
systemctl stop tunnel      # tun d
systemctl enable tunnel    # autostart on boot
```

## Source Structure

```
Makefile         Build, install/uninstall targets
client.sh        Client setup script (installed as /usr/bin/tun)
server.sh        Server setup script (installed as /usr/bin/tun)
tnet.conf        modprobe config template (installed as /etc/modprobe.d/tnet.conf)
tunnel.service   systemd unit for the server
server.v4        Example server iptables ruleset (not loaded by the setup scripts)
proxy.v4         Example front-end proxy iptables ruleset (not loaded by the setup scripts)
main.c           Module init/exit, netdevice ops, encap_rcv, async TX/RX (ptr_ring + workqueue)
types.h          tun_ctx, worker definitions
sock/impl.c      Kernel UDP socket (bind, udp_tunnel xmit)
sock/impl.h
crypt/impl.c     Encrypt/decrypt (ChaCha20-Poly1305: nonce+tag in headroom)
crypt/impl.h
crypt/types.h    crypt_ctx
ips/impl.c       IPS rhashtable (add/get/close, RCU lookup)
ips/impl.h
ips/types.h      ips_entry, ips_storage types
```

## Configuration

| Constant    | Value   | Description                                                                      |
|-------------|---------|----------------------------------------------------------------------------------|
| `MTU`       | 1444    | Device MTU (bytes). 1472 - 12 (nonce) - 16 (tag) = 1444                          |
| `RING_SIZE` | 4096    | TX/RX ptr_ring depth (sk_buffs)                                                  |
| `BATCH`     | 32      | TX/RX consume batch size                                                         |
| `FWMARK`    | 0x6e74  | fwmark on the tunnel socket/skb (client routing de-loop)                         |
| `TUN_TABLE` | 51821   | Routing table for tunnel traffic (client)                                         |

## License

Copyright (c) 2026 nlmpx09

Licensed under the [GNU General Public License v2.0](LICENSE) (GPL-2.0), the same license as the Linux kernel.
