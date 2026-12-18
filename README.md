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

- **Client mode**: sends all traffic to a fixed `dest_ip:dest_port`
- **Server mode**: dynamically maps client inner IPv4 addresses to their return addresses (IPS rhashtable, RCU-protected lookup; entries persist for module lifetime)

### Data flow

```
tx: ndo_start_xmit → skb_orphan → ptr_ring_produce_bh → queue_work_on(cpu)
         worker: ptr_ring_consume_batched_bh → ensure_writable + linearize → strip eth → validate IPv4 → encrypt (AES-128-GCM: nonce in headroom, tag in tailroom) → resolve peer → UDP send

rx: UDP recv (encap_rcv) → ptr_ring_produce_bh → queue_work_on(cpu)
         worker: ptr_ring_consume_batched_bh → validate length → ensure_writable + linearize → strip UDP header → decrypt (AES-128-GCM: verify tag, strip nonce/tag) → validate IPv4 → add eth header → netif_receive_skb_list
```

TX is asynchronous: `ndo_start_xmit` enqueues skbs into a `ptr_ring` (lockless MPMC ring buffer) and schedules a per-CPU worker via `queue_work_on`. Workers drain the ring in batches (`BATCH`), encrypt, resolve the peer (server: IPS lookup; client: static endpoint), and send via `udp_tunnel_xmit_skb`. Round-robin CPU distribution parallelises encryption across cores.

RX is workqueue-based: the UDP `encap_rcv` callback enqueues skbs into a `ptr_ring` and schedules a per-CPU worker via `queue_work_on`. Workers drain the ring in batches (`BATCH`), decrypt, and push up via `netif_receive_skb_list`.

## Build & Install

Requires kernel headers installed (`/lib/modules/$(uname -r)/build`). **Requires a 64-bit system** — `WRITE_ONCE` on `__be64` is non-atomic on 32-bit.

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
| `DESTDIR` | (empty)               | Packaging root (debs, chroots) |

### Recommended workflow

Build as user, `sudo` only for the copy step (avoids root-owned build artifacts):

```bash
# client
make client && sudo make install_module && sudo make install_modprobe && sudo make install_client
# server
make server && sudo make install_module && sudo make install_modprobe && sudo make install_server
```

## Module Parameters

| Parameter   | Type   | Permissions | Description             |
|-------------|--------|-------------|-------------------------|
| `dest_ip`   | charp  | 0           | Destination IP (client) |
| `dest_port` | int    | 0           | Destination UDP port (client) |
| `src_port`  | int    | 0           | Source UDP port (server) |
| `key`       | charp  | 0           | Encryption key          |

**Client** uses `dest_ip`, `dest_port`, `key`. **Server** uses `src_port`, `key`
(`dest_ip`/`dest_port` are unused on the server).

The `key` is read from `/etc/modprobe.d/tnet.conf` (not the command line) — see
[Key management](#key-management). Other params are passed on the `modprobe`
command line by the setup script.

## Key management

The encryption key lives in `/etc/tnet/key` (plain-text, `chmod 0600`,
`root:root`). The setup script regenerates `/etc/modprobe.d/tnet.conf`
(`options tnet key=<value>`, also `0600`) from it on every connect, so the key
is delivered through modprobe config rather than the command line — it never
appears in `ps`, `/proc/cmdline`, or the systemd journal.

```bash
# one-time setup on each host:
echo -n 'mysecretkey' | sudo tee /etc/tnet/key >/dev/null
sudo chmod 600 /etc/tnet/key
sudo chown root:root /etc/tnet/key
```

Rotate by overwriting `/etc/tnet/key`; the next `tun c` rewrites the modprobe
config. Reload the module to pick up the new key (`tun d` then `tun c`).

## Routing (client)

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

## Routing (server)

The server uses standard NAT masquerade — no fwmark or separate table needed:

- `sysctl net.ipv4.ip_forward=1`
- `iptables -t nat -A POSTROUTING -s 10.0.3.0/24 -o <out_device> -j MASQUERADE`

`<out_device>` is auto-detected as the interface used to reach `1.1.1.1`.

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
rules.v4         iptables rules for the server (filter + nat tables)
main.c           Module init/exit, netdevice ops, encap_rcv, async TX/RX (ptr_ring + workqueue)
types.h          tun_ctx, worker definitions
sock/impl.c      Kernel UDP socket (bind, udp_tunnel xmit)
sock/impl.h
crypt/impl.c     Encrypt/decrypt (AES-128-GCM AEAD: nonce in headroom, tag in tailroom)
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
