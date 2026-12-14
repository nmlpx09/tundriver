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
         worker: ptr_ring_consume_batched_bh → ensure_writable + linearize → strip eth → validate IPv4 → encrypt + HMAC tag (headroom) → resolve peer → UDP send

rx: UDP recv (encap_rcv) → ptr_ring_produce_bh → queue_work_on(cpu)
         worker: ptr_ring_consume_batched_bh → validate length → ensure_writable + linearize → strip UDP header → verify HMAC tag (headroom) → decrypt → validate IPv4 → add eth header → netif_receive_skb_list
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
| `make install_service` | Install `tunnel.service` as a systemd unit |
| `make uninstall`       | Remove `/usr/bin/tun`, systemd unit and the module from `/lib/modules`, run `depmod` |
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
make client && sudo make install_module && sudo make install_client
# server
make server && sudo make install_module && sudo make install_server
```

## Module Parameters

| Parameter   | Type   | Permissions | Description             |
|-------------|--------|-------------|-------------------------|
| `dest_ip`   | charp  | 0           | Destination IP address  |
| `dest_port` | int    | 0           | Destination UDP port    |
| `src_port`  | int    | 0           | Source UDP port         |
| `key`       | charp  | 0           | Encryption key          |

> **Note:** put the `key` in `/etc/modprobe.d/tnet.conf`

## Usage

After `make install_module` + `make install_modprobe` + `make install_client` / `make install_server`:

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
crypt/impl.c     Encrypt/decrypt (XOR-PRGA + encrypt-then-MAC HMAC-SHA256 tag in headroom)
crypt/impl.h
crypt/types.h    crypt_ctx
ips/impl.c       IPS rhashtable (add/get/close, RCU lookup)
ips/impl.h
ips/types.h      ips_entry, ips_storage types
```

## Configuration

| Constant    | Value | Description                                                                      |
|-------------|-------|----------------------------------------------------------------------------------|
| `MTU`       | 1440  | Device MTU (bytes). 1472 - 16 (salt) - 16 (HMAC tag) = 1440                       |
| `RING_SIZE` | 4096  | TX/RX ptr_ring depth (sk_buffs)                                                  |
| `BATCH`     | 32    | TX/RX consume batch size                                                         |

## License

Copyright (c) 2026 nlmpx09

Licensed under the [GNU General Public License v2.0](LICENSE) (GPL-2.0), the same license as the Linux kernel.
