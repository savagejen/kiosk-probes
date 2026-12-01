# Packet Squirrel Mark 1 - kiosk VPN leak audit

Prove that **all** of a kiosk's wired traffic rides the VPN, so that anyone who
taps your physical network sees only ciphertext.

The idea: put a [Packet Squirrel Mark 1](https://shop.hak5.org/products/packet-squirrel)
inline on the kiosk's uplink, passively capture every frame the kiosk sends,
then run `vpnaudit.py` on the capture. The audit sorts every packet into one of
three buckets and fails if anything is readable on the wire.

| bucket | what it is | verdict |
|---|---|---|
| **tunnel** | packets to/from the VPN concentrator on the expected protocol/port - payload is encrypted | wanted |
| **infra** | the unavoidable link plumbing: ARP, DHCP/DHCPv6, IPv6 neighbour discovery - no application data | allowed |
| **leak** | everything else: cleartext DNS, plaintext HTTP, mDNS/SSDP/LLMNR/NetBIOS, NTP, a stray LAN connection... | **fails the audit** |

A fully-tunnelled kiosk produces **tunnel + infra only**. Any leak is traffic a
local eavesdropper could read, and the audit exits non-zero.

```sh
python3 vpnaudit.py audit capture.pcap -c vpnaudit.json   # the whole test
python3 -m unittest discover -s tests                     # run the test suite
```

Pure Python 3, no dependencies, no `tshark`. `vpnaudit.py` reads the classic
pcap that `tcpdump -w` writes.

---

## 1. Setup

  To setup: 
  1. Format a small-ish usb-a drive in legacy ext4 format: sudo mkfs.ext4 -O ^64bit,^metadata_csum,^metadata_csum_seed,^orphan_file -L SQUIRREL /dev/sdc1
  2. Mount the usb-a drive and make a loot directory, then unmount it
  3. Put the packet squirrel side switch into position 4, which is the position closest to the usb-a port to put it in setup mode
  4. Plug ethernet cable into your laptop on one end and the packet squirrel on the other (use the ethernet port on the micro-usb side, which is eth0)
  5. Plug in squirrel using micro-usb so it's powered
  6. Wait for the blinking light on top of the packet squirrel to normalize from fast green to slow blinking blue, then run ip addr on your laptop to confirm your laptop sees the device
  7. Then run ssh -o HostKeyAlgorithms=+ssh-rsa root@172.16.32.1 to ssh into the packet squrrel from your laptop to confirm access (default pw is hak5squirrel) 
  8. then from new terminal run this scp command to copy the payload from this repo onto the squirrel: scp -o HostKeyAlgorithms=+ssh-rsa packet-squirrel/payloads/switch3/payload.sh root@172.16.32.1:/root/payloads/switch3/payload.sh
  
## 2. Capture

To perform a capture: 
  1. Unplug the packet squirrel from everything and set the switch to the position 3, which is one position in the other direction from the position it was in for setup: the second position closest to the usb-a
  2. Unplug ethernet from the kiosk and plug that cable into the packet squirrel ethernet on the eth1 side (the ethernet port on the side that the usb-a is on), then plug in another ethernet cable to the other side of the packet squirrel (eth0, the side with the micro usb on it) connecting to the kiosk
  3. Put the legacy ext4 usb-a drive into thed packet squirrel
  4. Plug in the squirrel via micro-usb for power. 
  5. Reboot kiosk and use as normal to get a good capture.
  6. Press the button to stop the capture and WAIT for the write to complete before powering down the packet squirrel or pulling the usb-a out to grab the capture for analysis. THE LIGHT WILL TURN SOLID GREEN when it's ready to pull the usb-a drive. If you pull it before this, YOU WILL LOSE YOUR CAPTURE.
  **BE PATIENT**. Patience is the key to this step. The longer the capture, the more patient you will need to be.

LED guide while it runs:

| LED | meaning |
|---|---|
| magenta | bringing up the bridge, mounting USB |
| pale blue | capturing - let the kiosk run a full cycle |
| *(press button)* | stop, flush, unmount |
| green | done - safe to pull the USB drive |
| red | no USB storage found; nothing captured |

## 3. Capture a representative sample

With the payload running (pale blue LED), let the kiosk go through everything it
normally does: **boot, idle, and each task it performs**. Occasional cleartext
(a DNS lookup, an NTP sync, an OS/update check, a captive-portal probe) only
appears when the kiosk actually does that thing, so a too-short capture can pass
by luck. Aim to cover at least one full idle period plus every interactive flow.

Press the button to stop. The capture lands at
`loot/vpn-audit/kiosk-YYYYmmdd-HHMMSS.pcap` on the USB drive.

## 4. Configure the audit

Copy the template and set your VPN's real endpoint:

```sh
cp vpnaudit.example.json vpnaudit.json
```

```json
{
  "vpn_endpoints": [
    { "protocol": "udp", "ip": "203.0.113.5", "port": 51820 }
  ]
}
```

Use the concentrator's **IP, not a hostname** - a hostname implies a cleartext
DNS lookup, which is itself a leak. Resolve it once and pin the address.

Typical endpoints:

| VPN | configure |
|---|---|
| WireGuard | `udp` : server IP : `51820` |
| OpenVPN (UDP) | `udp` : server IP : `1194` |
| OpenVPN (TCP/443) | `tcp` : server IP : `443` |
| IPsec / IKEv2 | `vpn_endpoints`: `esp` : server IP; `allow`: `udp:SERVER:500` and `udp:SERVER:4500` |
| GlobalProtect | `vpn_endpoints`: `udp` : gateway IP : `4501` (IPSec); add `tcp` : gateway IP : `443` for the SSL-VPN fallback |
| Tailscale | WireGuard-based, but **dynamic** - see the note below; `survey` first, then pin what you find |

You can skip the file and pass endpoints on the command line instead:

```sh
python3 vpnaudit.py audit capture.pcap -e udp:203.0.113.5:51820
```

### Don't know the endpoint? (VPN pools)

If the VPN hands out a different concentrator each time, or you just don't know
the address, run `survey` first. It is read-only, needs no config, and lists
the flows that look like a VPN so you can see which endpoint was selected:

```sh
python3 vpnaudit.py survey capture.pcap
```

```
candidate VPN endpoints:
  udp:203.0.113.7:51820          WireGuard (strong)

suggested vpnaudit.json (CONFIRM against your VPN config before trusting):
  { "vpn_endpoints": [ { "protocol": "udp", "ip": "203.0.113.7", "port": 51820 } ] }
```

For a **pool**, run `survey` against a few captures and pin *every* endpoint it
reports in `vpn_endpoints` - then whichever one the client picks, the audit
passes. Survey only discovers and suggests; it makes no pass/fail call and never
infers the tunnel from the capture it would audit (a broken VPN leaking
cleartext could otherwise look like "the busy flow"). Always confirm a suggested
endpoint against how the VPN is actually configured (`wg show`, the client
profile, the gateway address) before you trust it.

### Tailscale (and other mesh / NAT-traversing VPNs)

Tailscale is WireGuard underneath, but it does **not** use one fixed server on a
fixed port, so you cannot just pin `udp:SERVER:51820`. Its traffic has a few
shapes, and a real capture usually contains more than one:

- **Direct peer (WireGuard):** UDP, default local port **41641**, but the
  *remote* port is chosen per-peer and shifts with NAT - so pin it by the
  endpoints `survey` actually reports, not by a guessed port.
- **DERP relay (fallback when a direct path fails):** TLS over **TCP 443** to
  Tailscale's relay servers - indistinguishable from ordinary HTTPS by port
  alone, so `survey` only flags it as a weak `443` hint.
- **NAT traversal:** STUN on **UDP 3478** (weak - also used by WebRTC).
- **Control plane:** HTTPS to `controlplane.tailscale.com` (TCP 443).

Workflow: run `survey`, then pin the Tailscale peer endpoints it finds **plus**
your tailnet's DERP/relay flows (as `allow` entries) so they are not counted as
leaks. Because the set can change between sessions (new peer, direct-to-relay
switch), re-survey when the path changes, and treat a single clean capture as a
snapshot, not a proof for all time.

A consequence for the **content capture** (`EXCLUDE` in the payload): you can't
cleanly carve out the Tailscale tunnel by one port the way you can with plain
WireGuard. Exclude by the peer/relay **IPs** you saw in `survey`
(`not host <peer-ip>`), or just capture everything in full and accept the extra
load - the port-exclusion shortcut doesn't fit Tailscale.

## 5. Run the audit

```sh
python3 vpnaudit.py audit loot/vpn-audit/kiosk-*.pcap -c vpnaudit.json
```

Clean kiosk:

```
packets   : 20418
  tunnel  :   20402  ( 99.9%)  encrypted, as intended
  infra   :      16  (  0.1%)  link setup (ARP/DHCP/NDP)
  LEAK    :       0  (  0.0%)  readable on the wire

All non-infrastructure traffic is inside the VPN tunnel.
RESULT: PASS - no leaks detected in this capture.
```

Leaky kiosk - each offending flow is named so you can go fix it:

```
  LEAK    :      37  ...

LEAKS - traffic a local eavesdropper could read:
  [   31 pkt      4921 B]  udp 10.0.0.2:40000 <-> 8.8.8.8:53
            -> udp not tunnelled                      # DNS escaping the tunnel
  [    6 pkt       468 B]  udp 10.0.0.2 <-> 224.0.0.251:5353
            -> udp to local 224.0.0.251 (discovery/broadcast, readable on-segment)

RESULT: FAIL - 2 leaking flow(s). The kiosk is NOT fully tunnelled.
```

**Exit status:** `0` clean, `1` leaks found, `2` usage/read error - so it drops
straight into a pass/fail check:

```sh
python3 vpnaudit.py audit capture.pcap -c vpnaudit.json && echo "kiosk is sealed"
```

### Useful flags

| flag | effect |
|---|---|
| `-e proto:ip[:port]` | add a VPN endpoint (repeatable); `proto` is `udp`/`tcp`/`esp`/`gre`/... |
| `--allow proto:ip[:port]` | allow a non-tunnel flow, e.g. IKE `udp:SERVER:500` |
| `--no-dhcp` / `--no-arp` / `--no-ndp` | treat even that plumbing as a leak (strictest) |
| `--json` | machine-readable output for CI |

IPv6 endpoints use brackets: `-e udp:[2001:db8::1]:51820`.

## What counts as a leak, and why

The threat model is *a person with a tap on your physical segment*. So the
audit flags anything that person could read or learn from:

- **Cleartext to the internet** - plain HTTP, DNS, NTP, update checks: contents
  are exposed.
- **Cleartext to the VPN server's own IP on the wrong port** - e.g. DNS sent to
  the concentrator unencrypted is still a leak; only the real tunnel port
  counts as tunnel.
- **Local discovery/broadcast** - mDNS, LLMNR, SSDP, NetBIOS. These never leave
  the segment, but your attacker is *on* the segment, and they leak hostnames,
  usernames, and service inventories. Flagged.

ARP, DHCP and IPv6 neighbour discovery are allowed by default because you
cannot get onto the network without them and they carry no application data -
but they are always listed in the report, and `--no-arp` / `--no-dhcp` /
`--no-ndp` will fail on them too if you want the strictest possible result.

## Limitations

- An encrypted tunnel still reveals **that** the kiosk talks to the
  concentrator, and roughly how much and when. The audit proves no *contents*
  leak; it does not hide traffic-flow metadata (no VPN does).
- It classifies by endpoints and ports, not by decrypting - it confirms packets
  go to the tunnel, not that the tunnel's crypto is sound.
- It reads classic pcap (what `tcpdump -w` writes). If you capture with
  Wireshark/`dumpcap` (pcapng), convert first: `tshark -F pcap -r in.pcapng -w out.pcap`.
- Capture on a **physical port** (`eth0`, Ethernet). On the Mark 1 the
  transparent bridge isn't a separate interface. In bridge mode eth0 and eth1
  are symmetric, so either port can face the kiosk and either can be the
  capture interface; `eth0` is the required capture port in the routed modes,
  so we default to it. Other link-layer types are rejected with a hint.

## Files

| file | purpose |
|---|---|
| [`vpnaudit.py`](vpnaudit.py) | the audit: pcap reader + classifier + report |
| [`vpnaudit.example.json`](vpnaudit.example.json) | config template - copy to `vpnaudit.json` |
| [`payloads/switch3/payload.sh`](payloads/switch3/payload.sh) | Packet Squirrel capture payload |
| [`tests/test_vpnaudit.py`](tests/test_vpnaudit.py) | `unittest` suite (synthetic pcaps, no network) |
