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

## 1. Hardware setup

Cable the Squirrel **inline** between the network and the kiosk:

```
   wall jack / switch --[ ETH IN ]-- Packet Squirrel --[ ETH OUT ]-- kiosk NIC
                                          |
                                        [ USB ]  flash drive for the capture
```

- **ETH IN** (the port by the USB jack) goes to the network.
- **ETH OUT** goes to the kiosk.
- Insert a USB flash drive (ext4 or FAT), with room for the capture - a busy
  kiosk can produce hundreds of MB over a shift.
- Slide the selector switch to **position 3** (the slot this repo's payload
  installs into). Power it from the kiosk's USB or a wall adapter.

## 2. Install the capture payload

The payload is [`payloads/switch3/payload.sh`](payloads/switch3/payload.sh). It
runs the Squirrel as a silent transparent bridge (`NETMODE TRANSPARENT` - no IP
on the data path, injects nothing) and `tcpdump`s the bridge to the USB drive.

Copy it onto the device (default arming-mode address, replace with yours):

```sh
scp payloads/switch3/payload.sh root@172.16.32.1:/root/payloads/switch3/payload.sh
# default password: hak5squirrel  - change it: passwd (on the device)
```

LED guide while it runs:

| LED | meaning |
|---|---|
| magenta | bringing up the bridge, mounting USB |
| blue | capturing - let the kiosk run a full cycle |
| *(press button)* | stop, flush, unmount |
| green | done - safe to pull the USB drive |
| red | no USB storage found; nothing captured |

## 3. Capture a representative sample

With the payload running (blue LED), let the kiosk go through everything it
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
- Capture on the **bridge** (`br-lan`, Ethernet). Other link-layer types are
  rejected with a hint.

## Files

| file | purpose |
|---|---|
| [`vpnaudit.py`](vpnaudit.py) | the audit: pcap reader + classifier + report |
| [`vpnaudit.example.json`](vpnaudit.example.json) | config template - copy to `vpnaudit.json` |
| [`payloads/switch3/payload.sh`](payloads/switch3/payload.sh) | Packet Squirrel capture payload |
| [`tests/test_vpnaudit.py`](tests/test_vpnaudit.py) | `unittest` suite (synthetic pcaps, no network) |
