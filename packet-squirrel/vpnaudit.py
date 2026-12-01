#!/usr/bin/env python3
"""vpnaudit - prove that a kiosk's wired traffic is fully VPN-tunnelled.

Companion to the Packet Squirrel Mark 1 capture payload (see README.md). You
put the Squirrel inline on the kiosk's uplink, capture every frame that crosses
the wire to a .pcap, then run this tool on that capture.

Threat model
    "Anyone who gets onto our physical network must not be able to read the
    kiosk's traffic." So the only acceptable things on the wire are:

      * TUNNEL  - packets to/from the VPN concentrator on the expected
                  protocol/port. Their payload is encrypted; a wiretap sees
                  only ciphertext. These are what we WANT.
      * INFRA   - the unavoidable link plumbing needed to get an address and
                  reach the first hop at all: ARP, DHCP/DHCPv6, IPv6 neighbour
                  discovery. These carry no kiosk application data. Allowed by
                  default, and always listed so you can see them.
      * LEAK    - everything else. Cleartext DNS, plaintext HTTP, a captive
                  portal probe, mDNS/SSDP/LLMNR/NetBIOS chatter, an NTP query,
                  a stray connection to a printer - anything whose contents or
                  metadata a local eavesdropper could read. Every LEAK fails
                  the audit.

A clean kiosk shows TUNNEL + INFRA only. Any LEAK means traffic is escaping the
tunnel, and the audit exits non-zero.

This is a pure-Python 3 classic-pcap reader (the format `tcpdump -w` writes).
No third-party packages, no tshark. Ethernet / 802.1Q VLAN / IPv4 / IPv6 /
TCP / UDP / ICMP / ESP / AH / GRE are understood well enough to classify each
packet by its endpoints; deep payload inspection is neither needed nor done.

Usage
    python3 vpnaudit.py audit capture.pcap --config vpnaudit.json
    python3 vpnaudit.py audit capture.pcap --endpoint udp:203.0.113.5:51820
    python3 vpnaudit.py audit capture.pcap -c vpnaudit.json --json
    python3 vpnaudit.py survey capture.pcap     # discover likely VPN endpoints

The `survey` subcommand is a read-only aid for when you don't know the
concentrator's address (e.g. a VPN pool): it lists the flows that look like a
VPN so you can find and pin the right endpoint. It makes no pass/fail call.

Exit status (audit): 0 = clean (no leaks), 1 = leaks found, 2 = usage/parse
error. `survey` returns 0 unless the capture can't be read.
"""

import argparse
import ipaddress
import json
import socket
import struct
import sys
from collections import Counter

# ---------------------------------------------------------------------------
# Protocol tables
# ---------------------------------------------------------------------------

ETH_P_IPV4 = 0x0800
ETH_P_ARP = 0x0806
ETH_P_IPV6 = 0x86DD
ETH_P_VLAN = 0x8100
ETH_P_QINQ = 0x88A8

IPPROTO_NAMES = {
    1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 41: "ipv6",
    47: "gre", 50: "esp", 51: "ah", 58: "icmp6", 89: "ospf", 132: "sctp",
}
IPPROTO_NUMS = {v: k for k, v in IPPROTO_NAMES.items()}

# IPv6 extension headers we skip over to find the real upper-layer protocol.
# Each uses the (next_header, hdr_ext_len) convention except fragment (fixed 8).
IPV6_EXT_HEADERS = {0, 43, 60}        # hop-by-hop, routing, destination options
IPV6_FRAG_HEADER = 44

# pcap link-layer types we can dissect.
DLT_EN10MB = 1       # Ethernet
DLT_RAW = 101        # raw IP, no link header (some ariants: 12 / 14)
DLT_LINUX_SLL = 113  # Linux "cooked" capture (tcpdump -i any)

# Multicast / broadcast / link-local ranges. Traffic here never leaves the
# local segment, but an attacker ON that segment can still read it, so for this
# threat model it is a leak, not "infrastructure".
_V4_MCAST = ipaddress.ip_network("224.0.0.0/4")
_V4_BCAST = ipaddress.ip_address("255.255.255.255")
_V4_LINKLOCAL = ipaddress.ip_network("169.254.0.0/16")
_V6_MCAST = ipaddress.ip_network("ff00::/8")
_V6_LINKLOCAL = ipaddress.ip_network("fe80::/10")


class AuditError(Exception):
    """Unrecoverable problem reading or configuring the audit."""


# ---------------------------------------------------------------------------
# Parsed packet
# ---------------------------------------------------------------------------

class Packet:
    """One captured frame reduced to the fields we classify on."""

    __slots__ = ("number", "length", "l3", "proto", "proto_name",
                 "src_ip", "dst_ip", "src_port", "dst_port", "note")

    def __init__(self, number, length):
        self.number = number       # 1-based index in the capture
        self.length = length       # original on-wire length in bytes
        self.l3 = None             # "arp" | "ipv4" | "ipv6" | None
        self.proto = None          # IP protocol number, if any
        self.proto_name = None     # "tcp" | "udp" | "esp" | ...
        self.src_ip = None
        self.dst_ip = None
        self.src_port = None       # TCP/UDP only
        self.dst_port = None
        self.note = None           # why we couldn't dissect further, if so

    @property
    def endpoints(self):
        return (self.src_ip, self.dst_ip)

    @property
    def ports(self):
        return (self.src_port, self.dst_port)


# ---------------------------------------------------------------------------
# Dissection
# ---------------------------------------------------------------------------

def _dissect_ipv4(pkt, data):
    if len(data) < 20:
        pkt.note = "truncated IPv4 header"
        return
    ver_ihl = data[0]
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        pkt.note = "bad IPv4 header length"
        return
    pkt.l3 = "ipv4"
    pkt.proto = data[9]
    pkt.proto_name = IPPROTO_NAMES.get(pkt.proto, f"ip/{pkt.proto}")
    pkt.src_ip = socket.inet_ntop(socket.AF_INET, data[12:16])
    pkt.dst_ip = socket.inet_ntop(socket.AF_INET, data[16:20])
    # Fragment offset: only offset 0 carries the L4 header with ports.
    frag_off = struct.unpack("!H", data[6:8])[0] & 0x1FFF
    if frag_off == 0:
        _dissect_l4(pkt, pkt.proto, data[ihl:])


def _dissect_ipv6(pkt, data):
    if len(data) < 40:
        pkt.note = "truncated IPv6 header"
        return
    pkt.l3 = "ipv6"
    nxt = data[6]
    pkt.src_ip = socket.inet_ntop(socket.AF_INET6, data[8:24])
    pkt.dst_ip = socket.inet_ntop(socket.AF_INET6, data[24:40])
    offset = 40
    # Walk extension headers to the real upper-layer protocol.
    for _ in range(8):  # bounded: never loop forever on crafted packets
        if nxt in IPV6_EXT_HEADERS:
            if len(data) < offset + 2:
                break
            ext_len = (data[offset + 1] + 1) * 8
            nxt = data[offset]
            offset += ext_len
        elif nxt == IPV6_FRAG_HEADER:
            if len(data) < offset + 8:
                break
            frag_nxt = data[offset]
            frag_off = struct.unpack("!H", data[offset + 2:offset + 4])[0] >> 3
            nxt = frag_nxt
            offset += 8
            if frag_off != 0:
                nxt = None  # non-first fragment: no ports to read
                break
        else:
            break
    if nxt is not None:
        pkt.proto = nxt
        pkt.proto_name = IPPROTO_NAMES.get(nxt, f"ip/{nxt}")
        _dissect_l4(pkt, nxt, data[offset:])
    else:
        pkt.proto = None
        pkt.proto_name = "ipv6-frag"


def _dissect_l4(pkt, proto, data):
    if proto in (6, 17) and len(data) >= 4:  # TCP / UDP
        pkt.src_port, pkt.dst_port = struct.unpack("!HH", data[:4])


def _dissect_l2(pkt, data, linktype):
    if linktype == DLT_EN10MB:
        if len(data) < 14:
            pkt.note = "truncated Ethernet frame"
            return
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        # Peel any stack of VLAN tags.
        while ethertype in (ETH_P_VLAN, ETH_P_QINQ):
            if len(data) < offset + 4:
                pkt.note = "truncated VLAN tag"
                return
            ethertype = struct.unpack("!H", data[offset + 2:offset + 4])[0]
            offset += 4
        payload = data[offset:]
    elif linktype == DLT_LINUX_SLL:
        if len(data) < 16:
            pkt.note = "truncated SLL header"
            return
        ethertype = struct.unpack("!H", data[14:16])[0]
        payload = data[16:]
    elif linktype == DLT_RAW:
        # No link header; first nibble tells IPv4 vs IPv6.
        if not data:
            return
        ver = data[0] >> 4
        ethertype = ETH_P_IPV4 if ver == 4 else ETH_P_IPV6 if ver == 6 else 0
        payload = data
    else:
        pkt.note = f"unsupported linktype {linktype}"
        return

    if ethertype == ETH_P_IPV4:
        _dissect_ipv4(pkt, payload)
    elif ethertype == ETH_P_IPV6:
        _dissect_ipv6(pkt, payload)
    elif ethertype == ETH_P_ARP:
        pkt.l3 = "arp"
    else:
        pkt.note = f"ethertype 0x{ethertype:04x}"


# ---------------------------------------------------------------------------
# pcap reader (classic libpcap format, both endiannesses + ns timestamps)
# ---------------------------------------------------------------------------

_PCAP_MAGIC = {
    0xA1B2C3D4: (">", False), 0xD4C3B2A1: ("<", False),   # microsecond
    0xA1B23C4D: (">", True),  0x4D3CB2A1: ("<", True),    # nanosecond
}


def read_pcap(fileobj):
    """Yield Packet objects from a classic pcap stream.

    Raises AuditError if the file is not a classic pcap, or uses a link-layer
    type we cannot dissect at all. pcapng (what Wireshark writes by default) is
    a different format and is rejected with a hint.
    """
    header = fileobj.read(24)
    if len(header) < 24:
        raise AuditError("file is too short to be a pcap capture")
    magic = struct.unpack(">I", header[:4])[0]
    if magic in (0x0A0D0D0A,):
        raise AuditError(
            "this is a pcapng file, not classic pcap; recapture with "
            "'tcpdump -w out.pcap' or convert with 'tshark -F pcap'")
    if magic not in _PCAP_MAGIC:
        raise AuditError(f"not a pcap file (bad magic 0x{magic:08x})")
    endian, _nanos = _PCAP_MAGIC[magic]
    linktype = struct.unpack(endian + "I", header[20:24])[0]
    if linktype not in (DLT_EN10MB, DLT_RAW, DLT_LINUX_SLL):
        raise AuditError(
            f"capture link-layer type {linktype} is not supported "
            "(expected Ethernet). Capture on a physical port, e.g. "
            "'tcpdump -i eth0'.")

    rec_hdr = struct.Struct(endian + "IIII")
    number = 0
    while True:
        raw = fileobj.read(16)
        if not raw:
            return
        if len(raw) < 16:
            raise AuditError("truncated packet record header")
        _ts_sec, _ts_frac, incl_len, orig_len = rec_hdr.unpack(raw)
        body = fileobj.read(incl_len)
        if len(body) < incl_len:
            raise AuditError("truncated packet data")
        number += 1
        pkt = Packet(number, orig_len or len(body))
        _dissect_l2(pkt, body, linktype)
        yield pkt


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

class Endpoint:
    """A matcher for an allowed flow (VPN concentrator, or an explicit allow).

    Matches a packet if the given protocol matches and the ip/port appear on
    EITHER side of the packet (tunnel traffic is kiosk<->server, so the server
    endpoint shows up as a source on return packets).
    """

    def __init__(self, proto, ip, port):
        self.proto = proto            # "tcp"/"udp"/"esp"/... or "any"
        self.ip = ip                  # str or None (any)
        self.port = port              # int or None (any / N/A)

    @classmethod
    def parse(cls, spec):
        """proto:ip[:port] e.g. 'udp:203.0.113.5:51820', 'esp:203.0.113.5'."""
        parts = spec.split(":")
        if len(parts) < 2:
            raise AuditError(f"endpoint '{spec}' must be proto:ip[:port]")
        proto = parts[0].lower()
        # Handle IPv6 literals in brackets: udp:[2001:db8::1]:51820
        rest = spec[len(proto) + 1:]
        ip, port = cls._split_ip_port(rest)
        return cls.from_fields(proto, ip, port)

    @staticmethod
    def _split_ip_port(rest):
        if rest.startswith("["):
            end = rest.find("]")
            if end == -1:
                raise AuditError(f"unterminated IPv6 literal in '{rest}'")
            ip = rest[1:end]
            tail = rest[end + 1:]
            port = tail[1:] if tail.startswith(":") else None
        elif rest.count(":") >= 2:   # bare IPv6, no port
            ip, port = rest, None
        else:
            ip, _, p = rest.partition(":")
            port = p or None
        return ip, port

    @classmethod
    def from_fields(cls, proto, ip, port):
        proto = (proto or "any").lower()
        if proto not in IPPROTO_NUMS and proto != "any":
            raise AuditError(f"unknown protocol '{proto}' in endpoint")
        if ip:
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                raise AuditError(f"'{ip}' is not a valid IP address")
        else:
            ip = None
        if port is not None:
            try:
                port = int(port)
                if not 0 <= port <= 65535:
                    raise ValueError
            except ValueError:
                raise AuditError(f"'{port}' is not a valid port")
        return cls(proto, ip, port)

    def matches(self, pkt):
        if self.proto != "any" and pkt.proto_name != self.proto:
            return False
        if self.ip is not None and self.ip not in pkt.endpoints:
            return False
        if self.port is not None and self.port not in pkt.ports:
            return False
        return True

    def __repr__(self):
        p = f":{self.port}" if self.port is not None else ""
        return f"{self.proto}:{self.ip or '*'}{p}"


class Config:
    def __init__(self, endpoints, allow=None, allow_dhcp=True,
                 allow_arp=True, allow_ndp=True):
        self.endpoints = endpoints
        self.allow = allow or []
        self.allow_dhcp = allow_dhcp
        self.allow_arp = allow_arp
        self.allow_ndp = allow_ndp
        if not endpoints:
            raise AuditError(
                "no VPN endpoint configured; give at least one --endpoint or a "
                "config file with \"vpn_endpoints\". Without it every packet is "
                "a leak and the audit cannot tell tunnel from cleartext.")

    @classmethod
    def from_file(cls, path):
        try:
            with open(path, encoding="utf-8") as f:
                raw = json.load(f)
        except OSError as e:
            raise AuditError(f"cannot read config {path}: {e}")
        except json.JSONDecodeError as e:
            raise AuditError(f"config {path} is not valid JSON: {e}")
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw):
        def build(entry):
            if isinstance(entry, str):
                return Endpoint.parse(entry)
            if isinstance(entry, dict):
                return Endpoint.from_fields(
                    entry.get("protocol") or entry.get("proto"),
                    entry.get("ip"), entry.get("port"))
            raise AuditError(f"bad endpoint entry: {entry!r}")

        endpoints = [build(e) for e in raw.get("vpn_endpoints", [])]
        allow = [build(e) for e in raw.get("allow", [])]
        return cls(endpoints, allow,
                   allow_dhcp=raw.get("allow_dhcp", True),
                   allow_arp=raw.get("allow_arp", True),
                   allow_ndp=raw.get("allow_ipv6_ndp", True))


# Classification buckets.
TUNNEL = "tunnel"
INFRA = "infra"
LEAK = "leak"


def _is_local_scope(ip):
    """True if the address is multicast/broadcast/link-local (segment-local)."""
    if ip is None:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 4:
        return (addr in _V4_MCAST or addr == _V4_BCAST
                or addr in _V4_LINKLOCAL)
    return addr in _V6_MCAST or addr in _V6_LINKLOCAL


def classify(pkt, cfg):
    """Return (bucket, reason) for one packet."""
    # Non-IP link plumbing.
    if pkt.l3 == "arp":
        if cfg.allow_arp:
            return INFRA, "ARP"
        return LEAK, "ARP (disallowed)"

    if pkt.l3 is None:
        # Something we couldn't place as IP/ARP. Conservatively a leak: if it is
        # on the wire and we can't prove it is encrypted, assume it isn't.
        return LEAK, pkt.note or "undissected non-IP frame"

    # Is it the tunnel itself?
    for ep in cfg.endpoints:
        if ep.matches(pkt):
            return TUNNEL, f"VPN tunnel ({ep})"

    # Explicit operator allowances (e.g. a second concentrator, IKE on 500).
    for ep in cfg.allow:
        if ep.matches(pkt):
            return INFRA, f"allowed ({ep})"

    # Unavoidable infrastructure.
    if pkt.proto_name == "udp":
        sp, dp = pkt.ports
        if cfg.allow_dhcp and {sp, dp} & {67, 68}:
            return INFRA, "DHCP"
        if cfg.allow_dhcp and {sp, dp} & {546, 547}:
            return INFRA, "DHCPv6"
    if pkt.proto_name == "icmp6" and cfg.allow_ndp:
        # Neighbour discovery / router solicitation stays link-local.
        if _is_local_scope(pkt.dst_ip) or _is_local_scope(pkt.src_ip):
            return INFRA, "IPv6 neighbour discovery"

    # Everything else is readable by someone on the segment.
    if _is_local_scope(pkt.dst_ip):
        return LEAK, f"{pkt.proto_name} to local {pkt.dst_ip} " \
                     f"(discovery/broadcast, readable on-segment)"
    return LEAK, f"{pkt.proto_name} not tunnelled"


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

class Flow:
    __slots__ = ("key", "bucket", "reason", "packets", "bytes")

    def __init__(self, key, bucket, reason):
        self.key = key
        self.bucket = bucket
        self.reason = reason
        self.packets = 0
        self.bytes = 0


def _flow_key(pkt):
    proto = pkt.proto_name or pkt.l3 or "?"
    if pkt.src_port is not None:
        a = f"{pkt.src_ip}:{pkt.src_port}"
        b = f"{pkt.dst_ip}:{pkt.dst_port}"
    elif pkt.src_ip is not None:
        a, b = pkt.src_ip, pkt.dst_ip
    else:
        a, b = pkt.l3 or "?", "-"
    # Canonicalise direction so both ways fold into one flow.
    lo, hi = sorted((a, b))
    return f"{proto} {lo} <-> {hi}"


def audit(packets, cfg):
    """Consume Packet objects; return a result dict."""
    flows = {}
    totals = {TUNNEL: 0, INFRA: 0, LEAK: 0}
    byte_totals = {TUNNEL: 0, INFRA: 0, LEAK: 0}
    count = 0
    for pkt in packets:
        count += 1
        bucket, reason = classify(pkt, cfg)
        totals[bucket] += 1
        byte_totals[bucket] += pkt.length
        key = _flow_key(pkt)
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = Flow(key, bucket, reason)
        elif _bucket_rank(bucket) > _bucket_rank(flow.bucket):
            # A flow that is ever a leak is reported as a leak.
            flow.bucket, flow.reason = bucket, reason
        flow.packets += 1
        flow.bytes += pkt.length
    return {
        "total_packets": count,
        "counts": totals,
        "bytes": byte_totals,
        "flows": sorted(flows.values(),
                        key=lambda f: (-_bucket_rank(f.bucket), -f.bytes)),
        "leaks": [f for f in flows.values() if f.bucket == LEAK],
    }


def _bucket_rank(bucket):
    return {INFRA: 0, TUNNEL: 1, LEAK: 2}[bucket]


def format_report(result):
    lines = []
    c = result["counts"]
    b = result["bytes"]
    total_bytes = sum(b.values()) or 1
    lines.append("=" * 64)
    lines.append("Packet Squirrel kiosk VPN audit")
    lines.append("=" * 64)
    lines.append(f"packets   : {result['total_packets']}")
    lines.append(f"  tunnel  : {c[TUNNEL]:>7}  ({_pct(b[TUNNEL], total_bytes)})"
                 "  encrypted, as intended")
    lines.append(f"  infra   : {c[INFRA]:>7}  ({_pct(b[INFRA], total_bytes)})"
                 "  link setup (ARP/DHCP/NDP)")
    lines.append(f"  LEAK    : {c[LEAK]:>7}  ({_pct(b[LEAK], total_bytes)})"
                 "  readable on the wire")
    lines.append("")
    if result["leaks"]:
        lines.append("LEAKS - traffic a local eavesdropper could read:")
        for f in result["leaks"]:
            lines.append(f"  [{f.packets:>5} pkt {f.bytes:>9} B]  {f.key}")
            lines.append(f"            -> {f.reason}")
        lines.append("")
        lines.append(f"RESULT: FAIL - {len(result['leaks'])} leaking flow(s). "
                     "The kiosk is NOT fully tunnelled.")
    else:
        lines.append("All non-infrastructure traffic is inside the VPN tunnel.")
        lines.append("RESULT: PASS - no leaks detected in this capture.")
    lines.append("=" * 64)
    return "\n".join(lines)


def _pct(part, whole):
    return f"{100.0 * part / whole:5.1f}%"


def _result_to_json(result):
    return {
        "total_packets": result["total_packets"],
        "counts": result["counts"],
        "bytes": result["bytes"],
        "pass": not result["leaks"],
        "flows": [
            {"flow": f.key, "bucket": f.bucket, "reason": f.reason,
             "packets": f.packets, "bytes": f.bytes}
            for f in result["flows"]
        ],
    }


# ---------------------------------------------------------------------------
# Survey (read-only endpoint discovery)
# ---------------------------------------------------------------------------
#
# When you don't know the concentrator's address up front - a VPN pool that
# hands out a different endpoint each time, or a kiosk you inherited - survey
# reads a capture and points at the flows that look like a VPN, so you can
# discover which endpoint was selected and pin it (pin every pool member you
# see). It makes no pass/fail judgement: it never decrypts, and you must still
# confirm a suggestion against how the VPN is actually configured before you
# trust it. Inferring the tunnel from the same capture you audit would be
# circular - a broken VPN sending cleartext could look like "the busy flow".

# (protocol, port) -> (label, confidence). "weak" ports also carry ordinary
# traffic, so they are hints, not conclusions.
VPN_PORT_SIGS = {
    ("udp", 51820): ("WireGuard", "strong"),
    ("udp", 41641): ("Tailscale/WireGuard", "strong"),
    ("udp", 1194): ("OpenVPN", "strong"),
    ("tcp", 1194): ("OpenVPN/TCP", "strong"),
    ("udp", 500): ("IKE/IPsec", "strong"),
    ("udp", 4500): ("IPsec NAT-T", "strong"),
    ("udp", 4501): ("GlobalProtect/IPsec", "strong"),
    ("udp", 3478): ("STUN (Tailscale DERP / NAT traversal, also WebRTC)",
                    "weak"),
    ("tcp", 443): ("TLS 443 (SSL-VPN / Tailscale DERP, or ordinary HTTPS)",
                   "weak"),
}
VPN_PROTO_SIGS = {
    "esp": ("ESP/IPsec", "strong"),
    "ah": ("AH/IPsec", "strong"),
}


class SurveyFlow:
    __slots__ = ("proto", "a_ip", "a_port", "b_ip", "b_port",
                 "packets", "bytes")

    def __init__(self, proto, a_ip, a_port, b_ip, b_port):
        self.proto = proto
        self.a_ip, self.a_port = a_ip, a_port
        self.b_ip, self.b_port = b_ip, b_port
        self.packets = 0
        self.bytes = 0


def _endpoint_sort_key(ep):
    ip, port = ep
    return (ip or "", port if port is not None else -1)


def summarize_flows(packets):
    """Fold packets into bidirectional flows; also guess the local host.

    Returns (flows, local_ip). The local host is the one appearing in the most
    packets - on a single kiosk's uplink that is the kiosk itself, which lets
    survey name the *other* side as the candidate server.
    """
    flows = {}
    ipcount = Counter()
    for pkt in packets:
        if pkt.src_ip:
            ipcount[pkt.src_ip] += 1
        if pkt.dst_ip:
            ipcount[pkt.dst_ip] += 1
        proto = pkt.proto_name or pkt.l3 or "?"
        a = (pkt.src_ip, pkt.src_port)
        b = (pkt.dst_ip, pkt.dst_port)
        lo, hi = sorted((a, b), key=_endpoint_sort_key)
        key = (proto, lo, hi)
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = SurveyFlow(proto, lo[0], lo[1], hi[0], hi[1])
        flow.packets += 1
        flow.bytes += pkt.length
    local = ipcount.most_common(1)[0][0] if ipcount else None
    return list(flows.values()), local


def _vpn_signature(flow):
    if flow.proto in VPN_PROTO_SIGS:
        return VPN_PROTO_SIGS[flow.proto]
    for port in (flow.a_port, flow.b_port):
        sig = VPN_PORT_SIGS.get((flow.proto, port))
        if sig:
            return sig
    return None


def _server_endpoint(flow, local):
    """Pick the side of a VPN-looking flow that is the concentrator/peer."""
    sides = [(flow.a_ip, flow.a_port), (flow.b_ip, flow.b_port)]
    # Sides holding a recognised VPN port.
    vpn_sides = [(ip, port) for ip, port in sides
                 if (flow.proto, port) in VPN_PORT_SIGS]
    # Prefer a VPN-port side that isn't the kiosk. This matters when BOTH ends
    # share the port (e.g. a Tailscale direct connection on 41641<->41641),
    # where picking the first side would wrongly name the kiosk as the server.
    for ip, port in vpn_sides:
        if ip != local:
            return ip, port
    if vpn_sides:
        return vpn_sides[0]
    # ESP/AH have no ports: the server is the side that isn't the kiosk.
    for ip, port in sides:
        if ip != local:
            return ip, port
    return sides[0]


def survey(packets):
    flows, local = summarize_flows(packets)
    flows.sort(key=lambda f: -f.bytes)
    candidates = {}
    for flow in flows:
        sig = _vpn_signature(flow)
        if not sig:
            continue
        label, confidence = sig
        ip, port = _server_endpoint(flow, local)
        key = (flow.proto, ip, port)
        cur = candidates.get(key)
        if cur is None:
            candidates[key] = {"proto": flow.proto, "ip": ip, "port": port,
                               "label": label, "confidence": confidence,
                               "bytes": flow.bytes, "packets": flow.packets}
        else:
            cur["bytes"] += flow.bytes
            cur["packets"] += flow.packets
    ranked = sorted(candidates.values(),
                    key=lambda c: (c["confidence"] != "strong", -c["bytes"]))
    return {"flows": flows, "local": local, "candidates": ranked}


def _fmt_ep(ip, port):
    if ip is None:
        return "?"
    if port is None:
        return ip
    if ":" in ip:            # IPv6 literal
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def _endpoint_spec(cand):
    ip = cand["ip"] or "?"
    if ":" in (ip or ""):
        ip = f"[{ip}]"
    if cand["port"] is None:
        return f"{cand['proto']}:{ip}"
    return f"{cand['proto']}:{ip}:{cand['port']}"


def _suggested_config(candidates):
    endpoints = []
    for c in candidates:
        entry = {"protocol": c["proto"], "ip": c["ip"]}
        if c["port"] is not None:
            entry["port"] = c["port"]
        endpoints.append(entry)
    return {"vpn_endpoints": endpoints}


def format_survey(result, top=50):
    lines = ["=" * 64,
             "vpnaudit survey - likely VPN endpoints (read-only, no pass/fail)",
             "=" * 64]
    if result["local"]:
        lines.append(f"busiest host (probably the kiosk): {result['local']}")
    lines.append("")
    lines.append("flows by bytes:")
    for flow in result["flows"][:top]:
        sig = _vpn_signature(flow)
        tag = f"   <- {sig[0]} ({sig[1]})" if sig else ""
        a = _fmt_ep(flow.a_ip, flow.a_port)
        b = _fmt_ep(flow.b_ip, flow.b_port)
        lines.append(f"  {flow.bytes:>10} B {flow.packets:>6} pkt  "
                     f"{flow.proto:<4} {a} <-> {b}{tag}")
    extra = len(result["flows"]) - top
    if extra > 0:
        lines.append(f"  ... ({extra} more flow(s))")
    lines.append("")
    if result["candidates"]:
        lines.append("candidate VPN endpoints:")
        for c in result["candidates"]:
            lines.append(f"  {_endpoint_spec(c):<30} {c['label']} "
                         f"({c['confidence']})")
        lines.append("")
        lines.append("suggested vpnaudit.json (CONFIRM against your VPN config "
                     "before trusting):")
        snippet = _suggested_config(result["candidates"])
        for ln in json.dumps(snippet, indent=2).split("\n"):
            lines.append("  " + ln)
        lines.append("")
        lines.append("Pool: run survey over several captures and pin EVERY")
        lines.append("endpoint you see, so any selection from the pool passes.")
    else:
        lines.append("No recognised VPN endpoints found. If the kiosk is")
        lines.append("supposed to be tunnelled, that may itself be the finding -")
        lines.append("inspect the flows above for cleartext.")
    lines.append("=" * 64)
    return "\n".join(lines)


def _survey_to_json(result):
    return {
        "local_host": result["local"],
        "candidates": [
            {"endpoint": _endpoint_spec(c), "protocol": c["proto"],
             "ip": c["ip"], "port": c["port"], "label": c["label"],
             "confidence": c["confidence"], "packets": c["packets"],
             "bytes": c["bytes"]}
            for c in result["candidates"]
        ],
        "flows": [
            {"proto": f.proto,
             "a": _fmt_ep(f.a_ip, f.a_port), "b": _fmt_ep(f.b_ip, f.b_port),
             "packets": f.packets, "bytes": f.bytes}
            for f in result["flows"]
        ],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_config(args):
    if args.config:
        cfg = Config.from_file(args.config)
        # CLI endpoints/allows add to the file.
        cfg.endpoints += [Endpoint.parse(s) for s in args.endpoint]
        cfg.allow += [Endpoint.parse(s) for s in args.allow]
    else:
        cfg = Config(
            [Endpoint.parse(s) for s in args.endpoint],
            [Endpoint.parse(s) for s in args.allow])
    if args.no_dhcp:
        cfg.allow_dhcp = False
    if args.no_arp:
        cfg.allow_arp = False
    if args.no_ndp:
        cfg.allow_ndp = False
    return cfg


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Audit a kiosk pcap: prove every packet is VPN-tunnelled.")
    sub = p.add_subparsers(dest="mode", required=True)
    a = sub.add_parser("audit", help="classify a capture and report leaks")
    a.add_argument("capture", help="path to the .pcap (classic pcap format)")
    a.add_argument("-c", "--config", help="JSON config file")
    a.add_argument("-e", "--endpoint", action="append", default=[],
                   metavar="proto:ip[:port]",
                   help="VPN concentrator flow (repeatable)")
    a.add_argument("--allow", action="append", default=[],
                   metavar="proto:ip[:port]",
                   help="extra allowed flow, e.g. IKE udp:SERVER:500 (repeatable)")
    a.add_argument("--no-dhcp", action="store_true",
                   help="treat DHCP/DHCPv6 as a leak too")
    a.add_argument("--no-arp", action="store_true",
                   help="treat ARP as a leak too")
    a.add_argument("--no-ndp", action="store_true",
                   help="treat IPv6 neighbour discovery as a leak too")
    a.add_argument("--json", action="store_true",
                   help="emit machine-readable JSON instead of a report")

    s = sub.add_parser("survey",
                       help="discover likely VPN endpoints in a capture "
                            "(read-only; no config needed)")
    s.add_argument("capture", help="path to the .pcap (classic pcap format)")
    s.add_argument("--top", type=int, default=50,
                   help="how many flows to list (default 50)")
    s.add_argument("--json", action="store_true",
                   help="emit machine-readable JSON instead of a report")
    args = p.parse_args(argv)

    if args.mode == "survey":
        try:
            with open(args.capture, "rb") as f:
                result = survey(read_pcap(f))
        except AuditError as e:
            print(f"vpnaudit: {e}", file=sys.stderr)
            return 2
        except OSError as e:
            print(f"vpnaudit: cannot read {args.capture}: {e}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(_survey_to_json(result), indent=2))
        else:
            print(format_survey(result, top=args.top))
        return 0

    try:
        cfg = _build_config(args)
        with open(args.capture, "rb") as f:
            result = audit(read_pcap(f), cfg)
    except AuditError as e:
        print(f"vpnaudit: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"vpnaudit: cannot read {args.capture}: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(_result_to_json(result), indent=2))
    else:
        print(format_report(result))
    return 1 if result["leaks"] else 0


if __name__ == "__main__":
    sys.exit(main())
