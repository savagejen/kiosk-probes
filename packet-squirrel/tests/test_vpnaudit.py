#!/usr/bin/env python3
"""Tests for vpnaudit.

Every capture used here is synthesised in memory from hand-built Ethernet
frames, so the suite needs no sample .pcap files and no network. Run with:

    python3 -m unittest discover -s tests        # from packet-squirrel/
    python3 -m unittest tests.test_vpnaudit

Tests are commented in given / when / then style.
"""

import contextlib
import io
import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import vpnaudit  # noqa: E402


# ---------------------------------------------------------------------------
# Frame / pcap builders
# ---------------------------------------------------------------------------

MAC_A = bytes.fromhex("020000000001")
MAC_B = bytes.fromhex("020000000002")


def eth(payload, ethertype, vlan=None):
    frame = MAC_B + MAC_A
    if vlan is not None:
        frame += struct.pack("!HH", 0x8100, vlan) + struct.pack("!H", ethertype)
    else:
        frame += struct.pack("!H", ethertype)
    return frame + payload


def ipv4(src, dst, proto, payload=b""):
    src_b = socket.inet_aton(src)
    dst_b = socket.inet_aton(dst)
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH", 0x45, 0, total, 0, 0, 64, proto, 0)
    hdr += src_b + dst_b
    return eth(hdr + payload, vpnaudit.ETH_P_IPV4)


def ipv6(src, dst, nxt, payload=b""):
    src_b = socket.inet_pton(socket.AF_INET6, src)
    dst_b = socket.inet_pton(socket.AF_INET6, dst)
    hdr = struct.pack("!IHBB", (6 << 28), len(payload), nxt, 64)
    hdr += src_b + dst_b
    return eth(hdr + payload, vpnaudit.ETH_P_IPV6)


def udp(sport, dport, data=b""):
    length = 8 + len(data)
    return struct.pack("!HHHH", sport, dport, length, 0) + data


def tcp(sport, dport):
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, 0x02, 0, 0, 0)


def arp():
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
    body += MAC_A + socket.inet_aton("192.0.2.10")
    body += b"\x00" * 6 + socket.inet_aton("192.0.2.1")
    return eth(body, vpnaudit.ETH_P_ARP)


def make_pcap(frames, linktype=vpnaudit.DLT_EN10MB, endian="<", magic=None):
    # libpcap stores the canonical magic value in host byte order; packing it
    # with the file's endianness reproduces the on-disk bytes a reader sees.
    if magic is None:
        magic = 0xA1B2C3D4
    out = io.BytesIO()
    out.write(struct.pack(endian + "IHHIIII",
                          magic, 2, 4, 0, 0, 65535, linktype))
    for fr in frames:
        out.write(struct.pack(endian + "IIII", 0, 0, len(fr), len(fr)))
        out.write(fr)
    out.seek(0)
    return out


# Common config: WireGuard concentrator at 203.0.113.5:51820.
WG = vpnaudit.Config([vpnaudit.Endpoint.parse("udp:203.0.113.5:51820")])


def run_audit(frames, cfg=WG, **kw):
    return vpnaudit.audit(vpnaudit.read_pcap(make_pcap(frames, **kw)), cfg)


# ---------------------------------------------------------------------------
# Dissection
# ---------------------------------------------------------------------------

class TestDissection(unittest.TestCase):
    def _one(self, frame, **kw):
        pkts = list(vpnaudit.read_pcap(make_pcap([frame], **kw)))
        self.assertEqual(len(pkts), 1)
        return pkts[0]

    # given: an Ethernet/IPv4/UDP frame between a kiosk and a server
    # when: it is read from the capture
    # then: the L3 type, protocol, both addresses and both ports are recovered
    def test_ipv4_udp_ports(self):
        pkt = self._one(ipv4("10.0.0.2", "203.0.113.5", 17,
                             udp(40000, 51820)))
        self.assertEqual(pkt.l3, "ipv4")
        self.assertEqual(pkt.proto_name, "udp")
        self.assertEqual(pkt.src_ip, "10.0.0.2")
        self.assertEqual(pkt.dst_ip, "203.0.113.5")
        self.assertEqual(pkt.ports, (40000, 51820))

    # given: an IPv4/TCP frame to port 80
    # when: it is read
    # then: the protocol is tcp and the destination port is parsed
    def test_ipv4_tcp_ports(self):
        pkt = self._one(ipv4("10.0.0.2", "93.184.216.34", 6, tcp(50000, 80)))
        self.assertEqual(pkt.proto_name, "tcp")
        self.assertEqual(pkt.dst_port, 80)

    # given: an IPv6/UDP frame to port 53
    # when: it is read
    # then: the L3 type is ipv6 and the UDP destination port is parsed
    def test_ipv6_udp(self):
        pkt = self._one(ipv6("2001:db8::2", "2001:db8::1", 17,
                             udp(1234, 53)))
        self.assertEqual(pkt.l3, "ipv6")
        self.assertEqual(pkt.proto_name, "udp")
        self.assertEqual(pkt.dst_port, 53)

    # given: an ARP frame
    # when: it is read
    # then: it is identified as ARP (non-IP link plumbing)
    def test_arp(self):
        self.assertEqual(self._one(arp()).l3, "arp")

    # given: an IPv4/UDP frame wrapped in an 802.1Q VLAN tag
    # when: it is read
    # then: the VLAN tag is peeled and the inner IPv4 addresses are recovered
    def test_vlan_tag_is_peeled(self):
        frame = eth(
            struct.pack("!BBHHHBBH", 0x45, 0, 20, 0, 0, 64, 17, 0)
            + socket.inet_aton("10.0.0.2") + socket.inet_aton("203.0.113.5"),
            vpnaudit.ETH_P_IPV4, vlan=100)
        pkt = self._one(frame)
        self.assertEqual(pkt.l3, "ipv4")
        self.assertEqual(pkt.dst_ip, "203.0.113.5")

    # given: an IPv4 ESP frame (IPsec, protocol 50, no L4 ports)
    # when: it is read
    # then: the protocol is esp and no source port is set
    def test_esp_has_no_ports(self):
        pkt = self._one(ipv4("10.0.0.2", "203.0.113.5", 50, b"\x00" * 16))
        self.assertEqual(pkt.proto_name, "esp")
        self.assertIsNone(pkt.src_port)

    # given: a capture written in big-endian pcap byte order
    # when: it is read
    # then: the record is decoded correctly regardless of endianness
    def test_big_endian_capture(self):
        pkt = self._one(ipv4("10.0.0.2", "203.0.113.5", 17, udp(1, 51820)),
                        endian=">")
        self.assertEqual(pkt.dst_ip, "203.0.113.5")

    # given: a capture with the nanosecond-resolution pcap magic
    # when: it is read
    # then: the magic is accepted and the record is decoded
    def test_nanosecond_magic(self):
        pkt = self._one(ipv4("10.0.0.2", "203.0.113.5", 17, udp(1, 51820)),
                        endian="<", magic=0xA1B23C4D)
        self.assertEqual(pkt.dst_ip, "203.0.113.5")


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

class TestClassification(unittest.TestCase):
    def bucket(self, frame, cfg=WG):
        pkt = list(vpnaudit.read_pcap(make_pcap([frame])))[0]
        return vpnaudit.classify(pkt, cfg)[0]

    # given: an outbound packet to the configured VPN endpoint's ip and port
    # when: it is classified
    # then: it is counted as tunnel traffic
    def test_tunnel_outbound(self):
        self.assertEqual(
            self.bucket(ipv4("10.0.0.2", "203.0.113.5", 17, udp(40000, 51820))),
            vpnaudit.TUNNEL)

    # given: a return packet from the VPN server (endpoint is the source)
    # when: it is classified
    # then: it is still tunnel traffic, since a match on either side counts
    def test_tunnel_return(self):
        self.assertEqual(
            self.bucket(ipv4("203.0.113.5", "10.0.0.2", 17, udp(51820, 40000))),
            vpnaudit.TUNNEL)

    # given: a cleartext DNS query to a public resolver
    # when: it is classified
    # then: it is a leak (readable on the wire)
    def test_cleartext_dns_is_leak(self):
        self.assertEqual(
            self.bucket(ipv4("10.0.0.2", "8.8.8.8", 17, udp(50000, 53))),
            vpnaudit.LEAK)

    # given: a plaintext HTTP connection to the internet
    # when: it is classified
    # then: it is a leak
    def test_plaintext_http_is_leak(self):
        self.assertEqual(
            self.bucket(ipv4("10.0.0.2", "93.184.216.34", 6, tcp(50000, 80))),
            vpnaudit.LEAK)

    # given: cleartext DNS sent to the VPN server's own ip but the wrong port
    # when: it is classified
    # then: it is a leak, because only the real tunnel port counts as tunnel
    def test_wrong_port_to_vpn_ip_is_leak(self):
        self.assertEqual(
            self.bucket(ipv4("10.0.0.2", "203.0.113.5", 17, udp(50000, 53))),
            vpnaudit.LEAK)

    # given: an ARP frame and the default config
    # when: it is classified
    # then: it is infrastructure (unavoidable link plumbing), allowed
    def test_arp_is_infra(self):
        self.assertEqual(self.bucket(arp()), vpnaudit.INFRA)

    # given: a DHCP exchange (UDP 68 -> 67)
    # when: it is classified
    # then: it is infrastructure, allowed by default
    def test_dhcp_is_infra(self):
        self.assertEqual(
            self.bucket(ipv4("0.0.0.0", "255.255.255.255", 17, udp(68, 67))),
            vpnaudit.INFRA)

    # given: a multicast DNS packet (link-local, but on-segment readable)
    # when: it is classified
    # then: it is a leak, since an attacker on the segment can read it
    def test_mdns_is_leak(self):
        self.assertEqual(
            self.bucket(ipv4("10.0.0.2", "224.0.0.251", 17, udp(5353, 5353))),
            vpnaudit.LEAK)

    # given: an LLMNR query to the multicast resolver address
    # when: it is classified
    # then: it is a leak (name resolution readable on-segment)
    def test_llmnr_is_leak(self):
        self.assertEqual(
            self.bucket(ipv4("10.0.0.2", "224.0.0.252", 17, udp(50000, 5355))),
            vpnaudit.LEAK)

    # given: an IPv6 neighbour-discovery packet (ICMPv6 to a link-local dest)
    # when: it is classified
    # then: it is infrastructure, allowed by default
    def test_ipv6_ndp_is_infra(self):
        self.assertEqual(
            self.bucket(ipv6("fe80::1", "ff02::1", 58, b"\x86" + b"\x00" * 7)),
            vpnaudit.INFRA)

    # given: a config with allow_arp turned off
    # when: an ARP frame is classified
    # then: even ARP is treated as a leak (strictest mode)
    def test_arp_can_be_disallowed(self):
        cfg = vpnaudit.Config(
            [vpnaudit.Endpoint.parse("udp:203.0.113.5:51820")],
            allow_arp=False)
        self.assertEqual(self.bucket(arp(), cfg), vpnaudit.LEAK)

    # given: an ESP endpoint config and an ESP packet to that server
    # when: it is classified
    # then: it is tunnel traffic matched by protocol and ip, with no port
    def test_esp_endpoint_match(self):
        cfg = vpnaudit.Config([vpnaudit.Endpoint.parse("esp:198.51.100.7")])
        self.assertEqual(
            self.bucket(ipv4("10.0.0.2", "198.51.100.7", 50, b"\x00" * 16), cfg),
            vpnaudit.TUNNEL)

    # given: an ESP tunnel plus an explicit allow for IKE (udp 500)
    # when: an IKE packet to the server is classified
    # then: it is infrastructure via the allow list, not a leak
    def test_allow_list_entry(self):
        cfg = vpnaudit.Config(
            [vpnaudit.Endpoint.parse("esp:198.51.100.7")],
            allow=[vpnaudit.Endpoint.parse("udp:198.51.100.7:500")])
        self.assertEqual(
            self.bucket(ipv4("10.0.0.2", "198.51.100.7", 17, udp(500, 500)),
                        cfg),
            vpnaudit.INFRA)


# ---------------------------------------------------------------------------
# End-to-end audit
# ---------------------------------------------------------------------------

class TestAudit(unittest.TestCase):
    # given: a capture of only ARP, DHCP and tunnel traffic (both directions)
    # when: the capture is audited
    # then: there are no leaks and the tunnel/infra counts are correct
    def test_clean_capture_passes(self):
        frames = [
            arp(),
            ipv4("0.0.0.0", "255.255.255.255", 17, udp(68, 67)),
            ipv4("10.0.0.2", "203.0.113.5", 17, udp(40000, 51820)),
            ipv4("203.0.113.5", "10.0.0.2", 17, udp(51820, 40000)),
        ]
        result = run_audit(frames)
        self.assertEqual(result["leaks"], [])
        self.assertEqual(result["counts"][vpnaudit.TUNNEL], 2)
        self.assertEqual(result["counts"][vpnaudit.INFRA], 2)

    # given: a capture with tunnel traffic plus cleartext DNS and HTTP
    # when: the capture is audited
    # then: exactly the two cleartext flows are reported as leaks
    def test_leaky_capture_fails(self):
        frames = [
            ipv4("10.0.0.2", "203.0.113.5", 17, udp(40000, 51820)),
            ipv4("10.0.0.2", "8.8.8.8", 17, udp(50000, 53)),       # DNS leak
            ipv4("10.0.0.2", "93.184.216.34", 6, tcp(50000, 80)),  # HTTP leak
        ]
        result = run_audit(frames)
        self.assertEqual(len(result["leaks"]), 2)
        self.assertEqual(result["counts"][vpnaudit.LEAK], 2)

    # given: the same leaking conversation captured in both directions
    # when: the capture is audited
    # then: both directions fold into one leaking flow of two packets
    def test_flow_folds_both_directions(self):
        frames = [
            ipv4("10.0.0.2", "8.8.8.8", 17, udp(50000, 53)),
            ipv4("8.8.8.8", "10.0.0.2", 17, udp(53, 50000)),
        ]
        result = run_audit(frames)
        self.assertEqual(len(result["leaks"]), 1)
        self.assertEqual(result["leaks"][0].packets, 2)

    # given: an audit result that contains a leak
    # when: it is formatted as a text report
    # then: the report says FAIL and names the leaking destination
    def test_report_text(self):
        result = run_audit([ipv4("10.0.0.2", "8.8.8.8", 17, udp(5, 53))])
        text = vpnaudit.format_report(result)
        self.assertIn("FAIL", text)
        self.assertIn("8.8.8.8", text)

    # given: an audit result with only tunnel traffic
    # when: it is formatted as a text report
    # then: the report says PASS
    def test_report_pass_text(self):
        result = run_audit([ipv4("10.0.0.2", "203.0.113.5", 17, udp(5, 51820))])
        self.assertIn("PASS", vpnaudit.format_report(result))


# ---------------------------------------------------------------------------
# Config parsing and CLI
# ---------------------------------------------------------------------------

class TestConfig(unittest.TestCase):
    # given: an endpoint spec "proto:ip:port"
    # when: it is parsed
    # then: protocol, ip and port are split out correctly
    def test_endpoint_parse_ipv4(self):
        ep = vpnaudit.Endpoint.parse("udp:203.0.113.5:51820")
        self.assertEqual((ep.proto, ep.ip, ep.port), ("udp", "203.0.113.5", 51820))

    # given: an endpoint spec with no port (e.g. ESP)
    # when: it is parsed
    # then: the port is left unset
    def test_endpoint_parse_no_port(self):
        ep = vpnaudit.Endpoint.parse("esp:203.0.113.5")
        self.assertIsNone(ep.port)

    # given: an endpoint spec with a bracketed IPv6 literal and a port
    # when: it is parsed
    # then: the address and port are separated correctly
    def test_endpoint_parse_ipv6_bracketed(self):
        ep = vpnaudit.Endpoint.parse("udp:[2001:db8::1]:51820")
        self.assertEqual(ep.ip, "2001:db8::1")
        self.assertEqual(ep.port, 51820)

    # given: an endpoint spec with a bare IPv6 literal and no port
    # when: it is parsed
    # then: the whole address is kept and the port is unset
    def test_endpoint_parse_ipv6_no_port(self):
        ep = vpnaudit.Endpoint.parse("esp:2001:db8::1")
        self.assertEqual(ep.ip, "2001:db8::1")
        self.assertIsNone(ep.port)

    # given: an endpoint spec with an unknown protocol
    # when: it is parsed
    # then: an AuditError is raised
    def test_bad_protocol_rejected(self):
        with self.assertRaises(vpnaudit.AuditError):
            vpnaudit.Endpoint.parse("ftp:203.0.113.5:21")

    # given: an endpoint spec with an invalid IP address
    # when: it is parsed
    # then: an AuditError is raised
    def test_bad_ip_rejected(self):
        with self.assertRaises(vpnaudit.AuditError):
            vpnaudit.Endpoint.parse("udp:not-an-ip:51820")

    # given: an endpoint spec with an out-of-range port
    # when: it is parsed
    # then: an AuditError is raised
    def test_bad_port_rejected(self):
        with self.assertRaises(vpnaudit.AuditError):
            vpnaudit.Endpoint.parse("udp:203.0.113.5:99999")

    # given: a config with no VPN endpoints
    # when: it is constructed
    # then: an AuditError is raised, since there would be nothing to call tunnel
    def test_config_requires_endpoint(self):
        with self.assertRaises(vpnaudit.AuditError):
            vpnaudit.Config([])

    # given: a config dict with endpoints, an allow list and allow_arp off
    # when: it is loaded
    # then: all three fields are applied
    def test_config_from_dict(self):
        cfg = vpnaudit.Config.from_dict({
            "vpn_endpoints": [{"protocol": "udp", "ip": "203.0.113.5",
                               "port": 51820}],
            "allow": ["udp:203.0.113.5:500"],
            "allow_arp": False,
        })
        self.assertEqual(len(cfg.endpoints), 1)
        self.assertEqual(len(cfg.allow), 1)
        self.assertFalse(cfg.allow_arp)


class TestPcapErrors(unittest.TestCase):
    # given: bytes that are not a pcap file
    # when: they are read
    # then: an AuditError is raised
    def test_not_a_pcap(self):
        with self.assertRaises(vpnaudit.AuditError):
            list(vpnaudit.read_pcap(io.BytesIO(b"not a pcap file at all!!")))

    # given: a file beginning with the pcapng magic
    # when: it is read
    # then: an AuditError is raised that mentions pcapng (with a convert hint)
    def test_pcapng_hinted(self):
        data = struct.pack(">I", 0x0A0D0D0A) + b"\x00" * 20
        with self.assertRaises(vpnaudit.AuditError) as ctx:
            list(vpnaudit.read_pcap(io.BytesIO(data)))
        self.assertIn("pcapng", str(ctx.exception))

    # given: a capture with an unsupported link-layer type
    # when: it is read
    # then: an AuditError is raised
    def test_unsupported_linktype(self):
        pcap = make_pcap([], linktype=143)  # DLT_DOCSIS, not handled
        with self.assertRaises(vpnaudit.AuditError):
            list(vpnaudit.read_pcap(pcap))

    # given: a valid capture truncated mid-record
    # when: it is read
    # then: an AuditError is raised rather than silently stopping short
    def test_truncated_record(self):
        good = make_pcap([arp()]).getvalue()
        with self.assertRaises(vpnaudit.AuditError):
            list(vpnaudit.read_pcap(io.BytesIO(good[:-4])))


class TestSurvey(unittest.TestCase):
    def survey(self, frames):
        return vpnaudit.survey(vpnaudit.read_pcap(make_pcap(frames)))

    def _candidates(self, result):
        return {vpnaudit._endpoint_spec(c): c["confidence"]
                for c in result["candidates"]}

    # given: a capture where the kiosk talks to a WireGuard server plus some web
    # when: the capture is surveyed
    # then: the server is a strong candidate and the kiosk is the busiest host
    def test_finds_wireguard_endpoint(self):
        frames = [ipv4("10.0.0.2", "203.0.113.7", 17, udp(40000, 51820, b"x" * 60))
                  for _ in range(30)]
        frames += [ipv4("10.0.0.2", "9.9.9.9", 6, tcp(50000, 80))]
        result = self.survey(frames)
        cands = self._candidates(result)
        self.assertIn("udp:203.0.113.7:51820", cands)
        self.assertEqual(cands["udp:203.0.113.7:51820"], "strong")
        self.assertEqual(result["local"], "10.0.0.2")

    # given: a capture touching two different WireGuard pool members
    # when: it is surveyed
    # then: both endpoints surface as candidates
    def test_pool_members_each_surface(self):
        frames = []
        for host in ("203.0.113.7", "203.0.113.8"):
            frames += [ipv4("10.0.0.2", host, 17, udp(40000, 51820))
                       for _ in range(10)]
        cands = self._candidates(self.survey(frames))
        self.assertIn("udp:203.0.113.7:51820", cands)
        self.assertIn("udp:203.0.113.8:51820", cands)

    # given: a capture with traffic on GlobalProtect's IPSec port (udp 4501)
    # when: it is surveyed
    # then: the endpoint is reported and labelled GlobalProtect
    def test_globalprotect_ipsec_port(self):
        frames = [ipv4("10.0.0.2", "198.51.100.9", 17, udp(40000, 4501))]
        cands = self._candidates(self.survey(frames))
        self.assertIn("udp:198.51.100.9:4501", cands)
        self.assertEqual(
            self.survey(frames)["candidates"][0]["label"],
            "GlobalProtect/IPsec")

    # given: traffic on Tailscale's default WireGuard port (udp 41641)
    # when: it is surveyed
    # then: the endpoint is reported and labelled Tailscale (strong)
    def test_tailscale_port(self):
        frames = [ipv4("10.0.0.2", "100.64.0.5", 17, udp(41641, 41641))]
        result = self.survey(frames)
        cands = self._candidates(result)
        self.assertIn("udp:100.64.0.5:41641", cands)
        self.assertEqual(cands["udp:100.64.0.5:41641"], "strong")
        self.assertIn("Tailscale", result["candidates"][0]["label"])

    # given: STUN traffic on udp 3478 (Tailscale DERP / NAT traversal)
    # when: it is surveyed
    # then: it surfaces only as a weak candidate
    def test_stun_3478_is_weak(self):
        frames = [ipv4("10.0.0.2", "198.51.100.9", 17, udp(50000, 3478))]
        cands = self._candidates(self.survey(frames))
        self.assertEqual(cands["udp:198.51.100.9:3478"], "weak")

    # given: ESP traffic to a server plus unrelated web traffic
    # when: it is surveyed
    # then: the non-kiosk side of the ESP flow is suggested as the endpoint
    def test_esp_endpoint_surfaces_as_server(self):
        frames = [ipv4("10.0.0.2", "198.51.100.9", 50, b"\x00" * 40)
                  for _ in range(5)]
        frames += [ipv4("10.0.0.2", "9.9.9.9", 6, tcp(1, 80))]
        cands = self._candidates(self.survey(frames))
        self.assertIn("esp:198.51.100.9", cands)

    # given: a TCP connection to port 443 (could be SSL-VPN or plain HTTPS)
    # when: it is surveyed
    # then: it is flagged only as a weak candidate
    def test_tls_443_is_weak(self):
        frames = [ipv4("10.0.0.2", "93.184.216.34", 6, tcp(50000, 443))]
        cands = self._candidates(self.survey(frames))
        self.assertEqual(cands["tcp:93.184.216.34:443"], "weak")

    # given: a capture with no VPN-looking traffic
    # when: it is surveyed
    # then: no endpoint candidates are suggested
    def test_no_vpn_no_candidates(self):
        frames = [ipv4("10.0.0.2", "8.8.8.8", 17, udp(50000, 53))]
        self.assertEqual(self.survey(frames)["candidates"], [])

    # given: a survey that found a candidate endpoint
    # when: its suggested config snippet is loaded by Config
    # then: it produces a usable config with that one endpoint
    def test_suggested_config_roundtrips(self):
        frames = [ipv4("10.0.0.2", "203.0.113.7", 17, udp(40000, 51820))]
        result = self.survey(frames)
        snippet = vpnaudit._suggested_config(result["candidates"])
        cfg = vpnaudit.Config.from_dict(snippet)
        self.assertEqual(len(cfg.endpoints), 1)

    # given: a survey result with a WireGuard candidate
    # when: it is formatted as a text report
    # then: the report names the endpoint and its label
    def test_report_mentions_endpoint(self):
        frames = [ipv4("10.0.0.2", "203.0.113.7", 17, udp(40000, 51820))]
        text = vpnaudit.format_survey(self.survey(frames))
        self.assertIn("203.0.113.7", text)
        self.assertIn("WireGuard", text)


class TestMainCli(unittest.TestCase):
    def _write(self, frames):
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".pcap")
        with os.fdopen(fd, "wb") as f:
            f.write(make_pcap(frames).getvalue())
        self.addCleanup(os.unlink, path)
        return path

    def run_main(self, argv):
        with contextlib.redirect_stdout(io.StringIO()):
            return vpnaudit.main(argv)

    # given: a clean capture and a matching endpoint on the command line
    # when: `audit` is run
    # then: it exits 0 (no leaks)
    def test_exit_0_on_clean(self):
        path = self._write([ipv4("10.0.0.2", "203.0.113.5", 17, udp(5, 51820))])
        rc = self.run_main(["audit", path, "-e", "udp:203.0.113.5:51820"])
        self.assertEqual(rc, 0)

    # given: a capture containing a leak and a matching endpoint
    # when: `audit` is run
    # then: it exits 1 (leaks found)
    def test_exit_1_on_leak(self):
        path = self._write([ipv4("10.0.0.2", "8.8.8.8", 17, udp(5, 53))])
        rc = self.run_main(["audit", path, "-e", "udp:203.0.113.5:51820"])
        self.assertEqual(rc, 1)

    # given: an audit invocation with no endpoint configured at all
    # when: `audit` is run
    # then: it exits 2 (usage error), since tunnel cannot be defined
    def test_exit_2_on_missing_endpoint(self):
        path = self._write([arp()])
        rc = self.run_main(["audit", path])
        self.assertEqual(rc, 2)

    # given: an audit pointed at a path that does not exist
    # when: `audit` is run
    # then: it exits 2 (read error)
    def test_exit_2_on_missing_file(self):
        rc = self.run_main(["audit", "/no/such/file.pcap",
                            "-e", "udp:203.0.113.5:51820"])
        self.assertEqual(rc, 2)

    # given: a capture with a VPN-looking flow
    # when: `survey` is run
    # then: it exits 0 (survey makes no pass/fail judgement)
    def test_survey_exit_0(self):
        path = self._write([ipv4("10.0.0.2", "203.0.113.7", 17,
                                 udp(5, 51820))])
        self.assertEqual(self.run_main(["survey", path]), 0)

    # given: a capture and `survey` with no endpoint and --json
    # when: `survey` is run
    # then: it exits 0, confirming survey needs no config
    def test_survey_needs_no_endpoint(self):
        path = self._write([ipv4("10.0.0.2", "8.8.8.8", 17, udp(5, 53))])
        self.assertEqual(self.run_main(["survey", path, "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
