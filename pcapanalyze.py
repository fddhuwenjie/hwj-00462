#!/usr/bin/env python3
import struct
import sys
import os
import csv
import io
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Tuple

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17
TCP_FIN = 0x001
TCP_SYN = 0x002
TCP_RST = 0x004
TCP_PSH = 0x008
TCP_ACK = 0x010
TCP_URG = 0x020


@dataclass
class PcapGlobalHeader:
    magic: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    network: int
    little_endian: bool = True


@dataclass
class PcapPacketHeader:
    ts_sec: int
    ts_usec: int
    incl_len: int
    orig_len: int


@dataclass
class EthernetFrame:
    dst_mac: str
    src_mac: str
    ethertype: int
    payload: bytes


@dataclass
class IPv4Header:
    version: int
    ihl: int
    tos: int
    total_length: int
    identification: int
    flags: int
    fragment_offset: int
    ttl: int
    protocol: int
    checksum: int
    src_ip: str
    dst_ip: str
    options: bytes = b''
    payload: bytes = b''
    checksum_valid: bool = False
    raw_header: bytes = b''


@dataclass
class TCPHeader:
    src_port: int
    dst_port: int
    seq_num: int
    ack_num: int
    data_offset: int
    flags: int
    window: int
    checksum: int
    urgent_ptr: int
    payload: bytes = b''
    flag_names: str = ''


@dataclass
class UDPHeader:
    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload: bytes = b''


@dataclass
class ICMPHeader:
    icmp_type: int
    code: int
    checksum: int
    rest: bytes
    payload: bytes = b''


@dataclass
class ParsedPacket:
    index: int
    pkt_header: PcapPacketHeader
    raw_data: bytes
    ethernet: Optional[EthernetFrame] = None
    ipv4: Optional[IPv4Header] = None
    tcp: Optional[TCPHeader] = None
    udp: Optional[UDPHeader] = None
    icmp: Optional[ICMPHeader] = None
    timestamp: float = 0.0
    session_id: str = ''

    def get_size(self):
        return len(self.raw_data)

    def summary(self):
        parts = [f"#{self.index:04d}"]
        ts = self.timestamp
        parts.append(f"ts={ts:.6f}")
        if self.ethernet:
            parts.append(f"{self.ethernet.src_mac}->{self.ethernet.dst_mac}")
        if self.ipv4:
            parts.append(f"{self.ipv4.src_ip}->{self.ipv4.dst_ip}")
            proto_names = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
            pn = proto_names.get(self.ipv4.protocol, str(self.ipv4.protocol))
            parts.append(f"proto={pn}")
            if self.tcp:
                flags = self.tcp.flag_names
                parts.append(f"{self.tcp.src_port}->{self.tcp.dst_port}")
                parts.append(f"[{flags}]")
                parts.append(f"seq={self.tcp.seq_num} ack={self.tcp.ack_num}")
                if self.tcp.payload:
                    parts.append(f"len={len(self.tcp.payload)}")
            elif self.udp:
                parts.append(f"{self.udp.src_port}->{self.udp.dst_port}")
                parts.append(f"len={self.udp.length}")
            elif self.icmp:
                parts.append(f"type={self.icmp.icmp_type} code={self.icmp.code}")
        return ' '.join(parts)


def mac_to_str(data):
    return ':'.join(f'{b:02x}' for b in data)


def ip_to_str(data):
    return '.'.join(str(b) for b in data)


def ip_checksum_verify(header_bytes):
    if len(header_bytes) % 2 != 0:
        header_bytes += b'\x00'
    s = 0
    for i in range(0, len(header_bytes), 2):
        w = (header_bytes[i] << 8) + header_bytes[i + 1]
        s += w
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF


def parse_pcap(filepath):
    with open(filepath, 'rb') as f:
        data = f.read()

    offset = 0
    if len(data) < 24:
        raise ValueError("File too small for PCAP global header")

    magic = struct.unpack_from('<I', data, 0)[0]
    if magic == PCAP_MAGIC_LE:
        le = True
        fmt = '<IHHiIII'
    elif magic == PCAP_MAGIC_BE:
        le = False
        fmt = '>IHHiIII'
    else:
        raise ValueError(f"Invalid PCAP magic: 0x{magic:08x}")

    vals = struct.unpack_from(fmt, data, 0)
    gh = PcapGlobalHeader(
        magic=vals[0], version_major=vals[1], version_minor=vals[2],
        thiszone=vals[3], sigfigs=vals[4], snaplen=vals[5],
        network=vals[6], little_endian=le)

    offset = 24
    pkt_fmt = '<IIII' if le else '>IIII'
    packets = []
    idx = 0

    while offset + 16 <= len(data):
        ph_vals = struct.unpack_from(pkt_fmt, data, offset)
        ph = PcapPacketHeader(
            ts_sec=ph_vals[0], ts_usec=ph_vals[1],
            incl_len=ph_vals[2], orig_len=ph_vals[3])
        offset += 16

        if offset + ph.incl_len > len(data):
            break

        pkt_data = data[offset:offset + ph.incl_len]
        offset += ph.incl_len

        pp = ParsedPacket(index=idx, pkt_header=ph, raw_data=pkt_data)
        pp.timestamp = ph.ts_sec + ph.ts_usec / 1000000.0

        if gh.network == 1 and len(pkt_data) >= 14:
            pp.ethernet = parse_ethernet(pkt_data)
            if pp.ethernet and pp.ethernet.ethertype == ETHERTYPE_IPV4:
                pp.ipv4 = parse_ipv4(pp.ethernet.payload)
                if pp.ipv4:
                    if pp.ipv4.protocol == IPPROTO_TCP:
                        pp.tcp = parse_tcp(pp.ipv4.payload)
                    elif pp.ipv4.protocol == IPPROTO_UDP:
                        pp.udp = parse_udp(pp.ipv4.payload)
                    elif pp.ipv4.protocol == IPPROTO_ICMP:
                        pp.icmp = parse_icmp(pp.ipv4.payload)
                    pp.session_id = compute_session_id(pp)

        packets.append(pp)
        idx += 1

    return gh, packets


def parse_ethernet(data):
    if len(data) < 14:
        return None
    dst = mac_to_str(data[0:6])
    src = mac_to_str(data[6:12])
    et = struct.unpack('!H', data[12:14])[0]
    return EthernetFrame(dst_mac=dst, src_mac=src, ethertype=et, payload=data[14:])


def parse_ipv4(data):
    if len(data) < 20:
        return None
    vihl = data[0]
    version = (vihl >> 4) & 0xF
    ihl = vihl & 0xF
    if version != 4:
        return None
    header_len = ihl * 4
    if len(data) < header_len:
        return None

    raw_header = data[:header_len]
    tos = data[1]
    total_length = struct.unpack('!H', data[2:4])[0]
    identification = struct.unpack('!H', data[4:6])[0]
    flags_frag = struct.unpack('!H', data[6:8])[0]
    flags = (flags_frag >> 13) & 0x7
    frag_offset = flags_frag & 0x1FFF
    ttl = data[8]
    protocol = data[9]
    checksum = struct.unpack('!H', data[10:12])[0]
    src_ip = ip_to_str(data[12:16])
    dst_ip = ip_to_str(data[16:20])
    options = data[20:header_len] if header_len > 20 else b''

    valid = ip_checksum_verify(raw_header)

    payload_start = min(header_len, len(data))
    payload = data[payload_start:]

    return IPv4Header(
        version=version, ihl=ihl, tos=tos, total_length=total_length,
        identification=identification, flags=flags, fragment_offset=frag_offset,
        ttl=ttl, protocol=protocol, checksum=checksum,
        src_ip=src_ip, dst_ip=dst_ip, options=options,
        payload=payload, checksum_valid=valid, raw_header=raw_header)


def parse_tcp(data):
    if len(data) < 20:
        return None
    src_port = struct.unpack('!H', data[0:2])[0]
    dst_port = struct.unpack('!H', data[2:4])[0]
    seq_num = struct.unpack('!I', data[4:8])[0]
    ack_num = struct.unpack('!I', data[8:12])[0]
    doff_flags = struct.unpack('!H', data[12:14])[0]
    data_offset = (doff_flags >> 12) & 0xF
    flags = doff_flags & 0x3F
    window = struct.unpack('!H', data[14:16])[0]
    checksum = struct.unpack('!H', data[16:18])[0]
    urgent_ptr = struct.unpack('!H', data[18:20])[0]

    header_len = data_offset * 4
    payload = data[header_len:] if len(data) >= header_len else b''

    flag_list = []
    if flags & TCP_FIN: flag_list.append('FIN')
    if flags & TCP_SYN: flag_list.append('SYN')
    if flags & TCP_RST: flag_list.append('RST')
    if flags & TCP_PSH: flag_list.append('PSH')
    if flags & TCP_ACK: flag_list.append('ACK')
    if flags & TCP_URG: flag_list.append('URG')
    flag_names = ','.join(flag_list)

    return TCPHeader(
        src_port=src_port, dst_port=dst_port,
        seq_num=seq_num, ack_num=ack_num,
        data_offset=data_offset, flags=flags,
        window=window, checksum=checksum,
        urgent_ptr=urgent_ptr, payload=payload,
        flag_names=flag_names)


def parse_udp(data):
    if len(data) < 8:
        return None
    src_port = struct.unpack('!H', data[0:2])[0]
    dst_port = struct.unpack('!H', data[2:4])[0]
    length = struct.unpack('!H', data[4:6])[0]
    checksum = struct.unpack('!H', data[6:8])[0]
    payload = data[8:]
    return UDPHeader(src_port=src_port, dst_port=dst_port, length=length,
                     checksum=checksum, payload=payload)


def parse_icmp(data):
    if len(data) < 4:
        return None
    icmp_type = data[0]
    code = data[1]
    checksum = struct.unpack('!H', data[2:4])[0]
    rest = data[4:8] if len(data) >= 8 else data[4:]
    payload = data[8:] if len(data) > 8 else b''
    return ICMPHeader(icmp_type=icmp_type, code=code, checksum=checksum,
                      rest=rest, payload=payload)


def compute_session_id(pp):
    if not pp.ipv4:
        return ''
    ip = pp.ipv4
    if ip.protocol == IPPROTO_TCP and pp.tcp:
        t = pp.tcp
        endpoints = sorted([
            (ip.src_ip, t.src_port),
            (ip.dst_ip, t.dst_port)])
        return f"TCP_{endpoints[0][0]}:{endpoints[0][1]}-{endpoints[1][0]}:{endpoints[1][1]}"
    elif ip.protocol == IPPROTO_UDP and pp.udp:
        u = pp.udp
        endpoints = sorted([
            (ip.src_ip, u.src_port),
            (ip.dst_ip, u.dst_port)])
        return f"UDP_{endpoints[0][0]}:{endpoints[0][1]}-{endpoints[1][0]}:{endpoints[1][1]}"
    elif ip.protocol == IPPROTO_ICMP:
        endpoints = sorted([ip.src_ip, ip.dst_ip])
        return f"ICMP_{endpoints[0]}-{endpoints[1]}"
    else:
        endpoints = sorted([ip.src_ip, ip.dst_ip])
        return f"OTHER_{endpoints[0]}-{endpoints[1]}-proto{ip.protocol}"


def reassemble_ip_fragments(packets):
    fragments = defaultdict(list)
    for pp in packets:
        if not pp.ipv4:
            continue
        ip = pp.ipv4
        if ip.flags & 0x1 or ip.fragment_offset > 0:
            key = (ip.src_ip, ip.dst_ip, ip.identification, ip.protocol)
            fragments[key].append(pp)

    reassembled = {}
    for key, frags in fragments.items():
        frags.sort(key=lambda p: p.ipv4.fragment_offset)
        total_data = b''
        for f in frags:
            offset = f.ipv4.fragment_offset * 8
            total_data = total_data[:offset] + f.ipv4.payload
            if not (f.ipv4.flags & 0x1):
                reassembled[key] = total_data
    return reassembled


@dataclass
class TCPSession:
    session_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    packets: List[ParsedPacket] = field(default_factory=list)
    start_time: float = 0.0
    end_time: float = 0.0
    total_bytes: int = 0
    client_payload: bytes = b''
    server_payload: bytes = b''

    def compute_stats(self):
        if not self.packets:
            return
        self.start_time = min(p.timestamp for p in self.packets)
        self.end_time = max(p.timestamp for p in self.packets)
        self.total_bytes = sum(p.get_size() for p in self.packets)

    @property
    def duration(self):
        return self.end_time - self.start_time

    @property
    def packet_count(self):
        return len(self.packets)


def build_sessions(packets):
    sessions = {}
    for pp in packets:
        sid = pp.session_id
        if not sid:
            continue
        if sid not in sessions:
            proto = 'TCP' if pp.tcp else ('UDP' if pp.udp else 'ICMP')
            if proto == 'TCP' and pp.tcp and pp.ipv4:
                endpoints = sorted([
                    (pp.ipv4.src_ip, pp.tcp.src_port),
                    (pp.ipv4.dst_ip, pp.tcp.dst_port)])
                s = TCPSession(
                    session_id=sid,
                    src_ip=endpoints[0][0], src_port=endpoints[0][1],
                    dst_ip=endpoints[1][0], dst_port=endpoints[1][1],
                    protocol=proto)
            elif proto == 'UDP' and pp.udp and pp.ipv4:
                endpoints = sorted([
                    (pp.ipv4.src_ip, pp.udp.src_port),
                    (pp.ipv4.dst_ip, pp.udp.dst_port)])
                s = TCPSession(
                    session_id=sid,
                    src_ip=endpoints[0][0], src_port=endpoints[0][1],
                    dst_ip=endpoints[1][0], dst_port=endpoints[1][1],
                    protocol=proto)
            elif proto == 'ICMP' and pp.ipv4:
                endpoints = sorted([pp.ipv4.src_ip, pp.ipv4.dst_ip])
                s = TCPSession(
                    session_id=sid,
                    src_ip=endpoints[0], src_port=0,
                    dst_ip=endpoints[1], dst_port=0,
                    protocol=proto)
            else:
                continue
            sessions[sid] = s
        sessions[sid].packets.append(pp)

    for s in sessions.values():
        s.compute_stats()
        if s.protocol == 'TCP':
            for pp in s.packets:
                if pp.tcp and pp.tcp.payload and pp.ipv4:
                    if (pp.ipv4.src_ip == s.src_ip and pp.tcp.src_port == s.src_port):
                        s.client_payload += pp.tcp.payload
                    else:
                        s.server_payload += pp.tcp.payload
        elif s.protocol == 'UDP':
            for pp in s.packets:
                if pp.udp and pp.udp.payload and pp.ipv4:
                    if (pp.ipv4.src_ip == s.src_ip and pp.udp.src_port == s.src_port):
                        s.client_payload += pp.udp.payload
                    else:
                        s.server_payload += pp.udp.payload
        elif s.protocol == 'ICMP':
            for pp in s.packets:
                if pp.icmp and pp.icmp.payload and pp.ipv4:
                    if pp.ipv4.src_ip == s.src_ip:
                        s.client_payload += pp.icmp.payload
                    else:
                        s.server_payload += pp.icmp.payload

    return sessions


def fmt_bytes(n):
    if n < 1024:
        return f"{n} B"
    elif n < 1024 * 1024:
        return f"{n / 1024:.2f} KB"
    elif n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    else:
        return f"{n / (1024 * 1024 * 1024):.2f} GB"


def fmt_duration(seconds):
    if seconds < 1:
        return f"{seconds * 1000:.2f} ms"
    elif seconds < 60:
        return f"{seconds:.2f} s"
    elif seconds < 3600:
        return f"{seconds / 60:.2f} min"
    else:
        return f"{seconds / 3600:.2f} h"


def ascii_pie_chart(data_dict, width=40):
    total = sum(data_dict.values())
    if total == 0:
        return "  (no data)"
    lines = []
    max_label = max(len(str(k)) for k in data_dict)
    for label, value in data_dict.items():
        pct = value / total * 100
        bar_len = int(pct / 100 * width)
        bar = '█' * bar_len
        lines.append(f"  {str(label):<{max_label}} | {bar} {pct:.1f}%")
    return '\n'.join(lines)


def cmd_info(packets):
    print("=" * 72)
    print("  PCAP FILE INFORMATION")
    print("=" * 72)

    if not packets:
        print("  No packets found.")
        return

    total_bytes = sum(p.get_size() for p in packets)
    first_ts = packets[0].timestamp
    last_ts = packets[-1].timestamp
    duration = last_ts - first_ts

    print(f"\n  Total packets   : {len(packets)}")
    print(f"  Total bytes     : {fmt_bytes(total_bytes)}")
    print(f"  First timestamp : {first_ts:.6f}")
    print(f"  Last timestamp  : {last_ts:.6f}")
    print(f"  Duration        : {fmt_duration(duration)}")

    print(f"\n{'─' * 72}")
    print("  PACKET LIST (first 50 shown)")
    print(f"{'─' * 72}")
    for pp in packets[:50]:
        print(f"  {pp.summary()}")
    if len(packets) > 50:
        print(f"  ... and {len(packets) - 50} more packets")

    print(f"\n{'─' * 72}")
    print("  IP FRAGMENT REASSEMBLY")
    print(f"{'─' * 72}")
    frags = reassemble_ip_fragments(packets)
    if frags:
        for key, data in frags.items():
            print(f"  {key[0]} -> {key[1]} ID={key[2]}: reassembled {len(data)} bytes")
    else:
        print("  No IP fragments detected")

    print(f"\n{'─' * 72}")
    print("  IPv4 CHECKSUM VALIDATION")
    print(f"{'─' * 72}")
    valid_count = sum(1 for p in packets if p.ipv4 and p.ipv4.checksum_valid)
    invalid_count = sum(1 for p in packets if p.ipv4 and not p.ipv4.checksum_valid)
    no_ip = sum(1 for p in packets if not p.ipv4)
    print(f"  Valid   : {valid_count}")
    print(f"  Invalid : {invalid_count}")
    print(f"  No IPv4 : {no_ip}")


def cmd_stats(packets):
    print("=" * 72)
    print("  PCAP STATISTICS")
    print("=" * 72)

    if not packets:
        print("  No packets.")
        return

    total_bytes = sum(p.get_size() for p in packets)
    first_ts = packets[0].timestamp
    last_ts = packets[-1].timestamp
    duration = last_ts - first_ts

    print(f"\n  Total packets  : {len(packets)}")
    print(f"  Total bytes    : {fmt_bytes(total_bytes)}")
    print(f"  Duration       : {fmt_duration(duration)}")
    if duration > 0:
        print(f"  Avg bandwidth  : {fmt_bytes(total_bytes / duration)}/s")

    print(f"\n{'─' * 72}")
    print("  PROTOCOL DISTRIBUTION")
    print(f"{'─' * 72}")
    proto_counts = defaultdict(int)
    proto_bytes = defaultdict(int)
    for pp in packets:
        if pp.ipv4:
            pn = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(pp.ipv4.protocol, f'Other({pp.ipv4.protocol})')
        else:
            pn = 'Non-IP'
        proto_counts[pn] += 1
        proto_bytes[pn] += pp.get_size()
    print("\n  By packet count:")
    print(ascii_pie_chart(proto_counts))
    print("\n  By byte volume:")
    print(ascii_pie_chart(proto_bytes))

    print(f"\n{'─' * 72}")
    print("  BANDWIDTH (bytes/second trend)")
    print(f"{'─' * 72}")
    if duration > 0:
        bucket_size = max(1, duration / 20)
        buckets = defaultdict(int)
        for pp in packets:
            b = int((pp.timestamp - first_ts) / bucket_size)
            buckets[b] += pp.get_size()
        max_b = max(buckets.values()) if buckets else 1
        for i in range(20):
            val = buckets.get(i, 0)
            bar_len = int(val / max_b * 50) if max_b else 0
            bar = '▓' * bar_len
            t = first_ts + i * bucket_size
            print(f"  +{t - first_ts:7.2f}s | {bar} {fmt_bytes(val)}")

    print(f"\n{'─' * 72}")
    print("  TOP 10 COMMUNICATION PAIRS (by bytes)")
    print(f"{'─' * 72}")
    pair_bytes = defaultdict(int)
    pair_pkts = defaultdict(int)
    for pp in packets:
        if pp.ipv4:
            pair = tuple(sorted([pp.ipv4.src_ip, pp.ipv4.dst_ip]))
            pair_bytes[pair] += pp.get_size()
            pair_pkts[pair] += 1
    sorted_pairs = sorted(pair_bytes.items(), key=lambda x: x[1], reverse=True)[:10]
    for rank, (pair, bts) in enumerate(sorted_pairs, 1):
        print(f"  {rank:2d}. {pair[0]:<18} <-> {pair[1]:<18}  {fmt_bytes(bts):>10}  ({pair_pkts[pair]} pkts)")

    print(f"\n{'─' * 72}")
    print("  PORT DISTRIBUTION (TOP 20)")
    print(f"{'─' * 72}")
    port_counts = defaultdict(int)
    for pp in packets:
        if pp.tcp:
            port_counts[pp.tcp.src_port] += 1
            port_counts[pp.tcp.dst_port] += 1
        if pp.udp:
            port_counts[pp.udp.src_port] += 1
            port_counts[pp.udp.dst_port] += 1
    sorted_ports = sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:20]
    for rank, (port, count) in enumerate(sorted_ports, 1):
        print(f"  {rank:2d}. Port {port:<6} : {count} occurrences")

    print(f"\n{'─' * 72}")
    print("  TCP SESSIONS SUMMARY")
    print(f"{'─' * 72}")
    sessions = build_sessions(packets)
    tcp_sessions = {k: v for k, v in sessions.items() if v.protocol == 'TCP'}
    for sid, sess in sorted(tcp_sessions.items(), key=lambda x: x[1].total_bytes, reverse=True):
        dur = sess.duration
        bw = fmt_bytes(sess.total_bytes / dur) + '/s' if dur > 0 else 'N/A'
        print(f"  {sid}")
        print(f"    Packets: {sess.packet_count}  Bytes: {fmt_bytes(sess.total_bytes)}  "
              f"Duration: {fmt_duration(dur)}  BW: {bw}")


def cmd_follow(packets, session_id):
    sessions = build_sessions(packets)
    if session_id not in sessions:
        print(f"Session '{session_id}' not found.")
        print("Available sessions:")
        for sid in sessions:
            print(f"  {sid}")
        return

    sess = sessions[session_id]
    print("=" * 72)
    print(f"  FOLLOW SESSION: {session_id}")
    print("=" * 72)
    print(f"\n  Protocol   : {sess.protocol}")
    print(f"  Src        : {sess.src_ip}:{sess.src_port}")
    print(f"  Dst        : {sess.dst_ip}:{sess.dst_port}")
    print(f"  Packets    : {sess.packet_count}")
    print(f"  Bytes      : {fmt_bytes(sess.total_bytes)}")
    print(f"  Duration   : {fmt_duration(sess.duration)}")

    print(f"\n{'─' * 72}")
    print("  CLIENT -> SERVER PAYLOAD")
    print(f"{'─' * 72}")
    if sess.client_payload:
        _print_payload(sess.client_payload)
    else:
        print("  (no client payload)")

    print(f"\n{'─' * 72}")
    print("  SERVER -> CLIENT PAYLOAD")
    print(f"{'─' * 72}")
    if sess.server_payload:
        _print_payload(sess.server_payload)
    else:
        print("  (no server payload)")

    print(f"\n{'─' * 72}")
    print("  PACKET TIMELINE")
    print(f"{'─' * 72}")
    for pp in sess.packets:
        print(f"  {pp.summary()}")


def _print_payload(data, width=16):
    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        hex_part = ' '.join(f'{b:02x}' for b in chunk)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"  {offset:08x}  {hex_part:<{width * 3}}  |{ascii_part}|")


def cmd_filter(packets, args):
    filtered = list(packets)
    src_ip = _get_arg(args, '--src-ip')
    dst_ip = _get_arg(args, '--dst-ip')
    port = _get_arg(args, '--port')
    proto = _get_arg(args, '--proto')
    min_size = _get_arg(args, '--min-size')
    max_size = _get_arg(args, '--max-size')
    tcp_flags = _get_arg(args, '--tcp-flags')
    export_pcap = _get_arg(args, '--export-pcap')
    export_csv = _get_arg(args, '--export-csv')

    if src_ip:
        filtered = [p for p in filtered if p.ipv4 and p.ipv4.src_ip == src_ip]
    if dst_ip:
        filtered = [p for p in filtered if p.ipv4 and p.ipv4.dst_ip == dst_ip]
    if port:
        port_num = int(port)
        filtered = [p for p in filtered if
                    (p.tcp and (p.tcp.src_port == port_num or p.tcp.dst_port == port_num)) or
                    (p.udp and (p.udp.src_port == port_num or p.udp.dst_port == port_num))]
    if proto:
        proto_map = {'tcp': IPPROTO_TCP, 'TCP': IPPROTO_TCP, '6': IPPROTO_TCP,
                     'udp': IPPROTO_UDP, 'UDP': IPPROTO_UDP, '17': IPPROTO_UDP,
                     'icmp': IPPROTO_ICMP, 'ICMP': IPPROTO_ICMP, '1': IPPROTO_ICMP}
        proto_num = proto_map.get(proto)
        if proto_num:
            filtered = [p for p in filtered if p.ipv4 and p.ipv4.protocol == proto_num]
    if min_size:
        ms = int(min_size)
        filtered = [p for p in filtered if p.get_size() >= ms]
    if max_size:
        ms = int(max_size)
        filtered = [p for p in filtered if p.get_size() <= ms]
    if tcp_flags:
        flag_map = {'SYN': TCP_SYN, 'ACK': TCP_ACK, 'FIN': TCP_FIN,
                    'RST': TCP_RST, 'PSH': TCP_PSH, 'URG': TCP_URG}
        required = 0
        for f in tcp_flags.split(','):
            f = f.strip().upper()
            if f in flag_map:
                required |= flag_map[f]
        if required:
            filtered = [p for p in filtered if p.tcp and (p.tcp.flags & required) == required]

    print("=" * 72)
    print("  FILTER RESULTS")
    print("=" * 72)
    print(f"\n  Filter criteria:")
    if src_ip: print(f"    Source IP      : {src_ip}")
    if dst_ip: print(f"    Dest IP        : {dst_ip}")
    if port: print(f"    Port           : {port}")
    if proto: print(f"    Protocol       : {proto}")
    if min_size: print(f"    Min size       : {min_size}")
    if max_size: print(f"    Max size       : {max_size}")
    if tcp_flags: print(f"    TCP flags      : {tcp_flags}")
    print(f"\n  Matched: {len(filtered)} / {len(packets)} packets")

    print(f"\n{'─' * 72}")
    print("  MATCHED PACKETS")
    print(f"{'─' * 72}")
    for pp in filtered:
        print(f"  {pp.summary()}")

    if export_pcap:
        _export_pcap(filtered, export_pcap)
        print(f"\n  Exported PCAP: {export_pcap} ({len(filtered)} packets)")

    if export_csv:
        _export_csv(filtered, export_csv)
        print(f"\n  Exported CSV : {export_csv} ({len(filtered)} rows)")


def _get_arg(args, name):
    if name in args:
        idx = args.index(name)
        if idx + 1 < len(args):
            return args[idx + 1]
    return None


def _export_pcap(packets, filepath):
    with open(filepath, 'wb') as f:
        f.write(struct.pack('<IHHiIII',
                            PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, 1))
        for pp in packets:
            ph = pp.pkt_header
            f.write(struct.pack('<IIII',
                                ph.ts_sec, ph.ts_usec,
                                len(pp.raw_data), len(pp.raw_data)))
            f.write(pp.raw_data)


def _export_csv(packets, filepath):
    with open(filepath, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            'Index', 'Timestamp', 'SrcMAC', 'DstMAC', 'EtherType',
            'SrcIP', 'DstIP', 'Protocol', 'TTL', 'IP_ID',
            'SrcPort', 'DstPort', 'TCP_Flags', 'SeqNum', 'AckNum',
            'Window', 'UDP_Length', 'ICMP_Type', 'ICMP_Code',
            'PayloadLen', 'PacketSize', 'SessionID'])
        for pp in packets:
            row = [
                pp.index,
                f"{pp.timestamp:.6f}",
                pp.ethernet.src_mac if pp.ethernet else '',
                pp.ethernet.dst_mac if pp.ethernet else '',
                f"0x{pp.ethernet.ethertype:04x}" if pp.ethernet else '',
                pp.ipv4.src_ip if pp.ipv4 else '',
                pp.ipv4.dst_ip if pp.ipv4 else '',
                {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(pp.ipv4.protocol, str(pp.ipv4.protocol)) if pp.ipv4 else '',
                pp.ipv4.ttl if pp.ipv4 else '',
                pp.ipv4.identification if pp.ipv4 else '',
                pp.tcp.src_port if pp.tcp else (pp.udp.src_port if pp.udp else ''),
                pp.tcp.dst_port if pp.tcp else (pp.udp.dst_port if pp.udp else ''),
                pp.tcp.flag_names if pp.tcp else '',
                pp.tcp.seq_num if pp.tcp else '',
                pp.tcp.ack_num if pp.tcp else '',
                pp.tcp.window if pp.tcp else '',
                pp.udp.length if pp.udp else '',
                pp.icmp.icmp_type if pp.icmp else '',
                pp.icmp.code if pp.icmp else '',
                len(pp.tcp.payload) if pp.tcp else (len(pp.udp.payload) if pp.udp else (len(pp.icmp.payload) if pp.icmp else '')),
                pp.get_size(),
                pp.session_id,
            ]
            writer.writerow(row)


def cmd_sessions(packets):
    sessions = build_sessions(packets)
    print("=" * 72)
    print("  TCP/UDP SESSIONS")
    print("=" * 72)
    for sid, sess in sorted(sessions.items(), key=lambda x: x[1].start_time):
        dur = sess.duration
        bw = fmt_bytes(sess.total_bytes / dur) + '/s' if dur > 0 else 'N/A'
        print(f"\n  Session: {sid}")
        print(f"    Protocol : {sess.protocol}")
        print(f"    Direction: {sess.src_ip}:{sess.src_port} -> {sess.dst_ip}:{sess.dst_port}")
        print(f"    Packets  : {sess.packet_count}")
        print(f"    Bytes    : {fmt_bytes(sess.total_bytes)}")
        print(f"    Duration : {fmt_duration(dur)}")
        print(f"    Bandwidth: {bw}")


def print_usage():
    print("""
PCAP Analyzer - Pure Python PCAP Parser & Analyzer
Usage:
  python pcapanalyze.py info <file.pcap>
      Show packet list, checksum validation, fragment reassembly

  python pcapanalyze.py stats <file.pcap>
      Statistics: protocol distribution, bandwidth, TOP10, ports

  python pcapanalyze.py filter <file.pcap> [--src-ip IP] [--dst-ip IP]
      [--port PORT] [--proto PROTO] [--min-size N] [--max-size N]
      [--tcp-flags SYN,ACK,...] [--export-pcap out.pcap] [--export-csv out.csv]
      Filter packets and optionally export

  python pcapanalyze.py follow <file.pcap> <SESSION_ID>
      Follow a specific session's data stream (ASCII+HEX)

  python pcapanalyze.py sessions <file.pcap>
      List all TCP/UDP sessions
""")


def main():
    if len(sys.argv) < 3:
        print_usage()
        sys.exit(1)

    command = sys.argv[1]
    filepath = sys.argv[2]

    if not os.path.exists(filepath):
        print(f"Error: File '{filepath}' not found.")
        sys.exit(1)

    try:
        gh, packets = parse_pcap(filepath)
    except Exception as e:
        print(f"Error parsing PCAP: {e}")
        sys.exit(1)

    endian = "little-endian" if gh.little_endian else "big-endian"
    print(f"\n  PCAP: {filepath} | {endian} | v{gh.version_major}.{gh.version_minor} | link={gh.network} | snaplen={gh.snaplen}")

    if command == 'info':
        cmd_info(packets)
    elif command == 'stats':
        cmd_stats(packets)
    elif command == 'filter':
        cmd_filter(packets, sys.argv[3:])
    elif command == 'follow':
        if len(sys.argv) < 4:
            print("Usage: python pcapanalyze.py follow <file.pcap> <SESSION_ID>")
            sys.exit(1)
        cmd_follow(packets, sys.argv[3])
    elif command == 'sessions':
        cmd_sessions(packets)
    else:
        print(f"Unknown command: {command}")
        print_usage()

    print()


if __name__ == '__main__':
    main()
