import struct
import socket
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Tuple
from collections import defaultdict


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
    is_fragment: bool = False
    more_fragments: bool = False
    dont_fragment: bool = False
    header_length: int = 0


@dataclass
class ReassembledPacket:
    identification: int
    src_ip: str
    dst_ip: str
    protocol: int
    payload: bytes
    fragments: List = field(default_factory=list)
    complete: bool = False


def calculate_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b'\x00'

    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) | data[i + 1]
        total += word

    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return ~total & 0xFFFF


def verify_ipv4_checksum(header_data: bytes, ihl: int) -> bool:
    header_len = ihl * 4
    checksum_in_header = struct.unpack_from('>H', header_data, 10)[0]
    data_with_zero_csum = header_data[:10] + b'\x00\x00' + header_data[12:header_len]
    calculated = calculate_checksum(data_with_zero_csum)
    return calculated == checksum_in_header


def parse_ipv4_header(data: bytes) -> Optional[IPv4Header]:
    if len(data) < 20:
        return None

    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = version_ihl & 0x0F

    if version != 4:
        return None

    header_length = ihl * 4
    if len(data) < header_length:
        return None

    tos = data[1]
    total_length = struct.unpack_from('>H', data, 2)[0]
    identification = struct.unpack_from('>H', data, 4)[0]
    flags_fragment = struct.unpack_from('>H', data, 6)[0]
    flags = (flags_fragment >> 13) & 0x07
    fragment_offset = flags_fragment & 0x1FFF
    ttl = data[8]
    protocol = data[9]
    checksum = struct.unpack_from('>H', data, 10)[0]
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    options = data[20:header_length] if header_length > 20 else b''
    payload = data[header_length:total_length] if total_length >= header_length else data[header_length:]

    checksum_valid = verify_ipv4_checksum(data, ihl)

    return IPv4Header(
        version=version,
        ihl=ihl,
        tos=tos,
        total_length=total_length,
        identification=identification,
        flags=flags,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        src_ip=src_ip,
        dst_ip=dst_ip,
        options=options,
        payload=payload,
        checksum_valid=checksum_valid,
        is_fragment=(fragment_offset > 0) or ((flags & 0x01) != 0),
        more_fragments=((flags & 0x01) != 0),
        dont_fragment=((flags & 0x02) != 0),
        header_length=header_length
    )


class IPFragmentReassembler:
    def __init__(self):
        self.fragments: Dict[Tuple[str, str, int, int], List[Tuple[int, bytes, bool]]] = defaultdict(list)

    def add_fragment(self, ip_header: IPv4Header) -> Optional[bytes]:
        key = (ip_header.src_ip, ip_header.dst_ip, ip_header.protocol, ip_header.identification)
        frag_offset = ip_header.fragment_offset * 8
        payload = ip_header.payload
        more_fragments = ip_header.more_fragments

        self.fragments[key].append((frag_offset, payload, more_fragments))

        if not more_fragments:
            self.fragments[key].sort(key=lambda x: x[0])

            expected_offset = 0
            reassembled = bytearray()
            complete = True

            for offset, data, mf in self.fragments[key]:
                if offset != expected_offset:
                    complete = False
                    break
                reassembled.extend(data)
                expected_offset += len(data)

            if complete:
                del self.fragments[key]
                return bytes(reassembled)

        return None

    def process_packets(self, packets) -> Dict[int, bytes]:
        reassembled_payloads: Dict[int, bytes] = {}

        for packet in packets:
            if not packet.ip:
                continue

            if packet.ip.is_fragment:
                key = (packet.ip.src_ip, packet.ip.dst_ip, packet.ip.protocol, packet.ip.identification)
                frag_offset = packet.ip.fragment_offset * 8
                payload = packet.ip.payload
                more_fragments = packet.ip.more_fragments

                self.fragments[key].append((frag_offset, payload, more_fragments, packet.index))

                if not more_fragments:
                    all_frags = sorted(self.fragments[key], key=lambda x: x[0])
                    expected_offset = 0
                    reassembled = bytearray()
                    complete = True
                    first_packet_idx = all_frags[0][3]

                    for offset, data, mf, idx in all_frags:
                        if offset != expected_offset:
                            complete = False
                            break
                        reassembled.extend(data)
                        expected_offset += len(data)

                    if complete:
                        reassembled_payloads[first_packet_idx] = bytes(reassembled)
                        del self.fragments[key]

        return reassembled_payloads


def get_protocol_name(protocol_num: int) -> str:
    protocols = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 2: 'IGMP', 41: 'IPv6', 89: 'OSPF'}
    return protocols.get(protocol_num, f'Unknown({protocol_num})')


def count_protocols(packets) -> Dict[str, int]:
    counts: Dict[str, int] = defaultdict(int)
    for packet in packets:
        if packet.ip:
            proto_name = get_protocol_name(packet.ip.protocol)
            counts[proto_name] += 1
    return dict(counts)
