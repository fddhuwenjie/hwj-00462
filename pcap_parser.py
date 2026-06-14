import struct
import socket
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class GlobalHeader:
    magic_number: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    network: int
    byte_order: str = '<'


@dataclass
class PacketHeader:
    ts_sec: int
    ts_usec: int
    incl_len: int
    orig_len: int
    timestamp: float = 0.0


@dataclass
class EthernetFrame:
    dest_mac: str
    src_mac: str
    eth_type: int
    payload: bytes


@dataclass
class Packet:
    packet_header: PacketHeader
    ethernet: EthernetFrame
    ip: Optional[object] = None
    transport: Optional[object] = None
    raw_payload: bytes = b''
    index: int = 0


def parse_mac(mac_bytes: bytes) -> str:
    return ':'.join(f'{b:02x}' for b in mac_bytes)


def parse_global_header(data: bytes) -> Tuple[GlobalHeader, int]:
    if len(data) < 24:
        raise ValueError("Invalid PCAP file: too short for global header")

    magic = struct.unpack_from('<I', data, 0)[0]
    if magic == 0xa1b2c3d4:
        byte_order = '<'
    elif magic == 0xd4c3b2a1:
        byte_order = '>'
    else:
        raise ValueError(f"Invalid PCAP magic number: {magic:#x}")

    fmt = f'{byte_order}IHHIIII'
    fields = struct.unpack_from(fmt, data, 0)

    return GlobalHeader(
        magic_number=fields[0],
        version_major=fields[1],
        version_minor=fields[2],
        thiszone=fields[3],
        sigfigs=fields[4],
        snaplen=fields[5],
        network=fields[6],
        byte_order=byte_order
    ), 24


def parse_packet_header(data: bytes, offset: int, byte_order: str) -> Tuple[PacketHeader, int]:
    if len(data) - offset < 16:
        raise ValueError("Invalid PCAP file: truncated packet header")

    fmt = f'{byte_order}IIII'
    fields = struct.unpack_from(fmt, data, offset)

    header = PacketHeader(
        ts_sec=fields[0],
        ts_usec=fields[1],
        incl_len=fields[2],
        orig_len=fields[3]
    )
    header.timestamp = fields[0] + fields[1] / 1_000_000.0

    return header, 16


def parse_ethernet_frame(data: bytes) -> EthernetFrame:
    if len(data) < 14:
        raise ValueError("Ethernet frame too short")

    dest_mac = parse_mac(data[0:6])
    src_mac = parse_mac(data[6:12])
    eth_type = struct.unpack_from('>H', data, 12)[0]
    payload = data[14:]

    return EthernetFrame(
        dest_mac=dest_mac,
        src_mac=src_mac,
        eth_type=eth_type,
        payload=payload
    )


def parse_pcap_file(filepath: str) -> Tuple[GlobalHeader, List[Packet]]:
    with open(filepath, 'rb') as f:
        data = f.read()

    global_header, offset = parse_global_header(data)
    packets = []
    packet_index = 0

    while offset < len(data):
        try:
            packet_header, header_len = parse_packet_header(data, offset, global_header.byte_order)
            offset += header_len

            packet_data = data[offset:offset + packet_header.incl_len]
            offset += packet_header.incl_len

            if global_header.network == 1:
                ethernet = parse_ethernet_frame(packet_data)
                packet = Packet(
                    packet_header=packet_header,
                    ethernet=ethernet,
                    raw_payload=packet_data,
                    index=packet_index
                )
                packets.append(packet)
                packet_index += 1
        except Exception as e:
            print(f"Warning: Error parsing packet at offset {offset}: {e}")
            break

    return global_header, packets
