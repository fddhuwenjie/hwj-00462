import struct
from dataclasses import dataclass, field
from typing import Optional, Dict


@dataclass
class TCPHeader:
    src_port: int
    dst_port: int
    seq_num: int
    ack_num: int
    data_offset: int
    reserved: int
    flags: Dict[str, bool] = field(default_factory=dict)
    window_size: int
    checksum: int
    urgent_ptr: int
    options: bytes = b''
    payload: bytes = b''
    header_length: int = 0
    flag_str: str = ''


@dataclass
class UDPHeader:
    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload: bytes = b''


@dataclass
class ICMPHeader:
    type: int
    code: int
    checksum: int
    identifier: int = 0
    seq_num: int = 0
    payload: bytes = b''
    type_name: str = ''


def parse_tcp_header(data: bytes) -> Optional[TCPHeader]:
    if len(data) < 20:
        return None

    src_port = struct.unpack_from('>H', data, 0)[0]
    dst_port = struct.unpack_from('>H', data, 2)[0]
    seq_num = struct.unpack_from('>I', data, 4)[0]
    ack_num = struct.unpack_from('>I', data, 8)[0]

    data_offset_reserved = data[12]
    data_offset = (data_offset_reserved >> 4) & 0x0F
    reserved = data_offset_reserved & 0x0F
    header_length = data_offset * 4

    flags_byte = data[13]
    flags = {
        'URG': bool(flags_byte & 0x20),
        'ACK': bool(flags_byte & 0x10),
        'PSH': bool(flags_byte & 0x08),
        'RST': bool(flags_byte & 0x04),
        'SYN': bool(flags_byte & 0x02),
        'FIN': bool(flags_byte & 0x01)
    }

    flag_str = ''.join([k for k, v in flags.items() if v])
    if not flag_str:
        flag_str = 'NONE'

    window_size = struct.unpack_from('>H', data, 14)[0]
    checksum = struct.unpack_from('>H', data, 16)[0]
    urgent_ptr = struct.unpack_from('>H', data, 18)[0]

    options = data[20:header_length] if header_length > 20 else b''
    payload = data[header_length:]

    return TCPHeader(
        src_port=src_port,
        dst_port=dst_port,
        seq_num=seq_num,
        ack_num=ack_num,
        data_offset=data_offset,
        reserved=reserved,
        flags=flags,
        window_size=window_size,
        checksum=checksum,
        urgent_ptr=urgent_ptr,
        options=options,
        payload=payload,
        header_length=header_length,
        flag_str=flag_str
    )


def parse_udp_header(data: bytes) -> Optional[UDPHeader]:
    if len(data) < 8:
        return None

    src_port = struct.unpack_from('>H', data, 0)[0]
    dst_port = struct.unpack_from('>H', data, 2)[0]
    length = struct.unpack_from('>H', data, 4)[0]
    checksum = struct.unpack_from('>H', data, 6)[0]
    payload = data[8:]

    return UDPHeader(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
        payload=payload
    )


def get_icmp_type_name(type_num: int) -> str:
    icmp_types = {
        0: 'Echo Reply',
        3: 'Destination Unreachable',
        4: 'Source Quench',
        5: 'Redirect',
        8: 'Echo Request',
        9: 'Router Advertisement',
        10: 'Router Solicitation',
        11: 'Time Exceeded',
        12: 'Parameter Problem',
        13: 'Timestamp',
        14: 'Timestamp Reply',
        15: 'Information Request',
        16: 'Information Reply',
        17: 'Address Mask Request',
        18: 'Address Mask Reply'
    }
    return icmp_types.get(type_num, f'Unknown({type_num})')


def parse_icmp_header(data: bytes) -> Optional[ICMPHeader]:
    if len(data) < 4:
        return None

    type_num = data[0]
    code = data[1]
    checksum = struct.unpack_from('>H', data, 2)[0]

    identifier = 0
    seq_num = 0
    payload = data[4:]

    if type_num in (0, 8) and len(data) >= 8:
        identifier = struct.unpack_from('>H', data, 4)[0]
        seq_num = struct.unpack_from('>H', data, 6)[0]
        payload = data[8:]

    return ICMPHeader(
        type=type_num,
        code=code,
        checksum=checksum,
        identifier=identifier,
        seq_num=seq_num,
        payload=payload,
        type_name=get_icmp_type_name(type_num)
    )


def parse_transport(protocol: int, data: bytes):
    if protocol == 6:
        return parse_tcp_header(data)
    elif protocol == 17:
        return parse_udp_header(data)
    elif protocol == 1:
        return parse_icmp_header(data)
    return None


def get_transport_name(protocol: int) -> str:
    names = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
    return names.get(protocol, f'Unknown({protocol})')
