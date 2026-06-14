from dataclasses import dataclass, field
from typing import Dict, List, Tuple, Optional
from collections import defaultdict
from pcap_parser import Packet
from transport_parser import TCPHeader, UDPHeader


@dataclass
class TCPSession:
    session_id: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    packets: List[Packet] = field(default_factory=list)
    client_to_server: bytes = b''
    server_to_client: bytes = b''
    start_time: float = 0.0
    end_time: float = 0.0
    total_bytes: int = 0
    packet_count: int = 0

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time

    @property
    def five_tuple(self) -> Tuple[str, int, str, int, int]:
        return (self.src_ip, self.src_port, self.dst_ip, self.dst_port, 6)


def get_session_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: int) -> Tuple[str, int, str, int, int]:
    if src_ip < dst_ip or (src_ip == dst_ip and src_port < dst_port):
        return (src_ip, src_port, dst_ip, dst_port, protocol)
    else:
        return (dst_ip, dst_port, src_ip, src_port, protocol)


def get_normalized_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: int) -> Tuple[Tuple[str, int, str, int, int], bool]:
    forward = (src_ip, src_port, dst_ip, dst_port, protocol)
    reverse = (dst_ip, dst_port, src_ip, src_port, protocol)
    if forward < reverse:
        return forward, True
    else:
        return reverse, False


class StreamTracker:
    def __init__(self):
        self.tcp_sessions: Dict[Tuple[str, int, str, int, int], TCPSession] = {}
        self.udp_flows: Dict[Tuple[str, int, str, int, int], List[Packet]] = defaultdict(list)
        self.next_session_id: int = 1

    def process_packet(self, packet: Packet):
        if not packet.ip or not packet.transport:
            return

        protocol = packet.ip.protocol
        src_ip = packet.ip.src_ip
        dst_ip = packet.ip.dst_ip

        if isinstance(packet.transport, TCPHeader):
            src_port = packet.transport.src_port
            dst_port = packet.transport.dst_port
            key, is_forward = get_normalized_key(src_ip, src_port, dst_ip, dst_port, 6)

            if key not in self.tcp_sessions:
                if is_forward:
                    session_src_ip, session_src_port = src_ip, src_port
                    session_dst_ip, session_dst_port = dst_ip, dst_port
                else:
                    session_src_ip, session_src_port = dst_ip, dst_port
                    session_dst_ip, session_dst_port = src_ip, src_port

                self.tcp_sessions[key] = TCPSession(
                    session_id=self.next_session_id,
                    src_ip=session_src_ip,
                    src_port=session_src_port,
                    dst_ip=session_dst_ip,
                    dst_port=session_dst_port,
                    start_time=packet.packet_header.timestamp,
                    end_time=packet.packet_header.timestamp
                )
                self.next_session_id += 1

            session = self.tcp_sessions[key]
            session.packets.append(packet)
            session.packet_count += 1
            session.total_bytes += packet.packet_header.orig_len
            session.end_time = packet.packet_header.timestamp

            payload = packet.transport.payload
            if payload:
                if is_forward:
                    session.client_to_server += payload
                else:
                    session.server_to_client += payload

        elif isinstance(packet.transport, UDPHeader):
            src_port = packet.transport.src_port
            dst_port = packet.transport.dst_port
            key, _ = get_normalized_key(src_ip, src_port, dst_ip, dst_port, 17)
            self.udp_flows[key].append(packet)

    def process_all(self, packets: List[Packet]):
        for packet in packets:
            self.process_packet(packet)

    def get_tcp_session_by_id(self, session_id: int) -> Optional[TCPSession]:
        for session in self.tcp_sessions.values():
            if session.session_id == session_id:
                return session
        return None

    def list_tcp_sessions(self) -> List[TCPSession]:
        return sorted(self.tcp_sessions.values(), key=lambda s: s.session_id)


def format_hex_ascii(data: bytes, width: int = 16) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_part = ' '.join(f'{b:02x}' for b in chunk)
        hex_part = hex_part.ljust(width * 3)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{i:08x}  {hex_part}  {ascii_part}')
    return '\n'.join(lines)


def follow_tcp_session(session: TCPSession) -> str:
    output = []
    output.append(f'TCP Session #{session.session_id}')
    output.append(f'  {session.src_ip}:{session.src_port} -> {session.dst_ip}:{session.dst_port}')
    output.append(f'  Packets: {session.packet_count}, Total bytes: {session.total_bytes}')
    output.append(f'  Duration: {session.duration:.6f}s')
    output.append('')

    output.append('=== Client -> Server ===')
    if session.client_to_server:
        output.append('ASCII:')
        output.append(_safe_decode(session.client_to_server))
        output.append('')
        output.append('HEX + ASCII:')
        output.append(format_hex_ascii(session.client_to_server))
    else:
        output.append('(no payload)')
    output.append('')

    output.append('=== Server -> Client ===')
    if session.server_to_client:
        output.append('ASCII:')
        output.append(_safe_decode(session.server_to_client))
        output.append('')
        output.append('HEX + ASCII:')
        output.append(format_hex_ascii(session.server_to_client))
    else:
        output.append('(no payload)')

    output.append('')
    output.append('=== Packet-by-packet flow ===')
    for i, pkt in enumerate(session.packets, 1):
        transport = pkt.transport
        is_forward = (pkt.ip.src_ip == session.src_ip and transport.src_port == session.src_port)
        direction = '->' if is_forward else '<-'
        flags = transport.flag_str if isinstance(transport, TCPHeader) else ''
        payload_len = len(transport.payload) if transport.payload else 0
        output.append(f'  [{i}] {pkt.ip.src_ip}:{transport.src_port} {direction} {pkt.ip.dst_ip}:{transport.dst_port} '
                     f'flags={flags} payload_len={payload_len}')

    return '\n'.join(output)


def _safe_decode(data: bytes) -> str:
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        try:
            return data.decode('latin-1')
        except:
            return repr(data)
