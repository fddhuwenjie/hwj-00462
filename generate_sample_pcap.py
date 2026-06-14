import struct
import socket
import random
import time

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
PCAP_SNAPLEN = 65535
PCAP_LINKTYPE_ETHERNET = 1

ETHERTYPE_IPV4 = 0x0800
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMP = 1

def ip_checksum(header_bytes):
    if len(header_bytes) % 2 != 0:
        header_bytes += b'\x00'
    s = 0
    for i in range(0, len(header_bytes), 2):
        w = (header_bytes[i] << 8) + header_bytes[i + 1]
        s += w
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def build_ethernet(dst_mac, src_mac, ethertype, payload):
    return dst_mac + src_mac + struct.pack('!H', ethertype) + payload

def build_ipv4(src_ip, dst_ip, protocol, payload, identification=0x1234, flags_frag=0, ttl=64, tos=0):
    version_ihl = 0x45
    total_length = 20 + len(payload)
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    header = struct.pack('!BBHHHBBH4s4s',
        version_ihl, tos, total_length,
        identification, flags_frag,
        ttl, protocol, 0,
        src, dst)
    chk = ip_checksum(header)
    header = struct.pack('!BBHHHBBH4s4s',
        version_ihl, tos, total_length,
        identification, flags_frag,
        ttl, protocol, chk,
        src, dst)
    return header + payload

def build_tcp(src_port, dst_port, seq, ack, flags, window=65535, payload=b''):
    data_offset = 5 << 4
    flags_word = data_offset << 8 | flags
    header = struct.pack('!HHIIHHH',
        src_port, dst_port,
        seq, ack,
        flags_word, window, 0)
    header += struct.pack('!H', 0)
    return header + payload

def build_udp(src_port, dst_port, payload):
    length = 8 + len(payload)
    header = struct.pack('!HHHH', src_port, dst_port, length, 0)
    return header + payload

def build_icmp_echo(icmp_type, icmp_code, identifier, sequence, payload=b''):
    header = struct.pack('!BBHHH', icmp_type, icmp_code, 0, identifier, sequence)
    chk = ip_checksum(header + payload)
    header = struct.pack('!BBHHH', icmp_type, icmp_code, chk, identifier, sequence)
    return header + payload

TCP_SYN = 0x002
TCP_ACK = 0x010
TCP_SYN_ACK = 0x012
TCP_FIN = 0x001
TCP_FIN_ACK = 0x011
TCP_PSH_ACK = 0x018
TCP_RST = 0x004

def build_pcap_global_header():
    return struct.pack('<IHHiIII',
        PCAP_MAGIC_LE,
        PCAP_VERSION_MAJOR,
        PCAP_VERSION_MINOR,
        0, 0,
        PCAP_SNAPLEN,
        PCAP_LINKTYPE_ETHERNET)

def build_pcap_packet(ts_sec, ts_usec, data):
    return struct.pack('<IIII', ts_sec, ts_usec, len(data), len(data)) + data

def mac_bytes(mac_str):
    return bytes(int(b, 16) for b in mac_str.split(':'))

def generate_sample_pcap(filename='sample.pcap', num_packets=100):
    client_mac = mac_bytes('aa:bb:cc:dd:ee:01')
    server_mac = mac_bytes('aa:bb:cc:dd:ee:02')
    dns_mac = mac_bytes('aa:bb:cc:dd:ee:03')

    client_ip = '192.168.1.100'
    server_ip = '93.184.216.34'
    dns_ip = '8.8.8.8'

    base_ts = int(time.time()) - 3600
    packets = []

    tcp_sessions = [
        (client_ip, 54321, server_ip, 80),
        (client_ip, 54322, server_ip, 443),
        (client_ip, 54323, server_ip, 8080),
    ]

    for ci, (src_ip, src_port, dst_ip, dst_port) in enumerate(tcp_sessions):
        src_mac = client_mac if src_ip == client_ip else server_mac
        dst_mac = server_mac if dst_ip == server_ip else client_mac
        seq_c = random.randint(100000, 999999)
        seq_s = random.randint(100000, 999999)
        ts = base_ts + ci * 10

        ip_pay = build_tcp(src_port, dst_port, seq_c, 0, TCP_SYN, 65535)
        eth_pay = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, ip_pay, identification=0x1000 + ci)
        pkt = build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))
        seq_c += 1

        ts += 1
        ip_pay = build_tcp(dst_port, src_port, seq_s, seq_c, TCP_SYN_ACK, 65535)
        eth_pay = build_ipv4(dst_ip, src_ip, IPPROTO_TCP, ip_pay, identification=0x2000 + ci)
        pkt = build_ethernet(src_mac, dst_mac, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))
        seq_s += 1

        ts += 1
        ip_pay = build_tcp(src_port, dst_port, seq_c, seq_s, TCP_ACK, 65535)
        eth_pay = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, ip_pay, identification=0x3000 + ci)
        pkt = build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))

        if dst_port == 80:
            ts += 2
            http_req = b'GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PCAPGen/1.0\r\nAccept: text/html\r\nConnection: keep-alive\r\n\r\n'
            ip_pay = build_tcp(src_port, dst_port, seq_c, seq_s, TCP_PSH_ACK, 65535, http_req)
            eth_pay = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, ip_pay, identification=0x4000 + ci)
            pkt = build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, eth_pay)
            packets.append((ts, 0, pkt))
            seq_c += len(http_req)

            ts += 5
            http_resp = b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 127\r\nServer: Apache/2.4\r\n\r\n<html><head><title>Example</title></head><body><h1>Hello World</h1><p>This is a test page.</p></body></html>'
            ip_pay = build_tcp(dst_port, src_port, seq_s, seq_c, TCP_PSH_ACK, 65535, http_resp)
            eth_pay = build_ipv4(dst_ip, src_ip, IPPROTO_TCP, ip_pay, identification=0x5000 + ci)
            pkt = build_ethernet(src_mac, dst_mac, ETHERTYPE_IPV4, eth_pay)
            packets.append((ts, 0, pkt))
            seq_s += len(http_resp)

            ts += 1
            ip_pay = build_tcp(src_port, dst_port, seq_c, seq_s, TCP_ACK, 65535)
            eth_pay = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, ip_pay, identification=0x6000 + ci)
            pkt = build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, eth_pay)
            packets.append((ts, 0, pkt))

        elif dst_port == 443:
            ts += 1
            tls_data = bytes([x % 256 for x in range(32, 160)])
            ip_pay = build_tcp(src_port, dst_port, seq_c, seq_s, TCP_PSH_ACK, 32768, tls_data)
            eth_pay = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, ip_pay, identification=0x7000 + ci)
            pkt = build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, eth_pay)
            packets.append((ts, 0, pkt))
            seq_c += len(tls_data)

            ts += 3
            tls_resp = bytes([x % 256 for x in range(160, 320)])
            ip_pay = build_tcp(dst_port, src_port, seq_s, seq_c, TCP_PSH_ACK, 32768, tls_resp)
            eth_pay = build_ipv4(dst_ip, src_ip, IPPROTO_TCP, ip_pay, identification=0x8000 + ci)
            pkt = build_ethernet(src_mac, dst_mac, ETHERTYPE_IPV4, eth_pay)
            packets.append((ts, 0, pkt))
            seq_s += len(tls_resp)

        for fi in range(2):
            ts += 1
            ip_pay = build_tcp(src_port, dst_port, seq_c, seq_s, TCP_ACK, 65535)
            eth_pay = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, ip_pay, identification=0x9000 + fi, ttl=64 - fi)
            pkt = build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, eth_pay)
            packets.append((ts, 0, pkt))

        ts += 2
        ip_pay = build_tcp(src_port, dst_port, seq_c, seq_s, TCP_FIN_ACK, 65535)
        eth_pay = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, ip_pay, identification=0xA000 + ci)
        pkt = build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))
        seq_c += 1

        ts += 1
        ip_pay = build_tcp(dst_port, src_port, seq_s, seq_c, TCP_FIN_ACK, 65535)
        eth_pay = build_ipv4(dst_ip, src_ip, IPPROTO_TCP, ip_pay, identification=0xB000 + ci)
        pkt = build_ethernet(src_mac, dst_mac, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))
        seq_s += 1

        ts += 1
        ip_pay = build_tcp(src_port, dst_port, seq_c, seq_s, TCP_ACK, 65535)
        eth_pay = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, ip_pay, identification=0xC000 + ci)
        pkt = build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))

    for di in range(10):
        ts = base_ts + 5 + di * 15
        dns_query = bytes([
            0xAA, 0xBB,
            0x01, 0x00,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00,
        ])
        domain_parts = ['www', 'example' + str(di), 'com']
        for part in domain_parts:
            dns_query += bytes([len(part)]) + part.encode()
        dns_query += bytes([0x00, 0x00, 0x01, 0x00, 0x01])

        ip_pay = build_udp(53000 + di, 53, dns_query)
        eth_pay = build_ipv4(client_ip, dns_ip, IPPROTO_UDP, ip_pay, identification=0xD000 + di)
        pkt = build_ethernet(dns_mac, client_mac, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))

        ts += 2
        dns_resp = bytes([
            0xAA, 0xBB,
            0x81, 0x80,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
        ])
        for part in domain_parts:
            dns_resp += bytes([len(part)]) + part.encode()
        dns_resp += bytes([0x00, 0x00, 0x01, 0x00, 0x01])
        dns_resp += bytes([0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
                          0x00, 0x00, 0x01, 0x00,
                          0x00, 0x04,
                          93, 184, 216, 34])

        ip_pay = build_udp(53, 53000 + di, dns_resp)
        eth_pay = build_ipv4(dns_ip, client_ip, IPPROTO_UDP, ip_pay, identification=0xE000 + di)
        pkt = build_ethernet(client_mac, dns_mac, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))

    for ii in range(5):
        ts = base_ts + 20 + ii * 30
        icmp_req = build_icmp_echo(8, 0, 0x1234, ii, b'\x00' * 56)
        ip_pay = build_ipv4(client_ip, dns_ip, IPPROTO_ICMP, icmp_req, identification=0xF000 + ii)
        pkt = build_ethernet(dns_mac, client_mac, ETHERTYPE_IPV4, ip_pay)
        packets.append((ts, 0, pkt))

        ts += 1
        icmp_rep = build_icmp_echo(0, 0, 0x1234, ii, b'\x00' * 56)
        ip_pay = build_ipv4(dns_ip, client_ip, IPPROTO_ICMP, icmp_rep, identification=0xF100 + ii)
        pkt = build_ethernet(client_mac, dns_mac, ETHERTYPE_IPV4, ip_pay)
        packets.append((ts, 0, pkt))

    needed = num_packets - len(packets)
    for ei in range(max(0, needed)):
        ts = base_ts + 200 + ei * 2
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([80, 443, 8080, 22, 21, 25, 110, 143, 993, 995, 3306, 5432, 8443, 9090])
        payload = bytes(random.randint(32, 126) for _ in range(random.randint(20, 200)))
        ip_pay = build_tcp(src_port, dst_port,
                          random.randint(100000, 9999999),
                          random.randint(100000, 9999999),
                          random.choice([TCP_ACK, TCP_PSH_ACK, TCP_SYN, TCP_FIN_ACK]),
                          random.randint(1024, 65535),
                          payload)
        src = random.choice([client_ip, server_ip])
        dst = server_ip if src == client_ip else client_ip
        src_m = client_mac if src == client_ip else server_mac
        dst_m = server_mac if dst == server_ip else client_mac
        eth_pay = build_ipv4(src, dst, IPPROTO_TCP, ip_pay, identification=random.randint(1, 65535))
        pkt = build_ethernet(dst_m, src_m, ETHERTYPE_IPV4, eth_pay)
        packets.append((ts, 0, pkt))

    packets.sort(key=lambda x: x[0] * 1000000 + x[1])
    packets = packets[:num_packets]

    with open(filename, 'wb') as f:
        f.write(build_pcap_global_header())
        for ts_sec, ts_usec, data in packets:
            f.write(build_pcap_packet(ts_sec, ts_usec, data))

    print(f"Generated {len(packets)} packets -> {filename}")

if __name__ == '__main__':
    import sys
    out = sys.argv[1] if len(sys.argv) > 1 else 'sample.pcap'
    generate_sample_pcap(out)
