#!/usr/bin/env python3
"""
Generate a test PCAP file with various protocols for DPI testing.
Includes TLS Client Hello with SNI, HTTP, DNS, etc.
"""

import struct
import random

class PCAPWriter:
    def __init__(self, filename):
        self.file = open(filename, 'wb')
        self.write_global_header()
        self.timestamp = 1700000000
        
    def write_global_header(self):
        # Magic, version 2.4, timezone 0, sigfigs 0, snaplen 65535, linktype Ethernet
        header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        self.file.write(header)
        
    def write_packet(self, data):
        ts_sec = self.timestamp
        ts_usec = random.randint(0, 999999)
        self.timestamp += 1
        
        pkt_header = struct.pack('<IIII', ts_sec, ts_usec, len(data), len(data))
        self.file.write(pkt_header)
        self.file.write(data)
        
    def close(self):
        self.file.close()


def create_ethernet_header(src_mac, dst_mac, ethertype=0x0800):
    return bytes.fromhex(dst_mac.replace(':', '')) + \
           bytes.fromhex(src_mac.replace(':', '')) + \
           struct.pack('>H', ethertype)


def create_ip_header(src_ip, dst_ip, protocol, payload_len):
    version_ihl = 0x45
    tos = 0
    total_len = 20 + payload_len
    ident = random.randint(1, 65535)
    flags_frag = 0x4000  # Don't fragment
    ttl = 64
    checksum = 0
    
    header = struct.pack('>BBHHHBBH',
                         version_ihl, tos, total_len,
                         ident, flags_frag,
                         ttl, protocol, checksum)
    
    header += bytes([int(x) for x in src_ip.split('.')])
    header += bytes([int(x) for x in dst_ip.split('.')])
    
    return header


def create_tcp_header(src_port, dst_port, seq, ack, flags, payload_len=0):
    data_offset = 5 << 4  # 5 * 4 = 20 bytes
    window = 65535
    checksum = 0
    urgent = 0
    
    return struct.pack('>HHIIBBHHH',
                       src_port, dst_port,
                       seq, ack,
                       data_offset, flags,
                       window, checksum, urgent)


def create_udp_header(src_port, dst_port, payload_len):
    length = 8 + payload_len
    checksum = 0
    return struct.pack('>HHHH', src_port, dst_port, length, checksum)


def create_tls_client_hello(sni, key_share_len=0):
    """Create a TLS Client Hello with SNI extension.

    key_share_len > 0 adds a key_share extension of that size before the SNI,
    as modern browsers do (X25519MLKEM768 is 1216 bytes). This makes the
    record larger than one TCP segment.
    """
    
    # SNI extension
    sni_bytes = sni.encode('ascii')
    sni_entry = struct.pack('>BH', 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack('>H', len(sni_entry)) + sni_entry
    sni_ext = struct.pack('>HH', 0x0000, len(sni_list)) + sni_list
    
    # Supported versions extension (TLS 1.3)
    supported_versions = struct.pack('>HHB', 0x002b, 3, 2) + struct.pack('>H', 0x0304)
    
    # Key share, placed before SNI so the hostname lands in a later segment
    key_share = b''
    if key_share_len:
        share = bytes(random.randint(0, 255) for _ in range(key_share_len))
        entry = struct.pack('>HH', 0x11ec, len(share)) + share  # X25519MLKEM768
        body = struct.pack('>H', len(entry)) + entry
        key_share = struct.pack('>HH', 0x0033, len(body)) + body

    # Padding (RFC 7685), as browsers send; brings large hellos to ~1800 bytes
    padding = b''
    if key_share_len:
        padding = struct.pack('>HH', 0x0015, 480) + bytes(480)

    # All extensions
    extensions = key_share + sni_ext + supported_versions + padding
    extensions_data = struct.pack('>H', len(extensions)) + extensions
    
    # Client Hello body
    client_version = struct.pack('>H', 0x0303)  # TLS 1.2
    random_bytes = bytes([random.randint(0, 255) for _ in range(32)])
    session_id = struct.pack('B', 0)  # No session ID
    cipher_suites = struct.pack('>H', 4) + struct.pack('>HH', 0x1301, 0x1302)  # TLS_AES_128_GCM, TLS_AES_256_GCM
    compression = struct.pack('BB', 1, 0)  # No compression
    
    client_hello_body = client_version + random_bytes + session_id + cipher_suites + compression + extensions_data
    
    # Handshake header
    handshake = struct.pack('B', 0x01)  # Client Hello
    handshake += struct.pack('>I', len(client_hello_body))[1:]  # 3-byte length
    handshake += client_hello_body
    
    # TLS record header
    record = struct.pack('B', 0x16)  # Handshake
    record += struct.pack('>H', 0x0301)  # TLS 1.0 for record layer
    record += struct.pack('>H', len(handshake))
    record += handshake
    
    return record


def create_http_request(host, path='/'):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: DPI-Test/1.0\r\nAccept: */*\r\n\r\n".encode()


def create_dns_query(domain):
    # Transaction ID
    txid = struct.pack('>H', random.randint(1, 65535))
    # Flags: standard query
    flags = struct.pack('>H', 0x0100)
    # Questions: 1, Answers: 0, Authority: 0, Additional: 0
    counts = struct.pack('>HHHH', 1, 0, 0, 0)
    
    # Question section
    question = b''
    for label in domain.split('.'):
        question += struct.pack('B', len(label)) + label.encode()
    question += struct.pack('B', 0)  # Null terminator
    question += struct.pack('>HH', 1, 1)  # Type A, Class IN
    
    return txid + flags + counts + question


def main():
    random.seed(42)  # Reproducible output
    writer = PCAPWriter('test_dpi.pcap')
    
    # Source: User's machine
    user_mac = '00:11:22:33:44:55'
    user_ip = '192.168.1.100'
    
    # Destination: Various servers
    gateway_mac = 'aa:bb:cc:dd:ee:ff'
    
    # Test cases with SNI
    tls_connections = [
        ('142.250.185.206', 'www.google.com', 443),
        ('142.250.185.110', 'www.youtube.com', 443),
        ('157.240.1.35', 'www.facebook.com', 443),
        ('157.240.1.174', 'www.instagram.com', 443),
        ('104.244.42.65', 'twitter.com', 443),
        ('52.94.236.248', 'www.amazon.com', 443),
        ('23.52.167.61', 'www.netflix.com', 443),
        ('140.82.114.4', 'github.com', 443),
        ('104.16.85.20', 'discord.com', 443),
        ('35.186.224.25', 'zoom.us', 443),
        ('35.186.227.140', 'web.telegram.org', 443),
        ('99.86.0.100', 'www.tiktok.com', 443),
        ('35.186.224.47', 'open.spotify.com', 443),
        ('192.0.78.24', 'www.cloudflare.com', 443),
        ('13.107.42.14', 'www.microsoft.com', 443),
        ('17.253.144.10', 'www.apple.com', 443),
    ]
    
    # HTTP connections (unencrypted)
    http_connections = [
        ('93.184.216.34', 'example.com', 80),
        ('185.199.108.153', 'httpbin.org', 80),
    ]
    
    # DNS queries
    dns_queries = [
        'www.google.com',
        'www.youtube.com',
        'www.facebook.com',
        'api.twitter.com',
    ]
    
    seq_base = 1000
    
    # Generate TLS packets
    for dst_ip, sni, dst_port in tls_connections:
        src_port = random.randint(49152, 65535)
        
        # TCP SYN
        eth = create_ethernet_header(user_mac, gateway_mac)
        tcp = create_tcp_header(src_port, dst_port, seq_base, 0, 0x02)  # SYN
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        
        # TCP SYN-ACK (from server)
        tcp = create_tcp_header(dst_port, src_port, seq_base + 1000, seq_base + 1, 0x12)  # SYN-ACK
        ip = create_ip_header(dst_ip, user_ip, 6, len(tcp))
        eth = create_ethernet_header(gateway_mac, user_mac)
        writer.write_packet(eth + ip + tcp)
        
        # TCP ACK
        eth = create_ethernet_header(user_mac, gateway_mac)
        tcp = create_tcp_header(src_port, dst_port, seq_base + 1, seq_base + 1001, 0x10)  # ACK
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        
        # TLS Client Hello with SNI
        tls_data = create_tls_client_hello(sni)
        tcp = create_tcp_header(src_port, dst_port, seq_base + 1, seq_base + 1001, 0x18)  # PSH-ACK
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(tls_data))
        writer.write_packet(eth + ip + tcp + tls_data)

        # Server -> client data, so blocking is exercised in both directions
        server_data = bytes([0x16, 0x03, 0x03, 0x00, 0x20]) + bytes(32)
        eth = create_ethernet_header(gateway_mac, user_mac)
        for i in range(2):
            tcp = create_tcp_header(dst_port, src_port, seq_base + 1001 + i * len(server_data),
                                    seq_base + 1 + len(tls_data), 0x18)  # PSH-ACK
            ip = create_ip_header(dst_ip, user_ip, 6, len(tcp) + len(server_data))
            writer.write_packet(eth + ip + tcp + server_data)

        seq_base += 10000
    
    # Generate HTTP packets
    for dst_ip, host, dst_port in http_connections:
        src_port = random.randint(49152, 65535)
        
        # TCP handshake (simplified - just SYN)
        eth = create_ethernet_header(user_mac, gateway_mac)
        tcp = create_tcp_header(src_port, dst_port, seq_base, 0, 0x02)
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        
        # HTTP request
        http_data = create_http_request(host)
        tcp = create_tcp_header(src_port, dst_port, seq_base + 1, 1, 0x18)
        ip = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(http_data))
        writer.write_packet(eth + ip + tcp + http_data)
        
        seq_base += 10000
    
    # Generate DNS queries
    dns_server = '8.8.8.8'
    for domain in dns_queries:
        src_port = random.randint(49152, 65535)
        
        dns_data = create_dns_query(domain)
        eth = create_ethernet_header(user_mac, gateway_mac)
        udp = create_udp_header(src_port, 53, len(dns_data))
        ip = create_ip_header(user_ip, dns_server, 17, len(udp) + len(dns_data))
        writer.write_packet(eth + ip + udp + dns_data)
    
    # Add some blocked IP traffic (from a specific source)
    blocked_source_ip = '192.168.1.50'
    for i in range(5):
        src_port = random.randint(49152, 65535)
        dst_ip = '172.217.0.100'
        
        eth = create_ethernet_header('00:11:22:33:44:56', gateway_mac)
        tcp = create_tcp_header(src_port, 443, seq_base, 0, 0x02)
        ip = create_ip_header(blocked_source_ip, dst_ip, 6, len(tcp))
        writer.write_packet(eth + ip + tcp)
        
        seq_base += 1000
    
    # Connections that close: FIN from both sides, then ACK
    closing = [
        ('151.101.1.69', 'stackoverflow.com'),
        ('104.18.32.7', 'api.github.com'),
        ('13.33.88.5', 'cdn.x.com'),
    ]
    for dst_ip, sni in closing:
        src_port = random.randint(49152, 65535)
        c2s = (create_ethernet_header(user_mac, gateway_mac), user_ip, dst_ip, src_port, 443)
        s2c = (create_ethernet_header(gateway_mac, user_mac), dst_ip, user_ip, 443, src_port)
        tls_data = create_tls_client_hello(sni)
        for (eth, sip, dip, sp, dp), flags, payload in [
            (c2s, 0x02, b''), (s2c, 0x12, b''), (c2s, 0x10, b''),
            (c2s, 0x18, tls_data),
            (c2s, 0x11, b''), (s2c, 0x11, b''), (c2s, 0x10, b''),  # FIN-ACK, FIN-ACK, ACK
        ]:
            tcp = create_tcp_header(sp, dp, seq_base, seq_base, flags)
            ip = create_ip_header(sip, dip, 6, len(tcp) + len(payload))
            writer.write_packet(eth + ip + tcp + payload)
        seq_base += 10000

    # Connection reset by the server
    src_port = random.randint(49152, 65535)
    eth = create_ethernet_header(user_mac, gateway_mac)
    tcp = create_tcp_header(src_port, 443, seq_base, 0, 0x02)
    writer.write_packet(eth + create_ip_header(user_ip, '203.0.113.9', 6, len(tcp)) + tcp)
    eth = create_ethernet_header(gateway_mac, user_mac)
    tcp = create_tcp_header(443, src_port, 0, seq_base + 1, 0x14)  # RST-ACK
    writer.write_packet(eth + create_ip_header('203.0.113.9', user_ip, 6, len(tcp)) + tcp)

    # ClientHellos that span several TCP segments. Each entry gives the
    # segment byte ranges in the order they are sent.
    split_hellos = [
        ('104.244.42.1',  'mobile.twitter.com',  1216, 'split2'),
        ('157.240.22.35', 'graph.facebook.com',  1216, 'split3'),
        ('140.82.112.3',  'gist.github.com',     1216, 'retransmit'),
        ('35.186.224.53', 'api.spotify.com',     1216, 'reorder'),
        ('162.159.135.232', 'cdn.discordapp.com', 0,   'tiny'),
    ]
    for dst_ip, sni, ks_len, mode in split_hellos:
        src_port = random.randint(49152, 65535)
        c_eth = create_ethernet_header(user_mac, gateway_mac)
        s_eth = create_ethernet_header(gateway_mac, user_mac)
        isn = random.randint(0, 2**32 - 1)
        hello = create_tls_client_hello(sni, ks_len)
        n = len(hello)

        def c2s(seq, flags, payload=b''):
            tcp = create_tcp_header(src_port, 443, seq % 2**32, 1, flags)
            ip = create_ip_header(user_ip, dst_ip, 6, len(tcp) + len(payload))
            writer.write_packet(c_eth + ip + tcp + payload)

        c2s(isn, 0x02)
        tcp = create_tcp_header(443, src_port, 1, (isn + 1) % 2**32, 0x12)
        writer.write_packet(s_eth + create_ip_header(dst_ip, user_ip, 6, len(tcp)) + tcp)
        c2s(isn + 1, 0x10)

        if mode == 'split2':
            ranges = [(0, 1400), (1400, n)]
        elif mode == 'split3':
            ranges = [(0, 600), (600, 1200), (1200, n)]
        elif mode == 'retransmit':
            ranges = [(0, 1400), (0, 1400), (1400, n)]
        elif mode == 'reorder':
            ranges = [(1000, n), (0, 1000)]
        else:  # 'tiny': small hello split into 10-byte segments
            ranges = [(i, min(i + 10, n)) for i in range(0, n, 10)]
        for a, b in ranges:
            c2s(isn + 1 + a, 0x18, hello[a:b])

        # Server reply after the handshake completes
        reply = bytes([0x16, 0x03, 0x03, 0x00, 0x20]) + bytes(32)
        tcp = create_tcp_header(443, src_port, 1, (isn + 1 + n) % 2**32, 0x18)
        writer.write_packet(s_eth + create_ip_header(dst_ip, user_ip, 6, len(tcp) + len(reply)) + tcp + reply)

    # 200 s of silence: every flow still open is idle past a 120 s timeout
    writer.timestamp += 200
    src_port = random.randint(49152, 65535)
    dns_data = create_dns_query('example.org')
    eth = create_ethernet_header(user_mac, gateway_mac)
    udp = create_udp_header(src_port, 53, len(dns_data))
    writer.write_packet(eth + create_ip_header(user_ip, dns_server, 17, len(udp) + len(dns_data)) + udp + dns_data)

    writer.close()
    print(f"Created test_dpi.pcap with test traffic")
    print(f"  - {len(tls_connections)} TLS connections with SNI")
    print(f"  - {len(http_connections)} HTTP connections")
    print(f"  - {len(dns_queries)} DNS queries")
    print(f"  - 5 packets from blocked IP {blocked_source_ip}")
    print(f"  - {len(closing)} connections closed with FIN, 1 reset with RST")
    print(f"  - {len(split_hellos)} ClientHellos split across TCP segments")
    print(f"  - 200 s idle gap, then 1 DNS query")


if __name__ == '__main__':
    main()
