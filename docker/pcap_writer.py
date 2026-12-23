"""
pcap_writer.py -- from-scratch, minimal classic libpcap (.pcap) writer,
plus a hand-built Ethernet/IPv4/TCP frame builder with correct
checksums. No "answer" is embedded here; this only knows how to lay
out real bytes in the real pcap/Ethernet/IPv4/TCP wire formats.
generate_artifacts.py decides what traffic/payloads go in which
packet.

Deliberate, documented simplification: every packet here is a
one-shot, fully-formed frame (no real 3-way handshake, no
retransmissions) -- this is a forensic artifact meant to be read with
tcpdump/Wireshark/scapy, never replayed on a live network.
"""
import struct
import socket

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
PROTO_TCP = 6


def _checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def mac_bytes(mac_str: str) -> bytes:
    return bytes(int(b, 16) for b in mac_str.split(":"))


def build_eth_ipv4_tcp(
    src_mac: str, dst_mac: str,
    src_ip: str, dst_ip: str,
    src_port: int, dst_port: int,
    seq: int, ack: int, flags: int,
    payload: bytes,
    ip_id: int = 1,
) -> bytes:
    eth_header = mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack(">H", ETHERTYPE_IPV4)

    ip_total_len = 20 + 20 + len(payload)
    ip_header_no_cksum = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0,            # version/IHL, DSCP/ECN
        ip_total_len,
        ip_id, 0x4000,       # identification, flags(DF)+fragment offset
        64, PROTO_TCP, 0,    # TTL, protocol, checksum placeholder
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    ip_cksum = _checksum16(ip_header_no_cksum)
    ip_header = ip_header_no_cksum[:10] + struct.pack(">H", ip_cksum) + ip_header_no_cksum[12:]

    data_offset_reserved = (5 << 4)  # 5 * 4 = 20-byte TCP header, no options
    tcp_header_no_cksum = struct.pack(
        ">HHIIBBHHH",
        src_port, dst_port,
        seq, ack,
        data_offset_reserved, flags,
        65535,  # window
        0,      # checksum placeholder
        0,      # urgent pointer
    )
    pseudo_header = struct.pack(
        ">4s4sBBH",
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        0, PROTO_TCP, 20 + len(payload),
    )
    tcp_cksum = _checksum16(pseudo_header + tcp_header_no_cksum + payload)
    tcp_header = tcp_header_no_cksum[:16] + struct.pack(">H", tcp_cksum) + tcp_header_no_cksum[18:]

    return eth_header + ip_header + tcp_header + payload


def write_pcap(packets: list[tuple[float, bytes]]) -> bytes:
    """packets: list of (timestamp_seconds, raw_frame_bytes)."""
    global_header = struct.pack(
        "<IHHiIII",
        PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET,
    )
    out = bytearray(global_header)
    for ts, frame in packets:
        ts_sec = int(ts)
        ts_usec = int(round((ts - ts_sec) * 1_000_000))
        out += struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame))
        out += frame
    return bytes(out)
