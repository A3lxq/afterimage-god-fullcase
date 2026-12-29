#!/usr/bin/env python3
"""
Independent verifier for afterimage-god-fullcase's fullcase.zip.

Deliberately does NOT import generate_artifacts.py, core_writer.py,
or pcap_writer.py -- this re-parses every artifact from scratch with
only the Python standard library:
  - disk/*.txt, application.log: plain regex scanning.
  - memdump.core: a from-scratch ELF (ET_CORE) program-header reader
    (same approach as the Master-tier box's verifier).
  - capture.pcap: a from-scratch classic-libpcap reader that walks
    the global header and every per-packet record, parses the
    Ethernet/IPv4/TCP headers to get at each payload, and tries
    plain extraction plus single-byte-XOR brute force on every TCP
    payload (the real exfil stream decodes to a flag under exactly
    one key; decoy streams don't decode to anything under any key).

This script does not try to automatically identify "the real C2 IP"
the way a player would (that's the point of the box); it just
confirms that all 10 real flags are genuinely recoverable somewhere
across the four artifacts.

Usage:
  python3 verify_artifacts.py <path to fullcase.zip, or a dir it has
                               already been extracted into>
Prints a JSON object {"1": "HLC{...}", ..., "10": "HLC{...}"} with
whichever flags it could recover (dict keys reflect discovery order,
not the generator's flag numbering).
"""
import json
import os
import re
import struct
import sys
import tempfile
import zipfile

FLAG_PREFIX_B = os.environ.get("FLAG_PREFIX", "HLC").encode()
FLAG_RE = re.compile(re.escape(FLAG_PREFIX_B) + rb"\{[0-9a-f]{10}\}")
PT_LOAD = 1


def load_dir(path: str) -> str:
    if os.path.isdir(path):
        return path
    tmpdir = tempfile.mkdtemp(prefix="ai-god-verify-")
    with zipfile.ZipFile(path) as zf:
        zf.extractall(tmpdir)
    return tmpdir


def extract_plain_flags(blob: bytes) -> list[str]:
    return [m.group().decode() for m in FLAG_RE.finditer(blob)]


def brute_force_xor_flags(blob: bytes) -> list[str]:
    found = []
    for key in range(1, 256):
        x = bytes(b ^ key for b in blob)
        for m in FLAG_RE.finditer(x):
            found.append(m.group().decode())
    return found


def parse_core_segments(path: str) -> list[bytes]:
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] != b"\x7fELF":
        return []
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
     e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
     e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
         p_align) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == PT_LOAD:
            segments.append(data[p_offset:p_offset + p_filesz])
    return segments


def parse_pcap_tcp_payloads(path: str) -> list[bytes]:
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 24:
        return []
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xA1B2C3D4:
        return []

    payloads = []
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from("<IIII", data, off)
        off += 16
        frame = data[off:off + incl_len]
        off += incl_len
        if len(frame) < 14:
            continue
        ethertype = struct.unpack_from(">H", frame, 12)[0]
        if ethertype != 0x0800:
            continue
        ip_hdr = frame[14:]
        if len(ip_hdr) < 20:
            continue
        ihl = (ip_hdr[0] & 0x0F) * 4
        proto = ip_hdr[9]
        if proto != 6:  # TCP
            continue
        tcp_hdr = ip_hdr[ihl:]
        if len(tcp_hdr) < 20:
            continue
        data_offset = (tcp_hdr[12] >> 4) * 4
        payload = tcp_hdr[data_offset:]
        if payload:
            payloads.append(payload)
    return payloads


def main(path: str) -> None:
    base = load_dir(path)

    found: list[str] = []

    for name in ("disk/recovered_deleted_file.txt", "disk/forensic_notes.txt", "application.log"):
        fp = os.path.join(base, name)
        if os.path.exists(fp):
            with open(fp, "rb") as fh:
                found.extend(extract_plain_flags(fh.read()))

    core_path = os.path.join(base, "memdump.core")
    if os.path.exists(core_path):
        for seg in parse_core_segments(core_path):
            found.extend(extract_plain_flags(seg))

    pcap_path = os.path.join(base, "capture.pcap")
    if os.path.exists(pcap_path):
        for payload in parse_pcap_tcp_payloads(pcap_path):
            found.extend(extract_plain_flags(payload))
            found.extend(brute_force_xor_flags(payload))

    seen = set()
    deduped = []
    for f in found:
        if f not in seen:
            seen.add(f)
            deduped.append(f)

    result = {str(i + 1): flag for i, flag in enumerate(deduped[:10])}
    print(json.dumps(result))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: verify_artifacts.py <fullcase.zip or extracted dir>", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1])
