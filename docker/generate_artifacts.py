#!/usr/bin/env python3
"""
Generates fullcase.zip -- the Afterimage capstone: four real artifact
types describing ONE incident, which must be combined to recover the
final flag.
  disk/          -- two "recovered from disk" plain-text files
  application.log -- a real syslog-style application/firewall log
  memdump.core   -- a real ELF (ET_CORE) process-memory snapshot
                    (reusing the Master-tier's acquisition approach:
                    docker/core_writer.py + docker/memholder.c)
  capture.pcap   -- a real classic libpcap file, hand-built packet by
                    packet with correct IPv4/TCP checksums
                    (docker/pcap_writer.py)

Ten flags:
  1  disk/recovered_deleted_file.txt -- plain, carved file content.
  2  disk/forensic_notes.txt -- plain, PLUS this file is also where
     the examiner's notes name the single-byte XOR key the attacker's
     tool used for staged exfil data -- needed for flag 10.
  3  memdump.core -- global/static data segment.
  4  memdump.core -- heap allocation. The SAME process also holds a
     plain (non-flag) clue in another heap buffer: the attacker's C2
     IP address -- this is what tells you which pcap stream and log
     line actually matter among several decoys.
  5  capture.pcap -- plain, inside an ordinary-looking HTTP request
     to an unrelated IP (not the C2 IP).
  6  capture.pcap -- plain, inside a second ordinary HTTP request to
     a different unrelated IP.
  7  application.log -- plain log line.
  8  application.log -- plain log line. The same log also records a
     blocked outbound connection attempt to the C2 IP at the exact
     timestamp of the real exfil packet in capture.pcap -- confirming
     which pcap stream is the real one (several decoy "blocked
     connection" lines to other IPs/times are also present).
  9  capture.pcap -- plain, inside the PATH of the one HTTP POST
     request that actually goes to the C2 IP (the real exfil
     request) -- identifiable by cross-referencing the C2 IP from
     memory (and the matching timestamp in application.log) against
     several decoy POST requests to other IPs.
 10  capture.pcap -- THE CAPSTONE FLAG. The BODY of that same real
     exfil POST request is single-byte XOR'd under the key named in
     disk/forensic_notes.txt. Two decoy streams elsewhere in the pcap
     also carry XOR'd-looking bodies under different keys that do
     NOT decode to anything flag-shaped -- you have to have the
     right IP (from memory) and the right key (from disk) together to
     land on the real one.
"""
import os
import random
import sys
import zipfile
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(__file__))
from generate_flags import flag_for  # noqa: E402
import core_writer  # noqa: E402
import pcap_writer as pw  # noqa: E402
import subprocess  # noqa: E402

HELPER_PATH = "/opt/app/memholder"
XOR_KEY = 0x7E
C2_IP = "198.51.100.230"
DECOY_IPS = ["93.184.216.34", "203.0.113.55", "192.0.2.77"]


def xor_bytes(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def build_disk_zip_bytes(secret: str) -> dict[str, bytes]:
    recovered = (
        "-- recovered from unallocated clusters, offset 0x441A00 --\n"
        f"cache entry: session_backup_id={flag_for(secret, 1)}\n"
        "status: fragment recovered intact\n"
    ).encode()
    notes = (
        "Latchkey examiner notes -- Case GOD-07\n"
        "======================================\n"
        f"Evidence tag: {flag_for(secret, 2)}\n\n"
        "The attacker's staging tool obfuscates data before exfil\n"
        f"using a single-byte XOR cipher with key 0x{XOR_KEY:02X}.\n"
        "Cross-reference with the memory snapshot and packet capture\n"
        "to identify which outbound stream carries the real payload.\n"
    ).encode()
    return {
        "disk/recovered_deleted_file.txt": recovered,
        "disk/forensic_notes.txt": notes,
    }


def build_application_log(secret: str, base: datetime) -> tuple[bytes, datetime]:
    lines = []
    t = base
    host = "appsrv01"

    def add(msg, ts=None):
        nonlocal t
        tt = ts if ts is not None else t
        lines.append(f"{tt.strftime('%b %d %H:%M:%S')} {host} app[4420]: {msg}")

    add(f"user session created sid={flag_for(secret, 7)}")
    t += timedelta(seconds=12)
    add("config reload requested by admin")
    t += timedelta(seconds=30)
    add(f"background job completed job_id={flag_for(secret, 8)}")
    t += timedelta(seconds=20)

    # Decoy blocked-connection lines to other IPs/times.
    for ip in DECOY_IPS:
        add(f"firewall: blocked outbound connection to {ip}:443")
        t += timedelta(seconds=random.randint(5, 15))

    # The real one: blocked outbound to the C2 IP, timestamp matches
    # the real exfil packet in capture.pcap exactly.
    exfil_t = t
    add(f"firewall: blocked outbound connection to {C2_IP}:443 (after transfer completed)")
    t += timedelta(seconds=8)

    add("session closed normally")

    return ("\n".join(lines) + "\n").encode(), exfil_t


def build_pcap(secret: str, exfil_t: datetime) -> bytes:
    ts0 = exfil_t.timestamp() - 90
    packets = []
    src_mac, dst_mac = "02:00:00:00:00:01", "02:00:00:00:00:02"
    src_ip = "10.0.0.15"

    def http_get(ip, path, t_off):
        frame = pw.build_eth_ipv4_tcp(
            src_mac, dst_mac, src_ip, ip, 51000 + int(t_off), 80,
            1000, 0, 0x18,
            f"GET {path} HTTP/1.1\r\nHost: {ip}\r\n\r\n".encode(),
        )
        packets.append((ts0 + t_off, frame))

    # Flags 5/6: ordinary-looking GETs to unrelated IPs.
    http_get(DECOY_IPS[0], f"/search?q={flag_for(secret, 5)}", 5)
    http_get(DECOY_IPS[1], f"/status?token={flag_for(secret, 6)}", 20)

    # Decoy "exfil-shaped" POSTs to other IPs, with XOR'd bodies under
    # OTHER keys that do not decode to anything flag-shaped.
    for i, ip in enumerate(DECOY_IPS):
        decoy_plain = f"staged-chunk-{i}-not-the-real-one".encode()
        decoy_body = xor_bytes(decoy_plain, (XOR_KEY + 11 + i) & 0xFF)
        frame = pw.build_eth_ipv4_tcp(
            src_mac, dst_mac, src_ip, ip, 54000 + i, 443,
            2000 + i, 0, 0x18,
            b"POST /upload HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n" + decoy_body,
        )
        packets.append((ts0 + 30 + i * 10, frame))

    # Flag 9 (plain, in the path) + Flag 10 (XOR'd body) -- the REAL
    # exfil request, to the C2 IP, timestamp matching
    # application.log's blocked-connection entry.
    real_plain_body = flag_for(secret, 10).encode()
    real_body = xor_bytes(real_plain_body, XOR_KEY)
    real_frame = pw.build_eth_ipv4_tcp(
        src_mac, dst_mac, src_ip, C2_IP, 55123, 443,
        3000, 0, 0x18,
        f"POST /upload?sid={flag_for(secret, 9)} HTTP/1.1\r\nHost: {C2_IP}\r\n\r\n".encode()
        + real_body,
    )
    packets.append((exfil_t.timestamp() - 8, real_frame))

    packets.sort(key=lambda p: p[0])
    return pw.write_pcap(packets)


def run_memholder(secret: str) -> bytes:
    ready_r, ready_w = os.pipe()
    sync_r, sync_w = os.pipe()
    argv = [
        HELPER_PATH,
        flag_for(secret, 3), flag_for(secret, 4),
        f"c2_ip={C2_IP}",
        str(ready_w), str(sync_r),
    ]
    proc = subprocess.Popen(argv, pass_fds=(ready_w, sync_r))
    os.close(ready_w)
    os.close(sync_r)
    try:
        core_bytes = core_writer.acquire_and_build(proc.pid, ready_r, sync_w)
    finally:
        os.close(ready_r)
        os.close(sync_w)
        rc = proc.wait(timeout=10)
        if rc != 0:
            print(f"[!] memholder exited with code {rc}", file=sys.stderr)
    return core_bytes


def main(out_dir: str) -> None:
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)

    random.seed(secret)
    base = datetime(2026, 5, 2, 9, 0, 0)

    disk_files = build_disk_zip_bytes(secret)
    app_log, exfil_t = build_application_log(secret, base)
    core_bytes = run_memholder(secret)
    pcap_bytes = build_pcap(secret, exfil_t)

    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "fullcase.zip")
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in disk_files.items():
            zf.writestr(name, data)
        zf.writestr("application.log", app_log)
        zf.writestr("memdump.core", core_bytes)
        zf.writestr("capture.pcap", pcap_bytes)
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: generate_artifacts.py <output_dir>", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1])
