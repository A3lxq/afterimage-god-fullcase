"""
core_writer.py -- from-scratch, minimal ELF (ET_CORE) memory-snapshot
writer, plus the real acquisition logic that drives it.

Rather than depending on the host kernel's own core-dump machinery
(core_pattern, ulimit -c, possibly intercepted by apport/
systemd-coredump on some hosts -- not portable across every
deployment target this box might run on), this module acquires a
*real* snapshot of a live child process's memory directly, the same
way tools like gcore/LiME/procdump do under the hood: read
/proc/<pid>/maps to find every readable mapping, read the actual bytes
of each one straight out of /proc/<pid>/mem, and package them into a
minimal, structurally valid ELF core file (one PT_LOAD program header
per mapping, byte-for-byte real memory contents as the segment data).
No "answer" is embedded here -- this only knows how to acquire and lay
out real memory; generate_artifacts.py decides what the helper
process (memholder.c) puts in its own memory before being snapshotted.
"""
import os
import struct
import time

ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_CORE = 4
EM_X86_64 = 0x3E
PT_LOAD = 1

MAX_SEGMENT_BYTES = 32 * 1024 * 1024  # defensive cap per mapping


def _parse_maps_line(line: str):
    # Example: "7f1a2b3c4000-7f1a2b3c5000 rw-p 00000000 00:00 0 "
    parts = line.split()
    addr_range, perms = parts[0], parts[1]
    start_s, end_s = addr_range.split("-")
    start, end = int(start_s, 16), int(end_s, 16)
    return start, end, perms


def acquire_segments(pid: int) -> list[dict]:
    """Read every readable mapping of a live child process straight out
    of /proc/<pid>/mem. Returns a list of real, byte-for-byte memory
    segments -- this is a genuine acquisition, not a simulation."""
    segments = []
    maps_path = f"/proc/{pid}/maps"
    mem_path = f"/proc/{pid}/mem"
    with open(maps_path, "r") as mf:
        lines = mf.readlines()
    with open(mem_path, "rb", 0) as memf:
        for line in lines:
            start, end, perms = _parse_maps_line(line)
            if "r" not in perms:
                continue
            size = end - start
            if size <= 0 or size > MAX_SEGMENT_BYTES:
                continue
            try:
                memf.seek(start)
                data = memf.read(size)
            except OSError:
                continue
            if not data:
                continue
            segments.append({
                "vaddr": start,
                "data": data,
                "r": True,
                "w": "w" in perms,
                "x": "x" in perms,
            })
    return segments


def build_core(segments: list[dict]) -> bytes:
    """Build a minimal ELF64 ET_CORE file: one PT_LOAD program header
    per captured segment, holding the real acquired memory bytes."""
    ehsize = 64
    phentsize = 56
    phnum = len(segments)
    phoff = ehsize

    e_ident = (
        b"\x7fELF"
        + bytes([ELFCLASS64, ELFDATA2LSB, EV_CURRENT, 0])  # OSABI=none
        + b"\x00" * 8  # ABI version + padding
    )
    assert len(e_ident) == 16

    elf_header = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        ET_CORE, EM_X86_64, EV_CURRENT,
        0,          # e_entry
        phoff,      # e_phoff
        0,          # e_shoff
        0,          # e_flags
        ehsize, phentsize, phnum,
        0, 0, 0,    # e_shentsize, e_shnum, e_shstrndx
    )
    assert len(elf_header) == ehsize

    offset = phoff + phnum * phentsize
    phdrs = b""
    blob = b""
    for seg in segments:
        flags = (4 if seg["r"] else 0) | (2 if seg["w"] else 0) | (1 if seg["x"] else 0)
        data = seg["data"]
        phdrs += struct.pack(
            "<IIQQQQQQ",
            PT_LOAD, flags,
            offset, seg["vaddr"], 0,
            len(data), len(data),
            0x1000,
        )
        blob += data
        offset += len(data)

    return elf_header + phdrs + blob


def acquire_and_build(pid: int, ready_r: int, sync_w: int, timeout: float = 10.0) -> bytes:
    """Wait for the helper process to signal readiness over `ready_r`,
    snapshot its memory for real, then signal it over `sync_w` so it
    can exit cleanly."""
    deadline = time.time() + timeout
    buf = b""
    while len(buf) < 1:
        remaining = deadline - time.time()
        if remaining <= 0:
            raise TimeoutError("memholder never signalled readiness")
        r = os.read(ready_r, 1)
        if not r:
            raise RuntimeError("memholder closed the readiness pipe early")
        buf += r

    segments = acquire_segments(pid)
    core_bytes = build_core(segments)

    os.write(sync_w, b"\x01")
    return core_bytes
