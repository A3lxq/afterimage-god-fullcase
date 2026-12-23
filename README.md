# Afterimage -- The Full Case

![banner](banner.jpeg)

**Difficulty: God tier.** The eighth and final tier in **Afterimage**,
a digital-forensics-and-incident-response game -- following Latchkey
Forensics' consultants through one case file per tier. Each box hands
you artifacts to analyse, never a service to break into.

**This box is forensics only -- there is no live target.** Download
`fullcase.zip`, a genuine multi-artifact collection: two files
"recovered from disk," a real syslog-style `application.log`, a real
ELF (`ET_CORE`) `memdump.core` process-memory snapshot, and a real
classic-libpcap `capture.pcap`. No single artifact tells the whole
story.

> See [`STORY.md`](STORY.md) for the case file.

## The flag chain

All 10 flags are genuinely recoverable from the four shipped
artifacts -- no decoys are shaped like the flag format, so anything
matching `HLC{xxxxxxxxxx}` is real and counts.

1. `disk/recovered_deleted_file.txt` -- plain.
2. `disk/forensic_notes.txt` -- plain. This file **also names the
   single-byte XOR key** the attacker's exfil tool used -- you'll
   need it for #10.
3-4. `memdump.core` -- global/static data and a heap allocation.
   The same process **also holds a plain clue in memory**: the
   attacker's C2 IP address -- not a flag itself, but what tells
   you which pcap stream and log line actually matter.
5-6. `capture.pcap` -- two ordinary-looking HTTP requests to
   unrelated IPs.
7-8. `application.log` -- two plain log lines. The log also records
   a blocked outbound connection to the C2 IP at the **exact**
   timestamp of the real exfil packet in `capture.pcap` (several
   decoy "blocked connection" entries to other IPs are also
   present).
9. `capture.pcap` -- plain, in the path of the one POST request
   that actually goes to the C2 IP (several decoy POSTs to other
   IPs look just as suspicious until you check the destination).
10. **The capstone.** The body of that same real exfil POST request
    is single-byte XOR'd under the key named in
    `disk/forensic_notes.txt`. Two decoy streams elsewhere in the
    capture are *also* XOR'd, under different keys, and do not
    decode to anything flag-shaped -- you need the right IP (from
    memory) and the right key (from disk) together to land on the
    real one.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source, which
the orchestrator pulls in as a git submodule under its own
`boxes-src/afterimage-god-fullcase/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/afterimage-god-fullcase:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/afterimage-god-fullcase:latest
```

Then download and work through it:
```bash
curl -O http://<host>:5000/artifacts/fullcase.zip
unzip fullcase.zip
grep HLC disk/*.txt application.log
strings memdump.core | grep -E "HLC|c2_ip"
tcpdump -r capture.pcap -A
```

## A note on how this file was built

`memdump.core` reuses the Master-tier box's real process-memory
acquisition approach (`docker/core_writer.py` + `docker/memholder.c`
-- see that box's README for the full rationale). `capture.pcap` is
produced by a from-scratch classic-libpcap writer
(`docker/pcap_writer.py`) that hand-builds real Ethernet/IPv4/TCP
frames with correct checksums -- every build is parsed independently
by `tcpdump` (checksums confirmed `(correct)`) and `scapy` before
being shipped.

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- There is no live target in this box. Nothing here needs to be scanned,
  logged into, or attacked -- analyse the four artifacts in
  `fullcase.zip` together.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
