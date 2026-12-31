# afterimage-god-fullcase — live-platform walkthrough

Verified for real on 2026-12-31: provisioned a real per-team instance
through a live `ctf-orchestrator`, downloaded the box's generated
artifact over the network exactly as a player would, and recovered all
10 flags by correlating a real ELF core dump, a real pcap, and a real
log file -- no shortcuts. All 10 flags matched the platform's own
`HMAC-SHA256(team_secret, f"{box_id}:{n}")[:10]` derivation exactly,
confirmed by submitting each one through the real player API and
getting `{"correct": true}` back. No bugs found in this box; both the
core dump (via `core_writer.py`, a real live acquisition of a helper
process's `/proc/<pid>/maps`+`mem`) and the pcap (via `pcap_writer.py`,
correct Ethernet/IPv4/TCP framing) are genuine artifacts, not
simulated/templated blobs.

## Verified chain

```
# The box serves one artifact: fullcase.zip, regenerated fresh at
# container start, containing disk/ files, memdump.core, capture.pcap,
# and application.log -- the whole capstone case in one archive.
curl -o fullcase.zip http://<entry_host>:<entry_port>/artifacts/fullcase.zip
unzip fullcase.zip
```

```
Flag 1  -- disk/recovered_deleted_file.txt, plain text
Flag 2  -- disk/forensic_notes.txt, plain text (also reveals the
           XOR key, 0x7E, needed for flag 10)
Flag 3  -- memdump.core: a string in the small (4096-byte) rw
           PT_LOAD segment -- the process's static/global data page
Flag 4  -- memdump.core: a string in the large (135168-byte) rw
           PT_LOAD segment -- the heap (which also holds a plain,
           non-flag clue: "c2_ip=198.51.100.230")
Flag 5  -- capture.pcap: a GET /search?q=... to a decoy IP
           (93.184.216.34 -- not the real C2)
Flag 6  -- capture.pcap: a GET /status?token=... to another decoy IP
           (203.0.113.55)
Flag 7  -- application.log: "user session created sid=..."
Flag 8  -- application.log: "background job completed job_id=...",
           cross-checked against a matching "blocked outbound to
           198.51.100.230" line at the same timestamp (3 other
           blocked-connection lines to unrelated IPs are decoys)
Flag 9  -- capture.pcap: the one real POST, to 198.51.100.230 (the
           actual C2 IP from flag 4's memory clue, at the timestamp
           from flag 8's log line) -- sid=... in its request path
Flag 10 -- that same POST's request body, single-byte XOR'd with 0x7E
           (from flag 2's forensic_notes.txt). Two decoy POST bodies
           to other IPs are XOR'd under different keys (0x89, 0x8A)
           and correctly never decode to anything flag-shaped.
```

```
# Parse the pcap and core by hand (no scapy needed -- a small
# byte-level IPv4/TCP parser over capture.pcap, and the core's own
# ELF program headers to tell the global-data segment from the heap
# by size, is enough):
python3 parse_pcap.py capture.pcap
python3 parse_core.py memdump.core
```

Every flag value above is `HLC{<10 hex chars>}`, independently
cross-checked against
`hmac.new(team_secret, f"afterimage-god-fullcase:{n}", hashlib.sha256).hexdigest()[:10]`
for the `team_secret` the orchestrator was given at instance-create
time -- confirming a live submission on the real platform accepts
these.

Operational note: submitting all 10 flags back-to-back (the natural
capstone workflow) can trip the platform's 10/60s-per-team submission
rate limit -- a 429 here is expected and just needs a short retry
backoff, not a sign anything is wrong with the box.
