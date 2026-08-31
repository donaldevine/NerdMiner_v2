#!/usr/bin/env python3
"""
Probe a BLAKE2b-sia Stratum endpoint (a datum_gateway blake2b fork, or a pool
like PyBLOCK's pool.pyblock.xyz:4445) and check that its wire format matches what
src/blake2b/ expects.

It subscribes, authorises, grabs one mining.notify, rebuilds the work with the
exact firmware algorithm, brute-forces a couple million nonces for the best hash,
and submits it. A well-formed endpoint answers "high-hash" (format OK, nonce just
too weak) rather than an "unknown work" / parse error.

    python tools/blake2b_stratum_probe.py [host] [port] [bech32_address]
"""
import hashlib
import json
import socket
import struct
import sys
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "pool.pyblock.xyz"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 4445
ADDR = sys.argv[3] if len(sys.argv) > 3 else "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BRUTE = 2_000_000

s = socket.create_connection((HOST, PORT), timeout=15)
s.settimeout(10)
buf = b""


def send(o):
    s.sendall((json.dumps(o) + "\n").encode())
    print(">>>", json.dumps(o))


def read(t=6):
    global buf
    out, t0 = [], time.time()
    while time.time() - t0 < t:
        try:
            c = s.recv(8192)
        except socket.timeout:
            break
        if not c:
            break
        buf += c
        while b"\n" in buf:
            ln, buf = buf.split(b"\n", 1)
            if ln.strip():
                print("<<<", ln.decode(errors="replace").strip())
                out.append(json.loads(ln))
    return out


send({"id": 1, "method": "mining.subscribe", "params": ["blake2b-probe"]})
send({"id": 2, "method": "mining.authorize", "params": [ADDR, "x"]})
msgs = read(6)

en1 = job = None
for m in msgs:
    if m.get("id") == 1 and m.get("result"):
        en1 = m["result"][1]
    if m.get("method") == "mining.notify":
        job = m["params"]
if not (en1 and job):
    print("no subscribe result / notify - not a compatible endpoint")
    sys.exit(1)

job_id, prevhash_hex, coinb1_hex = job[0], job[1], job[2]
coinb2, merkle = job[3], job[4]
ntime8 = bytes.fromhex(job[7])

print(f"\nextranonce1={en1}  job_id={job_id}  coinb2={coinb2!r}  merkle={merkle}")
assert len(prevhash_hex) == 64, "prevhash not 32 bytes"
assert coinb2 == "" and merkle == [], "not a BLAKE2b-sia job (coinb2/merkle non-empty)"

prevhash = bytes.fromhex(prevhash_hex)          # already sia_prevhash
commitment = bytes.fromhex(coinb1_hex)[3:35]    # 000000 | commitment | 00000000
en2 = struct.pack("<Q", 1)
en12 = bytes.fromhex(en1) + en2
root = hashlib.blake2b(b"\x00" * 4 + commitment + b"\x00" * 4 + en12, digest_size=32).digest()

best = None
for n in range(BRUTE):
    work = prevhash + struct.pack("<Q", n) + ntime8 + root
    h = hashlib.blake2b(work, digest_size=32).digest()
    if best is None or h < best[1]:
        best = (n, h)
n, h = best
lz = 256 - int.from_bytes(h, "big").bit_length()
print(f"best of {BRUTE}: nonce={n} hash={h.hex()} leading_zero_bits={lz}")

send({"id": 3, "method": "mining.submit",
      "params": [ADDR, job_id, en2.hex(), ntime8.hex(), struct.pack("<Q", n).hex()]})
read(6)
s.close()
