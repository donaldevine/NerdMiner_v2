"""Reimplement src/blake2b/nerd_blake2b.c operation-for-operation in Python and
diff against hashlib for many random inputs. Catches transcription errors in the
IV/sigma tables, the G function, rotations, counter handling and the init XOR."""
import hashlib, os, struct

IV = [
 0x6a09e667f3bcc908,0xbb67ae8584caa73b,0x3c6ef372fe94f82b,0xa54ff53a5f1d36f1,
 0x510e527fade682d1,0x9b05688c2b3e6c1f,0x1f83d9abfb41bd6b,0x5be0cd19137e2179,
]
SIGMA = [
 [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
 [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
 [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
 [7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
 [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
 [2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
 [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
 [13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
 [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
 [10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],
 [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
 [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
]
M = (1 << 64) - 1
def rotr(w, c): return ((w >> c) | (w << (64 - c))) & M

def compress(h, t, f, block):
    m = list(struct.unpack("<16Q", block))
    v = h[:] + [IV[0], IV[1], IV[2], IV[3],
                IV[4] ^ t[0], IV[5] ^ t[1], IV[6] ^ f[0], IV[7] ^ f[1]]
    def G(r, i, a, b, c, d):
        v[a] = (v[a] + v[b] + m[SIGMA[r][2*i+0]]) & M
        v[d] = rotr(v[d] ^ v[a], 32)
        v[c] = (v[c] + v[d]) & M
        v[b] = rotr(v[b] ^ v[c], 24)
        v[a] = (v[a] + v[b] + m[SIGMA[r][2*i+1]]) & M
        v[d] = rotr(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & M
        v[b] = rotr(v[b] ^ v[c], 63)
    for r in range(12):
        G(r,0,0,4,8,12); G(r,1,1,5,9,13); G(r,2,2,6,10,14); G(r,3,3,7,11,15)
        G(r,4,0,5,10,15); G(r,5,1,6,11,12); G(r,6,2,7,8,13); G(r,7,3,4,9,14)
    for i in range(8):
        h[i] ^= v[i] ^ v[i + 8]

def nerd_blake2b(data, outlen):
    h = IV[:]
    h[0] ^= (0x01010000 ^ outlen)
    t = [0, 0]; f = [0, 0]
    buf = b""
    # mimic update(): buffer, compress full blocks keeping >0 back, then final pad
    off = 0
    # our usage: single update of len(data)
    inlen = len(data); pos = 0
    left = 0
    if inlen > 128 - left:
        # fill (left==0) -> compress 128, then while inlen>128 compress
        fill = 128 - left
        blk = data[pos:pos+fill]; pos += fill; inlen -= fill
        t[0] = (t[0] + 128) & M; t[1] = (t[1] + (1 if t[0] < 128 else 0)) & M
        compress(h, t, f, blk)
        while inlen > 128:
            blk = data[pos:pos+128]; pos += 128; inlen -= 128
            t[0] = (t[0] + 128) & M; t[1] = (t[1] + (1 if t[0] < 128 else 0)) & M
            compress(h, t, f, blk)
        left = 0
    buf = data[pos:pos+inlen]
    buflen = left + inlen
    # final
    inc = buflen
    t[0] = (t[0] + inc) & M; t[1] = (t[1] + (1 if t[0] < inc else 0)) & M
    f[0] = M
    block = buf + b"\x00" * (128 - buflen)
    compress(h, t, f, block)
    out = b"".join(struct.pack("<Q", x) for x in h)
    return out[:outlen]

bad = 0
for trial in range(4000):
    n = trial % 300
    d = os.urandom(n)
    for outlen in (20, 32, 48, 64):
        got = nerd_blake2b(d, outlen)
        want = hashlib.blake2b(d, digest_size=outlen).digest()
        if got != want:
            bad += 1
            if bad < 5:
                print(f"MISMATCH len={n} outlen={outlen}\n  got  {got.hex()}\n  want {want.hex()}")
print("FAIL" if bad else "OK - nerd_blake2b.c logic matches hashlib for all trials")
