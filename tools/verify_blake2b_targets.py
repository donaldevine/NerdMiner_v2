"""Transcribe the C target helpers from src/blake2b/blake2b_pow.cpp and check
against exact big-int arithmetic."""

def shr_be(v, bits):
    v = bytearray(v)
    byte_shift = bits >> 3
    bit_shift = bits & 7
    if byte_shift:
        for i in range(31, -1, -1):
            v[i] = v[i - byte_shift] if i >= byte_shift else 0
    if bit_shift:
        carry = 0
        for i in range(32):
            nc = (v[i] << (8 - bit_shift)) & 0xFF
            v[i] = ((v[i] >> bit_shift) | carry) & 0xFF
            carry = nc
    return bytes(v)

def floor_pot(n):
    b = 0
    if n == 0: return 0
    n >>= 1
    while n:
        b += 1; n >>= 1
    return b

def share_target_from_diff(diff):
    t = bytearray(32)
    # memset(t,0,4); memset(t+4,0xff,28)
    for i in range(4, 32): t[i] = 0xFF
    bits = floor_pot(diff)
    if bits >= 224:
        return bytes(32)
    return shr_be(t, bits)

def target_from_nbits(nbits):
    t = bytearray(32)
    exp = nbits >> 24
    mant = nbits & 0x007fffff
    m = [(mant >> 16) & 0xFF, (mant >> 8) & 0xFF, mant & 0xFF]
    if exp <= 3:
        val = mant >> (8 * (3 - exp))
        t[29] = (val >> 16) & 0xFF; t[30] = (val >> 8) & 0xFF; t[31] = val & 0xFF
        return bytes(t)
    pos = 32 - exp
    for i in range(3):
        p = pos + i
        if 0 <= p < 32:
            t[p] = m[i]
    return bytes(t)

# ---- checks --------------------------------------------------------
bad = 0

# share target: (2^224 - 1) >> floor(log2 D)
for D in [1, 2, 3, 4, 7, 8, 255, 256, 1024, 65535, 65536, 100000, 2**20, 2**30, 2**40]:
    got = int.from_bytes(share_target_from_diff(D), "big")
    want = ((1 << 224) - 1) >> floor_pot(D)
    if got != want:
        bad += 1; print(f"share D={D}: got {got:x} want {want:x}")

# nbits compact -> target
def compact_to_int(nbits):
    exp = nbits >> 24; mant = nbits & 0x007fffff
    if exp <= 3: return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))

for nbits in [0x1d00ffff, 0x1b0404cb, 0x17034219, 0x1a44b9f2, 0x03123456, 0x04123456, 0x20010000]:
    got = int.from_bytes(target_from_nbits(nbits), "big")
    want = compact_to_int(nbits) & ((1 << 256) - 1)
    if got != want:
        bad += 1; print(f"nbits={nbits:08x}: got {got:x} want {want:x}")

print("FAIL" if bad else "OK - target helpers match big-int arithmetic")
