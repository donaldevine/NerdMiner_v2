#!/usr/bin/env python3
"""
Reference implementation of the BLAKE2b-Bitcoin (btc-blake2b / Knots pow_hf_blake2b)
*miner-side* proof-of-work, as spoken over Sia-style Stratum v1 by the
innerhat-dev/datum_gateway fork.

This mirrors, byte for byte, the miner-relevant paths of:
  - Knots  src/primitives/block.cpp  CBlockHeader::GetHash()   (header v2 branch)
  - datum_gateway  src/datum_pow.c    datum_blake2b_* helpers
  - datum_gateway  src/datum_stratum.c  send_mining_notify / client_mining_submit

It is used to:
  * document the algorithm precisely (see docs/BLAKE2B_MINING.md)
  * generate the on-device self-test vectors in src/blake2b/blake2b_selftest.cpp

Nothing here talks to the network. Run:  python tools/blake2b_pow_ref.py
"""

import hashlib
import struct

# --------------------------------------------------------------------------
# primitives
# --------------------------------------------------------------------------

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def blake2b_256(b: bytes) -> bytes:
    # standard BLAKE2b, 32-byte digest, no key / salt / personalisation.
    # matches Knots blake2b_nokey(out,32,...) and libsodium
    # crypto_generichash_blake2b(out,32,in,len,NULL,0)
    return hashlib.blake2b(b, digest_size=32).digest()

def sha256_tagged(tag: str, data: bytes) -> bytes:
    """BIP-340 style tagged hash but with SHA-256:  SHA256( t || t || data )
    where t = SHA256(tag).  (Knots TaggedHash / datum_sha256_tagged.)"""
    t = sha256(tag.encode())
    return sha256(t + t + data)

def rev32(b: bytes) -> bytes:
    return b[::-1]

# --------------------------------------------------------------------------
# job-level values (computed by the gateway, delivered in mining.notify)
# --------------------------------------------------------------------------

def sia_prevhash(prevhash_internal_be: bytes) -> bytes:
    """work[0:32].  datum_blake2b_sia_prevhash().
    prevhash_internal_be = the template's previousblockhash as 32 raw bytes
    in Bitcoin 'internal' order (same order Core prints, big-endian display).
    On the wire (notify param 2) the gateway already sends THIS value, hex."""
    out = bytearray(sha256_tagged("Bitcoin prevblock header, hashed", rev32(prevhash_internal_be)))
    out[0:6] = b"\x00" * 6
    return bytes(out)

def header_commitment(version: int, prevhash_internal_be: bytes, height: int,
                      merkle_root: bytes, time_on_wire: int, nbits: int,
                      txcount: int, flags: int, xor_key_mask_clear_bits: int,
                      xor_key16: bytes, rhs32: bytes) -> bytes:
    """The 'commitment' embedded (bytes 3..35) in the Sia coinb1 notify param.
    datum_blake2b_header_commitment() == Knots H1 (119 bytes) then H2 hook."""
    xor_key_hash = sha256_tagged("Bitcoin block hash PoW XOR key", xor_key16)
    h1 = b"".join([
        struct.pack("<I", version | 0x80000000),
        rev32(prevhash_internal_be),
        struct.pack("<I", height & 0xFFFFFFFF),
        merkle_root,
        struct.pack("<I", time_on_wire),
        b"\x00",
        struct.pack("<I", nbits),
        struct.pack("<I", txcount & 0xFFFFFFFF),
        bytes([flags]),
        bytes([xor_key_mask_clear_bits]),
        xor_key_hash,
    ])
    assert len(h1) == 119, len(h1)
    h1_hash = sha256_tagged("Bitcoin block header 1", h1)
    h2 = h1_hash + b"\x00" * 32 + rhs32
    assert len(h2) == 96
    return sha256_tagged("Merge-mining hook", h2)

# --------------------------------------------------------------------------
# per-connection / per-share values (miner side)
# --------------------------------------------------------------------------

def hasher_extranonce(extranonce1_hex: str, extranonce2: bytes) -> bytes:
    """12 bytes.  extranonce_bin = <sid bytes (4)> || <extranonce2 (8)>.
    The gateway derives the first 4 bytes as pk_u32le(buf, byteswap(sid)),
    which is exactly the extranonce1 hex string decoded to bytes."""
    e1 = bytes.fromhex(extranonce1_hex)
    assert len(e1) == 4, "extranonce1 must be 4 bytes (8 hex chars)"
    assert len(extranonce2) == 8, "extranonce2 must be 8 bytes"
    return e1 + extranonce2

def work_root(commitment32: bytes, extranonce12: bytes) -> bytes:
    """work[48:80].  datum_blake2b_work_root() -> blake2b256 of the 52-byte leaf:
       00 00 00 00 | commitment(32) | 00 00 00 00 | extranonce(12)"""
    leaf = b"\x00" * 4 + commitment32 + b"\x00" * 4 + extranonce12
    assert len(leaf) == 52
    return blake2b_256(leaf)

def build_work(sia_prevhash32: bytes, nonce8: bytes, ntime8: bytes, root32: bytes) -> bytes:
    assert len(sia_prevhash32) == 32 and len(nonce8) == 8 and len(ntime8) == 8 and len(root32) == 32
    return sia_prevhash32 + nonce8 + ntime8 + root32   # 80 bytes

def pow_hash_be(work80: bytes) -> bytes:
    """Consensus PoW hash as a big-endian number's bytes (xor mask = 0 for a
    pooled miner, which never knows xor_key).  datum_blake2b_pow_hash_le()
    stores blake2b(work)[::-1]; comparing that as little-endian == comparing
    blake2b(work) as big-endian, which is what we return here."""
    assert len(work80) == 80
    return blake2b_256(work80)          # compare as int.from_bytes(.., 'big')

# --------------------------------------------------------------------------
# targets / difficulty
# --------------------------------------------------------------------------

def floor_pot(n: int) -> int:
    """datum_gateway floorPoT(): index of the highest set bit (log2 floor)."""
    if n <= 0:
        return 0
    return n.bit_length() - 1

def share_target_int(diff_int: int) -> int:
    """mining.set_difficulty sends an integer D.  Share target =
       (2**224 - 1) >> floorPoT(D)   (datum_blake2b_share_target)."""
    bits = floor_pot(diff_int)
    return (( (1 << 224) - 1) >> bits)

def nbits_to_target_int(nbits: int) -> int:
    exp = nbits >> 24
    mant = nbits & 0x007fffff
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))

def approx_share_difficulty(h_be: bytes) -> float:
    """Monotone display metric consistent with the pool's target scale:
       diff ~= 2**224 / hashvalue."""
    v = int.from_bytes(h_be, "big")
    if v == 0:
        return float("inf")
    return (1 << 224) / v

# --------------------------------------------------------------------------
# end-to-end (one share attempt)
# --------------------------------------------------------------------------

def mine_one(notify, extranonce1_hex, extranonce2, nonce8, ntime8_override=None):
    """notify: dict with keys prevhash(32B), coinb1(39B), nbits(int)."""
    commitment = notify["coinb1"][3:35]
    en12 = hasher_extranonce(extranonce1_hex, extranonce2)
    root = work_root(commitment, en12)
    ntime8 = ntime8_override if ntime8_override is not None else notify["ntime8"]
    work = build_work(notify["prevhash"], nonce8, ntime8, root)
    h = pow_hash_be(work)
    return {
        "commitment": commitment, "extranonce12": en12, "work_root": root,
        "work": work, "pow_hash_be": h,
        "share_diff": approx_share_difficulty(h),
    }

# --------------------------------------------------------------------------
# self-test vectors  (printed as C for src/blake2b/blake2b_selftest.cpp)
# --------------------------------------------------------------------------

def _c_bytes(b: bytes) -> str:
    return "{" + ",".join(f"0x{x:02x}" for x in b) + "}"

def emit_vectors():
    # RFC 7693 appendix A: BLAKE2b-512("abc")
    v512 = hashlib.blake2b(b"abc").hexdigest()
    # BLAKE2b-256("abc") - cross-checkable with `b2sum -l 256` / python
    v256 = blake2b_256(b"abc").hex()

    print(f"// BLAKE2b-512(\"abc\") = {v512}")
    print(f"// BLAKE2b-256(\"abc\") = {v256}")
    print(f"// sha256_tagged(\"Merge-mining hook\", 96*0x00) = {sha256_tagged('Merge-mining hook', b'\\x00'*96).hex()}")

    # a full deterministic PoW vector (arbitrary but fixed inputs)
    prevhash_be = bytes(range(0, 32))          # 00 01 02 ... 1f
    merkle_root = bytes(range(32, 64))         # 20 21 22 ... 3f
    notify = {
        "prevhash": sia_prevhash(prevhash_be),
        "coinb1": (b"\x00\x00\x00"
                   + header_commitment(
                       version=0x20000000,
                       prevhash_internal_be=prevhash_be,
                       height=961640,
                       merkle_root=merkle_root,
                       time_on_wire=0x66D0F0F0,
                       nbits=0x17034219,
                       txcount=1,
                       flags=0,
                       xor_key_mask_clear_bits=0,
                       xor_key16=b"\x00" * 16,
                       rhs32=b"\x00" * 32)
                   + b"\x00\x00\x00\x00"),
        "ntime8": struct.pack("<I", 0) + struct.pack("<I", 0x66D0F0F0),
        "nbits": 0x17034219,
    }
    r = mine_one(notify, "1a2b3c4d", bytes.fromhex("0000000000000001"),
                 struct.pack("<Q", 0x0000000000000000))

    b2b256_abc = blake2b_256(b"abc")
    b2b512_abc = hashlib.blake2b(b"abc").digest()
    comm_audit = header_commitment(0x20000000, prevhash_be, 961640, merkle_root,
                                   0x66D0F0F0, 0x17034219, 1, 0, 0,
                                   b"\x00" * 16, b"\x00" * 32)
    sia_pv = sia_prevhash(prevhash_be)
    tgt_nbits = nbits_to_target_int(0x1d00ffff).to_bytes(32, "big")
    tgt_diff = share_target_int(65536).to_bytes(32, "big")

    print()
    print("// ==== generated by tools/blake2b_pow_ref.py - do not edit ====")
    print(f"static const uint8_t TV_B2B256_ABC[32] = {_c_bytes(b2b256_abc)};")
    print(f"static const uint8_t TV_B2B512_ABC[64] = {_c_bytes(b2b512_abc)};")
    print(f"static const uint8_t TV_SIA_PREVHASH[32] = {_c_bytes(sia_pv)};")
    print(f"static const uint8_t TV_COMMITMENT[32]   = {_c_bytes(comm_audit)};")
    print(f"static const uint8_t TV_TGT_NBITS_1d00ffff[32] = {_c_bytes(tgt_nbits)};")
    print(f"static const uint8_t TV_TGT_DIFF_65536[32]     = {_c_bytes(tgt_diff)};")
    print(f"static const uint8_t TV_PREVHASH_INTERNAL_BE[32] = {_c_bytes(prevhash_be)};")
    print(f"static const uint8_t TV_MERKLE_ROOT[32]  = {_c_bytes(merkle_root)};")
    print(f"static const uint8_t TV_COINB1[39]       = {_c_bytes(notify['coinb1'])};")
    print(f"static const char    TV_EXTRANONCE1[]    = \"1a2b3c4d\";")
    print(f"static const uint8_t TV_EN12[12]         = {_c_bytes(r['extranonce12'])};")
    print(f"static const uint8_t TV_WORKROOT[32]     = {_c_bytes(r['work_root'])};")
    print(f"static const uint8_t TV_NONCE8[8]        = {_c_bytes(struct.pack('<Q', 0))};")
    print(f"static const uint8_t TV_NTIME8[8]        = {_c_bytes(notify['ntime8'])};")
    print(f"static const uint8_t TV_WORK80[80]       = {_c_bytes(r['work'])};")
    print(f"static const uint8_t TV_POWHASH_BE[32]   = {_c_bytes(r['pow_hash_be'])};")
    print(f"// approx share difficulty = {r['share_diff']:.6g}")


if __name__ == "__main__":
    emit_vectors()
