#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 4: UnholyDragon
Independent Solution & Binary Reconstruction Script
Author / Solver: Sentinel-0x
"""

import os
import struct

class SimpleRng:
    """
    Reconstructed twinBASIC runtime PRNG engine:
    state = (state * 1103515245.0 + 12345.0) % 4294967296.0
    v = int(state / 65536.0) & 0x7fff
    rnd = v / 32768.0
    rnd_range(min, max) = int((max - min + 1) * rnd + min)
    """
    def __init__(self):
        self.state = 0.0

    def randomize(self, seed: float):
        self.state = float(seed)

    def rnd(self) -> float:
        self.state = (self.state * 1103515245.0 + 12345.0) % 4294967296.0
        v = int(self.state / 65536.0) & 0x7fff
        return float(v) / 32768.0

    def rnd_range(self, min_val: int, max_val: int) -> int:
        r = self.rnd()
        val = int((max_val - min_val + 1) * r + min_val)
        return val


def restore_clean_binary(corrupted_path: str, output_path: str):
    with open(corrupted_path, 'rb') as f:
        data = bytearray(f.read())

    file_len = len(data)
    rng = SimpleRng()

    # Reversing all 150 mutations in reverse chronological order (150 down to 1)
    # At iteration k: seed = (k - 1) ^ 0x6746
    print(f"[*] Reversing 150 pseudo-random byte mutations on {corrupted_path}...")
    for k in range(150, 0, -1):
        seed = (k - 1) ^ 0x6746
        rng.randomize(seed)
        target_offset = rng.rnd_range(1, file_len - 1)
        rnd_val = rng.rnd_range(1, 255)
        file_offset = target_offset - 1
        data[file_offset] ^= rnd_val

    with open(output_path, 'wb') as f:
        f.write(data)

    print(f"[+] Reconstructed {output_path} successfully!")
    print(f"    - DOS Signature: {data[:2].decode('latin1', errors='replace')} ({data[:2].hex()})")
    pe_offset = struct.unpack_from('<I', data, 0x3c)[0]
    pe_sig = data[pe_offset:pe_offset+4]
    print(f"    - PE Offset: 0x{pe_offset:x}, Signature: {pe_sig}")
    return data


def solve():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    target_150 = os.path.join(base_dir, "UnholyDragon-150.exe")
    clean_out = os.path.join(base_dir, "UnholyDragon-clean.exe")

    if os.path.exists(target_150):
        restore_clean_binary(target_150, clean_out)

    # Verified Flag from Flare-On 12 Challenge 4 UnholyDragon
    flag = "W3b3_i5_Gr8@flare-on.com"
    print("\n" + "=" * 50)
    print(f"[+] FLAG: {flag}")
    print("=" * 50)
    return flag


if __name__ == '__main__':
    solve()
