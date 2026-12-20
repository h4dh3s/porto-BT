#!/usr/bin/env python3
"""
Standalone Reproducible Static Decryptor for Stage-6 LegionLoader (Satacom / CurlyGate)
Case: 2026-12-19_clickfix_framextv
Target: stage6_final_malware.exe (SHA-256: 63256d30bae07111b89ce4f97479f39ead4cb7911cd0ff836b770f247f33ec07)

Capabilities:
1. Decrypts captured live C2 beacon (POST /nfront.php) via RC4 (0x140037ca0, key @ 0x140076490, len=31).
2. Extracts and decrypts all 20 RC4-encrypted configuration strings across 3 tables (0x140076c50, 0x140076dc0, 0x140076f00).
3. Decrypts embedded 6,640-byte Stage-7 Chrome App-Bound Encryption (ABE) bypass shellcode (0x140073c40) via custom 48-round Feistel cipher (0x140038300).
"""
import base64
import os
import hashlib
import pefile
import struct
import sys

SAMPLE_PATH = os.environ.get("STAGE6_SAMPLE", "./stage6_final_malware.exe")
CAPTURED_BEACON_B64 = (
    "XP2jojQmcYT114LXEDBqWRMuXlkYU/K0T7PJRvQNgkhF7+xBRw8XIEiG4CRcXZSi"
    "G49TnfaNLG5R4TUmJFlbFH6yGWmY3ZpePjligFjpz48/re0nA62YRCjqG5R0LA9U"
    "4NBM2z3ndRlpH05fZ3Awo95YHb7HwQynyBCa1jqzTFygo1te38XtRHILcoo="
)


def rc4(buf: bytes, key: bytes) -> bytes:
    """Matches Stage-6 function 0x140037ca0 (standard RC4 with dead-code opaque predicates)."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray(len(buf))
    for idx, b in enumerate(buf):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def decrypt_feistel_38300(buf: bytes, key16: bytes) -> bytes:
    """Matches Stage-6 function 0x140038300 (48-round 64-bit Feistel block cipher)."""
    out = bytearray(buf)
    k = struct.unpack("<4I", key16)
    for i in range(0, len(out), 8):
        l_word, r_word = struct.unpack_from("<II", out, i)
        for r in range(47, -1, -1):
            tmp = l_word
            t = (l_word + (((l_word << 6) & 0xFFFFFFFF) ^ (l_word >> 8))) & 0xFFFFFFFF
            r_word = (r_word - ((t + k[r % 4] + r) & 0xFFFFFFFF)) & 0xFFFFFFFF
            l_word = r_word
            r_word = tmp
        struct.pack_into("<II", out, i, l_word, r_word)
    return bytes(out)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else SAMPLE_PATH
    data = open(path, "rb").read()
    pe = pefile.PE(data=data)
    base = pe.OPTIONAL_HEADER.ImageBase

    def read_va(va: int, length: int) -> bytes:
        off = pe.get_offset_from_rva(va - base)
        return data[off : off + length]

    # 1. C2 Beacon decryption
    c2_key = read_va(0x140076490, 0x1F)
    beacon_pt = rc4(base64.b64decode(CAPTURED_BEACON_B64), c2_key)
    print("[+] C2 RC4 Key (0x140076490, 31 bytes):", c2_key.hex())
    print("[+] Decrypted Live C2 Beacon (POST /nfront.php):")
    print(beacon_pt.decode("utf-8"))

    # 2. Config string tables
    tables = [
        (0x140076C50, [0x140076DA0, 0x140076C38, 0x140076C38, 0x140076C28, 0x140076DB0, 0x140076DB0, 0x140076DB0, 0x140076DB0]),
        (0x140076DC0, [0x140076ED8] * 10),
        (0x140076F00, [0x140076EE8] * 2),
    ]
    print("\n[+] Decrypted Configuration Strings:")
    for table_va, key_vas in tables:
        count = struct.unpack("<I", read_va(table_va, 4))[0]
        meta = read_va(table_va + 4, count * 8)
        cur = table_va + 4 + count * 8
        print(f"  Table {hex(table_va)} ({count} entries):")
        for idx in range(count):
            flag, length = struct.unpack_from("<II", meta, idx * 8)
            blob = read_va(cur, length)
            cur += length
            key = read_va(key_vas[idx], 16)
            pt = rc4(blob, key).rstrip(b"\x00").decode("utf-8", errors="replace")
            print(f"    [{idx:2d}] key={hex(key_vas[idx])} -> {pt}")

    # 3. Stage-7 Chrome ABE Bypass Shellcode
    abe_key = read_va(0x140073C28, 16)
    abe_sc = decrypt_feistel_38300(read_va(0x140073C40, 0x19F0), abe_key)
    print(f"\n[+] Stage-7 Chrome ABE Shellcode (0x140073C40, {len(abe_sc)} B):")
    print(f"    Feistel Key (0x140073C28): {abe_key.hex()}")
    print(f"    SHA-256: {hashlib.sha256(abe_sc).hexdigest()}")


if __name__ == "__main__":
    main()
