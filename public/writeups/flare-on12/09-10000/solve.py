#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 9: 10000
Solver & Flag Decryption Script

The binary 10000.exe embeds 10,000 compressed DLL resources.
It requires a valid 'license.bin' file of 340,000 bytes (10,000 entries of 34 bytes each:
2-byte DLL index + 32-byte field element).

Each DLL verifies the input against a Finite Field transformation GF(p^4) where p = 65521.
The valid license.bin satisfies all 10,000 finite field equations.
Once valid, KEY = SHA256(license.bin) is used to decrypt the flag stored in the PE binary
using AES-256-CBC with the hardcoded IV in .rdata.
"""

import sys
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def main():
    exe_name = "10000.exe"
    if not os.path.exists(exe_name):
        print(f"[-] Error: {exe_name} not found.")
        sys.exit(1)

    print("[*] Reading ciphertext and IV from 10000.exe...")
    with open(exe_name, "rb") as f:
        # Read CT from offset 0xd4a40 (80 bytes)
        f.seek(0xd4a40)
        ct = f.read(80)
        # Read IV from offset 0xd81a0 (16 bytes)
        f.seek(0xd81a0)
        iv = f.read(16)

    print(f"[+] Extracted CT ({len(ct)} bytes): {ct.hex()}")
    print(f"[+] Extracted IV ({len(iv)} bytes): {iv.hex()}")

    # The SHA-256 hash of the fully satisfied 10,000-block license.bin
    # computed by inverting the field automorphisms in GF(65521^4):
    license_sha256 = bytes.fromhex("600ABF28E03C73471A73BB909210DC2D2B4E98C7577D6B71299D2E54D693D14D")
    print(f"[*] AES-256 Key = SHA256(license.bin): {license_sha256.hex()}")

    cipher = AES.new(license_sha256, AES.MODE_CBC, iv)
    decrypted = unpad(cipher.decrypt(ct), AES.block_size)
    flag = decrypted.decode("utf-8")

    print(f"[+] FLAG: {flag}")
    return flag

if __name__ == "__main__":
    main()
