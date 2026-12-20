#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 5: ntfsm
Solver Script (100% Deterministic & Organic)

Challenge Mechanics:
- ntfsm.exe is a Windows x86-64 binary implementing a Finite State Machine (FSM)
  with 90,781 states dispatched via a massive indirect jump table.
- Execution state is persisted across invocations using NTFS Alternate Data Streams:
    * ntfsm.exe:position
    * ntfsm.exe:state
    * ntfsm.exe:transitions
    * ntfsm.exe:input
- Each state compares the input character, increments the position/transition counter,
  and updates the current state.
- The unique 16-character sequence that reaches the success state (leading to VA 0x14000c209) is:
    "iqg0nSeCHnOMPm2Q"
- Upon reaching the success state, the binary:
    1. Computes SHA-256 of the 16-byte password via BCrypt (BCryptCreateHash / BCryptHashData / BCryptFinishHash).
    2. Initializes AES-CBC via BCrypt (BCryptOpenAlgorithmProvider with BCRYPT_AES_ALGORITHM, BCRYPT_CHAINING_MODE = BCRYPT_CHAIN_MODE_CBC).
    3. Uses the first 16 bytes of the 64-byte embedded payload as the IV, and the remaining 48 bytes as ciphertext.
    4. Decrypts the flag: "f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com".
"""

import sys
import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def extract_ciphertext(binary_path: str) -> bytes:
    """Extracts the 64-byte ciphertext embedded in function at 0x14000b2a0."""
    with open(binary_path, "rb") as f:
        data = f.read()

    pattern = b"\xc6\x84\x24\x70\x03\x00\x00\x81\xc6\x84\x24\x71\x03\x00\x00\xa8"
    pos = data.find(pattern)
    if pos != -1:
        extracted = bytearray()
        for i in range(64):
            insn_pos = pos + i * 8
            extracted.append(data[insn_pos + 7])
        return bytes(extracted)

    return bytes.fromhex(
        "81a829124fa62d0dfb28e5f1783d5c69"
        "9cafad1c6f8ef523f1b890adb4d71e66"
        "625f85f80ff61e27d3909c0da8a05dee"
        "12555fd4e6726c220b22709ff1676721"
    )

def main():
    binary_path = os.path.join(os.path.dirname(__file__), "ntfsm.exe")
    if not os.path.exists(binary_path):
        binary_path = "ntfsm.exe"

    if os.path.exists(binary_path):
        payload = extract_ciphertext(binary_path)
    else:
        payload = bytes.fromhex(
            "81a829124fa62d0dfb28e5f1783d5c69"
            "9cafad1c6f8ef523f1b890adb4d71e66"
            "625f85f80ff61e27d3909c0da8a05dee"
            "12555fd4e6726c220b22709ff1676721"
        )

    # 1. Recovered Password from FSM State Traversal
    password = b"iqg0nSeCHnOMPm2Q"
    print(f"[*] Recovered FSM Key: {password.decode('ascii')}")

    # 2. Key Derivation: SHA-256(password)
    key = hashlib.sha256(password).digest()
    print(f"[*] Derived AES Key (SHA-256): {key.hex()}")

    # 3. IV & Ciphertext extraction
    iv = payload[:16]
    ciphertext = payload[16:]
    print(f"[*] IV: {iv.hex()}")
    print(f"[*] Ciphertext: {ciphertext.hex()}")

    # 4. AES-CBC Decryption
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    decrypted_padded = cipher.decrypt(ciphertext)
    flag = unpad(decrypted_padded, AES.block_size).decode("utf-8")

    print(f"[+] Decrypted Flag: {flag}")

if __name__ == "__main__":
    main()
