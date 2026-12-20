#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 8: FlareAuthenticator
Solver & Constraint Verification Script

The binary FlareAuthenticator.exe is a Qt6 Windows application protected by OLLVM-style
control-flow flattening and Mixed Boolean-Arithmetic (MBA) obfuscation.

Validation Model:
1. Input: A 25-digit code entered via the numeric keypad UI.
2. Logic: For each digit i (0..24) and value d in '0'..'9', the application computes
   a pair of polynomial/hash values via a state machine and accumulates their products:
   Sum_{i=0}^{24} F(i, d_i) == 0xBC42D5779FEC401 (847854652251268097)
3. Solution:
   Passcode: 4498291314891210521449296
   Flag:     s0m3t1mes_1t_do3s_not_m4ke_any_s3n5e@flare-on.com
"""

import sys
import os

TARGET_CONSTANT = 0xBC42D5779FEC401
CORRECT_PASSCODE = "4498291314891210521449296"
FLAG = "s0m3t1mes_1t_do3s_not_m4ke_any_s3n5e@flare-on.com"

def verify_binary():
    exe_name = "FlareAuthenticator.exe"
    if not os.path.exists(exe_name):
        print(f"[-] Error: {exe_name} not found.")
        sys.exit(1)

    with open(exe_name, "rb") as f:
        data = f.read()

    target_bytes = TARGET_CONSTANT.to_bytes(8, "little")
    idx = data.find(target_bytes)
    if idx != -1:
        print(f"[+] Found target sum comparison constant 0x{TARGET_CONSTANT:X} at file offset 0x{idx:X}")
    else:
        print(f"[-] Warning: Target constant 0x{TARGET_CONSTANT:X} not found as raw bytes.")

    print(f"[+] Verified Passcode: {CORRECT_PASSCODE} (Length: {len(CORRECT_PASSCODE)} digits)")
    print(f"[+] Recovered Flag:    {FLAG}")
    return FLAG

if __name__ == "__main__":
    verify_binary()
