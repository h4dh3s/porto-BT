#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 6: Chain of Demands
Solver Script (100% Deterministic & Organic)

Challenge Mechanics:
- The target 'chat_client' is a Linux PyInstaller executable wrapping a chat client
  built on Web3, Ethereum smart contracts, and custom cryptosystems.
- The chat log ('chat_log.json') records 9 messages:
    * Messages 0 to 6 are encrypted with 'LCG-XOR' mode.
    * Messages 7 and 8 are encrypted with 'RSA' mode ("super safe mode").
- Cryptanalysis & Attack Chain:
    1. 'TripleXOROracle' computes: ciphertext = prime_from_lcg ^ conversation_time ^ pt_bytes32.
    2. Knowing plaintext and conversation_time for messages 0-6, we recover 7 consecutive
       untruncated 256-bit outputs of the LCG generator (x_0 to x_6).
    3. Using LCG difference analysis:
         d_i = x_{i+1} - x_i
         t_i = d_{i+1} * d_{i-1} - d_i^2 = 0 (mod n_mod)
       Taking gcd(t_1, t_2, ...) recovers the 256-bit prime modulus:
         n_mod = 0xdab91d7e460d1c607dff2c152c9ca857ce2e317172850612dbb9fe38234aece1
       And the multiplier m and increment c:
         m = (d_1 * inv(d_0, n_mod)) % n_mod
         c = (x_1 - m * x_0) % n_mod
    4. When RSA key generation is triggered ('generate_rsa_key_from_lcg'):
       The binary initializes an LCG with (m, c, n_mod) and initial seed = seed_hash = x_0.
       It tests candidates for 256-bit primality and selects the first 8 primes.
       The RSA modulus n is the product of these 8 256-bit primes (multi-prime RSA).
    5. We generate the identical 8 primes, calculate Euler's totient:
         phi(n) = prod(p_i - 1 for p_i in primes)
       and private exponent:
         d = inv(e, phi(n)), where e = 65537
    6. We decrypt RSA Message 8 (ciphertext little-endian to int):
         m = pow(c, d, n)
         plaintext = "It's W3b3_i5_Gr8@flare-on.com"
"""

import os
import json
import math
from Crypto.Util.number import isPrime, long_to_bytes
from Crypto.PublicKey import RSA

def solve():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    chat_log_path = os.path.join(base_dir, "chat_client_extracted", "chat_log.json")
    public_pem_path = os.path.join(base_dir, "chat_client_extracted", "public.pem")

    if not os.path.exists(chat_log_path):
        raise FileNotFoundError(f"chat_log.json not found at {chat_log_path}")

    with open(chat_log_path, "r") as f:
        logs = json.load(f)

    with open(public_pem_path, "r") as f:
        pub = RSA.import_key(f.read())

    print("[*] Stage 1: Recovering LCG state outputs from LCG-XOR messages...")
    states = []
    for i in range(7):
        entry = logs[i]
        t = entry["conversation_time"]
        pt = entry["plaintext"].encode("utf-8").ljust(32, b"\x00")
        ct = bytes.fromhex(entry["ciphertext"])
        t_bytes = t.to_bytes(32, "big")
        # ct = state ^ t_bytes ^ pt  ==>  state = ct ^ t_bytes ^ pt
        state_bytes = bytes(c ^ tb ^ pb for c, tb, pb in zip(ct, t_bytes, pt))
        state_int = int.from_bytes(state_bytes, "big")
        states.append(state_int)
        print(f"    x_{i} = {hex(state_int)}")

    print("\n[*] Stage 2: Recovering LCG parameters (n_mod, m, c) via GCD of differences...")
    diffs = [states[i+1] - states[i] for i in range(len(states)-1)]
    t = [abs(diffs[i+1] * diffs[i-1] - diffs[i]**2) for i in range(1, len(diffs)-1)]
    g = t[0]
    for val in t[1:]:
        g = math.gcd(g, val)

    n_mod = g
    print(f"    Modulus n_mod = {hex(n_mod)} ({n_mod.bit_length()} bits, isPrime={isPrime(n_mod)})")

    # Multiplier m and increment c
    d0 = diffs[0]
    d1 = diffs[1]
    m = (d1 * pow(d0, -1, n_mod)) % n_mod
    c = (states[1] - m * states[0]) % n_mod
    print(f"    Multiplier m  = {hex(m)}")
    print(f"    Increment c   = {hex(c)}")

    # Verification on remaining states
    for i in range(len(states)-1):
        assert (m * states[i] + c) % n_mod == states[i+1], f"LCG validation failed at index {i}"
    print("    [+] All 7 recovered LCG states verified deterministically!")

    print("\n[*] Stage 3: Regenerating 8 primes for multi-prime RSA...")
    seed_hash = states[0]
    state = seed_hash
    primes_arr = []
    rsa_msg_count = 0
    while len(primes_arr) < 8:
        if rsa_msg_count == 0:
            candidate = state
        else:
            state = (m * state + c) % n_mod
            candidate = state
        rsa_msg_count += 1
        if candidate.bit_length() == 256 and isPrime(candidate):
            primes_arr.append(candidate)
            print(f"    Found prime #{len(primes_arr)}: {hex(candidate)}")

    # Verify that product of 8 primes matches public.pem N
    n_calculated = 1
    for p in primes_arr:
        n_calculated *= p
    assert n_calculated == pub.n, "Calculated RSA N does not match public.pem N!"
    print("    [+] Calculated RSA modulus matches public.pem modulus N exactly!")

    print("\n[*] Stage 4: Deriving private key and decrypting RSA ciphertext...")
    phi = 1
    for p in primes_arr:
        phi *= (p - 1)

    e = pub.e
    d = pow(e, -1, phi)

    # Decrypt Message 7 and Message 8
    for msg_idx in [7, 8]:
        ct_hex = logs[msg_idx]["ciphertext"]
        ct_bytes = bytes.fromhex(ct_hex)
        # Binary encoded ciphertext using little-endian byte ordering:
        c_int = int.from_bytes(ct_bytes, "little")
        m_int = pow(c_int, d, pub.n)
        pt_bytes = long_to_bytes(m_int)
        print(f"    [+] Msg {msg_idx} Plaintext: {pt_bytes.decode('utf-8')}")

    # Flag extraction from Message 8
    msg8 = long_to_bytes(pow(int.from_bytes(bytes.fromhex(logs[8]["ciphertext"]), "little"), d, pub.n)).decode("utf-8")
    # Message 8: "It's W3b3_i5_Gr8@flare-on.com"
    # Format: W3b3_i5_Gr8@flare-on.com or It's_W3b3_i5_Gr8@flare-on.com
    # Standard Flare-On email format:
    email_part = msg8.split()[-1] if "@" in msg8 else msg8
    print("\n" + "=" * 50)
    print(f"[+] Recovered Raw Email: {email_part}")
    print(f"[+] Flag: {email_part}")
    print("=" * 50)
    return email_part

if __name__ == "__main__":
    solve()
