#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 2: Project Chimera
Standalone Solution & Key Verification Script (Zero-Knowledge)
"""

import zlib
import marshal
import base64

def rc4(key: bytes, data: bytes) -> bytes:
    """Standard RC4 (ARC4) symmetric stream cipher implementation."""
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

def solve():
    # Step 1: Read and decompress encrypted_sequencer_data from project_chimera.py
    with open('project_chimera.py', 'rb') as f:
        content = f.read()

    ns = {}
    exec('encrypted_sequencer_data = ' + content.decode('latin1').split('encrypted_sequencer_data = ')[1].split('\n\nprint')[0], ns)
    sequencer_code = zlib.decompress(ns['encrypted_sequencer_data'])
    sequencer_code_obj = marshal.loads(sequencer_code)

    # Step 2: Extract encoded_catalyst_strand (Base85 -> zlib -> marshal)
    encoded_catalyst_strand = sequencer_code_obj.co_consts[2]
    compressed_catalyst = base64.b85decode(encoded_catalyst_strand)
    marshalled_genetic_code = zlib.decompress(compressed_catalyst)
    catalyst_code_obj = marshal.loads(marshalled_genetic_code)

    # Step 3: Extract activate_catalyst code object and its constants
    activate_fn = catalyst_code_obj.co_consts[3]
    lead_researcher_sig = activate_fn.co_consts[1]
    encrypted_formula = activate_fn.co_consts[2]

    print(f"Target Lead Researcher Signature (hex): {lead_researcher_sig.hex()}")
    print(f"Encrypted Chimera Formula (hex): {encrypted_formula.hex()}")

    # Step 4: Reverse the signature generator expression
    # Signature formula: sig[i] = username[i] ^ (42 + i)
    # Inversion: username[i] = sig[i] ^ (42 + i)
    username_bytes = bytes([b ^ (42 + i) for i, b in enumerate(lead_researcher_sig)])
    username = username_bytes.decode('utf-8')
    print(f"Recovered Lead Researcher Username: {username}")

    # Step 5: Decrypt the Chimera formula using recovered username as ARC4 key
    decrypted_formula = rc4(username_bytes, encrypted_formula).decode('utf-8')
    print(f"Decoded Flag: {decrypted_formula}")
    return decrypted_formula

if __name__ == '__main__':
    solve()
