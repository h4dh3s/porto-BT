#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 1: DrillBabyDrill
Independent Solution & Key Verification Script
"""

LevelNames = [
    'California',
    'Ohio',
    'Death Valley',
    'Mexico',
    'The Grand Canyon'
]

def solve():
    # In DrillBabyDrill.py, to avoid hitting boulders, the player's x coordinate
    # at each level must match the level string length: len(LevelNames[current_level]).
    # When hitting a bear at the bottom, bear_sum is multiplied by player.x:
    # bear_sum *= player.x
    # Since multiplication is commutative, the final bear_sum is invariant under random.shuffle:
    bear_sum = 1
    for name in LevelNames:
        bear_sum *= len(name)

    # Flag derivation logic from GenerateFlagText(sum):
    key = bear_sum >> 8
    encoded = "\xd0\xc7\xdf\xdb\xd4\xd0\xd4\xdc\xe3\xdb\xd1\xcd\x9f\xb5\xa7\xa7\xa0\xac\xa3\xb4\x88\xaf\xa6\xaa\xbe\xa8\xe3\xa0\xbe\xff\xb1\xbc\xb9"
    plaintext = []
    for i in range(len(encoded)):
        plaintext.append(chr(ord(encoded[i]) ^ (key + i)))
    flag = ''.join(plaintext)

    print(f"Calculated bear_sum: {bear_sum}")
    print(f"Derived key (sum >> 8): {key}")
    print(f"Decoded Flag: {flag}")
    return flag

if __name__ == '__main__':
    solve()
