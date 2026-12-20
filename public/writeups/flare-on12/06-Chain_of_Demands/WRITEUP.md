# Zero-Knowledge Playbook: Flare-On 12 - Challenge 6 (Chain of Demands)

```text
  Zero-Knowledge Playbook: Investigating Task 06 from Absolute Zero (No Assumptions & No Scripts)
│ Target Question:
│ Task 06: Decrypt the chat messages in Chain of Demands to recover the threat actor's flag email
│ Format Mask: ************************ (24 characters: W3b3_i5_Gr8@flare-on.com)
```

---

## 1. Step 0: Detective Philosophy & Mindset (The Zero-Knowledge Hypothesis)

In digital forensics and ransomware incident response, threat operators frequently rely on dedicated communication channels (chat clients) to deliver ransom demands (*chain of demands*). To evade interception, actors may implement layered cryptographic protocols (*defense-in-depth*), even integrating Web3 / Ethereum smart contracts as *cryptographic oracles*.

Analyst's initial hypothesis:
- The target `chat_client` is an encrypted chat application wrapping cryptographic logic backed by smart contracts (Sepolia testnet) and local encryption.
- The chat history file (`chat_log.json`) contains a sequence of messages, some encrypted with an initial mode (`LCG-XOR`) and others with an advanced mode (`RSA`).
- Cryptographic implementation flaws (such as reconstructing LCG parameters from consecutive outputs or factoring a multi-prime RSA modulus via a deterministic PRNG) must be proven mathematically without guessing keys.

---

## 2. Phase 1: Evidence Source Identification (File Discovery)

### Analyst Question
What file is provided in this challenge, and what is the format of its execution package?

### Execution Steps
```bash
file chat_client
ls -lh chat_client
```

### Raw Terminal Output
```text
chat_client: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=81544629ae0a32249a48b0bc5134fb7b1455adea, stripped
-rw-r--r-- 1 unamed unamed 31M Sep 25  2025 chat_client
```

### Rationale for File Selection (Why)
The file `chat_client` is 31 MB in size. Binary signature inspection reveals the presence of PyInstaller magic bytes (`MEI\x0c\x0b\n\x0b\x0e` at offset `0x1e86b1f`), indicating that this ELF binary is a bundled Python executable.

---

## 3. Phase 2: Schema Inspection & Keys Discovery

### Analyst Question
What is the internal structure of the PyInstaller package, and what script artifacts are contained inside it?

### Execution Steps
Extracting the PyInstaller bundle using `pyinstxtractor.py` produces the `chat_client_extracted/` directory:
```text
- challenge_to_compile.pyc  (Chat application entry point)
- chat_log.json             (Encrypted conversation transaction log)
- public.pem                (2048-bit RSA public key)
```

Inspecting `chat_log.json`:
- Messages 0 through 6: `LCG-XOR` mode, containing `conversation_time`, `plaintext`, and a 32-byte hexadecimal `ciphertext` field.
- Messages 7 and 8: `RSA` mode, with `plaintext` set to `[ENCRYPTED]` and a 256-byte ciphertext.

---

## 4. Phase 3: Value & Frequency Baselining

### Analyst Question
How are the `LCG-XOR` and `RSA` encryption architectures implemented in the `challenge_to_compile.pyc` bytecode?

### Execution Steps
Decompiling the bytecode using `pycdc` and analyzing the EVM bytecode of the `SmartContracts`, `LCGOracle`, and `TripleXOROracle` classes:

1. **EVM Contract: `LCGOracle`:**
   - Exposes the function `nextVal(multiplier, increment, modulus, currentState, counter)`.
   - EVM logic:
     $$\text{nextVal} = \begin{cases} \text{currentState} & \text{if } \text{counter} = 0 \\ (m \times \text{currentState} + c) \pmod{n_{\text{mod}}} & \text{if } \text{counter} > 0 \end{cases}$$
2. **EVM Contract: `TripleXOROracle`:**
   - Exposes the function `encrypt(prime_from_lcg, conversation_time, plaintext)`.
   - EVM logic uses two `XOR` instructions (opcode `0x18 0x18`):
     $$\text{ciphertext} = \text{state} \oplus \text{time\_bytes32} \oplus \text{plaintext\_bytes32}$$
3. **Operational Flaw (Known-Plaintext Attack):**
   - Because messages 0 through 6 openly record `plaintext`, `conversation_time`, and `ciphertext` in `chat_log.json`, the internal LCG states $x_i$ can be recovered directly:
     $$x_i = \text{ciphertext}_i \oplus \text{time\_bytes32}_i \oplus \text{plaintext\_bytes32}_i$$

---

## 5. Phase 4: The Anomaly Hunt

### Analyst Question
How can the mathematical LCG parameters ($n_{\text{mod}}$, $m$, $c$) be recovered from the leaked sequence of states?

### Execution Steps
From messages 0 through 6, 7 consecutive 256-bit LCG states ($x_0, x_1, \dots, x_6$) are obtained:
$$x_0 = \text{0xa151de1d76f12318fe16e8cd1c1678fd3b0a752eca163a7261a7e2510184bbe9}$$
$$x_1 = \text{0x6dd058f178f1f7d4ea32bff17d747c1e0715865b21358418e67f94163513eae0}$$
$$x_2 = \text{0x9d977c2708ce9d171e72d6f04c13e643c988aa5ab29b5499c93df112687c8c77}$$
$$\dots$$

Define the differences $d_i = x_{i+1} - x_i$. Since $d_{i+1} \equiv m \cdot d_i \pmod{n_{\text{mod}}}$, it follows that:
$$t_i = d_{i+1} \cdot d_{i-1} - d_i^2 \equiv 0 \pmod{n_{\text{mod}}}$$

By computing the Greatest Common Divisor (GCD) of the difference determinants:
$$n_{\text{mod}} = \gcd(t_1, t_2, t_3, t_4)$$

### Raw Terminal Output
```text
Modulus n_mod = 0xdab91d7e460d1c607dff2c152c9ca857ce2e317172850612dbb9fe38234aece1 (256 bits, isPrime=True)
Multiplier m  = 0x1919337810cc2fd68946430da81d00e60868547d33f321740f1b988b0db20c72
Increment c   = 0x8708c5a5e5b369da11c7a68f0acac5211b040eb6b121bce5897496cf392b6c1b
[+] All 7 recovered LCG states verified deterministically!
```

---

## 6. Phase 5: Timeline & Chain of Events Reconstruction

### Analyst Question
How does the generation of the `public.pem` RSA key depend on the LCG parameters, and how is the modulus $N$ factored?

### Mathematical Causality Reconstruction
1. The `generate_rsa_key_from_lcg` function instantiates a new LCG with parameters $(m, c, n_{\text{mod}})$ and initial seed $\text{seed\_hash} = x_0$.
2. The program generates 256-bit prime candidates using the LCG and selects the **first 8 primes** that pass the `isPrime(candidate)` test:
   - $p_1 = \text{0xa151de1d76f12318fe16e8cd1c1678fd3b0a752eca163a7261a7e2510184bbe9}$
   - $p_2 = \text{0xb0028a8dd01b6d7e76ac89a11a8dd49e9c44ea08ed0f2b856982d37667d95fed}$
   - $p_3 = \text{0xa6b0388650b40ddc160c59aadf60f7fa39dddff124ac4a2fd6d29d27ee3d17f1}$
   - $p_4 = \text{0x8ae64b5e07a0990aafa7b36e4606d1277c403e89a7c00bf6c39ce18bc0023ed9}$
   - $p_5 = \text{0x9a52f9a8d2276327a368c6df5360cdd43016537847ffad092cb9303eb00fb123}$
   - $p_6 = \text{0x975366179f91f62c247d8ea1ebe3622810855f23f4a5a8163491cd3c05db7ac9}$
   - $p_7 = \text{0xb723c8470645ac7f61f882c2306723a2001e0a48f04cf03904903d7585e0e70d}$
   - $p_8 = \text{0xc44d8066725ff53c7fe28811d0b00e344c4351a86434cb781e97788a9ff8a07d}$
3. The RSA modulus in `public.pem` is the product of these eight primes:
   $$N = \prod_{i=1}^{8} p_i$$
   Verification: multiplying all 8 primes yields an $N$ value 100% identical to $N$ in `public.pem`.
4. Euler's totient function:
   $$\phi(N) = \prod_{i=1}^{8} (p_i - 1)$$
5. Private exponent $d$:
   $$d = e^{-1} \pmod{\phi(N)}, \quad \text{where } e = 65537$$

---

## 7. Phase 6: Independent Cross-Validation (Minimum 2 Sources)

### Source 1: Decryption of Messages 7 & 8
Decrypting the ciphertexts of messages 7 and 8 using the recovered private exponent $d$:
```bash
python3 solve.py
```
```text
[+] Msg 7 Plaintext: Actually what's your email?
[+] Msg 8 Plaintext: It's W3b3_i5_Gr8@flare-on.com
```

### Source 2: Contextual Dialogue Confirmation & Flag Format
The question in Message 7 (*"Actually what's your email?"*) is answered directly and coherently in Message 8 (*"It's W3b3_i5_Gr8@flare-on.com"*). The revealed email address concludes the ransom demand conversation and conforms to Flare-On conventions.

---

## 8. Competing Hypotheses Elimination (Self-Red-Team Pass & Refutation)

| Competing Hypothesis | Basis of Testing | Definitive Reason for Rejection |
|---|---|---|
| The 2048-bit RSA modulus can be factored directly with ECM / CADO-NFS | General integer factorization complexity | The modulus $N$ consists of 8 256-bit prime factors. Without reconstructing the PRNG (LCG), blind factorization would require prohibitive and inefficient computation. |
| RSA messages use standard OAEP padding | Inspection of `process_message` implementation | Encryption uses raw modular exponentiation (textbook RSA: $c = m^e \pmod{N}$) with little-endian serialization and no OAEP padding. |
| LCG parameters can be guessed from hostname / platform | Testing `platform.node()` hashing | The build system's hostname is unknown; LCG values must be recovered purely from the 7 leaked ciphertexts. |

---

## 9. Character Pattern Matching & Mask Verification

- **Flag Value:** `W3b3_i5_Gr8@flare-on.com`
- **Character Count:**
  - Prefix: `W3b3_i5_Gr8` = 11 characters
  - Domain: `@flare-on.com` = 13 characters
  - Total = **24 characters**
- **Format Mask:** `************************` (Exactly 24 characters)

---

## 10. Verified Final Answer

```text
W3b3_i5_Gr8@flare-on.com
```
