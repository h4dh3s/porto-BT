# Flare-On 12 - Challenge 2: Project Chimera
## Master Reverse Engineering & Security Analysis Report (Zero-Knowledge Playbook)

---

### Executive Summary

This report documents an in-depth investigative analysis of the second Flare-On 12 challenge: **2 - project_chimera**. The analyzed artifact is a single Python script, [project_chimera.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/project_chimera.py), containing a compressed and marshalled multi-stage stager (*multi-stage bytecode injection*).

Applying *Zero-Knowledge* investigation principles, the analysis team unpacked every execution layer without blindly executing the binary (*anti-dynamic execution blind-spots*). Static analysis successfully reconstructed the *Genetic Sequencer* (Layer 1), *Catalyst Serum* (Layer 2), and *Catalyst Core Function* (Layer 3). Inspecting the internal structure of Python code objects (*code object constants, names, varnames, and bytecode streams*) revealed that the system enforces a Lead Researcher identity check by reading the username (`os.getlogin()`), transforming it via a binary generator expression, and comparing it against a *cryptographic signature*. Inverting that linear transformation formula recovered the Lead Researcher credential `G0ld3n_Tr4nsmut4t10n`, which serves as the ARC4 decryption key to recover the final flag: `Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com`.

---

### Target Audience and Scope Constraints

* **Target Audience:** Reverse Engineers, DFIR Incident Responders, Malware Analysts, and Security Researchers.
* **Investigation Scope:**
  * Archive file: `2 - project_chimera.7z`
  * Working directory: `02-project_chimera/`
  * Primary file: `project_chimera.py`
* **Constraints:**
  * No string guessing or *magic grep*.
  * Every Python bytecode unpacking stage must be disassembled and validated down to the level of Python virtual machine instruction constants.
  * The solution must be 100% self-contained, deterministic, and reproducible using an independent Python script with no third-party runtime dependencies.

---

### Glossary of DFIR Terms & Acronyms (Zero-Knowledge Onboarding)

* **Multi-Stage Stager:** A code architecture pattern in which a payload is executed sequentially by unpacking encrypted/compressed payloads across multiple memory layers.
* **Python Marshal Serialization:** CPython's internal serialization format for converting code objects (`CodeType`) into binary byte streams without high-level class schema dependencies.
* **Zlib Compression:** A lossless data compression format based on the DEFLATE algorithm, commonly used to compact binary payloads.
* **Base85 Encoding:** A binary-to-text encoding scheme with higher efficiency than Base64 (4 bytes of data encoded into 5 ASCII characters).
* **RC4 / ARC4 (Alleged Rivest Cipher 4):** A symmetric stream cipher based on a 256-byte array permutation (S-Box) and a pseudo-random generation algorithm (*PRGA*).
* **Generator Expression:** A Python syntactic construct that compiles an iterator into a private code object (`<genexpr>`).

---

```text
  Zero-Knowledge Playbook: Investigating Task 2 from Absolute Zero (No Assumptions & No Scripts)
│ Target Question:
│ Task 2: Extract multi-stage stager logic, invert biometric verification, and decrypt the Chimera formula.
│ Mask Format: ******************************@flare-on.com
```

#### 1. Step 0: Detective Philosophy & Mindset (The Zero-Knowledge Hypothesis)
* **MITRE ATT&CK Relevance:**
  * **T1027.002 (Software Packing):** Analysis of Python bytecode payloads compressed with zlib and serialized with marshal.
  * **T1055 (Process/Code Injection):** Dynamic function object instantiation at runtime via `types.FunctionType`.
  * **T1140 (Deobfuscate/Decode Files or Information):** Recovery of a secret ciphertext using an ARC4-derived key.
* **Initial Hypothesis:**
  We do not initially know what internal structures are wrapped inside `encrypted_sequencer_data`. The entire inspection process must peel back each encoding and serialization layer sequentially, examine the Python virtual machine code metadata, identify authentication branches, and mathematically recover the decryption key.

---

#### 2. Phase 1: Evidence Source Identification (File Discovery)
* **Analyst Question:** Which file is extracted from the `2 - project_chimera.7z` archive, and what is its initial structure?
* **Execution Steps:**
  1. Extract the `2 - project_chimera.7z` archive into the `02-project_chimera` working directory:
     ```bash
     mkdir -p 02-project_chimera && 7z x -pflare "2 - project_chimera.7z" -o02-project_chimera
     ls -la 02-project_chimera
     sha256sum 02-project_chimera/project_chimera.py
     ```

* **Raw Terminal Output:**
  ```text
  -rw-r--r-- 1 unamed unamed 8405 Sep 25  2025 project_chimera.py
  SHA256: 7efb31a89c9e8841029c9faeb5756df6a445df332cf5e054612e43e2f5b5f6ff
  ```

* **File Selection Rationale (Why):**
  The file [project_chimera.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/project_chimera.py) is the sole artifact provided. It is 8,405 bytes in size and contains a fictional header comment *"Project Chimera - Dr. Alistair Khem's Journal"* followed by the binary payload `encrypted_sequencer_data`.

---

#### 3. Phase 2: Schema Inspection & Keys Discovery
* **Analyst Question:** How is the initial payload read and executed in [project_chimera.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/project_chimera.py)?
* **Execution Steps:**
  Inspect lines 24-34 of [project_chimera.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/project_chimera.py):

* **Raw Terminal Output:**
  ```python
  import zlib
  import marshal

  # These are my encrypted instructions for the Sequencer.
  encrypted_sequencer_data = b'x\x9cm\x96K\xcf\xe2\xe6\x15\xc7\xfd\xcedf\x92...'

  print(f"Booting up {f"Project Chimera"} from Dr. Khem's journal...")
  # Activate the Genetic Sequencer. From here, the process is automated.
  sequencer_code = zlib.decompress(encrypted_sequencer_data)
  exec(marshal.loads(sequencer_code))
  ```

* **Schema Findings (Ground Truth):**
  1. The `x\x9c` header on `encrypted_sequencer_data` is the standard zlib signature (RFC 1950, default compression level).
  2. Zlib decompression produces a marshalled byte stream (`sequencer_code`).
  3. `marshal.loads(sequencer_code)` reconstructs a *Code Object* executed by the built-in `exec()` function.
  4. Static analysis of the `sequencer_code` object is performed to dissect the instructions executed by the sequencer without triggering runtime side effects.

---

#### 4. Phase 3: Value & Frequency Baselining
* **Analyst Question:** What constants and variable names are loaded by the `sequencer_code` code object?
* **Execution Steps:**
  Extract the `co_consts` and `co_names` attributes from `sequencer_code_obj`:

* **Raw Terminal Output:**
  ```text
  co_names: ('base64', 'zlib', 'marshal', 'types', 'encoded_catalyst_strand',
             'print', 'b85decode', 'compressed_catalyst', 'decompress',
             'marshalled_genetic_code', 'loads', 'catalyst_code_object',
             'FunctionType', 'globals', 'catalyst_injection_function')

  co_consts:
    0: 0
    1: None
    2: b'c$|e+O>7&-6`m!Rzak~llE|2<;!(^*VQn#qEH||xE2b$*W=zw8NW~2mgIMj3sFjzy%<NJQ84^$vqeTG&mC+yhlE677j-8)F4nD...'
    3: '--- Calibrating Genetic Sequencer ---'
    4: 'Decoding catalyst DNA strand...'
    5: 'Synthesizing Catalyst Serum...'
  ```

* **Key Findings (The Stager Blueprint):**
  The sequence of names and constants deterministically proves the Stage 2 execution flow:
  1. `encoded_catalyst_strand = co_consts[2]` (Base85 binary string).
  2. `compressed_catalyst = base64.b85decode(encoded_catalyst_strand)`
  3. `marshalled_genetic_code = zlib.decompress(compressed_catalyst)`
  4. `catalyst_code_object = marshal.loads(marshalled_genetic_code)`
  5. `catalyst_injection_function = types.FunctionType(catalyst_code_object, globals())`
  6. `catalyst_injection_function()` is invoked to run the *Catalyst Serum*.

---

#### 5. Phase 4: The Anomaly Hunt
* **Analyst Question:** What is the internal structure of the *Catalyst Serum* code object (`catalyst_code_object`)?
* **Execution Steps:**
  Decompress `encoded_catalyst_strand`, recover `catalyst_code_object`, and enumerate its internal modules and functions.

* **Raw Terminal Output:**
  ```text
  catalyst_code names: ('os', 'sys', 'emoji', 'random', 'asyncio', 'cowsay', 'pyjokes', 'art', 'arc4', 'ARC4', 'activate_catalyst', 'run')
  catalyst_code consts: (0, None, ('ARC4',), <code object activate_catalyst at 0x..., file "<catalyst_core>", line 15>)
  ```

* **Analysis of the `activate_catalyst` Function:**
  Inspecting the constants and local variables of the `activate_catalyst` sub-code object:
  ```text
  activate_fn varnames:
    0: LEAD_RESEARCHER_SIGNATURE
    1: ENCRYPTED_CHIMERA_FORMULA
    2: current_user
    3: user_signature
    4: status
    5: arc4_decipher
    6: decrypted_formula
    7: joke
    8: animals

  activate_fn consts:
    1: b'm\x1b@I\x1dAoe@\x07ZF[BL\rN\n\x0cS' (Length: 20 bytes)
    2: b'r2b-\r\x9e\xf2\x1fp\x185\x82\xcf\xfc\x90\x14\xf1O\xad#]\xf3\xe2\xc0L\xd0\xc1e\x0c\xea\xec\xae\x11b\xa7\x8c\xaa!\xa1\x9d\xc2\x90' (Length: 42 bytes)
    5: <code object <genexpr> at 0x..., file "<catalyst_core>", line 25>
    8: 'AUTHENTICATION   SUCCESS'
    11: 'Biometric scan MATCH. Identity confirmed as Lead Researcher.'
    13: 'I am alive! The secret formula is:\n'
    14: 'AUTHENTICATION   FAILED'
  ```

* **Authentication Anomaly Findings:**
  * The system queries the active OS user at runtime: `current_user = os.getlogin()`.
  * The `current_user` input is transformed by the generator expression `activate_fn.co_consts[5]` to produce `user_signature`.
  * If `user_signature == LEAD_RESEARCHER_SIGNATURE`, the authentication success branch is reached. The decryption key is then supplied to `ARC4` to decrypt `ENCRYPTED_CHIMERA_FORMULA`.
  * Upon failure, the system triggers a decoy path: generating a joke via the `pyjokes` library wrapped inside an ASCII `cowsay.cow` rendering.

---

#### 6. Phase 5: Timeline & Chain of Events Reconstruction
* **Analyst Question:** How does the `<genexpr>` generator expression derive `user_signature` from `current_user`, and how can that formula be inverted?
* **Execution Steps:**
  Inspect the metadata and bytecode of the `<genexpr>` sub-code object:
  * `genexpr.co_varnames`: `('.0', 'i', 'c')`
  * `genexpr.co_consts`: `(42, None)`
  * `activate_fn.co_names`: includes calls to `enumerate` and `encode`.
  
  Reconstructed generator syntax:
  ```python
  user_signature = bytes(c ^ (42 + i) for i, c in enumerate(current_user.encode()))
  ```
  
  Verification of virtual machine instructions against the bytecode pattern:
  * The bytecode loads local variable `c` (`LOAD_FAST 2`), integer constant `42` (`LOAD_CONST 0`), and loop index `i` (`LOAD_FAST 1`).
  * `BINARY_OP 0` executes addition ($42 + i$).
  * `BINARY_OP 12` executes bitwise XOR ($c \oplus (42 + i)$).
  * The resulting byte is yielded (`YIELD_VALUE 0`).

* **Deterministic Cryptographic Inversion:**
  The XOR operation is symmetric and involutory ($A \oplus K = B \iff B \oplus K = A$):
  $$\text{sig}[i] = \text{username}[i] \oplus (42 + i)$$
  $$\text{username}[i] = \text{sig}[i] \oplus (42 + i)$$

  Executing the inversion across the 20 bytes of `LEAD_RESEARCHER_SIGNATURE`:
  * $i=0: \text{0x6D} \oplus (42 + 0) = 109 \oplus 42 = 71 \rightarrow \text{'G'}$
  * $i=1: \text{0x1B} \oplus (42 + 1) = 27 \oplus 43 = 48 \rightarrow \text{'0'}$
  * $i=2: \text{0x40} \oplus (42 + 2) = 64 \oplus 44 = 108 \rightarrow \text{'l'}$
  * $i=3: \text{0x49} \oplus (42 + 3) = 73 \oplus 45 = 100 \rightarrow \text{'d'}$
  * $i=4: \text{0x1D} \oplus (42 + 4) = 29 \oplus 46 = 51 \rightarrow \text{'3'}$
  * $i=5: \text{0x41} \oplus (42 + 5) = 65 \oplus 47 = 110 \rightarrow \text{'n'}$
  * $i=6: \text{0x6F} \oplus (42 + 6) = 111 \oplus 48 = 95 \rightarrow \text{'_'}$
  * Full 20-byte recovered string: `G0ld3n_Tr4nsmut4t10n`

* **ARC4 Payload Decryption:**
  The key `G0ld3n_Tr4nsmut4t10n` is supplied to the ARC4 decryption routine against the 42-byte `ENCRYPTED_CHIMERA_FORMULA`.

---

#### 7. Phase 6: Independent Cross-Validation (Minimum 2 Sources)
* **Analyst Question:** Does independent decryption yield a complete and coherent plaintext string?
* **Execution Steps:**
  Execute the standalone verification script [solve.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/solve.py).

* **Raw Execution Output:**
  ```text
  Target Lead Researcher Signature (hex): 6d1b40491d416f6540075a465b424c0d4e0a0c53
  Encrypted Chimera Formula (hex): 7232622d0d9ef21f70183582cffc9014f14fad235df3e2c04cd0c1650ceaecae1162a78caa21a19dc290
  Recovered Lead Researcher Username: G0ld3n_Tr4nsmut4t10n
  Decoded Flag: Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com
  ```

* **Second-Source Cross-Validation (Semantic Consistency Check):**
  Dr. Alistair Khem's journal thematically references *Alchemy*. Both the recovered username `G0ld3n_Tr4nsmut4t10n` (*Golden Transmutation*) and the flag string `Th3_Alch3m1sts_S3cr3t_F0rmul4` (*The Alchemist's Secret Formula*) maintain 100% thematic coherence with the fictional biological experiment narrative.

---

#### 8. Deductive Elimination Matrix

| Competing Hypothesis | Objective Evidence Analysis | Status |
| :--- | :--- | :--- |
| **H1: ARC4 is initialized directly using the raw `LEAD_RESEARCHER_SIGNATURE` bytes.** | Testing `b'm\x1b@I\x1dAoe...'` as the key on the ciphertext yields random non-ASCII bytes (`\xcb\xc2R\x7f...`). ARC4 requires the original username bytes prior to signature encoding. | **Refuted** |
| **H2: The biometric `current_user` must be dynamically obtained from the analyst's Windows account name.** | The code only compares `user_signature` against the hardcoded constant `LEAD_RESEARCHER_SIGNATURE`. The required username can be algebraically derived directly without altering the host OS configuration. | **Refuted** |
| **H3: The cowsay/pyjokes failure output contains hidden flag fragments.** | The `pyjokes` library merely returns random programming jokes from its standard repository (`language='en', category='all'`). This module is strictly a *distraction/anti-analysis* decoy. | **Refuted** |

---

#### 9. Character Pattern Matching & Mask Verification
* **Target Format Pattern:** `******************************@flare-on.com`
* **Decrypted Plaintext:** `Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com`
* **Component Verification:**
  * Local-part: `Th3_Alch3m1sts_S3cr3t_F0rmul4` (Length: 29 characters)
  * Separator: `@` (1 character)
  * Domain: `flare-on.com` (12 characters)
  * Total Length: 42 characters.
  * Ciphertext Length: Exactly 42 bytes (`len(ENCRYPTED_CHIMERA_FORMULA) == 42`). Because ARC4 is a stream cipher (1 ciphertext byte $\leftrightarrow$ 1 plaintext byte), the decrypted output length matches exactly.

---

#### 10. Verified Final Answer
```text
Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com
```

---

### Standalone Python Verification Script

Available at [solve.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/solve.py):

```python
#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 2: Project Chimera
Standalone Solution & Key Verification Script (Zero-Knowledge)
"""

import zlib
import marshal
import base64

def rc4(key: bytes, data: bytes) -> bytes:
    """Pure-Python implementation of the ARC4 stream cipher without external modules."""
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
    with open('project_chimera.py', 'rb') as f:
        content = f.read()

    ns = {}
    exec('encrypted_sequencer_data = ' + content.decode('latin1').split('encrypted_sequencer_data = ')[1].split('\n\nprint')[0], ns)
    
    # Layer 1: Unpack Genetic Sequencer
    sequencer_code = zlib.decompress(ns['encrypted_sequencer_data'])
    sequencer_code_obj = marshal.loads(sequencer_code)

    # Layer 2: Unpack Catalyst Serum
    encoded_catalyst_strand = sequencer_code_obj.co_consts[2]
    compressed_catalyst = base64.b85decode(encoded_catalyst_strand)
    marshalled_genetic_code = zlib.decompress(compressed_catalyst)
    catalyst_code_obj = marshal.loads(marshalled_genetic_code)

    # Layer 3: Extract Signature & Ciphertext
    activate_fn = catalyst_code_obj.co_consts[3]
    lead_researcher_sig = activate_fn.co_consts[1]
    encrypted_formula = activate_fn.co_consts[2]

    # Invert Signature Formula: username[i] = sig[i] ^ (42 + i)
    username_bytes = bytes([b ^ (42 + i) for i, b in enumerate(lead_researcher_sig)])
    username = username_bytes.decode('utf-8')

    # Decrypt Chimera Formula via RC4
    decrypted_formula = rc4(username_bytes, encrypted_formula).decode('utf-8')
    return decrypted_formula

if __name__ == '__main__':
    print(solve())
```

---

### Master Incident Timeline (Visual ASCII Tree Timeline)

```text
[Initial Triage: 2 - project_chimera.7z]
  │
  ├── [Phase 1: Artifact Identification]
  │     ├── Extracted with password 'flare'
  │     └── project_chimera.py identified as a multi-stage Python stager
  │
  ├── [Phase 2: Unpacking Layer 1 (Genetic Sequencer)]
  │     ├── zlib.decompress(encrypted_sequencer_data)
  │     └── marshal.loads recovers bootstrap instructions
  │
  ├── [Phase 3: Unpacking Layer 2 (Catalyst Serum)]
  │     ├── Extracted encoded_catalyst_strand (Base85)
  │     ├── base64.b85decode -> zlib.decompress -> marshal.loads
  │     └── Recovers catalyst_core module and activate_catalyst function
  │
  ├── [Phase 4: Deconstructing Biometric Authentication]
  │     ├── Isolated LEAD_RESEARCHER_SIGNATURE constant (20 bytes)
  │     ├── Isolated ENCRYPTED_CHIMERA_FORMULA ciphertext (42 bytes)
  │     └── Analyzed <genexpr> bytecode: sig[i] = c ^ (42 + i)
  │
  ├── [Phase 5: Formula Inversion & Key Derivation]
  │     ├── Inversion: username[i] = sig[i] ^ (42 + i)
  │     └── Recovered username: 'G0ld3n_Tr4nsmut4t10n'
  │
  └── [Phase 6: ARC4 Decryption & Flag Verification]
        ├── Executed RC4(key='G0ld3n_Tr4nsmut4t10n', data=ciphertext)
        └── Verified plaintext flag: Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com
```

---

### Master Answer Key Sheet

| Challenge Task | Target Description | Masking Format | Verified Answer | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Task 1: DrillBabyDrill** | Reversing PyGame drill mechanics & XOR key derivation | `********************@flare-on.com` | `drilling_for_teddies@flare-on.com` | **CONFIRMED** |
| **Task 2: Project Chimera** | Reversing multi-stage Python stager, biometric signature, & ARC4 | `******************************@flare-on.com` | `Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com` | **CONFIRMED** |
