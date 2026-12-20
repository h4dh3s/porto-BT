# Technical Addendum: Stage-6 LegionLoader Deep Cryptographic Reverse Engineering & Embedded Stage-7 Chrome ABE Bypass Shellcode

**Case ID:** `CASE-2026-12-19-CLICKFIX-FRAMEXTV`  
**Target Binary:** `stage6_final_malware.exe` (SHA-256: `63256d30bae07111b89ce4f97479f39ead4cb7911cd0ff836b770f247f33ec07`)  
**Standalone Reproduction Script:** [re_stage6_decryptor.py](writeups/clickfix-framextv-legionloader/re_stage6_decryptor.py)  
**Analytic Confidence (ICD 203):** **High Confidence** (all algorithms verified by deterministic byte-for-byte decryption of live C2 traffic, all 20 config strings, and the embedded Stage-7 shellcode)

---

## 1. Epistemic Verification: Refuting the `capa` HC-128 Heuristic False Positive

During initial automated static triage, `capa` reported `encrypt data using HC-128 (C0027.006)`. Following Sentinel-0x *Epistemic Skepticism & Tool Distrust* principles, manual x64 disassembly of the `.text` cryptographic region (`0x140037ca0..0x140038eb6`) proved:

- **Function `0x140038420`** (size `0x526` bytes) references the 64-word FIPS 180-4 **SHA-256** round constant table `K[0..63]` at **`0x1400771c0`** (`0x428a2f98...`) and implements standard SHA-256 `sigma0`, `sigma1`, `Sigma0`, and `Sigma1` via `shr`/`shl` instruction pairs (`7/18/3`, `17/19/10`, `2/13/22`, `6/11/25`).
- **Root Cause of `capa` False Positive:** The HC-128 stream cipher specification reuses SHA-256's exact `sigma0` and `sigma1` bit-rotation formulas (`f1`/`f2`). `capa` matched SHA-256's message schedule expansion as HC-128. No HC-128 512-entry `P`/`Q` state tables exist anywhere in the binary.
- **Actual Cryptographic Primitives Verified in `stage6_final_malware.exe`:**
  1. **RC4 (`0x140037ca0`)** — Standard 256-byte KSA/PRGA RC4 wrapped in anti-analysis dead-code opaque predicates (`cmp dword ptr [rsp+0x290], 0x8888` and `0x74747` guarding unreachable Win32 API calls). Used for C2 traffic encryption/decryption and all 20 encrypted configuration strings.
  2. **Custom 48-Round 64-Bit Feistel Block Cipher (`0x140038300`)** — Used to decrypt the embedded 6,640-byte Stage-7 Chrome App-Bound Encryption bypass shellcode.
  3. **SHA-256 (`0x140038420`, `0x14003897f`, `0x140038a20`, `0x140038b90`)** — Standard FIPS 180-4 SHA-256 hashing.

---

## 2. Live Captured C2 Beacon Decryption (`POST /nfront.php`)

Call site `0x140003c09` (alongside `0x14000424a` and `0x140004780`) passes the formatted victim check-in JSON buffer to `0x140037ca0` (RC4) with a hardcoded **31-byte key** stored at **`0x140076490`**:

- **RC4 Key (Hex, 31 bytes):** `10dda87d124c6c60368b7b814dad0279c3c7f03e86d58df8d9458523b24ea1`
- **Captured Live Beacon (Base64, 188 chars -> 140 bytes raw):**
  `XP2jojQmcYT114LXEDBqWRMuXlkYU/K0T7PJRvQNgkhF7+xBRw8XIEiG4CRcXZSiG49TnfaNLG5R4TUmJFlbFH6yGWmY3ZpePjligFjpz48/re0nA62YRCjqG5R0LA9U4NBM2z3ndRlpH05fZ3Awo95YHb7HwQynyBCa1jqzTFygo1te38XtRHILcoo=`
- **Verbatim Decrypted Plaintext JSON (140 bytes):**
  ```json
  {
      "44EFF14D": "Windows 10.0.19045",
      "23811AAC": "C7070664",
      "34585126": 3639706137,
      "998012F2": "0",
      "A17BA684": false
  }
  ```
- **Field Analysis ([ANALYST INTERPRETATION]):**
  - `"44EFF14D"`: Exact victim Windows OS build (`Windows 10.0.19045`, matching `DESKTOP-HS743MH`).
  - `"23811AAC"`: 8-hex-char bot/campaign identifier (`C7070664`).
  - `"34585126"`: 32-bit unsigned integer host/hardware fingerprint (`3639706137` / `0xD8F189D9`).
  - `"998012F2"`: Status / stage flag (`"0"`).
  - `"A17BA684"`: Boolean flag (`false`, privilege/elevation or Chrome ABE extraction status).

---

## 3. Complete Decryption of All 20 Configuration Strings (`0x14003c290` / `0x14003c550`)

Stage-6 stores encrypted strings in three structured tables (`uint32 count`, followed by `count` pairs of `(uint32 flag=4, uint32 len)`, followed by concatenated RC4 ciphertexts decrypted on demand by `0x14003c550` with 16-byte keys):

| Table VA | Index | Key VA (16-Byte Key Hex) | Decrypted String | Operational Significance |
| :--- | :--- | :--- | :--- | :--- |
| `0x140076c50` | 0 | `0x140076da0` (`ed42f3cd9b1e281004aca2cbd42796cd`) | `Content-Type: application/x-www-form-urlencoded` | HTTP POST header |
| `0x140076c50` | 1 | `0x140076c38` (`24554d2c3c845e0d9f5be49f334f1583`) | `https://%s/%s` | Primary C2 URL template |
| `0x140076c50` | 2 | `0x140076c38` (`24554d2c3c845e0d9f5be49f334f1583`) | `https://%s/%s?a=%s` | Secondary C2 task/exfil URL template |
| `0x140076c50` | 3 | `0x140076c28` (`8f8610f1a48d928fc50c13ff70517472`) | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 Vivaldi/5.3.2679.68` | Hardcoded WinHTTP User-Agent |
| `0x140076c50` | 4 | `0x140076db0` (`6e13a472fe1b3688c07b458ce32f2821`) | `goldeneggnovato.com` | Active C2 domain (`45.155.69[.]216`) |
| `0x140076c50` | 5 | `0x140076db0` (`6e13a472fe1b3688c07b458ce32f2821`) | `nfront.php` | Primary check-in / tasking URI |
| `0x140076c50` | 6 | `0x140076db0` (`6e13a472fe1b3688c07b458ce32f2821`) | `nback.php` | Secondary callback / exfiltration URI |
| `0x140076c50` | 7 | `0x140076db0` (`6e13a472fe1b3688c07b458ce32f2821`) | `powershell` | Secondary execution engine |
| `0x140076dc0` | 0 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `os_crypt` | Chrome `Local State` JSON section |
| `0x140076dc0` | 1 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `encrypted_key` | Chrome DPAPI master key field |
| `0x140076dc0` | 2 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `\Google\Chrome\User Data\Local State` | Chrome key storage path |
| `0x140076dc0` | 3 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `Svie24xHm5.png` | Masqueraded staging/drop filename (NEW IOC) |
| `0x140076dc0` | 4 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `Google Chrome` | Browser target identifier |
| `0x140076dc0` | 5 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `\Google\Chrome\User Data` | Chrome profile directory |
| `0x140076dc0` | 6 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `\Google\Chrome\Application\chrome.exe` | Process injection target for ABE bypass |
| `0x140076dc0` | 7 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `\Local State` | Profile key filename |
| `0x140076dc0` | 8 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `D:(A;;GA;;;WD)` | Permissive SDDL granting `Everyone` full access to IPC named pipe |
| `0x140076dc0` | 9 | `0x140076ed8` (`4401cf6fa8a1aed11974f2216b0b2e81`) | `jaw9Bytr4W.png` | Secondary masqueraded filename (NEW IOC) |
| `0x140076f00` | 0 | `0x140076ee8` (`2fe84d745a656e11a6edbc21c7b055be`) | `%s.%s` | Filename formatting template |
| `0x140076f00` | 1 | `0x140076ee8` (`2fe84d745a656e11a6edbc21c7b055be`) | `%08lX-%04hX-%04hX-%02hhX%02hhX-%02hhX%02hhX%02hhX%02hhX%02hhX%02hhX` | GUID formatter for named pipe / identifier |

---

## 4. Stage-7 Embedded Shellcode: Chrome App-Bound Encryption (ABE) Bypass (`0x140073c40`)

Function `0x140008f60` copies **`0x19f0` bytes (6,640 bytes)** from `0x140073c40` into heap memory and calls **`0x140038300`** with the 16-byte key at **`0x140073c28`** (`01579a9a8e53e206465e9fc8745625b2`).

- **Decryption Algorithm (`0x140038300`):** 48-round (`r = 47` down to `0`) 64-bit Feistel block cipher on `(L, R)`:
  - `t = (L + ((L << 6) ^ (L >> 8))) mod 2^32`
  - `R' = (R - (t + key[r % 4] + r)) mod 2^32`
  - `(L, R) = (R', L)`
- **Unpacked Artifact:** `stage7_chrome_abe_shellcode.bin` (`6,640` bytes, SHA-256 `c318d3e2460fe620db1b618a50067336ec5af3657f3e15fe6b07654cfaed236d`).
- **Extracted Capabilities & Mechanism (MITRE ATT&CK `T1555.003` / `T1055`):**
  1. Stage-6 spawns or injects this PIC x64 shellcode into `\Google\Chrome\Application\chrome.exe` so the COM call originates from a signed Chrome binary context (bypassing Google Chrome's App-Bound Encryption process-path enforcement).
  2. The shellcode reads `\Google\Chrome\User Data\Local State`, parses `"app_bound_encrypted_key":"`, Base64-decodes it (`CryptStringToBinaryA`), and verifies/strips the 4-byte `APPB` header.
  3. Initializes COM (`CoInitializeEx`, `IIDFromString`, `CoCreateInstance`, `CoSetProxyBlanket`) targeting Chrome's `IElevator` COM interface IID **`{1BF5208B-295F-4992-B5F4-3A9BB6494838}`** to decrypt the Chrome v20 AES-256-GCM master key.
  4. Sends the decrypted master key back to the parent LegionLoader process over the dynamically named pipe `\\.\pipe\<GUID>` created with permissive SDDL `D:(A;;GA;;;WD)`.
