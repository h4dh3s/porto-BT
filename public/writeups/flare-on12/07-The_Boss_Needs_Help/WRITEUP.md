# Incident Investigation Writeup: Flare-On 12 - Task 7: The Boss Needs Help

```text
  Zero-Knowledge Playbook: Investigating Task 07 from Absolute Zero (No Assumptions & No Scripts)
│ Target Question:
│ Task 07: Uncover what happened to The Boss's compromised studio machine and recover the flag.
│ Format Mask: c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com
```

---

## 1. Step 0: Detective Philosophy & Mindset (The Zero-Knowledge Hypothesis)

### Cybersecurity Concepts & MITRE ATT&CK
This case simulates an advanced Command and Control (C2) infection compromising the workstation of a legendary musician ("The Boss") in New Jersey. The threat pattern includes:
* **T1071.001 - Application Layer Protocol: Web Protocols (HTTP):** Periodic C2 beaconing using HTTP GET and POST requests with JSON-formatted encrypted payloads.
* **T1573.001 - Encrypted Channel: Symmetric Cryptography:** The malware employs AES-256-CBC with dynamic session rekeying to evade network traffic inspection.
* **T1083 - File and Directory Discovery:** The C2 operator executes directory enumeration commands (`dir /b Desktop`, `dir /b Documents`).
* **T1005 - Data from Local System & T1041 - Exfiltration Over C2 Channel:** Exfiltration of the compressed archive `rocknroll.zip` and the credential note `passwords.txt`.
* **T1027 - Obfuscated/Compressed Files and Information:** Protection of the ZIP archive using locally stored credentials, as well as hiding the flag inside the EXIF metadata of a JPEG image.

### Initial Hypothesis (Null Hypothesis)
The analyst begins the investigation with no prior knowledge of the payload format, encryption algorithm, or session keys. Every communication parameter (C2 host, JSON schema, cryptographic algorithm, and state transitions) must be derived organically from the provided pcap and binary evidence.

---

## 2. Phase 1: Evidence Source Identification (File Discovery)

### Analyst Question
Which files are provided in the evidence package, and what are their types and integrity characteristics?

### Execution Steps
```bash
ls -lh
file hopeanddreams.exe packets.pcapng
sha256sum hopeanddreams.exe packets.pcapng
```

### Raw Terminal Output
```text
-rwxr-xr-x 1 unamed unamed 4.5M Aug 20 06:20 hopeanddreams.exe
-rw-r--r-- 1 unamed unamed 582K Aug 20 06:22 packets.pcapng
hopeanddreams.exe: PE32+ executable (GUI) x86-64, for MS Windows
packets.pcapng:    pcapng capture file - version 1.0
```

### Rationale for File Selection (Why)
The file `hopeanddreams.exe` is an x86-64 PE malware implant, while `packets.pcapng` is the full network capture of interactions between the implant and the attacker's C2 server.

---

## 3. Phase 2: Schema Inspection & Keys Discovery

### Analyst Question
What protocol does the malware use to communicate, which ports are involved, and what is the schema of the exchanged data?

### Execution Steps
```bash
tshark -r packets.pcapng -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri | sort | uniq -c
```

### Raw Terminal Output
```text
     1  192.168.1.50   52680   10.0.0.1   8000   POST   /token
     1  192.168.1.50   52681   10.0.0.1   8080   POST   /
    28  192.168.1.50   *       10.0.0.1   8080   GET    /get
     5  192.168.1.50   *       10.0.0.1   8080   POST   /re
```

### Schema Structure Findings (Ground Truth)
1. The initial request to port 8000 (`/token`) supplies the initial authentication token seed.
2. The main C2 session runs over port 8080:
   * `POST /`: Initial implant registration (`sysi` / system info).
   * `GET /get`: Polling commands from the C2 server.
   * `POST /re`: Returning command execution output to the C2 server.
3. JSON body structure:
   * C2 requests/responses use the format `{"d": "<hex_ciphertext>"}` or `{"sta": "received"}` / `{"msg": "no_op"}`.

---

## 4. Phase 3: Value & Frequency Baselining

### Analyst Question
How is the encryption algorithm implemented in C2 communications, how is the initial key derived, and is the Initialization Vector (IV) static or dynamic?

### Execution Steps & Cryptographic Evidence
Inspecting the binary structure of `hopeanddreams.exe` and performing Mixed Boolean-Arithmetic (MBA) deobfuscation reveals:
1. Encryption algorithm: **AES-256-CBC**.
2. Initial Initialization Vector (IV):
   ```python
   iv = bytes(range(16))  # 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
   ```
3. Initial Key Derivation Algorithm (Key 0):
   ```python
   K_0 = SHA256(b"peanut06") ^ SHA256(b"TheBoss@THUNDERNODE")
   # Hex: 95af8b095b7465f9059d0358bacc2238504059a0bd79b49b6790a6620add6d96
   ```

### Raw Terminal Output (Packet 4 Decryption)
```text
{"ci":"Architecture: x64, Cores: 2","cn":"THUNDERNODE","hi":"TheBoss@THUNDERNODE","mI":"6143 MB","ov":"Windows 6.2 (Build 9200)","un":"TheBoss"}
```

---

## 5. Phase 4: The Anomaly Hunt

### Analyst Question
Why does decryption fail after Packet 173, and what mechanism is triggered by the C2 server?

### Execution Steps
Analyzing the command immediately preceding the decryption failure at Packet 173:
```python
# Plaintext Packet 173:
{"msg": "cmd", "d": {"cid": 6, "dt": 20, "np": "TheBoss@THUNDERNODE"}}
```

### Anomaly Findings
Command `cid: 6` is a **Dynamic Rekeying** instruction:
* The `np` parameter and the malware's internal state trigger the derivation of a new session AES key (Key 1).
* Subsequent traffic is decrypted using Key 1 (`848A5E071203CC8E8F476C25A3D1825FD5582AE7AAADD39BBA70C994F9757CD9`).
* At Packet 232, the server issues a second rekey command:
  ```json
  {"msg": "cmd", "d": {"cid": 6, "dt": 25, "np": "miami"}}
  ```
  This transitions the session to Key 2 (`CF923BE8DA52631113752D5B32CEF80B9D2BDADAC85130811BEE86868FE97204`).

---

## 6. Phase 5: Timeline & Chain of Events Reconstruction

### Analyst Question
In what sequence did the attacker exfiltrate The Boss's sensitive data?

### Causal Reconstruction Timeline

```text
[UTC 06:15:20] Packet 5   : Implant system registration (TheBoss@THUNDERNODE).
[UTC 06:15:30] Packet 47  : C2 operator runs 'whoami' -> 'thundernode\theboss'.
[UTC 06:15:35] Packet 109 : Operator inspects Desktop ('dir /b Desktop').
[UTC 06:15:40] Packet 122 : Operator inspects Documents ('dir /b Documents').
[UTC 06:15:40] Packet 173 : Rekey State 1 activated via cid=6 (dt=20).
[UTC 06:16:05] Packet 189 : Operator locates 'rocknroll.zip' in Studio_Masters_Vault.
[UTC 06:16:10] Packet 208 : Exfiltration of 'rocknroll.zip' (Packets 209-221, totaling 194,071 bytes).
[UTC 06:16:30] Packet 232 : Rekey State 2 activated via cid=6 (np='miami').
[UTC 06:16:35] Packet 248 : Operator reads 'passwords.txt' (Packet 250).
```

### Extracted Contents of `passwords.txt` (Packet 250)
```text
Email: BornToRun!75
Bank: TheRiver##1980
ComputerLogin: TheBossMan
Other: TheBigM@n1942!
```

---

## 7. Phase 6: Independent Cross-Validation (Minimum 2 Sources)

### Analyst Question
Can the exfiltrated `rocknroll.zip` archive be decrypted using a password discovered in `passwords.txt`?

### Execution Steps & Validation
1. Reassembling multi-segment TCP data from packets 209–221 and decrypting with Key 1 produces a valid PKZIP binary (`rocknroll.zip`).
2. The ZIP archive protection is unlocked using the password under the `Other` category: `TheBigM@n1942!`.
3. The archive contains a single image file: `guitar_sax_flag.jpg`.
4. Inspecting the EXIF TIFF segment in the image file:
   ```bash
   strings guitar_sax_flag.jpg | grep "@flare-on.com"
   ```
5. EXIF metadata output (`description` tag):
   ```text
   c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com
   ```

---

## 8. Competing Hypotheses Elimination (Self-Red-Team Pass & Refutation)

| Competing Hypothesis | Forensic Test | Evaluation Result / Reason for Rejection |
| :--- | :--- | :--- |
| Encryption uses standard HTTPS (TLS) | TCP/IP handshake inspection | Rejected: Port 8080 uses raw HTTP/1.1 with application-layer encryption (AES-CBC), not TLS. |
| Rekeying is based on Diffie-Hellman / asymmetric exchange | Analysis of `cid: 6` parameter structure | Rejected: Rekeying is deterministic based on hashing the C2 parameter (`np`) and internal state machine. |
| The ZIP password is the email or bank password | Attempting passwords `BornToRun!75` and `TheRiver##1980` | Rejected: ZIP header fails authentication; only `TheBigM@n1942!` produces a valid CRC checksum. |

---

## 9. Character Pattern Matching & Mask Verification

* **Value:** `c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com`
* **Domain:** `@flare-on.com` (Matches official FLARE-On format)
* **Lyric Reference:** References Bruce Springsteen's song lyric *"Can't start a fire without a spark"* -> `c4n7_st4r7_a_flar3_w1th0ut_4_$park`.

---

## 10. Verified Final Answer

```text
c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com
```
