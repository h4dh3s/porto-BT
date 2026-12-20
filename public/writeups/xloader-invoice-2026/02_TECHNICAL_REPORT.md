# DFIR Technical Report: "KONFIRMASI TRANSFER sisa FAKTUR" (Invoice Balance Transfer Confirmation) Phishing Campaign -> XLoader

**Case ID:** `CASE-2026-1205-XLOADER-01`  
**Investigation Date:** 2026-12-05 (Rev. 4 — Run 1 Live, Static Configuration Analysis, Run 3A/3B Offline Sysmon v15.22 + SACL EID 4663, Reboot Test, Atomic Test R7, 8,663-File YARA Goodware Scan, & Sigma Live Replay via Chainsaw)  
**Malware Classification:** **XLoader** (modern successor to FormBook; architectural traits aligned with the v7.5+/v8.x lineage — see Section 4.4)  
**Package Navigation:** [01 Executive Brief](./01_EXECUTIVE_BRIEF.md) | **02 Technical Report** | [03 Technical Annex](./03_TECHNICAL_ANNEX.md) | [04 Detection Pack](./04_DETECTION_PACK.md)

---

## 1. Methodology Summary, Scope, & Evidence Preservation Controls

### 1.1 Scope Boundaries & Environment Separation
- **Organizational Artifact (Production):** Only a single archive containing an inline *forwarded* email (`FW KONFIRMASI TRANSFER sisa FAKTUR.msg`). Consequently, confirmed impact on the organization (`[redacted-org].example`) stops at the **Delivery** stage; all malware execution (Stage 1 through Stage 4) occurred inside the **FLARE-VM sandbox (`[SANDBOX_HOST]`, Windows 10 Pro x64 Build 19045)**.
- **Two Detonation Environments:**
  1. **Run 1 (`2026-12-05 10:55–11:04 UTC`, live NAT):** Fetched the actual Stage 2 script from the staging host, recording 22 real DNS/IP resolutions and 132 HTTP requests (`226 MB` `.pcapng`), `Procmon64` (`2.0 GB` CSV), and `hollows_hunter.exe` memory dumps. *Time zone note:* The guest OS used `N. Central Asia Standard Time (UTC+07:00)`. All local Procmon timestamps (`5:55:14 PM`) were converted by subtracting 7 hours to UTC and cross-verified against `detonation_start_utc.txt` (`2026-12-05T10:55:14.8207156Z`) and PCAP UTC timestamps.
  2. **Run 3A / 3B & Post-Reboot (`2026-12-05 14:16–14:37 UTC`, 100% Offline Isolated):** Designed to close 6 telemetry gaps from Run 1:
     - **Network isolation & OPSEC:** `Ethernet0` was configured statically as `10.200.200.10/24` **with no default gateway (`0.0.0.0/0` = 0)**, DNS pointed to `10.200.200.10`, IPv6 disabled, and Windows Firewall set to *default-block outbound* except `10.200.200.10`/`127.0.0.1` (`ping 1.1.1.1 = False`). `Ethernet0` capture (`capture_run3b_eth0_leakcheck.pcapng`, `384` bytes) proved **0 outbound packets** during Run 3B (Run 3A: 8 local NetBIOS/SSDP broadcast/multicast packets, 0 internet packets).
     - **Structured kernel telemetry:** Sysmon v15.22 (`sysmonconfig-dfir-lab.xml`, schema `4.90`, max log `256 MB`) covering EID 1, 2, 3, 5, 7 (selective), 8, 10, 11, 12–14, 15, 22, 25 (`ProcessTampering`), and 26, augmented by **Windows Security Auditing (`File System` -> EID 4663)** with `ReadData` SACLs on 8 Chrome & Edge profile files.
     - **TLS decryption & local C2 emulation:** A local Python emulator (`lab_net_emu.py`) served an exact copy of the Stage 2 body (`572,496` bytes, SHA-256 `e738ec59...`) over HTTPS using a temporary lab Root CA while logging `SSLKEYLOGFILE` (`tls_keys.log`). For port 80 HTTP traffic, the emulator returned `200 OK` (empty body, benign without tasking) for `www[.]thecalmdogguide[.]com` and `404 Not Found` for decoy domains.
     - **Synthetic bait data (*Bait Data*):** Chrome & Edge profiles were seeded with dummy entries (encrypted via Windows DPAPI `CryptProtectData`) for `hxxps://bait-erp-chrome[.]example[.]test/login`, autofill fields, and `SESSIONID` cookies, plus simulated clipboard tokens `BAIT_CLIPBOARD_TOKEN_XLOADER_99421` / `BAIT_CLIPBOARD_TOKEN_2_77812`.
     - **Short-lived dump & Reboot test:** `200 ms` polling captured `aspnet_compiler.exe` living `<0.4 seconds` (`PID 2524`), followed by a full OS reboot test (`shutdown /r`) to empirically verify persistence.

### 1.2 Evidence Preservation Controls (Applied Practices)
Controls actually implemented in this case include: (1) segregating raw files into `evidence/` with read-only permissions (`chmod a-w`), (2) performing all processing on working copies in `extracted/`, `dynamic/`, and `dynamic_run3/`, and (3) recording SHA-256 hashes for 35 artifacts in `SHA256SUMS.txt` *(checksums listed in Annex Section A)*. *Note:* These steps apply foundational preservation practices inspired by digital evidence handling principles, but **do not claim full ISO/IEC 27037 compliance**, as live acquisition from the Exchange Online mail server, physical/personnel *chain of custody* forms, and hardware *write-blockers* were outside the scope of this session.

### 1.3 Analytical Confidence Levels (ICD 203)
- **4-Stage Execution Chain, Credential/Cookie/Clipboard Theft (in Sandbox), 1 Real C2 + 64 Decoy Configuration, and *Broken Persistence* Status:** **High Confidence** — cross-verified across independent methods (static AES/XOR/xrc4 decryption vs. dynamic PCAP/Sysmon/EID 4663/memory dump telemetry across two separate runs, plus empirical reboot testing).
- **True Email Sender Attribution (`[redacted-user]@[redacted-sender-domain].example`):** **Low–Moderate Confidence** — the `.msg` file is an inline *forward* lacking original SMTP `Received:` headers and inbound SPF/DKIM/DMARC evaluation, while the domain's DMARC policy is only `p=none`. Current evidence is insufficient to distinguish a *compromised Zimbra mailbox* from *email spoofing*.

---

## 2. Phase 1: Email Forensics, Live DNS Resolution, & Passive RDAP

### 2.1 Email Artifacts (`raw_headers.txt` *(excluded from public package)*)
- **Forwarder / Internal Reporter:** `[REDACTED_REPORTER] <reporter@[redacted-org].example>` -> `[REDACTED_ORG] IT Service Desk <servicedesk@[redacted-org].example>`
- **Forward Timestamp (Exchange Online Headers):** `Wed, 18 Nov 2026 02:xx UTC (minutes/seconds redacted)` (`[M365_HOP_1]` -> `[M365_HOP_2]` -> `[M365_HOP_3]`, *end-to-end latency* `~2 s`).
- **Quoted Original Sender (Body Quote — *Purported Sender*):** `[REDACTED_SENDER] <[redacted-user]@[redacted-sender-domain].example>`, `Sent: Wednesday, November 18, 2026 6:46 AM` (WIB / `2026-11-17 23:46 UTC`), `Subject: KONFIRMASI TRANSFER sisa FAKTUR`.
- **Original Message-ID (`References` / `In-Reply-To`):** `<[redacted-id].1794959136928.JavaMail.zimbra@[redacted-sender-domain].example>`.
- **Social Engineering Lure:** Sent via **BCC** (`X-MS-Exchange-Processed-By-BccFoldering`) under the pretext of an invoice settlement dated 18 Nov 2026.
- **Attachment:** `70 % Balance Payment.rar` (`1,188` bytes, RAR5 `Method = v6:128K:m3`, unencrypted), containing `70 % Balance Payment.vbe` (`3,911` bytes).

### 2.2 Live DNS Resolution & Passive RDAP Registration Audit
*Methodology clarification:* `A`/`MX`/`TXT`/`NS` record checks were conducted via **active DNS resolution (*live DNS lookup*)**, not historical Passive DNS databases. Domain registration age checks were performed passively through official **RDAP** endpoints (`rdap.verisign.com` and `rdap.registro.br`) without contacting target websites.

| Domain | Role | Live DNS Records | RDAP Registration Data (Passive) | Interpretation |
|---|---|---|---|---|
| `[redacted-sender-domain].example` | **Purported Sender Domain** (NOT confirmed attacker infrastructure) | `A`: `[REDACTED_SENDER_WEB_IP]` (web host); `SPF`: `v=spf1 +a +mx +ip4:[REDACTED_SENDER_SPF_IP] +include:[redacted-spf-1].example +include:[redacted-spf-2].example -all`; `DMARC`: `v=DMARC1; p=none;`; `MX`: `[redacted-mx-1].example`, `[redacted-mx-2].example` | N/A (not assumed attacker-owned) | DMARC `p=none` without `rua`/`ruf` facilitates *spoofing*; web IP `[REDACTED_SENDER_WEB_IP]` differs from SPF IP `[REDACTED_SENDER_SPF_IP]` and is not proof of the SMTP sending IP. |
| `valentimadvocacia[.]com[.]br` | **Stage 2 Staging Host** | `A`: `192[.]185[.]210[.]145`; `NS`: `d.sec.dns.br`, `f.sec.dns.br` | Registered **`2024-03-09T18:33:13Z`**, updated `2025-02-08`, expires `2028-03-09`, DNSSEC enabled (`registro.br`) | Brazilian law firm domain >2.5 years old; script hosted under `/wp-admin/css/colors/blue/secured_stuub.ps1` is consistent with a **compromised legitimate WordPress site**. |
| `thecalmdogguide[.]com` | **Primary Configured C2** | `A` (`www`): `172[.]67[.]138[.]130`, `104[.]21[.]70[.]183` (shared Cloudflare Anycast IPs) | Registered **`2026-10-14T20:31:10Z`**, expires `2027-10-14`, Registrar **Cloudflare, Inc.** (IANA `1910`, `registrar-abuse@cloudflare.com`), NS `BART`/`KIA.NS.CLOUDFLARE.COM` | **Newly registered domain (34 days old)** prior to phishing email delivery (`2026-11-17T23:46Z`). SOC should check historical Passive DNS and file a registrar abuse report. |

**Staging vs. Email Delivery Time Correlation:** Run 1 Apache HTTP server headers recorded `Last-Modified: Tue, 17 Nov 2026 23:29:32 GMT` for `secured_stuub.ps1`.
- **Based on the millisecond epoch in the Zimbra `Message-ID` (`1794959136928` ms):** **`2026-11-17T23:45:36.928 UTC`** -> delta of **`16 minutes 4.9 seconds` (`~16m 05s`)** after Stage 2 payload modification.
- **Based on the Outlook `Sent:` quote (`18 Nov 2026 6:46 AM` WIB):** minute-level resolution (`23:46:00 UTC`, rounded from `23:45:36Z`), yielding an approximate delta of `16m 28s`.
- *Forensic note:* The `Message-ID` timestamp provides millisecond precision, though it remains susceptible to origin-server clock skew or header forgery if the email was *spoofed*; definitive verification requires the original `Received:` headers from Exchange Online.

### 2.3 Passive Hash & String Threat-Intel Lookup (Zero Sample Uploads)
To preserve investigative OPSEC, all lookups were performed **passively** (SHA-256 hashes / strings only; **0 files uploaded** to public platforms):
- **Open-web exact-match lookup (2026-12-05):** `0` indexed results for all four hashes (`05eb5973...` Stage 1 `.vbe`, `e738ec59...` Stage 2 `.ps1`, `d38b8138...` `DEVVV.dll`, `5547fa8c...` `MZER` PE), as well as for `thecalmdogguide[.]com`, `DEVVV.WHORE`, `DEVVV.pdb`, and `ZZaDazKA6@@^^`.
- **Stage 2 loader string (`"PS Secure Loader v2 - Layered Engine"`):** Documented in public hash/analysis indexes as a multi-layered PowerShell wrapper *banner* (`Base64 -> AES-CBC/PKCS7 -> SHA-256 verify -> GZip -> ScriptBlock`).
- **abuse.ch APIs (MalwareBazaar, ThreatFox, URLhaus):** Unauthenticated REST API queries returned `{"error": "Unauthorized"}` because a registered `Auth-Key` header is required; re-querying using the organization's *API key* (as well as enterprise VirusTotal without uploading) is recommended for the SOC team.

---

## 3. Phase 2: Attack Chain Reconstruction (4 Stages) & Dynamic Validation

The end-to-end attack chain consists of **4 sequential stages** (Stage 1 through Stage 4).

```text
[17 Nov 2026 23:29:32 UTC] Stage 2 `secured_stuub.ps1` modified on valentimadvocacia[.]com[.]br
[17 Nov 2026 23:45:36Z]    Phishing email sent (Message-ID epoch `1794959136928` ms; 16m 04.9s post-staging; Outlook quote: `06:46 WIB`)
[18 Nov 2026 02:xx UTC]    Reporter forwards email to IT Service Desk (.msg) [CONFIRMED PRODUCTION IMPACT: DELIVERY]

--- SANDBOX EXECUTION (FLARE-VM, 05 Dec 2026) ---
[Stage 1] cscript.exe executes `70 % Balance Payment.vbe` (plaintext VBScript)
    |  Run 1 (NAT):      10:55:14.925Z (Procmon 17:55:14.925 UTC+7 -> UTC) PID 2400 -> C:\Temp\YYBSMUFO.ps1
    |  Run 3A (Offline): 14:17:52.076Z (Sysmon EID 1/22/11) PID 6200 -> C:\Temp\VENSESRP.ps1 (TLS keylog verified)
    |  Run 3B (Offline): 14:25:37.824Z (Sysmon EID 1/22/11) PID 3968 -> C:\Temp\XBPNURDZ.ps1
    v
[Stage 2] powershell.exe -nop -ep bypass -file "C:\Temp\<8_UPPERCASE>.ps1"
    |  AES-256-CBC/PKCS7 decryption -> SHA-256 verification -> GZip decompression (1,125,392 B)
    |  Compiles helper via csc.exe; code audit confirms NO persistence mechanism in Stage 2
    |  `Start-WatchLoop` polls every 5 seconds for absence of `aspnet_compiler`
    v
[Stage 3] Reflective .NET Hollowing (`DEVVV.WHORE::LAUNCHER`, 59,392 B)
    |  Sysmon EID 10: powershell.exe -> aspnet_compiler.exe (GrantedAccess=0x001fffff)
    |  Sysmon EID 25: ProcessTampering `Image is replaced` (Run 3A PID 4556 @ 14:19:15.418Z)
    |  Early RAM dump (T+3.98s): PID 2524 -> 400000.aspnet_compiler.exe (286,720 B, SHA-256 5547fa8c... = stage3 PE)
    |                            + 16a0000.dll (3,457,024 B, remapped clean ntdll.dll)
    v
[Stage 4] XLoader In-Memory Execution (Split-Process Architecture)
    |  (Run 3 Sysmon EID 10 proves injection order & direction without EID 8 CreateRemoteThread!)
    +-- 14:20:35.394Z EID 10: aspnet_compiler.exe(6204) -> openvpn-gui.exe(7496) [0x00001438]
    +-- 14:20:36.882Z EID 1 : openvpn-gui.exe(7496) spawns SysWOW64\newdev.exe(2492, IL=Medium)
    +-- 14:20:36.886Z EID 10: openvpn-gui.exe(7496) -> newdev.exe(2492) [0x001fffff, CallTrace: ...|UNKNOWN]
    +-- 14:20:38.752Z EID 10: aspnet_compiler.exe(6204) -> newdev.exe(2492) [0x00001438], then [0x00001452]
    +-- 14:20:42.694Z EID 10: newdev.exe(2492) -> openvpn-gui.exe(7496) [0x00001438] (bidirectional IPC)
    |
    +--> Worker Host: SysWOW64\newdev.exe (Run 1 PID 5196 | Run 3 PID 2492) — 0 outbound network connections!
    |      - Sysmon EID 7: loads wininet.dll, winsqlite3.dll, vaultcli.dll
    |      - Sysmon EID 11: creates deterministic temp DB `AppData\Local\Temp\15416Fr44` (274,432 B)
    |      - Security EID 4663 (SACL): 26 `ReadData (0x1)` hits across 8/8 Chrome & Edge files
    |      - Headless browser spawn & inject (Run 3 new finding!):
    |          14:25:39.613Z newdev(2492) -> chrome.exe(2288)  [EID 10: 0x001fffff, then 0x00001438]
    |          14:25:54.899Z newdev(2492) -> msedge.exe(7948)  [EID 10: 0x001fffff, then 0x00001438]
    |      - Bait capture verified in plaintext within IPC heap `4aa0000.shc` (login, autofill, cookies, clipboard)
    |      - Persistence: HKCU\...\Run\ETJHY -> Action!\Oaxsl4xz.exe (Run 1)
    |                     HKCU\...\Run\N0MXCDL -> Action!\Tgt4h78sx.exe (Run 3B) [NON-FUNCTIONAL / BROKEN]
    |
    +--> Network Egress Host: openvpn-gui.exe (Run 1 PID 7344 | Run 3 PID 7496)
           - Run 1 (NAT live, 8.5 min): 132 HTTP reqs to 22 domains (1 Real C2 + 21 Decoy), all 301/302/404/405/501
           - Run 3B (Offline emu): 36 Sysmon EID 22 DNS queries (27 unique domains, 11 NEW decoys) + 41 HTTP reqs (10 hosts)
```

### 3.1 Key Evidence Breakdown by Stage
- **Stage 1 (`70 % Balance Payment.vbe`, `3,911` B):** The `.vbe` extension is solely *masquerading*; the contents are entirely plaintext VBScript (`Class Stager`, `MSXML2.XMLHTTP`, `MakeTag(8)` generating a random 8-uppercase-letter filename: `YYBSMUFO.ps1` in Run 1, `VENSESRP.ps1` in Run 3A, `XBPNURDZ.ps1` in Run 3B). In Run 3A, `tshark -o tls.keylog_file:tls_keys.log` verified port 443 TLS decryption directly from `capture_run3_loopback.pcapng`: `GET /wp-admin/css/colors/blue/secured_stuub.ps1` (`200 OK`, `572,496` bytes, SHA-256 `e738ec59...`). *Note:* `dynamic/stage2_secured_stuub.ps1` (`572,499` B) from Run 1 contains a 3-byte UTF-8 BOM (`ef bb bf`) introduced by `Out-File -Encoding utf8`; the 572,496 bytes following the BOM are `100%` identical to `YYBSMUFO.ps1`.
- **Stage 2 (`PS Secure Loader v2 - Layered Engine`):** Decrypts blob `$P` using AES-256-CBC/PKCS7 (`$K`, `$V`), verifies SHA-256 (`$H`), and GZip-decompresses to `stage2_decrypted_layer.ps1` (`1,125,392` B). Static auditing confirmed **0 persistence code** (no `CurrentVersion\Run`, `ScheduledTask`, `Startup`, or WMI event subscriptions).
- **Stage 3 (`DEVVV.WHORE::LAUNCHER` & `MZER` PE):** .NET assembly `DEVVV.dll` (`59,392` B, PDB `DEVVV.pdb`, forged compiler timestamp `2060-09-18 19:57:12 UTC`) is decoded via `ConvertFrom-MaskedBlob` (XOR key `"ZZaDazKA6@@^^"`), then injects the `MZER` PE (`286,720` B, prologue `4D 5A 45 52` = `dec ebp; pop edx; inc ebp; push edx`, no import table, `.text` entropy `7.99`). In Run 3A, rapid polling successfully dumped `aspnet_compiler.exe` (`PID 2524`, `T+3.98 s`) while active: `400000.aspnet_compiler.exe` has SHA-256 `5547fa8c4fc76486cd99a98bd9e33ffedd980c848430c494322e18ad3d6284f1` — **bit-for-bit identical** to `stage3_hollowed_payload.exe`, accompanied by `16a0000.dll` (`3,457,024` B, clean `ntdll.dll` remapped for *unhooking*).
- **Stage 4 — New Run 3 Findings (Sysmon, EID 4663, Bait Proof, & Browser Injection):**
  1. **No `CreateRemoteThread` (`Sysmon EID 8 = 0`):** XLoader did not trigger Sysmon EID 8 along the `aspnet_compiler -> openvpn-gui -> newdev` injection chain. Injection detection relies on **Sysmon EID 10 (`GrantedAccess = 0x00001438` and `0x001fffff` with a `CallTrace` ending in `UNKNOWN`)** and **Sysmon EID 25 (`ProcessTampering: Image is replaced`)**.
  2. **Session 0 Crash (Operational Behavior):** During Run 3A (when `powershell.exe PID 6264` executed in non-interactive Session 0), `aspnet_compiler.exe` repeatedly crashed (`0xc0000005` in `ntdll`) until it successfully injected `openvpn-gui.exe` (`PID 7496`, Session 1) at `14:20:35.394Z`.
  3. **Headless Browser Injection (`chrome.exe` & `msedge.exe`):** `newdev.exe (PID 2492)` spawned `chrome.exe (PID 2288)` at `14:25:39.613Z` and `msedge.exe (PID 7948)` at `14:25:54.899Z`, immediately accessing each with `0x001fffff` followed by `0x00001438` (an *in-browser key extraction* pattern / modern Chromium App-Bound Encryption bypass).
  4. **Empirical Validation of Bait Data Theft (`4aa0000.shc` & EID 4663):**
     - Windows Security **EID 4663** recorded **26 `ReadData (0x1)` events** by `C:\Windows\SysWOW64\newdev.exe` (`0x9bc` = PID `2492`) against **8/8 Chrome & Edge files** (`Login Data`, `Web Data`, `Network\Cookies`, `Local State`).
     - IPC heap dump `4aa0000.shc` (excerpted in `dynamic_run3/run3b/bait_proof_excerpt.txt`) proved plaintext extraction/decryption:
       - **Clipboard (`0xbe28`):** `BAIT_CLIPBOARD_TOKEN_2_77812` (`T1115`)
       - **DPAPI-decrypted Chrome Login (`0x73e6c`):** `URL: hxxps://bait-erp-chrome[.]example[.]test/login`, `Username: bait_user_chrome@example.test`, `Password: BAIT_PASS_CHROME_SENTINEL_2026!` (`T1555.003`)
       - **Autofill (`0xb9e60`):** `email = bait_autofill_chrome@example.test` (`T1005`)
       - **DPAPI-decrypted Cookies (`0xc4130` & `a40000.shc:0x2f7ee`):** `SESSIONID BAIT_COOKIE_CHROME_77412` and `SESSIONID BAIT_COOKIE_EDGE_77412` (`T1539`)
     - *Keylogger note:* The Notepad `SendKeys` simulation was intentionally skipped by the script (`Skipped SendKeys because Notepad did not hold foreground focus`), so *keylogging* capability is not claimed as dynamically verified in Run 3B.
  5. **`HTTP 200 OK` Emulation & Query Parameter Rotation:**
     - In Run 3B, `www[.]thecalmdogguide[.]com/t2rs/` was answered with `HTTP 200 OK` (empty body); XLoader issued `GET` requests without error looping and executed no new tasks (absent a valid `KEY_C2_RESP_MASTER`-encrypted command). Decoy `POST` body sizes initially measured **`396` bytes** (`www[.]gustarelli[.]com`, prior to full bait harvesting), then rose to four recurring payload sizes of **`604`, `4,144`, `6,444`, and `33,816` bytes** post-bait extraction (*attempted exfiltration*, `T1041`).
     - **HTTP beacon cryptography & query parameter rotation findings:**
       - The `GET` query parameter name **rotates per execution** (`?eERVYl7=` in Run 1 vs. `?B1N=` in Run 3B), whereas its 132-character Base64 payload (`QtyuOPj/...`, **`97` raw bytes**) was **100% identical** between Run 1 and Run 3B (deterministic host fingerprint).
       - All decoded HTTP payloads have lengths congruent to **`1 (mod 4)`** (`97`, `293`, `449`, `973`, `3,105`, `4,829`, `25,357` bytes). XORing consecutive `POST` bodies to the same domain (`www[.]zfp31[.]buzz`: `post[0] ^ post[1]`) yielded 23 leading zero bytes followed by alternating zero bytes (`0x00`), proving that the **outer HTTP layer applies a reused-keystream RC4 stream cipher per domain over UTF-16LE data** (with no outer-layer *subtraction* pass).
       - Inside egress process memory `1806a400000.shc` at offset `0x4b502`, a Base64-encoded plaintext host identifier **`[REDACTED_B64_SANDBOX_HOST_USER]`** (`[SANDBOX_HOST]-[SANDBOX_USER]`) was found adjacent to `KEY_REAL_C2_L2` (`0x4b5c2`). However, full HTTP RC4 key derivation resides inside *JIT-encrypted* blocks, leaving `QtyuOPj/...` and `POST` bodies statically undecrypted (`BEACON DECRYPTION STATUS: REQUIRES DECRYPTION OF NETWORK FUNCTION JIT BLOCKS IN 4e40000.shc`).

### 3.2 Empirical Persistence Verification (Hash + IPC + Full Reboot Test)
Four independent lines of evidence confirm that `HKCU\...\Run` persistence was **attempted (`T1547.001`) but NON-FUNCTIONAL (*broken persistence*)**:
1. **Bit-for-bit identical hashes:** Both `Oaxsl4xz.exe` (Run 1, `ETJHY`) and `Tgt4h78sx.exe` (Run 3B, `N0MXCDL`, written naturally shortly before shutdown) measure `56,368` bytes with SHA-256 `99a2c778c9a6486639d0aff1a7d2d494c2b0dc4c7913ebcb7bfea50a2f1d0b09` — **100% identical** to clean `C:\Windows\Microsoft.NET\Framework\v4.0.30319\aspnet_compiler.exe` in the `fresh flare sysmon` snapshot.
2. **IPC mechanism (`5400000.shc` & `4aa0000.shc`):** Because XLoader runs via *process hollowing* inside `aspnet_compiler.exe`, XLoader's persistence routine reads the *on-disk* host PE file into shared IPC heap offset `0x2dde28` (length `0x0000dc30` = `56,368` bytes recorded at `0x22c4`, destination path at `0x20c0`) and copies that clean Microsoft binary into `C:\Program Files (x86)\Action!\`.
3. **Stage 2 audit:** `stage2_decrypted_layer.ps1` contains no persistence mechanism of its own.
4. **Full OS Reboot Test (`14:35:11Z` -> boot `14:35:32.500Z`, offline Session 1 `AutoAdminLogon`):**
   - `14:36:03.412Z` `explorer.exe (PID 4248)` launched `Tgt4h78sx.exe (PID 3384)` -> loaded `clr.dll` -> **`EID 5 ProcessTerminate` at `14:36:04.110Z` (`698 ms`)**.
   - `14:36:04.157Z` `explorer.exe (PID 4248)` launched `Oaxsl4xz.exe (PID 3648)` -> loaded `clr.dll` -> **`EID 5 ProcessTerminate` at `14:36:04.297Z` (`140 ms`)**.
   - Across >70 seconds post-login: **0** `Security EID 4663` events, **0** `Sysmon EID 25`, **0** `EID 22` DNS / `EID 3` HTTP events from `openvpn-gui.exe (PID 5472)`, `hollows_hunter` on `openvpn-gui.exe` returned clean (`exit=1`), and `explorer.exe (PID 4248)` was verified free of malware *implants* (only read-only `~FontCache-FontFace.dat` `protection=2` + standard Windows COM proxy stubs).

---

## 4. Malware Configuration Analysis (Separate Static Analysis Phase)

*Conceptual note:* This section represents a **post-execution analysis phase** on unpacked memory dumps (`3080000.shc` x86, `4e40000.shc` x64, and IPC heap `5400000.shc`), not a fifth stage of the attack chain.

### 4.1 Explanation of `process_7344` & `process_5196` Dump Artifacts (`288ade28.exe` & `50b0000.dll`)
In `scan_report.json` *(internal dumps excluded from public package)* for `openvpn-gui.exe` (`PID 7344`), `hollows_hunter` (`pe-sieve v0.4.1`) counted **3 modified regions (`implanted_pe: 1`, `implanted_shc: 2`)**:
- `5d0000` (`20,639,744` B, `MEM_MAPPED`, `has_shellcode: 1`) -> `5d0000.shc`
- `1806a400000` (`823,296` B, `MEM_MAPPED`, `has_shellcode: 1`) -> `1806a400000.shc`
- `285d0000` (`40,960,000` B, `MEM_MAPPED`, **both `has_pe: 1` and `has_shellcode: 1`**) -> dual-dumped as `285d0000.shc` (the entire IPC region) **and** `288ade28.exe` (`37,954,008` B = `0x2710000 - 0x2dde28`).

**Why are `288ade28.exe` (`37.9 MB`) and `56dde28.exe` (`40.5 MB`) so large?** At offset `0x2dde28` inside that shared IPC section lies a raw copy of `aspnet_compiler.exe` (`56,368` B, SHA-256 `99a2c778...`). `pe-sieve` detects the `MZ`/`PE` header at `0x2dde28` and carves from that offset to the end of the `MEM_MAPPED` region (`97.3%` zero-bytes / *zero-padded heap*). Meanwhile, `50b0000.dll` (`3,457,024` B) in `process_5196` was verified to carry the *export DLL name* `ntdll.dll` (a clean copy of `ntdll.dll` manually mapped to bypass *userland API hooking*). The complete SHA-256 inventory is provided in [03_TECHNICAL_ANNEX.md](./03_TECHNICAL_ANNEX.md).

### 4.2 Extraction Coverage & Script Scope (`Sample-Specific`)
Extraction was performed deterministically via [extract_xloader_config.py](./extract_xloader_config.py) (output in `xloader_config_decrypted.txt` *(summarized in Annex Sections B–D)*):
- **Verified decrypted items:** `175/175` callers of stack-string function `0x8760` (`0` failures), `1/1` Primary C2 getter (`0x87f0`), `64/64` decoy domain getters (`0x2630..0x3ee0`), `110/110` operational strings (`0x8860..0xadd0`), `12` target injection binaries, and `8` 20-byte cryptographic keys. This report does **not** claim to have proven "100% of all internal configuration" without full disassembly of every code branch.
- **Script generalization limit:** `extract_xloader_config.py` is **sample-specific** (relying on hardcoded offsets from this sample's dumps such as `0x2630`, `0x87f0`, `0x3cc8`, `0x20b8`). The script has **not** been tested or generalized across other public XLoader samples (e.g., MalwareBazaar).

### 4.3 Cryptography & Separation of Real C2 vs. 64 Decoys
- **`xrc4` Cipher (`0x43f0` / `0x8050` in `3080000.shc`, `0x8178` in `4e40000.shc`):** Wraps Standard RC4 (20-byte key) with two sequential byte-arithmetic passes: `step_41c0` (*backward pass* sub/add) -> `step_4210` (*forward pass* sub/add) -> `RC4(key)` -> `step_41c0` -> `step_4210` (flag `0x8f` = decrypt, `0x75` = re-encrypt).
- **JIT Code Encryption:** `91` functions in `3080000.shc` and `31` functions in `4e40000.shc` are decrypted *just-in-time* before execution and re-encrypted immediately upon completion.
- **Mechanical Separation of Primary C2 vs. Decoys:**
  - **Primary Configured C2 (`www[.]thecalmdogguide[.]com` — unresponsive `404`/`405` during Run 1 observation):** Derived from dedicated getter `0x87f0` (`3080000.shc`) / `0x8588` (`4e40000.shc`, Base64 `"3f5fD8HrCb3fd4El9HgmQYIlfXJsoEA="`), decrypted in two layers (`KEY_REAL_C2_L1` -> `KEY_REAL_C2_L2`), and stored separately at `[r13+0x498]`. On every 16-domain batch cycle (`4e40000.shc` `0x68a4..0x69da`), the malware selects 1 random slot `[r13+0x3188]` and swaps the decoy pointer to the Real C2 via `cmp esi, [r13+0x3188]; cmove rdi, r14`.
  - **64 Hardcoded Decoy Domains:** Retrieved from 64 sequential getters (`0x2630..0x3ee0`, indices `1..64`), decrypted in two layers (`KEY_DECOY_L1_BASE ^ idx` -> `KEY_DECOY_L2` derived from IPC seed `0x00efb98c` at `0x20b8`), each carrying a unique 4-character path (e.g., `/8aql/`, `/0men/`, `/t8wi/`).
- **Cumulative Static vs. Dynamic Cross-Validation:**
  - Run 1 (live PCAP, 8.5 minutes): **`22/22` domains matched** (`1` Real C2 + `21` Decoys).
  - Run 3B (offline Sysmon EID 22): **`27/27` domains matched**, including **`11` NEW decoy domains** not yet contacted in Run 1 (`www[.]boronchaplet[.]shop`, `www[.]buncistoto-168[.]lol`, `www[.]cafepress[.]com`, `www[.]daxue699[.]cc`, `www[.]fehogr[.]garden`, `www[.]gustarelli[.]com` [URI `/t8wi/`], `www[.]lucascurves[.]co[.]uk`, `www[.]poketshift[.]online`, `www[.]prostookredycie[.]pl`, `www[.]royalhossain[.]com`, `www[.]xpitang[.]cc`).
  - **Cumulative cross-run live validation: `33/65` (`1` Real C2 + `32` Decoys), `0` out-of-config domains.**

### 4.4 Malware Family Attribution (**XLoader**)
The report refines the family label from generic *"FormBook / XLoader"* to **XLoader** (family confidence: **High**), based on a combination of 5 architectural traits that distinguish it from legacy FormBook:
1. Modified RC4 incorporating *dual-pass byte subtraction/addition* and layered 20-byte keys (5-DWORD XOR IPC *seed*).
2. JIT code encryption with **post-execution re-encryption** (reported across the XLoader v6+/v7+/v8+ lineage).
3. **Unique 4-character URI paths per decoy domain** (rather than appending the Real C2 path `/t2rs/` to all decoys — a change documented by Zscaler ThreatLabz starting in **XLoader v7.5+**).
4. Manual mapping of a clean `ntdll.dll` copy (`50b0000.dll`, `16a0000.dll`) to evade *userland hooks*.
5. Spawning and injection of headless `chrome.exe` & `msedge.exe` by the worker process (`newdev.exe`) for modern Chromium credential/cookie extraction.

*Minor version caveat (Confidence: Low for a specific minor version number):* The traits above align with **XLoader v7.5+ / v8.x**, but **no exact minor version number is claimed** because direct comparison against current CAPE/Malpedia parsers and plaintext decryption of the `QtyuOPj/...` beacon payload have not yet been completed.

**Public Technical References (Verified HTTP 200 on 2026-12-05):**
- Zscaler ThreatLabz — *Technical Analysis of Xloader Versions 6 and 7 P1*: `hxxps://www[.]zscaler[.]com/blogs/security-research/technical-analysis-xloader-versions-6-and-7-part-1` (obfuscation architecture, RC4-subtraction, JIT code encryption, `ntdll` unhooking).
- Zscaler ThreatLabz — *Technical Analysis of Xloader Versions 6 and 7 P2*: `hxxps://www[.]zscaler[.]com/blogs/security-research/technical-analysis-xloader-versions-6-and-7-part-2` (documents the **XLoader v7.5** change: *"each decoy C2 and real C2 has its own URL path"*, as well as separate 20-byte key decryption for real C2 vs. decoy domains).

---

## 5. Threat Intelligence Mapping (Diamond Model, Kill Chain, MITRE ATT&CK)

### 5.1 Diamond Model
- **Adversary:** Operator of an Indonesian-language invoice ("faktur") phishing campaign / XLoader MaaS user (specific threat actor attribution unknown).
- **Capability:** RAR5 + plaintext `.vbe` stager -> AES-256-CBC/GZip PowerShell loader -> Reflective `.NET` hollower (`DEVVV.WHORE`) -> `MZER` PE wrapper -> XLoader (credential/cookie/autofill/clipboard theft, browser injection, `ntdll` unhooking, 64-decoy HTTP rotation).
- **Infrastructure (Segregated by Role & Evidence):**
  - *Stage 2 Staging (Suspected Compromised Site):* `valentimadvocacia[.]com[.]br` (`192[.]185[.]210[.]145`).
  - *Primary Configured C2 (Newly Registered, Unresponsive During Observation):* `hxxp://www[.]thecalmdogguide[.]com/t2rs/` (Cloudflare Anycast `172[.]67[.]138[.]130`, `104[.]21[.]70[.]183`).
  - *Decoy Pool (Third-Party Sites / Chaff — NOT Attacker C2):* 64 domains listed in [03_TECHNICAL_ANNEX.md](./03_TECHNICAL_ANNEX.md).
  - *Purported Email Sender (Unconfirmed Compromise vs. Spoofed):* `[redacted-user]@[redacted-sender-domain].example`.
- **Victim:** Internal reporter (`reporter@[redacted-org].example`) at the **Delivery** phase; sandbox detonation host `[SANDBOX_HOST]\[SANDBOX_USER]` for post-delivery phases.

### 5.2 Lockheed Martin Cyber Kill Chain (Production vs. Sandbox Separation)

| Phase | Organizational Status | Sandbox Status | Concise Evidence |
|---|---|---|---|
| Reconnaissance / Weaponization | Assessed external | Inferred from artifacts | `secured_stuub.ps1` `Last-Modified` `17 Nov 2026 23:29:32 UTC` |
| Delivery | **Confirmed** | Confirmed | Inbound `.msg` via BCC (`17 Nov 23:46 UTC`), forwarded `18 Nov 02:xx UTC` |
| Exploitation (User Execution) | *No evidence yet* | **Confirmed** | `cscript.exe` executes `70 % Balance Payment.vbe` (`T1204.002`) |
| Installation | *No evidence yet* | **Confirmed** *(persistence failed)* | Drops `C:\Temp\<8>.ps1`, hollows `aspnet_compiler.exe`, injects `openvpn-gui` & `newdev`; `Action!\*.exe` persistence proven *broken* |
| Command & Control | *No evidence yet* | **Confirmed** *(live C2 404/405)* | 132 HTTP reqs to 22 domains (Run 1) + 36 DNS / 41 HTTP reqs (Run 3B offline) |
| Actions on Objectives | *No evidence yet* | **Confirmed (bait data)** | Security EID 4663 (26 hits) + plaintext Chrome/Edge/clipboard *bait* in `4aa0000.shc` |

### 5.3 MITRE ATT&CK Mapping
`T1566.001` (Spearphishing Attachment) | `T1204.002` (User Execution) | `T1059.005` (Visual Basic) | `T1059.001` (PowerShell) | `T1036.005` (Masquerading) | `T1027` / `T1140` (Obfuscated Files / Deobfuscate) | `T1620` (Reflective Code Loading) | `T1055.012` (Process Hollowing) | `T1055` (Process Injection into `openvpn-gui`, `newdev`, `chrome`, `msedge`) | `T1562.001` (NTDLL Unhooking / Evasion) | `T1547.001` (Registry Run Keys — *attempted, non-functional*) | `T1555.003` (Credentials from Web Browsers) | `T1539` (Steal Web Session Cookie) | `T1115` (Clipboard Data) | `T1071.001` / `T1105` (Web Protocols / Ingress Tool Transfer) | **`T1041` (Exfiltration Over C2 Channel — *attempted in sandbox*; `POST` body increased from `396` B to `604`/`4,144`/`6,444`/`33,816` B post-bait extraction)**.

---

## 6. Mitigations & Defensive Architecture (MITRE D3FEND Verified)

### 6.1 Containment, Eradication, & Recovery (SANS PICERL)
1. **Email & Perimeter:**
   - Perform *Content Search & Purge* in Exchange Online for the associated emails and retrieve the original message (including SMTP `Received:` headers) to determine whether `[redacted-sender-domain].example` was *spoofed* or compromised.
   - **Block by FQDN/URL (DNS Firewall / SWG):**
     - `www[.]thecalmdogguide[.]com` (Primary Configured C2)
     - `hxxps://valentimadvocacia[.]com[.]br/wp-admin/css/colors/blue/secured_stuub.ps1` (and/or FQDN `valentimadvocacia[.]com[.]br`)
   - **Prohibitions against *collateral-damage* blocking:**
     - **DO NOT** block shared Cloudflare IPs (`172[.]67[.]138[.]130`, `104[.]21[.]70[.]183`).
     - **DO NOT** add the **64 decoy domains** to firewall/DNS *blocklists* (use **solely for hunting & SIEM correlation**).
     - **DO NOT** block SHA-256 `99a2c778...` (hash of the legitimate Microsoft binary `aspnet_compiler.exe`).
   - Report `thecalmdogguide[.]com` to `registrar-abuse@cloudflare.com` (and inspect historical Passive DNS); consider notifying the owners of `valentimadvocacia[.]com[.]br`.
2. **Endpoint (If Production Host Execution Is Discovered):**
   - Isolate the host, terminate injected processes (`powershell.exe`, `aspnet_compiler.exe`, `newdev.exe` or any other target from the 12-item list, plus the GUI host process), and remove `C:\Temp\<8>.ps1`, `C:\Program Files (x86)\Action!\*.exe`, and the `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\<random>` value.
   - Enforce **password resets and revocation of all active sessions/cookies** for accounts stored in Chrome/Edge.

### 6.2 MITRE D3FEND Mapping (Verified directly against `d3fend.mitre.org/api/matrix.json`) & CIS Controls v8

| Priority | Technical Recommendation | MITRE D3FEND ID & Official Name | D3FEND Tactic | CIS Controls v8 |
|---|---|---|---|---|
| 1 | Enforce allowlisting / block direct execution of `.vbe`, `.vbs`, `.js`, `.jse`, `.hta` via WSH (`wscript.exe`/`cscript.exe`) using AppLocker / WDAC / ASR | `D3-EAL` (Executable Allowlisting), `D3-EDL` (Executable Denylisting) | **Isolate** (*Execution Isolation*) | CIS 2.5 / 10.5 (IG2/IG3) |
| 2 | Filter risky archive attachments (`.rar` containing `.vbe`/`.vbs`/`.ps1`) at the SEG; enforce message authentication (SPF/DKIM/DMARC `quarantine`/`reject` + `rua`) | `D3-EF` (Email Filtering), `D3-FFV` (File Format Verification), `D3-MAN` (Message Authentication) | **Isolate** / **Harden** | CIS 9.5 / 9.7 (IG1/IG2) |
| 3 | Block DNS/FQDN `www[.]thecalmdogguide[.]com` & `valentimadvocacia[.]com[.]br` without blocking shared Cloudflare IPs | `D3-DNSDL` (DNS Denylisting), `D3-OTF` (Outbound Traffic Filtering) | **Isolate** (*Network Isolation*) | CIS 9.2 / 13.4 (IG1/IG2) |
| 4 | Enable PowerShell ScriptBlock Logging (EID 4104) + CLM; detect `aspnet_compiler.exe` hollowing, EID 25, EID 10 (`0x1438`), and `newdev` -> `chrome`/`msedge` | `D3-SEA` (Script Execution Analysis), `D3-PSA` (Process Spawn Analysis), `D3-PLA` (Process Lineage Analysis), `D3-PSMD` (Process Self-Modification Detection) | **Detect** (*Process Analysis*) | CIS 8.5 / 10.1 (IG2) |
| 5 | Monitor read access to browser profile files via Security EID 4663 (SACL) / EDR, plus file creation in `Program Files (x86)\Action!` & `Run` key changes | `D3-FAPA` (File Access Pattern Analysis), `D3-FCA` (File Creation Analysis), `D3-FIM` (File Integrity Monitoring) | **Detect** | CIS 8.5 / 8.11 (IG2) |
| 6 | Detect rotation of `>= 3` decoy domains within a short window & Android Nexus 7 User-Agent on Windows hosts | `D3-NTA` (Network Traffic Analysis), `D3-DNSTA` (DNS Traffic Analysis), `D3-NTSA` (Network Traffic Signature Analysis) | **Detect** | CIS 13.6 / 13.10 (IG2/IG3) |
| 7 | Incident response: purge email, terminate injected processes, remove `Action!`/`Run` artifacts, and revoke cookies/credentials | `D3-ER` (Email Removal), `D3-PT` (Process Termination), `D3-FEV` (File Eviction), `D3-RKD` (Registry Key Deletion), `D3-CR` (Credential Revocation) | **Evict** | CIS 17.6 (IG2) |
