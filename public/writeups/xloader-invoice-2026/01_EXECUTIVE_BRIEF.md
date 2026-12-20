# Executive Brief: "KONFIRMASI TRANSFER sisa FAKTUR" (Invoice Balance Transfer Confirmation) Phishing Investigation (XLoader)

**Case ID:** `CASE-2026-1205-XLOADER-01`  
**Report Date:** 2026-12-05 (Rev. 4 — Portfolio Benchmark: Sigma Live Replay via Chainsaw, 8,663-File YARA Goodware Scan, Atomic Test R7)  
**Distribution Classification:** TLP:CLEAR / Public Portfolio Draft (Pre-sanitized — review and adjust manual redactions prior to publication)  
**Threat Classification:** Infostealer / Credential & Cookie Harvester (**XLoader**, modern successor to FormBook; architectural traits consistent with the v7.5+/v8.x lineage, exact minor version unconfirmed)  
**Document Package:** **01 Executive Brief** | [02 Technical Report](./02_TECHNICAL_REPORT.md) | [03 Technical Annex](./03_TECHNICAL_ANNEX.md) | [04 Detection Pack](./04_DETECTION_PACK.md)

---

## 1. Incident Status & Impact (Organization vs. Sandbox)

| Scope | Confirmed Phase | Current Status | Basis / Log Verification Status |
|---|---|---|---|
| **Organizational Environment (`[redacted-org].example`)** | **Delivery only** (email delivered via BCC to reporter `reporter@[redacted-org].example` on 18 Nov 2026 and forwarded to IT Service Desk) | **Unknown whether execution occurred on production hosts** (no execution reported by the reporter; *not* proof of non-infection) | **Reporter statement & forwarded email only.** Production log verification **NOT yet executed** — must be populated post retro-hunt: Exchange Online message trace, Proxy/SWG, DNS, & EDR (range `2026-11-17 23:00Z` to present; note if log retention `< 18 days` does not reach 17 Nov). |
| **Sandbox Environment (`FLARE-VM`, Run 1 & offline Run 3)** | **Exploitation through Actions on Objectives** (4-stage attack chain executed in isolated lab) | **Confirmed malicious.** Malware steals Chrome/Edge DPAPI credentials, autofill data, session cookies, and clipboard contents, and attempts exfiltration via rotating HTTP (`T1041`, *attempted*). | **Fully verified in lab:** Run 1 NAT PCAP (`226 MB`) + Procmon + memory dumps; Run 3A/3B offline (`0` outbound packets on `eth0`), Sysmon v15.22 (`9,483` events), Security EID `4663` (`26` hits), & full reboot test. |

**Key Persistence Finding:** The `HKCU\...\Run` -> `C:\Program Files (x86)\Action!\<random>.exe` persistence attempt **proved non-functional (*broken persistence*)** in this fileless hollowing chain. The copied file (both `Oaxsl4xz.exe` in Run 1 and `Tgt4h78sx.exe` in Run 3B) is a *bit-for-bit* identical copy of the legitimate Microsoft binary `aspnet_compiler.exe` (`56,368` bytes), which upon reboot testing exited immediately within `140–698 ms` without reviving the malware. Nevertheless, the presence of the `Action!` folder or that `Run` registry value is a **high-confidence indicator of prior XLoader execution** on the endpoint.

---

## 2. Attack Chain Summary (4 Stages)

1. **Stage 1 — VBScript Stager (`70 % Balance Payment.vbe`):** A RAR5 archive containing a plaintext VBScript disguised as `.vbe` that downloads Stage 2 over HTTPS from `hxxps://valentimadvocacia[.]com[.]br/wp-admin/css/colors/blue/secured_stuub.ps1` (a >2.5-year-old WordPress site, assessed as compromised) to `C:\Temp\<8_UPPERCASE>.ps1`.
2. **Stage 2 — Layered PowerShell Loader:** Decrypts an AES-256-CBC + GZip payload (`1.12 MB`) in memory and runs a 5-second monitoring loop checking for `aspnet_compiler` without installing persistence of its own.
3. **Stage 3 — Reflective .NET Process Hollowing (`DEVVV.WHORE`):** Loads a .NET DLL in memory and performs *process hollowing* into `aspnet_compiler.exe` using a shellcode-wrapped PE with an `MZER` stub (`286,720` bytes).
4. **Stage 4 — XLoader In-Memory Execution:** Injects code into an active GUI process (`openvpn-gui.exe` in the sandbox) for network traffic and spawns `SysWOW64\newdev.exe` to harvest Chrome/Edge data (including spawning and injecting headless `chrome.exe` and `msedge.exe`), autofill, cookies, and clipboard contents.

Separate static configuration analysis of the unpacked memory dumps extracted **1 Primary Configured C2** (`www[.]thecalmdogguide[.]com/t2rs/`, registered `2026-10-14` via Cloudflare — **34 days before the phishing email**; returned `404`/`405` during Run 1 observation) and **64 decoy domains** (third-party *chaff*). A total of **33 of 65 domains** (`22` in Run 1 PCAP + `11` additional in Run 3B Sysmon DNS) have been validated live with a `100%` match rate.

---

## 3. Priority Actions for IT & SOC Teams

1. **Email Purge & BCC Recipient Identification (Immediate — Today):**
   - Run *Content Search & Soft/Hard Purge* in Microsoft 365 Exchange Online for sender `[redacted-user]@[redacted-sender-domain].example`, subject `KONFIRMASI TRANSFER sisa FAKTUR`, Message-ID `<[redacted-id].1794959136928.JavaMail.zimbra@[redacted-sender-domain].example>`, or attachment `70 % Balance Payment.rar` / `.vbe`.
2. **FQDN/URL-Based Blocking — NOT CDN IPs (Immediate):**
   - **BLOCK** via DNS Firewall / Secure Web Gateway: `www[.]thecalmdogguide[.]com` (Primary Configured C2) and URL/FQDN `valentimadvocacia[.]com[.]br` (Stage 2 staging).
   - **DO NOT BLOCK** shared Cloudflare IPs (`172[.]67[.]138[.]130`, `104[.]21[.]70[.]183`), as doing so risks disrupting other legitimate services behind Cloudflare.
   - **DO NOT ADD THE 64 DECOY DOMAINS TO BLOCKLISTS** (they include legitimate third-party sites such as `www[.]bestbuy[.]ca`, `www[.]cafepress[.]com`). Use the decoy list **strictly for hunting and correlation**.
   - **DO NOT BLOCK** hash `99a2c778...` (`Oaxsl4xz.exe` / `Tgt4h78sx.exe`), as it is the hash of the legitimate Microsoft binary `aspnet_compiler.exe`.
3. **DNS / Proxy & EDR Retro-Hunt (17 Nov 2026 to Present):**
   - Deploy the validated detection package in [04_DETECTION_PACK.md](./04_DETECTION_PACK.md). Triage priorities:
     - **Single hit to 1 decoy** = most likely *noise* (insufficient to indicate infection).
     - **Hit to `www[.]thecalmdogguide[.]com`**, **or `>= 3` unique decoy domains from 1 host within a short window (`POST ^/[a-z0-9]{4}/$`)** = strong indicator of infection; immediately isolate the endpoint and perform credential resets plus browser session/cookie revocation.
4. **External Abuse Reporting (Optional / CERT Coordination):**
   - Report `thecalmdogguide[.]com` to `registrar-abuse@cloudflare.com` (IANA ID `1910`) and notify the owner/hoster of `valentimadvocacia[.]com[.]br` regarding the suspected WordPress compromise.
   - Verify *out-of-band* with `[redacted-sender-domain].example` (do not immediately block their web domain/IP before confirming *spoofing* vs. account compromise).

---

## 4. Open Gaps (Unknowns)

- **True Origin of Sending SMTP Server (`Low-Moderate` confidence):** The `.msg` file is an inline *forward* from the reporter, so original `Received:` headers and inbound SPF/DKIM/DMARC results are unavailable. Because `[redacted-sender-domain].example` has only `DMARC p=none`, it cannot yet be determined whether `[redacted-user]@[redacted-sender-domain].example` was compromised or *spoofed*. *Action:* retrieve the *message trace* and original inbound message from Exchange Online.
- **Internal Recipient Scope & Production Execution Status:** Because the email was sent via BCC, Exchange Online logs and proxy/EDR *retro-hunts* back to `17 Nov 2026 23:29 UTC` are required.
- **Post-Beacon Tasking:** The Primary C2 returned `404`/`405` during Run 1 (unresponsive / *dead* / *sinkholed* / rejecting requests without valid context), so potential follow-on payload delivery was not observed.
- **Exact XLoader Minor Version:** Cryptographic and browser-injection traits point to XLoader v7.5+/v8.x, but the *per-domain* HTTP encryption keys reside in *JIT-encrypted* routines, so the `GET` beacon ciphertext (`QtyuOPj/...`) has not yet been decrypted to a plaintext version tag.
- **Production Validation of Detection Rules:** All 13 Sigma rules were *replayed* against lab EVTX files (`chainsaw 2.16.4`) and all 6 YARA rules passed a *goodware scan* (`8,663` files / `3.00 GiB` -> `0` hits), but they have **not yet** undergone a 7-day *count-only* test against production SIEM telemetry.
