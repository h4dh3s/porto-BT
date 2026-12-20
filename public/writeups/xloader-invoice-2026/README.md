# End-to-End DFIR & Malware Analysis: Multi-Stage Invoice Phishing to XLoader

**Case Reference:** `CASE-2026-1205-XLOADER-01` (Rev. 4 — Public Portfolio Draft)  
**Malware Family:** **XLoader** (FormBook successor; architectural traits consistent with v7.5+/v8.x)  
**Attack Vector:** Invoice-themed phishing attachment (`RAR5` -> plaintext `.vbe` -> AES-256-CBC/GZip PowerShell -> `.NET` reflective hollowing -> `MZER` PE -> in-memory XLoader)

> **Pre-Publication Editorial Notice:** This folder is a **pre-sanitized, malware-free draft** prepared for manual review and final filtering by the author before public release. Raw evidence (`.zip`, `.msg`, `raw_headers.txt`), live malware stages, and memory dumps are intentionally excluded. Verify final censorship preferences (e.g., whether third-party compromised staging domain `valentimadvocacia[.]com[.]br` should remain defanged or be masked) prior to pushing publicly.

---

## Key Technical Highlights

- **4-Stage Fileless Execution Chain:** Deobfuscated from `.vbe` stager through AES-256-CBC/GZip PowerShell (`PS Secure Loader v2`), reflective `.NET` process hollower (`DEVVV.dll`), and `MZER` shellcode-wrapped PE hollowed into `aspnet_compiler.exe`.
- **Two-Pass Dynamic Analysis (Live NAT + 100% Air-Gapped Offline Lab):**
  - Run 3 executed with **0 external packets leaked** (`Ethernet0` capture: `384 B` / `0` packets), local TLS interception with `SSLKEYLOGFILE` decrypted via `tshark`, synthetic DPAPI-encrypted Chrome/Edge bait credentials + clipboard tokens, and `200 ms` polling capturing the short-lived hollowed `aspnet_compiler.exe` (`T+3.98s`, bit-for-bit hash match with extracted Stage 3 PE).
  - Empirical bait proof in shared IPC heap (`4aa0000.shc`): plaintext DPAPI-decrypted Chrome password, Chrome/Edge cookies, autofill, and clipboard — corroborated by **26 Windows Security EID 4663** (`ReadData`) hits across `8/8` browser files.
- **Empirical Discovery — *Broken Persistence* (4 Independent Proofs):**
  - Both `Oaxsl4xz.exe` (Run 1) and `Tgt4h78sx.exe` (Run 3B) are **bit-for-bit identical** to clean Microsoft-signed `aspnet_compiler.exe` (`56,368 B`, `SHA-256: 99a2c778...`), copied from disk into IPC offset `0x2dde28` because XLoader ran inside a hollowed host process.
  - Full OS reboot with `AutoAdminLogon` showed both executables exit cleanly in **`140 ms` and `698 ms`** with **0** post-reboot malicious telemetry.
- **Static Configuration Extraction (`1` Primary C2 vs `64` Decoys):**
  - Reversed dual-pass byte-subtraction RC4 (`xrc4`) and 20-byte layered key derivation; mechanically proved real C2 swap (`cmove rdi, r14` per 16-domain batch).
  - **33 / 65** configured domains empirically observed live across Run 1 PCAP (`22`) and Run 3B Sysmon EID 22 (`+11` new decoys) — **100% match, 0 unpredicted domains**.
- **Honest Negative Findings & Headless Browser Injection:**
  - Confirmed **Sysmon EID 8 (`CreateRemoteThread`) = 0** (injection relies on EID 10 `0x00001438`/`0x001fffff` & EID 25 `ProcessTampering`).
  - Confirmed **0 outbound connections** from the 12 hardcoded SysWOW64 injection targets (`newdev.exe` stays local while `openvpn-gui.exe` handles 100% of HTTP egress), plus `newdev.exe` spawning and injecting `chrome.exe` and `msedge.exe` (in-browser Chromium key extraction).
- **Vendor-Neutral Detection Pack — Replayed & Goodware-Tested:**
  - **13 Sigma YAML rules** replayed via `chainsaw 2.16.4` (`298` detections on infected Run 3A+3B EVTX, `2` broken-persistence detections on strict post-reboot idle control, and `3/3` detections on benign Atomic Test `R7`).
  - **6 YARA rules** (cleanly separated campaign vs cross-arch x86/x64 `xrc4` family rule) scanned across **`8,663` clean Windows 10 files (`3.00 GiB`) in `12.42 s` -> `0` hits**.

---

## Repository Structure

| File / Directory | Purpose |
|---|---|
| [01_EXECUTIVE_BRIEF.md](./01_EXECUTIVE_BRIEF.md) | 1-page management brief with explicit verification-basis matrix and prioritized actions |
| [02_TECHNICAL_REPORT.md](./02_TECHNICAL_REPORT.md) | Full technical investigation (email forensics, 4-stage chain, reboot test, config RE, ATT&CK & verified D3FEND) |
| [03_TECHNICAL_ANNEX.md](./03_TECHNICAL_ANNEX.md) | 35 artifact hashes, 8 20-byte keys, IPC struct map, 64-decoy matrix, and goodware YARA scan breakdown |
| [04_DETECTION_PACK.md](./04_DETECTION_PACK.md) | Chainsaw Sigma replay matrix, 6 YARA rules, fixed SPL references, multi-profile EID 4663, and retro-hunt playbook |
| `./sigma/` | 13 vendor-neutral Sigma 2.0 YAML rules (`r01`–`r09`) |
| [detection_rules.yar](./detection_rules.yar) | 6 YARA rules (4 stage/loader + 1 campaign + 1 cross-arch x86/x64 XLoader `xrc4` family rule) |
| [IOCs_defanged_public.csv](./IOCs_defanged_public.csv) | Defanged IOCs with `recommended_action` (purported third-party sender excluded) |
| [extract_xloader_config.py](./extract_xloader_config.py) | Sample-specific standalone Python verification extractor |
| [validate_detections.py](./validate_detections.py) | Standalone Python EVTX & HTTP emulator detection verifier |
| [replay_sigma_chainsaw.sh](./replay_sigma_chainsaw.sh) | Reproducible Chainsaw Sigma replay script |
| [chainsaw_replay_output.txt](./chainsaw_replay_output.txt) | Captured `chainsaw 2.16.4` output (local paths scrubbed) |
