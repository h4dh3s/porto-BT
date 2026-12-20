# Phase 13 Technical Addendum: Deep Forensic Closure (Live RWX `malfind` + RAM YARA, NTFS `$UsnJrnl:$J`, Decompressed Prefetch, `SRUDB.dat`, `ShimCache`, & Passive Infrastructure Pivoting)

**Case ID:** `CASE-2026-12-19-CLICKFIX-FRAMEXTV`  
**Scope:** Non-destructive addendum closing all remaining locally executable technical gaps identified in our post-Phase-12 audit. Zero pre-existing reports or lab packages were modified.  
**Date Completed:** 2026-12-19 (UTC / UTC+7)  
**Integrity Manifest:** `SHA256SUMS_PHASE13.txt`

---

## 1. Phase 13 Gap Closure Summary

| Remaining Technical Gap | Closure Status | Ground-Truth Proof Produced in Phase 13 |
| :--- | :--- | :--- |
| **1. Live Active RWX Memory Snapshot for Volatility 3 `malfind` & RAM YARA** | **CLOSED (+ NEW DISCOVERY)** | Captured snapshot `clickfix-phase13-rwx-live` (`run4_stage4_stage5_rwx_live.vmem.zst`, `532 MB` zst). `windows.malware.malfind --pid 6704 --dump` extracted two live unbacked `PAGE_EXECUTE_READWRITE` VADs: (a) **Stage-5 shellcode** (`0x27b9e6b0000`, `569,344 B`, bit-for-bit SHA-256 `b4019f735ab09c50ed1f6d9998bd5c4b41700bd9cd19e168efc35c56a0b0943b`, **matched live by YARA** `ClickFix_Stage5_AntiVM_AES256_ByteReverse_Shellcode`); and (b) **NEW DISCOVERY:** an `8 KB` RWX **Halo's Gate / NTDLL hook-check stub** (`0x27b9e6a0000`) checking `4c 8b d1 b8` (`mov r10, rcx; mov eax, SSN`). |
| **2. NTFS `$UsnJrnl:$J` Recovery of Deleted `Add-Type` Files** | **CLOSED** | Parsed `190,857` NTFS USN Journal records (`USN Journal ID 0x01dc10618bd280ab`) from `clickfix-post-detonation`, recovering **69 ClickFix records** including the full sub-second `File create` -> `Data extend` -> `0x80000200 File delete | Close` lifecycle of all 7 ephemeral `Add-Type` files (`0vuvzfdl.0.cs`, `0vuvzfdl.cmdline`, `0vuvzfdl.dll`, `0vuvzfdl.tmp`, `0vuvzfdl.out`, `0vuvzfdl.err`, `CSCB597EBA217E64A33B9B580A6B8FF65.TMP`, `RES7922.tmp`). |
| **3. Decompressed Windows 10 Prefetch (`.pf`) Internal Parsing (`pyscca`)** | **CLOSED** | Decompressed MAM-compressed `CURL.EXE-669CD8D3.pf` (`ver=30`, `run_count=1`, `2026-12-19 12:38:14.044095 UTC`), proving direct internal file reference `\USERS\FT\APPDATA\LOCAL\TEMP\TAK.TXT`; plus `CMD.EXE-0BD30981.pf` (`run_count=3`) referencing `CURL.EXE` and `WINR_MARKER.TXT`. |
| **4. `SRUDB.dat` ESE Tables (`dissect.esedb`) & `ShimCache` (`AppCompatCache`)** | **CLOSED** | Parsed `455` `SruDbIdMapTable` entries, `137` `NetDataUsage` rows (`powershell.exe` bytes sent/received), `555` `AppResourceUsage` rows, and `777` `ShimCache` entries from `SYSTEM` hive. |
| **5. Passive Infrastructure Pivoting (C2 `45.155.69[.]216`, Staging `94.26.83[.]182`, Lure `.bond`, Ad-Maven CDN)** | **CLOSED** | Uncovered **2 co-hosted domains** on C2 IP `45.155.69[.]216` (Nginx): **`tophelmetcams[.]com`** (Shodan InternetDB) and **`cantrimbaskets[.]com`** (urlscan.io); **3 additional ClickFix subdomains** (`6gr5`, `cfha`, `xbaviz.otakumediaconsult[.]bond`); **Caddy/Go** stack on `94.26.83[.]182`; and `432` urlscan hits on `d7oc8z3lu6svo.cloudfront[.]net` confirming shared ad-tech CDN. |
| **6. Automated Schema & Regex Validation (Sigma YAML + Suricata PCRE)** | **CLOSED (Local)** | Programmatically verified `5/5` Sigma YAML rules (`PyYAML` + mandatory field schema) and `6/6` Suricata rules (PCRE regex compilation + SID/msg structure). *(Live `suricata`/`sigma-cli` binary execution still requires those engines to be installed on a staging sensor.)* |

---

## 2. Verified Ground-Truth Outputs

### 2.1 Live Memory Forensics (`windows.malware.malfind --pid 6704 --dump`) & New EDR-Evasion Discovery
- **Memory Image:** `flare-Snapshot13.vmem` -> archived as `run4_stage4_stage5_rwx_live.vmem.zst` (`532 MB`)
- **VAD #1 (`0x27b9e6b0000–0x27b9e73afff`, `139` pages = `569,344 B`, `PAGE_EXECUTE_READWRITE`, `PrivateMemory: 1`):**
  - Dumped directly by Volatility 3 to `pid.6704.vad.0x27b9e6b0000-0x27b9e73afff.dmp`.
  - **SHA-256:** `b4019f735ab09c50ed1f6d9998bd5c4b41700bd9cd19e168efc35c56a0b0943b` (bit-for-bit match with Stage-5!).
  - **Live YARA Scan on Volatility Dump:** `ClickFix_Stage5_AntiVM_AES256_ByteReverse_Shellcode` -> **MATCH**.
  - Stage-5 entry `call 0x27b9e72a45d` (`e8 58 a4 07 00`), payload size `0x7a410`, byte-reversal flag `0x3`, and AES-256-CBC key `524de37888f5008f...` are directly visible in `vol3_malfind_pid6704.txt`.
- **VAD #2 (`0x27b9e6a0000–0x27b9e6a1fff`, `2` pages = `8,192 B`, `PAGE_EXECUTE_READWRITE`, SHA-256 `c3cebbbcaee3061ec8a0b94716824961613d1caff8822f9959d212cfb2ea8f3f`) — NEW DISCOVERY:**
  - Disassembly at `0x27b9e6a0005`: sequential byte checks `cmp eax, 0x4c`, `cmp eax, 0x8b`, `cmp eax, 0xd1`, `cmp eax, 0xb8` (`4c 8b d1 b8` = `mov r10, rcx; mov eax, <SSN>`).
  - **Analytical Finding:** Proves Stage-4 allocates an auxiliary RWX stub implementing **NTDLL userland EDR hook detection / Halo's Gate syscall resolution** (`T1106` / `T1562.001`) prior to invoking Stage-5.

### 2.2 NTFS `$UsnJrnl:$J` Deleted `Add-Type` Artifact Timeline (`clickfix-post-detonation`)
Artifact: `usn_clickfix_hits.csv` (`USN Journal ID: 0x01dc10618bd280ab`, `190,857` total rows, `69` ClickFix records; timestamps shown in guest local `UTC+7` = `UTC + 7h`):

| USN | Timestamp (Local UTC+7 / UTC) | Filename | NTFS Reason Flags |
| :--- | :--- | :--- | :--- |
| `279809688–279809848` | `18:09:19+7` (`11:09:19Z`) | `tak.txt` | `File create` -> `Data extend | Close` |
| `279810624–279810784` | `18:09:19+7` (`11:09:19Z`) | `J68.ps1` | `File create` -> `Data extend | Close` |
| `279813912–279814000` | `18:09:26+7` (`11:09:26Z`) | `0vuvzfdl.tmp` | `File create | Close` |
| `279814144–279814320` | `18:09:26+7` (`11:09:26Z`) | `0vuvzfdl.0.cs` | `File create` -> `Data extend | Close` (C# `KF4771` source) |
| `279814408–279814776` | `18:09:26+7` (`11:09:26Z`) | `0vuvzfdl.dll`, `0vuvzfdl.cmdline` | `File create` -> `Data extend | Close` |
| `279815136–279816072` | `18:09:26+7` (`11:09:26Z`) | `CSCB597EBA217E64A33B9B580A6B8FF65.TMP`, `RES7922.tmp` | `File create` -> `Data overwrite` -> **`File delete | Close`** |
| `279816160–279816424` | `18:09:26+7` (`11:09:26Z`) | `0vuvzfdl.dll` | `Data overwrite | Data extend | Close` (PE compiled) |
| `279816512–279817272` | `18:09:26+7` (`11:09:26Z`) | `CSCB597...TMP`, `0vuvzfdl.out`, `.tmp`, `.cmdline`, `.0.cs`, `.err`, `.dll` | **`0x80000200 File delete | Close`** (complete temp cleanup within <1s) |

### 2.3 Decompressed Prefetch (`pyscca`), `SRUDB.dat` (`dissect.esedb`), & `ShimCache`
- **Prefetch (`prefetch_pyscca_report.txt`):**
  - `CURL.EXE-669CD8D3.pf`: `ver=30`, `run_count=1`, `last_run=2026-12-19 12:38:14.044095 UTC`, explicitly references `\USERS\FT\APPDATA\LOCAL\TEMP\TAK.TXT`.
  - `CMD.EXE-0BD30981.pf`: `ver=30`, `run_count=3`, `last_run=2026-12-19 12:38:13.887804 UTC`, explicitly references `CURL.EXE` and `WINR_MARKER.TXT`.
- **SRUDB.dat (`srudb_parsed.txt`):** `455` `SruDbIdMapTable` entries, `137` `NetDataUsage` rows (`powershell.exe` recorded at `23,050`/`52,396`/`26,706` bytes sent and `1,014,963`/`3,771,364`/`829,841` bytes received), `555` `AppResourceUsage` rows.
- **ShimCache (`shimcache_run1.txt`):** `777` entries parsed cleanly from `SYSTEM` hive (`Sysmon64.exe`, `chrome.exe`, `csc.exe`, `cvtres.exe`, `powershell.exe`, `cmd.exe`).

### 2.4 Passive OSINT Infrastructure Cluster Pivoting (`passive_pivot.txt`)
All associations below are strictly **[THREAT INTEL ENRICHMENT]** (passive OSINT only; zero live connections from host):
- **LegionLoader C2 IP `45.155.69[.]216` (Nginx, ports `80, 443`, Cloudflare NS `macy`/`anuj.ns.cloudflare.com`):**
  - Co-hosted domains discovered: **`tophelmetcams[.]com`** (Shodan InternetDB) and **`cantrimbaskets[.]com`** (urlscan.io) — high-value threat-hunting pivots sharing the exact C2 VPS IP and expired-business-name pattern of `goldeneggnovato[.]com`.
- **Stage-1/Stage-3 Server `94.26.83[.]182`:** Runs **Caddy (Go)** on ports `80, 443` (`4` urlscan.io historical scans).
- **ClickFix Lure Domain `otakumediaconsult[.]bond` (Cloudflare `104.21.85[.]150`, `172.67.207[.]41`, NS `diva`/`matias.ns.cloudflare.com`):**
  - Additional ClickFix lure subdomains observed on urlscan.io: **`6gr5.otakumediaconsult[.]bond`**, **`cfha.otakumediaconsult[.]bond`**, **`xbaviz.otakumediaconsult[.]bond`**.
- **Ad-Maven CDN `d7oc8z3lu6svo.cloudfront[.]net`:** `432` urlscan.io results across numerous unrelated sites, independently confirming shared ad-tech infrastructure.

---

## 3. Remaining Inherent Boundaries (Cannot Be Closed Offline by Design)
1. **Live C2 Follow-On Payload:** Intentionally not retrieved from live `goldeneggnovato[.]com/nfront.php` to maintain air-gap containment and passive OPSEC.
2. **Production CrowdStrike Endpoint Telemetry:** Requires access to the real enterprise CrowdStrike tenant to confirm whether the original bare-metal victim executed Stage-6/Stage-7 live.
3. **Engine-Level Suricata & SIEM Deployment Tests:** Local syntax/PCRE/YAML validation is 100% complete (`5/5` Sigma YAML, `6/6` Suricata PCRE); live engine playback awaits deployment on an environment with `suricata` and Splunk/Elastic/Falcon SIEM installed.
