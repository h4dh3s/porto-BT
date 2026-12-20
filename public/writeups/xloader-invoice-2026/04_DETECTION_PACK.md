# Detection Engineering Pack (Sigma Live Replay & YARA Goodware-Tested): Invoice ("Faktur") Phishing -> XLoader

**Case ID:** `CASE-2026-1205-XLOADER-01` (Rev. 4)  
**Sigma Rules (13 YAML files):** `./sigma/*.yml` | **Replay Script:** [replay_sigma_chainsaw.sh](./replay_sigma_chainsaw.sh) | **Raw Output Log:** [chainsaw_replay_output.txt](./chainsaw_replay_output.txt)  
**YARA (6 rules):** [detection_rules.yar](./detection_rules.yar) | **Python Verifier:** [validate_detections.py](./validate_detections.py) | **IOC CSV:** [IOCs_defanged.csv](./IOCs_defanged_public.csv)  
**Package Navigation:** [01 Executive Brief](./01_EXECUTIVE_BRIEF.md) | [02 Technical Report](./02_TECHNICAL_REPORT.md) | [03 Technical Annex](./03_TECHNICAL_ANNEX.md) | **04 Detection Pack**

---

## 1. Validation Methodology Transparency & False-Positive Caveats

- **Actually *replayed* against real EVTX files:** **13 vendor-neutral Sigma rules** (`./sigma/*.yml`) were executed directly using **`chainsaw 2.16.4`** (`sigma-event-logs-all.yml`) against authentic `.evtx` files, and cross-checked with Python script [validate_detections.py](./validate_detections.py).
- **Status of SPL queries (Section 4):** SPL query syntax has been corrected since Rev. 3, but they have **not yet been executed against a production Splunk instance**; treat them as translation references that must undergo a minimum **7-day *count-only* test** on production telemetry before promotion to blocking alerts.
- **EVTX negative-control scope limitation:** The *Post-Reboot Strict Idle Control* dataset covers only `~70 seconds` of VM idle time (`1,181` Sysmon events). Consequently, this report states **`"0 hits on idle control"`** rather than claiming a universal `"0 FP"` rate across all production environments.

---

## 2. Live Sigma Replay Results via Chainsaw (`chainsaw 2.16.4`)

Reproduction command: `bash reports/replay_sigma_chainsaw.sh` (raw output preserved in [chainsaw_replay_output.txt](./chainsaw_replay_output.txt)).

| Sigma File | EID / Source | Infected (`Run 3A+3B`, `18.1 MiB`) | Strict Idle Control (`--from 14:35:32Z`, `~70s`) | Atomic Test `R7` (Benign, `1.1 MiB`) | Status & Notes |
|---|---|---:|---:|---:|---|
| [r01_wsh_spawn_powershell_temp_bypass.yml](./sigma/r01_wsh_spawn_powershell_temp_bypass.yml) | Sysmon 1 / Sec 4688 | **2** | **0** | 0 | **Replay-validated** (`VENSESRP.ps1`, `XBPNURDZ.ps1`). 0 hits on idle control. |
| [r02_powershell_spawn_aspnet_compiler_noargs.yml](./sigma/r02_powershell_spawn_aspnet_compiler_noargs.yml) | Sysmon 1 / Sec 4688 | **219** | **0** *(1 pre-shutdown)* | 0 | **Replay-validated** — 5-second loop; aggregate `>= 2` within 30s in SIEM. |
| [r03a_sysmon_process_tampering_replaced.yml](./sigma/r03a_sysmon_process_tampering_replaced.yml) | Sysmon 25 | **1** | **0** | 0 | **Replay-validated** (`PID 4556`, `Image is replaced`). |
| [r03b_xloader_cross_process_access_injection.yml](./sigma/r03b_xloader_cross_process_access_injection.yml) | Sysmon 10 | **5** | **0** | 0 | **Replay-validated** (`0x00001438` among `aspnet_compiler`, `openvpn-gui`, `newdev`). *Sysmon EID 8 = 0.* |
| [r04_xloader_12targets_outbound_network.yml](./sigma/r04_xloader_12targets_outbound_network.yml) | Sysmon 3 | **0** *(GUI host: 183)* | **0** | 0 | **Defense-in-depth (honest negative result)** — in this sample, egress is delegated to `openvpn-gui.exe`. |
| [r05_xloader_dns_65_domain_pool.yml](./sigma/r05_xloader_dns_65_domain_pool.yml) | Sysmon 22 | **36** (`27` unique) | **0** | 0 | **Replay-validated (hunting)** — escalate only for Real C2 or `>= 3` unique domains/10 min. |
| [r06_xloader_12targets_credential_dll_load.yml](./sigma/r06_xloader_12targets_credential_dll_load.yml) | Sysmon 7 | **3** | **0** | 0 | **Replay-validated** (`newdev.exe` loads `wininet`, `winsqlite3`, `vaultcli`). |
| [r07a_xloader_action_dir_process_create.yml](./sigma/r07a_xloader_action_dir_process_create.yml) | Sysmon 1 / Sec 4688 | 0 | **2** *(persistence TP)* | **1** | **Replay-validated** (`Tgt4h78sx.exe`, `Oaxsl4xz.exe`, & `AtomicTest.exe`). |
| [r07b_xloader_action_dir_file_create.yml](./sigma/r07b_xloader_action_dir_file_create.yml) | Sysmon 11 | 0 *(dropped at shutdown)* | **0** | **1** | **Validated via Atomic Test `R7`** (clean copy of `aspnet_compiler.exe` to `Action!\AtomicTest.exe`). |
| [r07c_xloader_action_dir_registry_run.yml](./sigma/r07c_xloader_action_dir_registry_run.yml) | Sysmon 13 | 0 *(dropped at shutdown)* | **0** *(1 pre-shutdown)* | **1** | **Validated via Atomic Test `R7`** (`HKCU\...\Run\ATMTST`). |
| [r08a_xloader_12targets_spawn_browser.yml](./sigma/r08a_xloader_12targets_spawn_browser.yml) | Sysmon 1 / Sec 4688 | **2** | **0** | 0 | **Replay-validated** (`newdev.exe` -> `chrome.exe`, `msedge.exe`). |
| [r08b_xloader_12targets_inject_browser.yml](./sigma/r08b_xloader_12targets_inject_browser.yml) | Sysmon 10 | **4** | **0** | 0 | **Replay-validated** (`0x001fffff` & `0x00001438` into `chrome.exe` & `msedge.exe`). |
| [r09_security_4663_browser_cred_store_read.yml](./sigma/r09_security_4663_browser_cred_store_read.yml) | **Security EID 4663** | **26** (`8/8` files) | **0** | 0 | **Replay-validated** — covers **all profiles** (`\User Data\*`), requires **per-file** SACLs. |
| **Total Chainsaw Detections** | — | **298** (`9` rules) | **2** (`1` rule) | **3** (`3` rules) | 13/13 Sigma rules loaded without error (`chainsaw 2.16.4`). |

*Note on `Post-Reboot Unfiltered`:* Without the `--from 2026-12-05T14:35:32` filter, 2 pre-shutdown events appear prior to OS reboot (`14:35:10Z` `r07c` staging `ETJHY` & `14:35:14Z` `r02` final `aspnet_compiler.exe` before `shutdown /r`). After boot (`14:35:32Z`), **only** the 2 `r07a` events appear.

*Network Rule `R10` (Proxy / HTTP — outside EVTX scope):* Tested by [validate_detections.py](./validate_detections.py) against `http_c2_captured.jsonl` (`41` XLoader HTTP reqs) -> **`9` unique domains** triggered the `POST ^/[a-z0-9]{4}/$` pattern (exceeding the `>= 3` threshold; `0` hits on post-reboot control).

---

## 3. YARA Rule Validation (6 Rules: Separated Campaign vs. Family + 8,663-File Goodware Scan)

File: [detection_rules.yar](./detection_rules.yar). In Rev. 4, the XLoader memory rule was cleanly split into **1 campaign rule** (`XLoader_Campaign_TheCalmDog_RealC2`) and **1 cross-arch x86/x64 family rule** (`XLoader_Family_Unpacked_XRC4_DualPass`, independent of C2 domains/keys).

### 3.1 True Positive & Control Artifact Testing

| Test Artifact | Matching Rule(s) | Rule Scope |
|---|---|---|
| `70 % Balance Payment.vbe` | `VBE_Stager_Faktur_Campaign` | Campaign-specific |
| `YYBSMUFO.ps1` (`secured_stuub.ps1`) | `PS_Secure_Loader_v2_Layered_Engine` | Loader-family + key |
| `stage3_injector_DEVVV_WHORE.dll` | `DotNet_DEVVV_WHORE_Hollower` | Crypter/loader |
| `stage3_hollowed_payload.exe` | `MZER_Shellcode_PE_Wrapper` | Packer-family |
| `400000.aspnet_compiler.exe` (Run 3A RAM dump) | `MZER_Shellcode_PE_Wrapper` | Packer-family (live RAM) |
| `3080000.shc` (x86 unpacked core) | `XLoader_Campaign_TheCalmDog_RealC2`, `XLoader_Family_Unpacked_XRC4_DualPass` | Campaign + **Family x86** |
| `4e40000.shc` (x64 unpacked core) | `XLoader_Campaign_TheCalmDog_RealC2`, `XLoader_Family_Unpacked_XRC4_DualPass` | Campaign + **Family x64** |
| `1806a400000.shc` (x64 live core `openvpn-gui`) | `XLoader_Campaign_TheCalmDog_RealC2`, `XLoader_Family_Unpacked_XRC4_DualPass` | Campaign + **Family x64** |
| `50b0000.dll` (remapped `ntdll.dll`) | `NO_MATCH` | TN |
| `stage4_Oaxsl4xz.exe` (clean `aspnet_compiler.exe`) | `NO_MATCH` | TN |

### 3.2 Windows 10 Goodware False-Positive Testing (Clean FLARE-VM)
Scanned using `yara.exe -w` across **`8,663` clean files (`3,219,055,561` bytes / `3.00 GiB`)** in `12.42 seconds` (`System32` 4,509 files, `SysWOW64` 2,844 files, `WindowsPowerShell` 725 files, `Program Files\WindowsPowerShell` 148 files, `Program Files\Common Files` 437 files): **result `0` hits across all 6 rules** (per-folder breakdown in [03_TECHNICAL_ANNEX.md](./03_TECHNICAL_ANNEX.md#f-yara-goodware-false-positive-scan-benchmark-summary-clean-windows-10-flare-vm)).

---

## 4. SPL Query Translation Reference (Syntax Corrected — Not Yet Executed in Splunk)

*Note:* For cross-SIEM reliability, prioritize the **Sigma YAML** files in `./sigma/` (convertible via `sigma-cli` to your organization's field/CIM schema). List of 12 injection targets: `newdev.exe`, `verclsid.exe`, `convert.exe`, `NETSTAT.EXE`, `dfrgui.exe`, `RmClient.exe`, `pcaui.exe`, `mfpmp.exe`, `RMActivate_isv.exe`, `PresentationHost.exe`, `chkntfs.exe`, `wextract.exe`.

### R1 — Stage 1 WSH -> PowerShell Bypass (Split by Native Field Schema!)
**Sysmon EID 1:**
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
(ParentImage="*\\cscript.exe" OR ParentImage="*\\wscript.exe")
Image="*\\powershell.exe"
CommandLine="*\\Temp\\*.ps1*"
(CommandLine="*-ep bypass*" OR CommandLine="*-ExecutionPolicy Bypass*")
```
**Windows Security EID 4688** *(uses `NewProcessName` & `ParentProcessName`)*:
```spl
index=windows sourcetype="WinEventLog:Security" EventCode=4688
(ParentProcessName="*\\cscript.exe" OR ParentProcessName="*\\wscript.exe")
NewProcessName="*\\powershell.exe"
CommandLine="*\\Temp\\*.ps1*"
(CommandLine="*-ep bypass*" OR CommandLine="*-ExecutionPolicy Bypass*")
```

### R2 — Loop Spawning `aspnet_compiler.exe` Without Arguments (Sysmon EID 1)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
ParentImage="*\\powershell.exe"
Image="*\\aspnet_compiler.exe"
NOT (CommandLine="*-v *" OR CommandLine="*-m *" OR CommandLine="*-p *")
| bin _time span=30s
| stats count values(ProcessId) as pids by _time host ParentProcessId
| where count >= 2
```

### R3 — Process Hollowing & Cross-Process Injection (Sysmon EID 25 & EID 10)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
(
  (EventCode=25 Type="Image is replaced")
  OR
  (EventCode=10
   SourceImage IN ("*\\aspnet_compiler.exe","*\\newdev.exe","*\\verclsid.exe","*\\convert.exe",
                   "*\\NETSTAT.EXE","*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
                   "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
   GrantedAccess IN ("0x00001438","0x1438","0x001fffff","0x1fffff"))
)
| where EventCode=25 OR lower(TargetImage)!=lower(SourceImage)
```

### R4 — Outbound Network Traffic from 12 Injection Targets (Sysmon EID 3 — *Defense-in-Depth*)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3 Initiated="true"
Image IN ("*\\newdev.exe","*\\verclsid.exe","*\\convert.exe","*\\NETSTAT.EXE",
          "*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
          "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
DestinationPort IN (80, 443, 8080, 8443)
NOT DestinationIp IN ("127.0.0.1", "::1")
```

### R5 — DNS Pool Correlation for 65 XLoader Domains (Sysmon EID 22 / DNS Logs)
```spl
(index=dns) OR (index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22)
| eval q=lower(trim(coalesce(QueryName, query), "."))
| lookup xloader_65_domains.csv domain AS q OUTPUT role
| where isnotnull(role)
| bin _time span=10m
| stats dc(q) as unique_domains values(role) as roles values(q) as domains by _time host src_ip Image
| where unique_domains >= 3 OR like(roles, "%real_c2%")
```

### R6 — Sensitive DLL Load by 12 Targets (Sysmon EID 7)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=7
Image IN ("*\\newdev.exe","*\\verclsid.exe","*\\convert.exe","*\\NETSTAT.EXE",
          "*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
          "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
ImageLoaded IN ("*\\vaultcli.dll","*\\winsqlite3.dll","*\\sqlite3.dll","*\\nss3.dll","*\\wininet.dll")
```

### R7 — `Action!` Persistence Artifact & Registry Run Key (Sysmon EID 1 / 11 / 13)
*Operational note:* Because persistence proved *broken*, a production **endpoint file sweep** for the presence of `C:\Program Files (x86)\Action!\` is just as critical as real-time detection for uncovering historical infections.
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
(
  (EventCode=1 Image="*\\Program Files (x86)\\Action!\\*.exe" NOT OriginalFileName="Action.exe")
  OR (EventCode=11 TargetFilename="*\\Program Files (x86)\\Action!\\*.exe")
  OR (EventCode=13 TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\*" Details="*\\Action!\\*.exe*")
)
```

### R8 — Headless Browser Spawn & Injection by 12 Targets (Sysmon EID 1 & EID 10)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
(
  (EventCode=1
   ParentImage IN ("*\\newdev.exe","*\\verclsid.exe","*\\convert.exe","*\\NETSTAT.EXE",
                   "*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
                   "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
   Image IN ("*\\chrome.exe","*\\msedge.exe"))
  OR
  (EventCode=10
   SourceImage IN ("*\\newdev.exe","*\\verclsid.exe","*\\convert.exe","*\\NETSTAT.EXE",
                   "*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
                   "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
   TargetImage IN ("*\\chrome.exe","*\\msedge.exe")
   GrantedAccess IN ("0x001fffff","0x1fffff","0x00001438","0x1438"))
)
```

### R9 — Multi-Profile Chromium Credential/Cookie File Read Access (**Windows Security EID 4663**)
*Prerequisites & volume control:* Enable `auditpol /set /subcategory:"File System" /success:enable`. **Apply `ReadData (Success)` SACLs ONLY to the specific target files** (`Local State`, `Login Data`, `Web Data`, `Cookies`) inside each profile (`Default`, `Profile 1`, `Profile 2`, ...), **NOT** to the entire `User Data` folder, to keep 4663 log volume manageable. Add officially signed EDR/AV & backup agents to exclusions after a 7-day *count-only* test.
```spl
index=windows sourcetype="WinEventLog:Security" EventCode=4663
(ObjectName="*\\User Data\\*\\Login Data"
 OR ObjectName="*\\User Data\\*\\Web Data"
 OR ObjectName="*\\User Data\\Local State"
 OR ObjectName="*\\User Data\\*\\Network\\Cookies"
 OR ObjectName="*\\User Data\\*\\Cookies")
NOT ProcessName IN ("*\\chrome.exe","*\\msedge.exe","*\\brave.exe","*\\opera.exe",
                    "*\\elevation_service.exe","*\\MsMpEng.exe")
```

### R10 — HTTP Decoy Rotation & XLoader URI Pattern (Proxy / SWG — SPL Syntax Corrected)
```spl
index=proxy http_method="POST"
| regex uri_path="^/[a-z0-9]{4}/$"
| eval h=lower(http_host)
| lookup xloader_65_domains.csv domain AS h OUTPUT role
| where isnotnull(role)
| bin _time span=10m
| stats dc(h) as uniq_hosts count as reqs values(h) as hosts by _time src_ip
| where uniq_hosts >= 3
```
**Complementary User-Agent & random query-parameter pattern rule** *(adjust with an asset/CMDB lookup if scoping to Windows workstation subnets; the `os_platform` field is not assumed present by default in proxy logs)*:
```spl
index=proxy http_method IN ("GET","POST")
http_user_agent="Mozilla/5.0 (Linux; Android 5.1.1; Nexus 7 Build/LMY47V; wv)*"
| regex uri="^/[a-z0-9]{4}/(\?[A-Za-z0-9]{2,10}=[A-Za-z0-9+/=_~-]{40,})?$"
| stats count dc(http_host) as uniq_hosts values(http_host) as hosts by src_ip
| where uniq_hosts >= 2
```

---

## 5. Retro-Hunt Playbook (17 Nov 2026 23:00 UTC to Present)

1. **Verify Log Retention First:** Confirm that Exchange Online, DNS, Proxy/SWG, and EDR retention reaches back to `2026-11-17 23:00 UTC` (document in the *Basis* column of [01_EXECUTIVE_BRIEF.md](./01_EXECUTIVE_BRIEF.md) if any sensor has shorter retention).
2. **Email (Exchange Online):** Search for `[redacted-user]@[redacted-sender-domain].example`, subject `KONFIRMASI TRANSFER sisa FAKTUR`, Message-ID `<[redacted-id].1794959136928.JavaMail.zimbra@[redacted-sender-domain].example>`, or attachments `70 % Balance Payment.rar`/`.vbe`. Collect the full BCC recipient list and export the original `.eml` (including SMTP `Received:` headers).
3. **Stage 2 Staging (Proxy/DNS):** Search for hits to `valentimadvocacia[.]com[.]br` or `*/secured_stuub.ps1`. **1 hit = high-priority escalation.**
4. **XLoader 65-Domain Pool (DNS/Proxy):**
   - **High Confidence (Escalate & Isolate):** Any hit to `www[.]thecalmdogguide[.]com` (especially `/t2rs/`), **or** 1 internal IP contacting **`>= 3` unique decoy domains** within `<= 15 minutes` with `POST ^/[a-z0-9]{4}/$` / Android Nexus 7 UA.
   - **Noise (Close):** A **single** hit to 1 third-party decoy domain (e.g., `www[.]bestbuy[.]ca`, `www[.]cafepress[.]com`, `www[.]larepublica[.]pe`) from normal browser traffic.
5. **Endpoint Sweep (EDR / Live Query):** Search for the presence of `C:\Program Files (x86)\Action!\`, `C:\Users\*\AppData\Local\Temp\15416Fr44`, `C:\Temp\<8_UPPERCASE>.ps1`, and historical `r01`–`r09` events.
