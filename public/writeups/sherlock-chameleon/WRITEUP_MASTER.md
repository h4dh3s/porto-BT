# HTB Sherlock: Chameleon — Spoiler-Free DFIR Methodology Brief

> **HTB Sherlock Policy Notice:** To preserve the challenge experience for other practitioners, all task answers, exact indicators (domains, smart contract addresses, filenames, hashes, timestamps, and hostnames), and deobfuscation outputs have been omitted.

## Analytical Objective
Investigate a multi-stage drive-by initial access chain combining web-injected JavaScript staging, blockchain-hosted payload delivery (EtherHiding), user-assisted execution (ClickFix), and fileless PowerShell in-memory shellcode loading.

## Evidence Sources & Artifacts Examined
1. **Browser Artifacts:** Chromium History SQLite database and captured HTML exhibit (`Site.html`) to trace the initial browser redirect and inline script staging.
2. **Blockchain Read-Only Inspection:** Public JSON-RPC `eth_call` inspection of smart contract storage without interacting with live attacker infrastructure.
3. **Windows Registry & Execution Artifacts:** `NTUSER.DAT` (`RunMRU`), Windows Prefetch, and WinINet `WebCacheV01.dat` to corroborate manual `Win+R` command execution.
4. **PowerShell & Host Telemetry:** `Windows PowerShell` and `Microsoft-Windows-PowerShell/Operational` event logs (Event IDs `400`, `403`, `4104`) to reconstruct multi-stage in-memory script decoding and API resolution.

## Methodology & Tooling
- **Triage Extraction:** `dissect.target` and `python-registry` for offline hive/artifact extraction from VHDX triage images.
- **Event Log Correlation:** `Chainsaw` for structured EVTX querying and Script Block reconstruction (`EID 4104`).
- **Offline Deobfuscation:** Isolated Python and sandboxed VM parsing for multi-chunk hex/XOR script blocks and Fiber-based shellcode stubs.

## Defensive Takeaways
- Restrict or block `mshta.exe` execution via WDAC/AppLocker and disable `Win+R` (`NoRun` GPO) where operationally feasible to mitigate ClickFix lures.
- Enforce PowerShell Constrained Language Mode (CLM) and alert on `SysWOW64` PowerShell invocations, `Net.WebClient`, and suspicious `EID 4104` script blocks.
- Monitor or restrict browser-originating `eth_call` JSON-RPC requests to public blockchain nodes at the web gateway.
