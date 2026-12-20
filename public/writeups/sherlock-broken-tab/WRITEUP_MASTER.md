# HTB Sherlock: Broken Tab — Spoiler-Free DFIR Methodology Brief

> **HTB Sherlock Policy Notice:** To preserve the challenge experience for other practitioners, all task answers, exact indicators (URLs, extension IDs, filenames, memory addresses, C2 keys, timestamps, and exfiltrated payloads) have been omitted.

## Analytical Objective
Reconstruct a browser renderer crash caused by a Chromium vulnerability, correlate the crash with subsequent malicious browser extension installation, trace Native Messaging Host persistence, and analyze encrypted WebSocket C2 communications.

## Evidence Sources & Artifacts Examined
1. **Crashpad Minidump (`.dmp`):** Parsed exception records, thread context registers, module base addresses, and x64 `.pdata` unwind tables against `chrome.dll` to pinpoint the faulting instruction and vulnerable iterator path.
2. **Browser Profile & Sysmon Logs:** Correlated browser History SQLite, `Zone.Identifier` / file-creation events (`Sysmon EID 11`), and process creation ancestry (`Sysmon EID 1`).
3. **Extension & Native Messaging Analysis:** Audited unpacked Manifest V3 extension scripts and native messaging manifest registrations enabling local binary execution.
4. **Network PCAP:** Dissected HTTP/WebSocket frames and modeled the symmetric encryption envelope (UUID + IV + AES-CBC + HMAC) from static extension analysis.

## Methodology & Tooling
- **Minidump Analysis:** Custom Python MDMP parser combined with `.pdata` stack unwinding and `objdump` disassembly.
- **Static JS & Crypto Analysis:** Offline AST/VM deobfuscation and PyCryptodome verification.
- **Timeline Correlation:** `tshark` and `Chainsaw` to align network frames with host Sysmon telemetry in UTC.

## Defensive Takeaways
- Maintain rapid browser patch SLAs for renderer memory-corruption vulnerabilities.
- Enforce enterprise browser policies restricting extension installation (`ExtensionInstallBlocklist`), developer mode, and Native Messaging Hosts.
- Never store sensitive payment or session data unencrypted in client-accessible cookies.
