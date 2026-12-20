# HTB Sherlock: Mistic — Spoiler-Free DFIR Methodology Brief

> **HTB Sherlock Policy Notice:** To preserve the challenge experience for other practitioners, all task answers, exact indicators (hostnames, usernames, remote access IDs, passwords/hashes, IPs, service names, filenames, and timestamps) have been omitted.

## Analytical Objective
Investigate a social-engineering intrusion initiated via legitimate remote assistance tooling, transitioning into unattended Remote Monitoring and Management (RMM) persistence, defense evasion, signed-binary DLL sideloading, and credential harvesting.

## Evidence Sources & Artifacts Examined
1. **Browser & Social Engineering Trail:** SQLite browser history to reconstruct the user's search path leading to the remote support session.
2. **Remote Assistance & RMM Artifacts:** Application-specific connection logs, installation binaries, service registration entries (`System.evtx EID 7045`), and registry-stored authentication hashes.
3. **Defense Evasion Telemetry:** Windows Defender operational logs and `MPLog` / `MpWppTracing` to identify path exclusions added prior to payload staging.
4. **DLL Sideloading & Exfiltration:** `$MFT`, `$UsnJrnl`, PowerShell `EID 4104`, and process telemetry tracing signed-binary sideloading, archive staging, and DPAPI credential access.

## Methodology & Tooling
- **Triage & Log Parsing:** `KAPE`, `Chainsaw`, and custom Python EVTX/Registry parsers.
- **Defender & RMM Forensics:** Parsing Defender operational/diagnostic logs and RMM host configuration hives.

## Defensive Takeaways
- Restrict unauthorized remote support and RMM tools via WDAC/AppLocker and outbound egress controls.
- Alert on Windows Defender exclusion modifications (`Event ID 5007`), especially targeting user-writable directories.
- Monitor services launching signed OS binaries from non-standard user paths (`AppData`, `Temp`) to catch DLL sideloading.
