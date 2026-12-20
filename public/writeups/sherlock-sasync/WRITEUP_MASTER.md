# HTB Sherlock: SaSync — Spoiler-Free DFIR Methodology Brief

> **HTB Sherlock Policy Notice:** To preserve the challenge experience for other practitioners, all task answers, exact indicators (hostnames, domain/account names, IPs, ports, service names, GUIDs, filenames, hashes, and timestamps) have been omitted.

## Analytical Objective
Correlate host EVTX telemetry with network PCAP captures across an Active Directory child-domain compromise: database service exploitation, privilege escalation, credential harvesting, Shadow Credentials abuse, Kerberos Constrained Delegation (`S4U2Proxy`), and DCSync.

## Evidence Sources & Artifacts Examined
1. **Network Captures (`PCAP`):** Dissected TCP port scanning, MSSQL TDS command batches (`xp_cmdshell`), HTTP tool staging, SMB share access, LDAP attribute writes (`msDS-KeyCredentialLink`), Kerberos `S4U2Self`/`S4U2Proxy` exchanges, and DRSUAPI replication traffic.
2. **Host Event Logs (`EVTX`):** Correlated `Security` (`4624`, `4625`, `4662`, `4688`, `4768`, `4769`, `4776`), `Application` (MSSQL auth events), `System` (`7045`), and `PowerShell Operational` (`4104`) across database and domain controller hosts with clock-skew normalization.

## Methodology & Tooling
- **Network Forensics:** `tshark` / `Wireshark` protocol filters across TDS, LDAP, Kerberos, SMB, and DCE/RPC.
- **Host Forensics:** `Chainsaw` JSONL extraction and Python timeline correlation across multiple Windows hosts.

## Defensive Takeaways
- Disable `xp_cmdshell`, disable or strictly lock down built-in `sa` accounts, and firewall database ports to authorized tiers.
- Audit `msDS-KeyCredentialLink` modifications (`EID 5136`) and alert on anomalous PKINIT `EID 4768` (`PreAuthType=16`) logons.
- Remove unnecessary `TRUSTED_TO_AUTH_FOR_DELEGATION` flags, protect privileged accounts via the Protected Users group, and monitor `EID 4662` replication rights abuse.
