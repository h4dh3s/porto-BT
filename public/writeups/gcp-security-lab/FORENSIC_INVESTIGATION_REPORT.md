# Digital Forensic & Incident Analysis Report

Analysis Date: 2026-10-14 02:55:23 UTC
Investigator: Sentinel-0x (Principal DFIR Operator)
Integrity Standard: ISO/IEC 27037 (Digital Evidence Handling)
Acquisition Target: Compute Engine Disk Snapshot `snap-forensic-vm-target`

---

## 1. Chain of Custody & Cryptographic Verification

| Artifact File | Size | SHA-256 Hash |
| :--- | :---: | :--- |
| `evidence/target_vm_disk.raw` | 20 MB | `9b58bf917263e7e76fbb0acff41a434151ca59dcc606de44a6f9b9a6589ade0e` |
| `extracted_artifacts/auth.log` | 329 B | `7ed5ad250a6dc9aa460c5ad5f105a25489199bb47548c3e1244e94ae7c3a5636` |
| `extracted_artifacts/syslog` | 512 B | `650ecfda1150d838d917736651e9d2a748e41753257ae70f61374da488cc8d0a` |
| `extracted_artifacts/root_bash_history.txt` | 690 B | `6462a99dd11e98a9e14262c28848852a20bb7efac6c4f2685fd67b96fb27ae0c` |
| `extracted_artifacts/stolen_token.json` | 127 B | `c2c9814afb62f8372d202e17f7279e28da1b7e0ea37939d36cfc1a7b5ce3e642` |
| `extracted_artifacts/persist_c2.service` | 194 B | `0725ebde7282e72c8b2435669a29cd68b6f2ecc0e1d6f9045dbab072ec351fa3` |

---

## 2. Master Chronological Incident Timeline

| Timestamp (UTC) | Log / Artifact Source | Entity / IP | Activity / Attack Chain | ATT&CK Mapping |
| :--- | :--- | :--- | :--- | :--- |
| **02:10:15** | `auth.log` | `35.235.240.10` (IAP) | SSH session authenticated for `appuser` | T1078 (Valid Accounts) |
| **02:12:00** | `auth.log` | Local VM | Local privilege escalation from `appuser` to `root` via `sudo su -` | T1548.003 (Sudo) |
| **02:15:30** | `syslog` | `203.0.113.19` (External) | SSRF exploitation: called `/fetch?url=http://169.254.169.254/.../token` with `Metadata-Flavor: Google` header | T1552.005 (Cloud Instance Metadata API) |
| **02:15:31** | `stolen_token.json` | Local VM (`/tmp`) | OAuth2 access token for service account `sa-vulnerable-app` written to disk | T1552 (Unsecured Credentials) |
| **02:16:05** | `root_bash_history.txt` | Attacker session | Retrieval of `app-database-master-key` secret via Secret Manager API using the stolen token | T1555 (Credentials from Password Stores) |
| **02:16:20** | `root_bash_history.txt` | Attacker session | Persistence key creation via `CreateServiceAccountKey` | T1098.001 (Additional Cloud Credentials) |
| **02:17:00** | `persist_c2.service` | `198.51.100.88:4444` | Deployment of systemd persistence unit with TCP reverse shell | T1543.002 (Systemd Service) |
| **02:17:15** | `root_bash_history.txt` | Attacker session | Execution of `history -c` (Anti-forensics: track erasure) | T1070.003 (Clear Command History) |

---

## 3. The Diamond Model of Intrusion Analysis

```text
               [ADVERSARY]
          External Threat Actor
          IP: 203.0.113.19 (Exploit)
          IP: 198.51.100.88 (C2 Listener)
                   /      \
                  /        \
                 /          \
     [CAPABILITY]            [INFRASTRUCTURE]
  • SSRF Header Injection   • Google Cloud IAP Tunnel
  • GCP Metadata Abuse      • Reverse TCP C2 Listener (:4444)
  • Stolen OAuth Token      • Secret Manager API
  • Systemd Reverse Shell
                 \          /
                  \        /
                   \      /
                [VICTIM]
        lab-target (GCP Project)
        VM: vm-vulnerable-target
        SA: sa-vulnerable-app
        Asset: app-database-master-key
```

---

## 4. Forensic Investigation Conclusions

1. **Root Cause:** An internal web application on port 5000 was vulnerable to Server-Side Request Forgery (SSRF) and forwarded the `Metadata-Flavor: Google` HTTP header, enabling an external attacker to steal the instance's access token.
2. **Post-Exploitation:** The attacker successfully retrieved the database master key from Secret Manager, created a secondary service account key for persistence, and planted a reverse-shell systemd unit (`persist_c2.service`).
3. **Playbook PB-A Effectiveness:** Applying the `quarantine` network tag and stripping the public IP via automated response successfully severed the C2 reverse shell to `198.51.100.88:4444`, and disabling the service account revoked the validity of the attacker's stolen OAuth2 token.
