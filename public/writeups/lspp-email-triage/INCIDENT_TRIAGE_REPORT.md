# EMAIL SECURITY INCIDENT TRIAGE REPORT
## Official SOC & Threat Response Document (TLP:CLEAR (Sanitized Public Portfolio))

| Case Parameter | Value / Details |
| :--- | :--- |
| **Case / Ticket Number** | `IR-20261001-LSPP-01` |
| **Incident Category** | Email Security / Potential Phishing & Impersonation Triage |
| **Final Classification** | **BENIGN / FALSE POSITIVE PHISHING (VENDOR BLAST ANOMALY)** |
| **Analytical Confidence Level** | **HIGH CONFIDENCE - LIKELY LEGITIMATE** |
| **Severity Level** | **LOW (Operational Hygiene Risk)** |
| **Handling Status** | **PENDING OUT-OF-BAND CONFIRMATION** |
| **Analysis Date** | October 03, 2026 |

---

### 1. Executive Incident Briefing

On October 01, 2026 at 18:11 WIB, an external email with the subject *"Surveilan Oktober-Desember 2026"* (Indonesian: *"October–December 2026 Surveillance"*) was received by banking personnel (`recipient@[redacted-bank].example`). The sender used the identity `LSP LSPP <lspp@mail2.lspp.or.id>`.

The email was flagged as a suspected phishing campaign because it contained a public URL shortener link (`tinyurl.com/7fppedbn`) and instructed the recipient to interact with a WhatsApp messaging bot (`081188062077`) to submit professional certification records. The recipient appropriately escalated the message to the Enterprise Banking SOC via the `FW_ .eml` file.

**Investigation Outcome:**
Forensic examination of the native MAPI transport header stream (`Surveilan Oktober-Desember 2026.msg`) proved that the email was validly cryptographically signed using the DKIM key pair for selector `aliyun-ap-southeast-1` and passed SPF validation from an official Alibaba Cloud DirectMail Singapore gateway IP (`8.219.25.224`).

This email is **not an external phishing attack**, but rather an official compliance surveillance notification under BNSP 301 managed by LSPP's authorized vendors (Mekari Qontak & Alibaba Cloud). However, its delivery method violates banking cyber hygiene standards (use of TinyURL and data submission over WhatsApp).

---

### 2. Sender Infrastructure Profile & Evidence Indicators (Defanged IOCs)

```text
[Transport & Routing Data]
Originating Sender IP : 8.219.25.224 (out25-224.sg.a.dm.aliyun.com)
AS Number / Org       : AS45102 / Alibaba Cloud (Singapore) Private Limited
Internet Message-ID   : <5821694c-e16d-4a5d-8979-e79a5a87b29a@alibaba.com>
Sender (Header From)  : lspp@mail2.lspp.or.id
Envelope (Return-Path): lspp@mail2.lspp.or.id

[Identified Threat Indicators / IOCs Table]
- URL (Defanged)      : hxxps://tinyurl[.]com/7fppedbn
  -> Destination      : hxxps://docs[.]google[.]com/document/d/1rhFUBBjVZhtwR4X_NWqcjy_oDmZDJ9N9/
- Asset CDN (Defanged): hxxps://cdn[.]qontak[.]com/uploads/direct/images/0f62a399-df04-4616-b1d9-ec4b4ace7422/0187-Surat_Pelaksanaan_Survellan_Pemegang_Sertifikat__Kompetensi_LSP_LSPP_27012026_page-0001.jpg
- Asset CDN (Defanged): hxxps://cdn[.]qontak[.]com/uploads/direct/images/0872158d-3aef-4e1a-9ca0-8ef7c6355763/PANDUAN_UNTUK_ISI_SURVEILAN_LSP_LSPP_PESERTA_ISI_LANGSUNG_page-0001.jpg
- WhatsApp Number     : +62 811-8806-2077 (Mekari Qontak Business API Bot)
```

---

### 3. Technical Root Cause Analysis (RCA) & Cryptographic Evaluation

#### A. Cryptographic Evidence from Native MAPI Transport Stream (`007D001F`)
```text
Authentication-Results: mx.microsoft.com 1;
 spf=pass (sender IP is 8.219.25.224) smtp.mailfrom=mail2.lspp.or.id;
 dkim=pass (signature was verified) header.d=mail2.lspp.or.id;
 dkim=pass (signature was verified) header.d=dm-fbl.aliyuncs.com;
 dmarc=pass action=none header.from=mail2.lspp.or.id;
 compauth=pass reason=100
```
* **SPF Identifier Alignment:** **PASS (ALIGNED)** (`smtp.mailfrom=mail2.lspp.or.id` aligns with `header.from=mail2.lspp.or.id`).
* **DKIM Identifier Alignment:** **PASS (ALIGNED)** (Signature `d=mail2.lspp.or.id` with selector `aliyun-ap-southeast-1` matches the `From:` domain).
* **Gateway Filter Verdict:** `SCL: 1`, `SFV: NSPM` (Non-Spam), `CAT: NONE` (Not Phishing/Malware).

#### B. Multi-DNSBL Reputation Audit (Pre-flight Test-Point Verified)
Queries against DNSBL providers for sender IP `8.219.25.224` across providers passing the `127.0.0.2` test-point verification:
* **SpamCop (`bl.spamcop.net`):** CLEAN (NXDOMAIN - Not Listed)
* **Barracuda (`b.barracudacentral.org`):** CLEAN (NXDOMAIN - Not Listed)
* **DroneBL (`dnsbl.dronebl.org`):** CLEAN (NXDOMAIN - Not Listed)
* **GBUdb Truncate (`truncate.gbudb.net`):** CLEAN (NXDOMAIN - Not Listed)
*(Note: Spamhaus ZEN returned NXDOMAIN for the `127.0.0.2` test-point query due to public resolver query rejection policies on the local resolver.)*

---

### 4. Assumptions, Limitations, & Operational Anomalies (Caveats)

Although cryptographic authentication is valid, the analysis maintains confidence at **HIGH CONFIDENCE** rather than absolute certainty due to the following operational anomalies:
1. **Administrative Date Discrepancy:** The attached official decree is numbered `0187/L/LSPP/I/2026`, dated **January 27, 2026**, and references surveillance execution on **February 10, 2026**, whereas the email blast was sent in **October 2026** with the subject *"Surveilan Oktober-Desember 2026"*. This indicates the vendor recycled an outdated letter template.
2. **Unlisted WhatsApp Number Channel:** The bot number `081188062077` is not listed in the public contact directory on `lspp.or.id`, leaving recipients without an independent verification reference.
3. **Compromised Vendor Account Risk (*Compromised Tenant*):** Valid DKIM/SPF proves the sender possesses legitimate access to LSPP's Alibaba Cloud DirectMail account, but does not theoretically rule out third-party API abuse if vendor credentials were leaked.

---

### 5. Digital Chain of Custody & Evidence Hashes

All evidence items have been isolated in the case directory `/home/unamed/cases/2026-10-01_LSPP_surveilan_email/evidence/` under read-only permissions with the following SHA-256 integrity hashes:

| File Name | SHA-256 Cryptographic Hash |
| :--- | :--- |
| `Surveilan Oktober-Desember 2026.msg` | `291d9b0fac06bc7f9c994f301b0501333cd6e6ffd03296a3baf0a2e9322c3252` |
| `FW_ .eml` | `b599be93080cd1c46b5c8bd542086b1d4234c53951426f898e1916733c8d4b3e` |
| `image.png` | `03129b5ea8a306014a147b2e3d021396fda880575d79e8b830a5599b9c09023c` |
| `guide_googledoc.docx` | `6419ae49a5b5829017199342ed0063c1c53388dfc57aca15dafe86466557b753` |
| `qontak_SK_0187.jpg` | `16b83e26e8d0b0901e84a74c14ecc5dbcc4f77dfa54568971b2389ac5cb2bdc0` |

---

### 6. Action Plan & Recommendations

#### A. Immediate Tactical Actions (Short-term Response)
1. **Close Case as Benign (False Alarm):** The email is confirmed not to be an active malware or phishing attack.
2. **Safe Guidance to Employee (Reported Staff (Redacted)):**
   * Commend the employee for their vigilance in escalating a suspicious email.
   * Direct the employee to complete certification maintenance obligations via the official portal **`https://sis.lspp.or.id`** rather than submitting identity data through the WhatsApp bot or clicking the TinyURL link.

#### B. Out-of-Band Verification
* The Enterprise Banking Org HR / Compliance team is advised to conduct a one-time phone verification with the official LSPP Secretariat at **(021) 75901547** or **(021) 27828688** to confirm that the Q4 surveillance campaign legitimately utilizes Mekari Qontak.

#### C. Long-Term Strategic Hardening (Vendor Risk Management)
1. **Certification Vendor Engagement:** Through HR/Learning Center coordination, advise LSPP to discontinue the use of anonymous URL shorteners (`tinyurl`) in official banking correspondence in order to comply with OJK/Bank Indonesia regulatory standards.
2. **DMARC Enforcement Recommendation to LSPP:** Recommend that LSPP's IT administrators upgrade the `_dmarc.mail2.lspp.or.id` policy from `p=none` to `p=quarantine` and publish a complete DMARC record on the apex domain `lspp.or.id`.
