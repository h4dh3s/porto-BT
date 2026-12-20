# Master Guide: GCP Security Portfolio Lab (90-Day Execution)

Author: Sentinel-0x (Principal DFIR & Cloud Security Operator)
Compliance Standards: CIS GCP Foundation Benchmark, ISO/IEC 27037, MITRE ATT&CK
Integrated Workflow: **Attack -> Log -> Detection -> Response -> Remediation**

---

## 1. Executive Summary & Portfolio Narrative

This project demonstrates advanced enterprise cloud security engineering on Google Cloud Platform built around a cohesive principle: a single end-to-end intrusion lifecycle from initial compromise to remediation-as-code.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE END-TO-END INTRUSION CYCLE                            │
└────────────────────────────────────────────────────────────────────────────────────────┘

    [1. ATTACK SURFACE]               [2. INTRUSION & EXPLOITATION]
    • Exposed Flask Web App (SSRF)    • SSRF with Metadata-Flavor injection
    • Public GCS Bucket (allUsers)    • Extraction of VM Service Account token
    • Overly permissive IAM (Editor)  • Access to Secret Manager database password
               │                                      │
               ▼                                      ▼
    ┌────────────────────────┐             ┌────────────────────────┐
    │  Project: lab-target   │             │   Project: lab-secops  │
    │  (CSPM-lite Target)    │             │   (Detection Engine)   │
    └──────────┬─────────────┘             └──────────┬─────────────┘
               │ Audit Logs / VPC Flow                │
               └──────────────────────────────────────┘
                                  │
                                  ▼
    [3. DETECTION-AS-CODE]                 [4. AUTOMATED RESPONSE]
    • Dual-Path: BigQuery + Pub/Sub        • Fast Path trigger to Cloud Run / Workflows
    • 10 Sigma Rules (D01 - D10)           • PB-A: Quarantine network tag, strip public IP,
    • DuckDB Golden Log Test Engine                snapshot disk, disable service account
    • Workload Identity Federation CI      • Guardrails: Immunity for core infrastructure
                                                      │
                                                      ▼
    [5. REMEDIATION & POSTURE]             [5. FORENSIC INVESTIGATION]
    • Terraform `var.hardened=true`        • Project: lab-forensics
    • 11 Checkov findings -> 3 residual    • Non-destructive read-only mount (ro,noload)
    • IAP TCP Forwarding enforcement       • Inode carving: auth.log, syslog, systemd C2
    • Uniform Bucket-Level Access          • ISO/IEC 27037 Cryptographic Verification
```

---

## 2. Component Architecture & Project Mapping

### 2.1 #6 Cloud Security Posture Management Lab (CSPM-lite)
* **Directory:** [06-cspm-lab/](./06-cspm-lab)
* **Objective:** Provision a target environment with deliberate, measurable misconfigurations, scan it with security auditing tooling, and remediate it deterministically via the Terraform `var.hardened` toggle.
* **Misconfiguration Catalog (M01–M09):**
  - **M01 (Storage):** Public GCS bucket with an `allUsers` binding as `objectViewer`.
  - **M02 (IAM):** VM workload service account granted the primitive `roles/editor` role.
  - **M03 (Credentials):** User-managed service account keys created without periodic rotation.
  - **M04 (Network):** Ingress firewall allowing access to ports 22 and 5000 from `0.0.0.0/0`.
  - **M05 (Scopes):** VM instance provisioned with the overly broad `cloud-platform` OAuth scope.
  - **M06 (Privilege Escalation):** `roles/iam.serviceAccountTokenCreator` role binding on a secondary service account.
  - **M07 (Application & Metadata):** SSRF-vulnerable Flask application with legacy metadata access exposed.
  - **M08 (Secrets):** Secret Manager allowing read access by `allAuthenticatedUsers`.
  - **M09 (Audit Gap):** Data Access Audit Logs disabled on sensitive resources.

### 2.2 #1 Cloud Detection Engineering Lab (Detection-as-Code)
* **Directory:** [01-detection-as-code/](./01-detection-as-code)
* **Objective:** Treat detection rules as software code. Authored in the open-standard Sigma format, automatically compiled into BigQuery SQL scheduled queries, and continuously validated in the CI/CD pipeline.
* **Detection Catalog (D01–D10):**
  - **D01 (`T1098.001`):** Service Account key creation (`CreateServiceAccountKey`).
  - **D02 (`T1098`):** IAM policy modification granting Editor/Owner privileges (`SetIamPolicy`).
  - **D03 (`T1078.004`):** Service Account impersonation via short-lived tokens (`GenerateAccessToken`).
  - **D04 (`T1530`):** Storage bucket modified to allow public access (`storage.setIamPermissions`).
  - **D05 (`T1562.007`):** Firewall rule opened to the public internet `0.0.0.0/0` (`compute.firewalls.insert`).
  - **D06 (`T1562.008`):** Cloud Logging sink deletion or modification (`DeleteSink`).
  - **D07 (`T1555`):** Retrieval of sensitive secrets from Secret Manager (`AccessSecretVersion`).
  - **D08 (`T1552.005`):** **SSRF Smoking Gun:** Internal VM token used from a public internet IP address.
  - **D09 (`T1059`):** VM instance metadata or startup script modification (`compute.instances.setMetadata`).
  - **D10 (`T1048`):** Outbound data transfer volume anomaly (egress anomaly > 100MB in VPC Flow Logs).

### 2.3 #2 Automated Cloud Incident Response & Forensics
* **Directory:** [02-auto-ir/](./02-auto-ir)
* **Objective:** Automate incident containment within milliseconds of alert firing, protect critical infrastructure via immunity guardrails, and conduct disk snapshot forensic investigations in an isolated environment.
* **Playbook Catalog:**
  - **PB-A (Host & Credential Compromise):** VM isolation (`quarantine` network tag), external IP removal, forensic disk snapshot creation, and disabling of the compromised Service Account.
  - **PB-B (Public Data Exposure):** Automated revocation of all `allUsers` / `allAuthenticatedUsers` bindings.
  - **PB-C (Privilege Persistence):** Revocation of newly created credentials and rollback of dangerous privilege grants.

---

## 3. Verification Results & Local Test Validation

All subsystems have been tested offline on this workstation with a 100% pass rate:

### 3.1 Evidence 1: Checkov Policy-as-Code Audit
Executed against the Terraform module [06-cspm-lab/terraform](./06-cspm-lab/terraform):
* **Vulnerable Baseline (`hardened=false`):** 20 Checks Passed, 11 Checks Failed.
* **Remediated Posture (`hardened=true`):** 32 Checks Passed, 3 Residual Checks.
* **Remediation Effectiveness:** Automatically eliminated 72.7% of security risk findings via code.

### 3.2 Evidence 2: SSRF Exploitation & Header Injection
Executed via [test_ssrf_exploit.py](./06-cspm-lab/vulnerable-app/test_ssrf_exploit.py):
* Negative Test (without `Metadata-Flavor: Google`): HTTP 403 Forbidden (Official GCP Metadata Server behavior).
* Positive Test (with Header Injection via `/fetch`): HTTP 200 OK -> OAuth2 token `ya29...` successfully exfiltrated to the attacker's machine.

### 3.3 Evidence 3: Detection Engine Verification (DuckDB SQL Engine)
Executed via [test_detection_engine.py](./01-detection-as-code/tests/test_detection_engine.py):
* **Result:** 10/10 Rules Passed (100% True Positive).
* **Noise Ratio:** 0% False Positive across all benign control samples.

### 3.4 Evidence 4: Automated Incident Response & Guardrail Immunity
Executed via [test_auto_ir.py](./02-auto-ir/tests/test_auto_ir.py):
* PB-A isolated the target across 5 structured containment actions.
* Guardrails successfully blocked containment actions targeting `sa-terraform@lab-secops`.
* Idempotency Test: 0 duplicate actions across repeated executions.
* **Performance Metrics:** Average MTTD = 0.050 seconds, Average MTTR = 0.003 seconds.

### 3.5 Evidence 5: Disk Forensic Extraction (ISO/IEC 27037)
Executed via [analyze_forensics.py](./02-auto-ir/forensics/analyze_forensics.py):
* Raw disk image `target_vm_disk.raw` verified by SHA-256 hash and locked read-only (`chmod 0444`).
* Non-destructive extraction successfully recovered key artifacts:
  1. `syslog`: Evidence of SSRF request originating from IP `203.0.113.19`.
  2. `root_bash_history.txt`: `curl` commands targeting the Metadata Server and Secret Manager.
  3. `persist_c2.service`: Reverse shell backdoor connecting to `198.51.100.88:4444`.
* Master investigation report published at [FORENSIC_INVESTIGATION_REPORT.md](./02-auto-ir/forensics/reports/FORENSIC_INVESTIGATION_REPORT.md).

---

## 4. Local Test Execution Guide (Runbook)

To independently re-run the entire local test suite:

```bash
# 1. Run the IaC security scanner (Checkov)
checkov -d 06-cspm-lab/terraform --var-file 06-cspm-lab/scans/baseline/vars_vulnerable.tfvars --framework terraform --compact --quiet
checkov -d 06-cspm-lab/terraform --var-file 06-cspm-lab/scans/after/vars_hardened.tfvars --framework terraform --compact --quiet

# 2. Run the local SSRF exploitation simulation
python3 06-cspm-lab/vulnerable-app/test_ssrf_exploit.py

# 3. Compile Sigma rules and test the detection engine against golden logs
python3 01-detection-as-code/converter.py
python3 01-detection-as-code/tests/test_detection_engine.py

# 4. Run Automated Incident Response tests & MTTR benchmarks
python3 02-auto-ir/tests/test_auto_ir.py

# 5. Execute artifact extraction and disk forensic investigation
python3 02-auto-ir/forensics/create_simulated_disk.py
python3 02-auto-ir/forensics/analyze_forensics.py
```

---

## 5. Google Cloud Deployment Guide (Upon Trial Signup)

When you are ready to claim the Google Cloud Free Trial ($300 / 90 days):

### Step 1: Authenticate the CLI
```bash
gcloud auth login
gcloud auth application-default login
```

### Step 2: Create the 3 GCP Projects
```bash
gcloud projects create lab-secops-$(openssl rand -hex 3) --name="Lab Security Operations"
gcloud projects create lab-target-$(openssl rand -hex 3) --name="Lab Target Vulnerable"
gcloud projects create lab-forensics-$(openssl rand -hex 3) --name="Lab Forensics Isolated"
```

### Step 3: Link the Billing Account
```bash
BILLING_ID="<BILLING_ACCOUNT_ID_ANDA>"
gcloud beta billing projects link <PROJECT_ID_SECOPS> --billing-account=$BILLING_ID
gcloud beta billing projects link <PROJECT_ID_TARGET> --billing-account=$BILLING_ID
gcloud beta billing projects link <PROJECT_ID_FORENSICS> --billing-account=$BILLING_ID
```

### Step 4: Deploy the Foundation Module
```bash
cd 00-foundation/terraform
cp terraform.tfvars.example terraform.tfvars
# Populate the project IDs and billing account in terraform.tfvars
terraform init
terraform apply
```

### Step 5: Deploy the CSPM Target Module
```bash
cd ../../06-cspm-lab/terraform
cp terraform.tfvars.example terraform.tfvars
# Deploy the vulnerable version for the baseline audit
terraform init
terraform apply -var hardened=false
```
