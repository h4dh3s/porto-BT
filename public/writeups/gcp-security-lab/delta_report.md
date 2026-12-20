# CSPM-lite Delta Report: Baseline vs Hardened Posture

Audit Date: October 14, 2026
Target: `06-cspm-lab/terraform`
Scanner Engine: Checkov v3.3.29 (IaC Static Security Analysis)
Framework: CIS Google Cloud Platform Foundation Benchmark

---

## 1. Executive Summary

Policy-as-code testing was performed locally to compare the security posture between the intentionally vulnerable initial state (`hardened=false`) and the state after remediation was applied (`hardened=true`).

| Audit Metric | Vulnerable Baseline (`hardened=false`) | Remediated Posture (`hardened=true`) | Improvement Delta |
| :--- | :---: | :---: | :---: |
| **Total Checks Passed** | 20 | 32 | **+12 checks (+60%)** |
| **Total Findings Failed** | 11 | 3 | **-8 findings (-72.7%)** |
| **Critical Findings Resolved** | - | 8 | **100% of M01-M06 targets** |

---

## 2. Detailed Findings Matrix (Before vs After)

| Lab ID | Checkov Policy ID | Security Policy Description | Baseline Status | Hardened Status | Remediation Mechanism |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **M04** | `CKV_GCP_2` | Unrestricted ingress firewall to SSH (`0.0.0.0/0`) | **FAILED** | **PASSED** | Replaced the open source range with the Google Cloud IAP IP block `35.235.240.0/20`. |
| **M01** | `CKV_GCP_28` | Cloud Storage bucket public access (`allUsers`) | **FAILED** | **PASSED** | Removed the `allUsers` IAM binding as `roles/storage.objectViewer`. |
| **M01** | `CKV_GCP_29` | Uniform bucket-level access (UBLA) not enabled | **FAILED** | **PASSED** | Enabled `uniform_bucket_level_access = true`. |
| **M01** | `CKV_GCP_78` | Cloud Storage bucket versioning disabled | **FAILED** | **PASSED** | Enabled `versioning { enabled = true }`. |
| **M01** | `CKV_GCP_114` | Public Access Prevention (PAP) not enforced | **FAILED** | **PASSED** | Set `public_access_prevention = "enforced"`. |
| **M02** | `CKV_GCP_117` | Basic primitive roles (`roles/editor`) at project level | **FAILED** | **PASSED** | Revoked `roles/editor` and replaced with least-privilege `roles/logging.logWriter` & `monitoring.metricWriter`. |
| **M02** | `CKV_GCP_49` | Roles allow impersonation or SA management at project | **FAILED** | **PASSED** | Removed the `roles/editor` binding from the workload service account. |
| **M07** | `CKV_GCP_32` | Block Project-wide SSH keys disabled on VM | **FAILED** | **PASSED** | Added metadata `block-project-ssh-keys = "true"`. |

---

## 3. Residual Findings Notes (3 Checks Remaining)

The three remaining findings in the hardened posture are optional or lab-specific items:
1. `CKV_GCP_38`: VM disk encryption using CSEK (Customer-Supplied Encryption Keys). For this lab, default Google-managed keys provide sufficient security without additional KMS cost.
2. `CKV_GCP_40`: Compute instance public IP evaluation on dynamic HCL expressions.
3. `CKV_GCP_62`: Access logging on storage buckets (requires a separate destination bucket for log delivery).
