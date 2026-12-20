export type Domain = 'dfir' | 'detection' | 'malware' | 'hunt' | 'soc' | 'cloud' | 'audit';

export type Track = 'research' | 'labs' | 'ctf' | 'audit';

export interface Specialization {
  id: Domain;
  kicker: string;
  title: string;
  blurb: string;
  tools: string[];
  caseRef: string;
  secondary?: boolean;
}

export const specializations: Specialization[] = [
  {
    id: 'dfir',
    kicker: 'Core · Evidence First',
    title: 'Digital Forensics & Incident Response',
    blurb:
      'Disk, memory, and log forensics. NTFS $MFT timeline reconstruction, EVTX correlation, and Volatility memory triage — evidence first, conclusions second.',
    tools: ['Volatility 3', 'KAPE', 'Plaso', 'Autopsy', 'Velociraptor'],
    caseRef: 'cf-sat-invisible-tunnel',
  },
  {
    id: 'detection',
    kicker: 'Core · Signal Over Noise',
    title: 'Detection Engineering',
    blurb:
      'Sigma and YARA rules mapped to MITRE ATT&CK and validated against goodware corpora and Atomic Red Team simulations before deployment.',
    tools: ['Sigma', 'YARA', 'Suricata', 'Splunk SPL', 'Chainsaw'],
    caseRef: 'cf-maldev-midnight-eclipse',
  },
  {
    id: 'malware',
    kicker: 'Core · Static Before Dynamic',
    title: 'Malware Reverse Engineering',
    blurb:
      'Static-before-dynamic triage of PE, ELF, .NET, and WebAssembly binaries. Deobfuscation, C2 extraction, and reproducible Python solvers.',
    tools: ['IDA Pro', 'Ghidra', 'x64dbg', 'PE-bear', 'FLOSS'],
    caseRef: 'cf-xloader-invoice-2026',
  },
  {
    id: 'hunt',
    kicker: 'Core · Assume Breach',
    title: 'Threat Hunting',
    blurb:
      'Hypothesis-driven hunts across EDR, proxy, and SIEM telemetry. Statistical beacon analysis and turning validated hunts into durable detections.',
    tools: ['Elastic', 'KQL', 'Jupyter', 'Atomic Red Team', 'Sysmon'],
    caseRef: 'cf-beacon-hunt',
  },
  {
    id: 'soc',
    kicker: 'Core · Queue Discipline',
    title: 'SOC Operations & Triage',
    blurb:
      'Tier 1–3 escalation, header & phishing verification, repeatable triage playbooks, and SLA discipline focused on signal quality.',
    tools: ['TheHive', 'MISP', 'Wazuh', 'Python', 'NIST 800-61'],
    caseRef: 'cf-email-triage-lspp',
  },
  {
    id: 'cloud',
    kicker: 'Core · Guardrails as Code',
    title: 'Cloud & Container Security',
    blurb:
      'Cloud disk snapshot forensics, metadata SSRF containment, and Checkov/Terraform CSPM posture remediation across cloud and Kubernetes workloads.',
    tools: ['GCP / AWS', 'Checkov', 'Terraform', 'Falco', 'Kubernetes'],
    caseRef: 'cf-gcp-cloud-sec-lab',
  },
  {
    id: 'audit',
    kicker: 'Additional Discipline · Web3 Security',
    title: 'Smart Contract Security & Formal Review',
    blurb:
      'Separate from Blue Team/DFIR operations: adversarial invariant testing, Foundry PoCs, and CWE-mapped smart contract security reviews.',
    tools: ['Foundry', 'Slither', '4naly3er', 'Halmos', 'Certora'],
    caseRef: 'cf-monetrix-pm',
    secondary: true,
  },
];
