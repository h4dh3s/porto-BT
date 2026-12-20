export interface Social {
  platform: 'github' | 'linkedin' | 'x' | 'email';
  url: string;
  label: string;
}

export interface TimelineEntry {
  period: string;
  role: string;
  org: string;
  note: string;
}

export interface SkillGroup {
  area: string;
  items: string[];
}

export const timeline: TimelineEntry[] = [
  {
    period: '2025 — present',
    role: 'Security Engineer · DFIR & Detection',
    org: 'Cybersecurity Vendor (NDA) — Jakarta',
    note: 'Leads host/memory triage, incident timeline reconstruction, and Sigma/YARA detection engineering across enterprise client environments.',
  },
  {
    period: '2023 — 2025',
    role: 'SOC Analyst Tier 2–3',
    org: 'Cybersecurity Vendor (NDA) — Jakarta',
    note: 'Escalation analyst for EDR/SIEM telemetry; built repeatable KAPE/Velociraptor triage workflows and alert tuning playbooks.',
  },
  {
    period: '2021 — 2023',
    role: 'SOC Analyst Tier 1',
    org: 'Cybersecurity Vendor (NDA) — Jakarta',
    note: '24/7 alert triage, phishing header & payload investigation, and initial incident containment documentation.',
  },
];

export const skillMatrix: SkillGroup[] = [
  { area: 'Forensics', items: ['Memory (Volatility 3)', 'Disk / NTFS ($MFT, USN)', 'EVTX / KAPE', 'Network PCAP'] },
  { area: 'Detection', items: ['Sigma / YARA', 'Splunk SPL', 'KQL', 'Suricata'] },
  { area: 'RE & Tooling', items: ['Ghidra / IDA', 'x64dbg', 'Python', 'Go'] },
];

export const profile = {
  fullName: 'h4dh3s',
  name: 'h4dh3s',
  initials: 'H4',
  roleLine: 'Security Engineer · DFIR · Blue Team · Detection Engineering',
  tagline:
    'I defend networks the way they deserve to be defended: every incident reconstructed from raw telemetry, every detection built from first principles before a single vendor tool gets trusted.',
  location: 'Jakarta, ID · UTC+7',
  email: 'h4dh3s@gmail.com',
  cvUrl: '',
  avatar: '/avatar.jpeg',
  socials: [
    { platform: 'github', url: 'https://github.com/h4dh3s', label: 'GitHub' },
    { platform: 'x', url: 'https://x.com/unamedfts', label: 'X / Twitter' },
    { platform: 'email', url: 'mailto:h4dh3s@gmail.com', label: 'Email' },
  ] as Social[],
};
