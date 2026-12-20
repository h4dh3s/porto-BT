export interface Certification {
  code: string;
  issuer: string;
  focus: string;
  status: 'held' | 'in-progress';
}

export const certifications: Certification[] = [
  {
    code: 'CyberOps',
    issuer: 'Cisco · CyberOps Associate',
    focus: 'SOC monitoring, network telemetry, incident response & host-based analysis',
    status: 'held',
  },
  {
    code: 'Python',
    issuer: 'Python Certification',
    focus: 'Binary/artifact parsing, log automation & static malware decryptors',
    status: 'held',
  },
  {
    code: 'Go',
    issuer: 'Go Programming Certification',
    focus: 'Concurrent security tooling, telemetry parsers & high-speed CLI utilities',
    status: 'held',
  },
];
