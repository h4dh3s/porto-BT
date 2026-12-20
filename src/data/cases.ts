import type { Domain, Track } from './specializations';

export interface Technique {
  attackId: string;
  name: string;
}

export interface CaseFile {
  id: string;
  codename: string;
  track: Track;
  domain: Domain;
  domains: Domain[];
  sourceLabel: string;
  featured?: boolean;
  listed?: boolean;
  parentId?: string;
  spoilerFree?: boolean;
  date: string;
  summary: string;
  role: string;
  techniques: Technique[];
  outcomeMetric: string;
  links: { kind: 'repo' | 'writeup'; url: string | null; label: string }[];
  writeup?: string;
  scope?: {
    summary: string;
    tools: { tool: string; purpose: string }[];
  };
  glossary?: { term: string; definition: string }[];
  timeline?: { time: string; artefact: string; finding: string }[];
  iocs?: string[];
  recommendations?: string[];
}

export const cases: CaseFile[] = [
  {
    id: 'cf-clickfix-framextv-legionloader',
    codename: 'Case: ClickFix (framextv[.]app) → 7-Stage LegionLoader & Chrome ABE',
    track: 'research',
    domain: 'dfir',
    domains: ['dfir', 'malware', 'detection', 'hunt'],
    sourceLabel: 'Threat Research',
    featured: true,
    date: '2026-12',
    summary:
      'End-to-end 13-phase DFIR & malware reverse engineering investigation of a ClickFix social-engineering intrusion originating from streaming malvertising portal framextv[.]app. Traced a 4-hop Ad-Maven TDS chain, unpacked a 7-stage in-memory loader (decimal-IP curl → WPF CloudTrust decoy → Add-Type C# → AES-256-CBC → XTEA PIC → MinGW Threadpool crypter → VMware SVGA Anti-VM → LegionLoader / Satacom), decrypted the live RC4 C2 beacon (goldeneggnovato[.]com/nfront.php), unpacked an embedded 48-round Feistel Stage-7 Chrome ABE bypass shellcode, and uncovered a live 8 KB RWX Halo’s Gate stub via Volatility 3 malfind.',
    role: 'Principal DFIR & Malware Researcher',
    techniques: [
      { attackId: 'T1204.004', name: 'User Execution: Malicious Copy and Paste (ClickFix)' },
      { attackId: 'T1027.004', name: 'Compile After Delivery (PowerShell Add-Type csc.exe)' },
      { attackId: 'T1497.001', name: 'Virtualization/Sandbox Evasion (VMware SVGA PCI Check)' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: Symmetric Cryptography (RC4 C2 Beacon)' },
      { attackId: 'T1189', name: 'Drive-by Compromise (Ad-Maven 4-Hop Malvertising TDS)' },
      { attackId: 'T1620', name: 'Reflective Code Loading (7-Stage Loader + Halo’s Gate RWX)' },
    ],
    scope: {
      summary:
        'Target: Enterprise SOC, DFIR, Threat Intelligence, and Detection Engineering teams. Scope: Controlled FLARE-VM reconstruction (CASE-2026-12-19-CLICKFIX-FRAMEXTV) spanning live non-headless Chrome capture, strictly hostonly/FakeNet-NG dynamic runs, raw $MFT (347,136 records) & $UsnJrnl:$J (190,857 rows) NTFS forensics, Volatility 3 active RWX memory triage, TinyGo WASM reverse engineering, and enterprise System32 YARA FP benchmarking. Raw VMware memory dumps and encrypted binaries remain offline.',
      tools: [
        { tool: 'FLARE-VM + Sysmon v15.22 + FakeNet-NG + ProcMon', purpose: 'Live ClickFix capture, air-gapped Run-1/Run-2/Run-4 detonations, TLS SSLKEYLOGFILE & PS EID 4104 capture' },
        { tool: 'Volatility 3 + NTFS $MFT/$UsnJrnl + pyscca Prefetch', purpose: 'Dump live RWX Stage-5 & 8 KB Halo’s Gate stubs (PID 6704), verify $SI==$FN, and recover 7 deleted Add-Type files' },
        { tool: 'Python (re_stage6_decryptor.py / re_unpack_all_stages.py) + YARA', purpose: 'Deterministically unpack Stages 1–7 (AES/XTEA/RC4/48-round Feistel) and benchmark 7 YARA rules against 4,102 System32 binaries (0 FP)' },
      ],
    },
    glossary: [
      { term: 'ClickFix (T1204.004)', definition: 'Social-engineering lure (spoofed Cloudflare Turnstile) that silently hijacks the Windows clipboard and tricks victims into pressing Win+R, Ctrl+V, and Enter' },
      { term: 'LegionLoader (Satacom / CurlyGate)', definition: 'Modular eCrime loader beaconing via RC4-encrypted HTTPS POST /nfront.php with a hardcoded legacy Vivaldi 5.3 UA over Windows WinHTTP JA3' },
      { term: 'Chrome ABE IElevator Bypass', definition: 'Embedded 6,640-byte 48-round Feistel Stage-7 shellcode invoking Google Chrome COM IElevator ({1BF5208B-295F-4992-B5F4-3A9BB6494838}) over \\\\.\\pipe\\<GUID>' },
      { term: 'Halo’s Gate RWX Stub', definition: 'Unbacked 8 KB PAGE_EXECUTE_READWRITE memory region (0x27b9e6a0000) discovered live via Volatility 3 malfind checking NTDLL prologue bytes 4c 8b d1 b8 for EDR hooks' },
    ],
    timeline: [
      { time: '10:33:01 UTC', artefact: 'chrome.exe + Phase-2 PCAP', finding: 'Visited framextv[.]app -> Ad-Maven CloudFront scripts -> 4-hop TDS (werefilledwit[.]org -> tcliktrc[.]online -> mangatrafficpro[.]pics XOR -> 8v1mow.otakumediaconsult[.]bond) injecting 222-B CMD clipboard payload' },
      { time: '11:09:19 UTC', artefact: 'Sysmon EID 1/11 + Prefetch + $MFT', finding: 'Win+R cmd.exe invoked variable-sliced curl.exe against decimal IP 1578783670 (94.26.83[.]182) dropping tak.txt & J68.ps1 (CURL.EXE-669CD8D3.pf & MFT#112197/112198 verified NO_TIMESTOMP)' },
      { time: '11:09:21 UTC', artefact: 'PowerShell EID 4104 + $UsnJrnl', finding: 'Captured 24,844-B decoded Stage-2 script rendering WPF CloudTrust Auth decoy while csc.exe/cvtres.exe compiled ephemeral P/Invoke DLL KF4771 (all 7 deleted files recovered in $UsnJrnl:$J)' },
      { time: '11:09:27 UTC', artefact: 'ProcMon + Volatility 3 malfind', finding: 'Fetched trjtr.bba (8.33 MB), executed Stages 3–5 reflectively (with 8 KB RWX Halo’s Gate stub at 0x27b9e6a0000), queried VMware SVGA PCI\\VEN_15AD&DEV_0405, and exited cleanly (Exit Status 0)' },
      { time: '11:25:15 UTC', artefact: 's6_dynamic.pcapng + FakeNet-NG', finding: 'Unpacked Stage-6 LegionLoader (compiled 2026-12-14) beaconed via HTTPS POST /nfront.php to goldeneggnovato[.]com (45.155.69[.]216); live 140-B RC4 JSON decrypted verbatim + Stage-7 Chrome ABE shellcode unpacked' },
    ],
    iocs: [
      'Malvertising & ClickFix TDS: framextv[.]app -> werefilledwit[.]org -> tcliktrc[.]online -> mangatrafficpro[.]pics -> 8v1mow.otakumediaconsult[.]bond',
      'Stage-1/3 Payload Host (Decimal IP 1578783670): 94[.]26[.]83[.]182 (AS207043, DE) — /58?h2p4ME (tak.txt), /59?h2p4ME (J68.ps1), /yrjrs/trjtr.bba',
      'Stage-6 LegionLoader C2: hxxps://goldeneggnovato[.]com/nfront.php & /nback.php (45[.]155[.]69[.]216, NL) | UA: Vivaldi/5.3.2679.68 | WinHTTP JA3: a0e9f5d64349fb13191bc781f81f42e1',
      'Stage-6 PE64 SHA-256: 63256d30bae07111b89ce4f97479f39ead4cb7911cd0ff836b770f247f33ec07 | Stage-7 Chrome ABE Shellcode SHA-256: c318d3e2460fe620db1b618a50067336ec5af3657f3e15fe6b07654cfaed236d',
      'Detections Validated: 5 Sigma rules · 7 YARA rules (7/7 TP + live RAM match, 0 / 4,102 System32 FP = 0.000%) · 6 Suricata rules · 90-object STIX 2.1 bundle',
    ],
    recommendations: [
      'Disable Windows Run dialog (Win+R) via GPO (HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\NoRun = 1) for non-technical users (MITRE D3FEND D3-EAL) — neutralizes ClickFix at initial execution.',
      'Deploy Sigma detections for curl.exe targeting 9–10 digit decimal IPs, PowerShell EID 4104 CreateDelegate/WPF #F38020 shellcode loaders, and hidden powershell.exe -> csc.exe child chains.',
      'Detect TLS JA3/User-Agent mismatch (Windows Schannel WinHTTP JA3 a0e9f5d64349fb13191bc781f81f42e1 paired with Vivaldi/5.3.2679.68) and HTTPS POST /nfront.php or /nback.php.',
      'Block confirmed C2/staging indicators (94[.]26[.]83[.]182, goldeneggnovato[.]com, 45[.]155[.]69[.]216) while avoiding blind IP blocks on shared Cloudflare/CloudFront CDN infrastructure.',
    ],
    writeup: `### CASE-2026-12-19-CLICKFIX-FRAMEXTV — From Streaming Malvertising to 7-Stage LegionLoader & Chrome ABE

**Executive Summary**
Original 13-phase independent DFIR, memory forensics, and reverse engineering investigation of a **ClickFix (\`T1204.004\`)** campaign originating at streaming portal \`framextv[.]app\` and delivering **LegionLoader (Satacom / CurlyGate)** with an embedded **Stage-7 Google Chrome App-Bound Encryption (ABE)** bypass shellcode.

![High-Level Attack Timeline Graphic](writeups/clickfix-framextv-legionloader/visuals/attack_timeline_graphic.png)

**Key Empirical Breakthroughs**
- **Malvertising TDS & TinyGo WASM Proof:** Interactive Chrome detonation captured the 4-hop Ad-Maven popunder redirect chain (\`werefilledwit[.]org\` → \`tcliktrc[.]online\` → \`mangatrafficpro[.]pics\` XOR key \`uWv8jXtaPqA5NJDddE38\` → \`8v1mow.otakumediaconsult[.]bond\`). Reversing \`clickfix_inner_1_0.wasm\` (287 KB TinyGo \`main.calcHash\` HMAC-SHA256) proved OS/geofencing is enforced server-side.
- **7-Stage Reflective Chain & Live Halo’s Gate Discovery:** Unpacked all stages deterministically (decimal-IP \`1578783670\` \`curl\` → 16-word nibble \`J68.ps1\` → WPF \`CloudTrust Auth\` + \`Add-Type\` \`KF4771\` → AES-256-CBC \`trjtr.bba\` → x64 PIC CRC32/XTEA → 8.32 MB MinGW Threadpool crypter \`Routine Viewer Pro\` → VMware SVGA Anti-VM \`PCI\\VEN_15AD\` + CryptoAPI AES-256 byte-reversal → **LegionLoader**). Live Volatility 3 \`malfind --pid 6704\` also uncovered an **8 KB unbacked RWX Halo’s Gate / NTDLL hook-check stub** (\`0x27b9e6a0000\`).
- **Live C2 Decryption & Chrome ABE Unpacking:** Refuted \`capa\`'s \`HC-128\` false positive (\`0x140038420\` is standard SHA-256), decrypted the live 140-byte RC4 \`POST /nfront.php\` beacon (\`goldeneggnovato[.]com\`, Vivaldi 5.3 UA + WinHTTP JA3) and all 20 config strings, and decrypted the embedded 6,640-byte **48-round Feistel Stage-7 shellcode** targeting Chrome COM \`IElevator\` (\`{1BF5208B-295F-4992-B5F4-3A9BB6494838}\`).
- **Deep Host/NTFS Forensics & Enterprise Detection Benchmark:** Verified \`$SI == $FN\` (\`NO_TIMESTOMP\`) across \`347,136\` raw \`$MFT\` records, recovered all 7 deleted \`Add-Type\` artifacts from \`$UsnJrnl:$J\` (\`69\` hits), parsed decompressed \`CURL.EXE-669CD8D3.pf\`, and benchmarked \`7\` YARA rules at **\`0 / 4,102\` false positives (\`0.000%\`)** across genuine \`C:\\Windows\\System32\` binaries.

![Diamond Model of Intrusion Analysis](writeups/clickfix-framextv-legionloader/visuals/diamond_model_graphic.png)

![Validated MITRE ATT&CK Coverage Matrix](writeups/clickfix-framextv-legionloader/visuals/mitre_attack_matrix.png)`,
    outcomeMetric: '7 stages unpacked · Live RC4 C2 + Stage-7 ABE decrypted · 5 Sigma + 7 YARA (0/4,102 System32 FP)',
    links: [
      { kind: 'writeup', url: 'docs/clickfix-framextv-legionloader/PUBLICATION_DFIR_REPORT/', label: 'Publication Report (52 KB)' },
      { kind: 'writeup', url: 'docs/clickfix-framextv-legionloader/STAGE6_DEEP_RE_ADDENDUM/', label: 'Stage-6/7 Crypto & ABE RE' },
      { kind: 'writeup', url: 'docs/clickfix-framextv-legionloader/GAP_CLOSURE_PHASE12_REPORT/', label: 'Phase 12: MFT/WASM/YARA' },
      { kind: 'writeup', url: 'docs/clickfix-framextv-legionloader/GAP_CLOSURE_PHASE13_REPORT/', label: 'Phase 13: RWX Malfind/USN' },
      { kind: 'writeup', url: 'writeups/clickfix-framextv-legionloader/DFIR_END_TO_END_REPORT_CLICKFIX_FRAMEXTV_LEGIONLOADER_FINAL.docx', label: 'Full Report (DOCX)' },
      { kind: 'repo', url: 'detections/#rule-clickfix-legionloader-sigma', label: 'Sigma + YARA + Hunt' },
      { kind: 'repo', url: 'writeups/clickfix-framextv-legionloader/re_stage6_decryptor.py', label: 're_stage6_decryptor.py' },
      { kind: 'repo', url: 'writeups/clickfix-framextv-legionloader/atomic_and_computed_iocs.csv', label: 'IOCs (CSV)' },
    ],
  },
  {
    id: 'cf-flareon13-compendium',
    codename: 'FLARE-On 13 — Master Technical Report (9/9 Challenges)',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware', 'dfir'],
    sourceLabel: 'CTF Compendium',
    featured: true,
    date: '2026-12',
    summary:
      'Complete 151 KB reverse engineering and binary forensics compendium covering all 9 FLARE-On 13 challenges: FLAreCAPTCHA, GhostStream (WIM/ADS/IPC), FlareOn13.doc (6-layer polyglot), ToxicMiner (Unicorn/custom crypto), catthief (Rust + Huffman PCAP), Threat Invaders (.NET 9 CoreCLR JIT hook), FlareCalc (Authenticode/FSM/XTEA), crux (Go WASM + Pratt Primality Certificate), and NeonOutRun (Tauri 2 + rusty_v8 native hooks).',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information (Multi-Format Polyglot & Custom Crypto)' },
      { attackId: 'T1574', name: 'Runtime Hooking (.NET 9 CoreCLR JIT & rusty_v8 Native Prototypes)' },
      { attackId: 'T1564.004', name: 'NTFS File Attributes / Alternate Data Streams (GhostStream)' },
      { attackId: 'T1040', name: 'Network Sniffing & Custom Huffman/RC4 Stream Reversal (catthief)' },
    ],
    scope: {
      summary:
        'Target: Malware Reverse Engineers, Threat Researchers, DFIR Specialists. Scope: Static and dynamic binary analysis of all 9 FLARE-On 13 artifacts across Windows PE, Linux ELF (Tauri 2 / V8), .NET 9 CoreCLR, Go WebAssembly, polyglot documents, and PCAPs, with deterministic cryptographic verification and standalone Python solvers.',
      tools: [
        { tool: 'Ghidra / IDA / objdump + Unicorn Engine', purpose: 'Disassemble stripped Rust/Go/C++ binaries, emulate native crypto routines (ToxicMiner, NeonOutRun), and recover V8 native hooks' },
        { tool: 'V8 Inspector + OpenSSL + Python Solvers', purpose: 'Reconstruct 49-prime Pratt Primality Certificate (crux) and decrypt AES-256-CBC / XTEA / RC4 payloads offline' },
        { tool: 'tshark + ILSpy / dnSpy + WIM/NTFS Parsers', purpose: 'Analyze catthief PCAP streams, .NET 9 JIT hooks (Threat Invaders), and GhostStream WIM/ADS containers' },
      ],
    },
    glossary: [
      { term: 'Pratt Primality Certificate', definition: 'Recursive modular proof tree (a^(p-1) == 1 mod p and a^((p-1)/q) != 1 mod p) serialized to 3,891 bytes to unlock crux Go WASM AES key' },
      { term: 'rusty_v8 Native Hook', definition: 'In-process C++/Rust overriding of Array.prototype.sort, Math.min, and String.prototype.replaceAll hiding true flag logic behind decoy JS in NeonOutRun' },
      { term: 'CoreCLR JIT Hooking', definition: 'Runtime interception of .NET 9 IL compilation (compileMethod) mutating method bodies in memory before execution in Threat Invaders' },
    ],
    timeline: [
      { time: 'Chall 1–3', artefact: 'Web/JS · WIM/ADS · 6-Layer Polyglot', finding: 'Solved FLAreCAPTCHA, GhostStream (PRGA stream), and FlareOn13.doc (6-layer MD5 + RC4 polyglot)' },
      { time: 'Chall 4–5', artefact: 'Windows PE · Rust + PCAP', finding: 'Emulated ToxicMiner via Unicorn and decoded catthief Rust RC4 + custom Huffman bitstream from PCAP' },
      { time: 'Chall 6–7', artefact: '.NET 9 CoreCLR · Authenticode FSM', finding: 'Reversed Threat Invaders CoreCLR JIT hook + LCG stream and FlareCalc native DFS FSM + XTEA' },
      { time: 'Chall 8', artefact: 'Go WASM (5.8 MB stripped)', finding: 'Extracted 256-bit prime p_le from window.check (func_3270), built 49-prime Pratt certificate (3,891 B), decrypted AES-256-CBC flag' },
      { time: 'Chall 9', artefact: 'Linux Tauri 2 ELF (21 MB) + rusty_v8', finding: 'Rejected simulation.js decoy flag; reversed V8 native hooks (0x67deb2/0x67eb83/0x67e81e) and recovered 28-byte deterministic lapSecs via Unicorn' },
    ],
    iocs: [
      'Chall 1–3 Flags Verified: FLAreCAPTCHA | GhostStream | FlareOn13.doc (6-layer polyglot)',
      'Chall 4–6 Flags Verified: ToxicMiner | catthief (Rust Huffman PCAP) | Threat Invaders (.NET 9 CoreCLR JIT)',
      'Chall 7–9 Flags Verified: FlareCalc (XTEA FSM) | crux (Go WASM Pratt Certificate) | NeonOutRun (Tauri 2 + rusty_v8 hooks)',
      'Native Hook Offsets (NeonOutRun): Array.prototype.sort (0x67deb2) | Math.min (0x67eb83) | replaceAll (0x67e81e)',
    ],
    recommendations: [
      'Never trust extracted frontend JavaScript in hybrid desktop apps (Tauri/Electron/CEF) as ground truth; always audit native V8/FFI prototype hooks before concluding behavior.',
      'Incorporate multi-layer polyglot inspection and NTFS Alternate Data Stream auditing into malware triage pipelines.',
      'Monitor CoreCLR JIT profiling/hooking environment variables and unsigned native module loads in .NET enterprise hosts (D3-PSA).',
    ],
    writeup: `### FLARE-On 13 — Complete 9/9 Technical Analysis & Master Report

**Executive Summary**
Comprehensive 151 KB reverse engineering master report documenting all 9 solved FLARE-On 13 challenges with standalone Python solvers and cryptographic ground-truth verification.

| # | Challenge | Domain | Core Mechanism |
|---|---|---|---|
| 1 | **FLAreCAPTCHA** | Web / JS RE | Client-side logic & hash verification |
| 2 | **GhostStream** | Windows RE | WIM container, ADS, IPC & PRGA stream |
| 3 | **FlareOn13.doc** | Binary Forensics | 6-layer multi-format polyglot (MD5 + RC4) |
| 4 | **ToxicMiner** | Windows PE RE | Custom crypto mining emulated with Unicorn |
| 5 | **catthief** | Network / Rust RE | PCAP RC4 stream & custom Huffman bitstream |
| 6 | **Threat Invaders** | .NET 9 RE | CoreCLR runtime JIT hooking & LCG C2 stream |
| 7 | **FlareCalc** | Windows RE | Authenticode, native DFS automaton & XTEA |
| 8 | **crux** | Go WASM / Math | 256-bit Pratt Primality Certificate (49 primes) + AES-256-CBC |
| 9 | **NeonOutRun** | Linux Hybrid RE | Tauri 2 + \`rusty_v8\` native prototype hooks bypassing JS decoy |`,
    outcomeMetric: '9/9 challenges solved · 151 KB master report · CoreCLR JIT, Go WASM & V8 native hooks',
    links: [
      { kind: 'writeup', url: 'docs/flare-on13/WRITEUP_MASTER/', label: 'Master Report (151 KB)' },
      { kind: 'repo', url: 'writeups/flare-on13/solve_challenge9.py', label: 'solve_challenge9.py (NeonOutRun)' },
    ],
  },
  {
    id: 'cf-sat-invisible-tunnel',
    codename: 'SAT-TNI: Operation Invisible Tunnel — Linux Memory Forensics (LiME)',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'SAT-TNI Exercise',
    featured: true,
    date: '2026-10',
    summary:
      'Linux volatile memory forensics investigation (memdump.mem via LiME, Debian kernel 5.10.0-35-amd64) using Volatility 3. Uncovered root shell reconnaissance (PID 22714), kernel IP forwarding + iptables NAT masquerading, rogue dnsmasq DNS spoofing hijacking updates[.]cogwork-1[.]net to 192[.]168[.]211[.]8, and an ephemeral Docker Nginx reverse proxy (jm_proxy) forwarding supply-chain traffic to 13[.]62[.]49[.]86:7477.',
    role: 'DFIR Analyst (Exercise)',
    techniques: [
      { attackId: 'T1557', name: 'Adversary-in-the-Middle (DHCP & DNS Spoofing via dnsmasq)' },
      { attackId: 'T1195', name: 'Supply Chain Compromise (Update Domain Hijack)' },
      { attackId: 'T1090', name: 'Proxy: Ephemeral Docker Nginx Reverse Proxy (jm_proxy)' },
      { attackId: 'T1070.004', name: 'Indicator Removal: File Deletion (rm /tmp/default.conf)' },
    ],
    scope: {
      summary:
        'Target: SOC L2/L3, Linux DFIR Analysts. Scope: LiME Linux memory image (memdump.mem) from compromised host SRNT-13 (10.129.242.175) linked to Parallax-5-WS-3 (192.168.211.52) and City of CogWork-1 update infrastructure. All artifacts reconstructed from Volatility 3 plugins and raw kernel page cache/memory strings.',
      tools: [
        { tool: 'Volatility 3 (banners, linux.pslist, linux.bash)', purpose: 'Identify Debian kernel 5.10.0-35-amd64, map malicious root bash PID 22714, and recover attacker command history' },
        { tool: 'Raw Memory Page Cache Carving (strings/grep)', purpose: 'Recover deleted /etc/dnsmasq.conf, /tmp/default.conf Nginx reverse proxy config, and raw HTTP login frames at offset 0xc24fc8f6' },
      ],
    },
    glossary: [
      { term: 'LiME (Linux Memory Extractor)', definition: 'Loadable Kernel Module used to acquire forensically sound volatile RAM dumps from Linux hosts' },
      { term: 'Page Cache Carving', definition: 'Recovering deleted configuration files (/tmp/default.conf) and system logs still resident in Linux kernel memory pages' },
      { term: 'dnsmasq Address Hijacking', definition: 'Using address=/domain/IP directives in rogue dnsmasq to redirect legitimate update domains to attacker-controlled infrastructure' },
    ],
    timeline: [
      { time: 'Phase 1', artefact: 'Volatility 3 banners.Banners', finding: 'Identified target OS kernel: Linux Debian 5.10.0-35-amd64 on SRNT-13 (10.129.242.175)' },
      { time: 'Phase 2', artefact: 'linux.pslist + linux.bash (PID 22714)', finding: 'Reconstructed root shell commands under user jm: apt install dnsmasq, custom /etc/dnsmasq.conf, and iptables NAT masquerading' },
      { time: 'Phase 3', artefact: 'Memory Carving (dnsmasq.conf)', finding: 'Extracted rogue DNS redirect: address=/updates[.]cogwork-1[.]net/192[.]168[.]211[.]8 and malicious module metadata author=i-am-the@network[.]now' },
      { time: 'Phase 4', artefact: 'Docker + Deleted /tmp/default.conf', finding: 'Recovered ephemeral container jm_proxy (nginx:alpine --network host) proxying updates[.]cogwork-1[.]net -> hxxp://13[.]62[.]49[.]86:7477/ (Host: jm_supply)' },
      { time: 'Phase 5', artefact: 'Raw Memory Offset 0xc24fc8f6', finding: 'Carved intercepted plaintext HTTP credential traffic transiting the attacker-enabled Linux IP forwarding / NAT tunnel' },
    ],
    iocs: [
      'Target Kernel & Host: Linux 5.10.0-35-amd64 | SRNT-13 (10[.]129[.]242[.]175) | Victim WS Parallax-5-WS-3 (192[.]168[.]211[.]52)',
      'Malicious Actor Artifacts: bash PID 22714 (user jm) | author=i-am-the@network[.]now | Docker container jm_proxy (nginx:alpine)',
      'DNS Spoofing & Supply Chain Hijack: address=/updates[.]cogwork-1[.]net/192[.]168[.]211[.]8',
      'Upstream Attacker Proxy: hxxp://13[.]62[.]49[.]86:7477/ (proxy_set_header Host jm_supply)',
    ],
    recommendations: [
      'Enforce DHCP Snooping, Dynamic ARP Inspection, and DNSSEC / authenticated internal DNS resolvers to block rogue dnsmasq spoofing (D3-DNSTA).',
      'Restrict Docker daemon privileges, monitor host-networked container launches (--network host), and enforce signed software updates over pinned TLS (D3-EAL / D3-SCD).',
      'Alert via auditd/eBPF on unauthorized kernel IP forwarding (net.ipv4.ip_forward=1) and iptables NAT table modifications (D3-OSLM).',
    ],
    writeup: `### SAT-TNI: Operation Invisible Tunnel — Linux Memory Forensics

**Executive Summary**
Analyzed a LiME Linux memory dump (\`memdump.mem\`, kernel \`5.10.0-35-amd64\`) using **Volatility 3** to reconstruct a Linux-based Adversary-in-the-Middle and Supply Chain hijacking operation.

**Key Forensic Findings**
- **Command Reconstruction (\`linux.bash\`, PID \`22714\`):** Attacker installed \`dnsmasq\`, enabled kernel IP forwarding with \`iptables\` NAT masquerading, and deployed a host-networked Docker container \`jm_proxy\` (\`nginx:alpine\`) before deleting \`/tmp/default.conf\`.
- **Deleted Config Recovery (Kernel Page Cache):** Carved \`address=/updates[.]cogwork-1[.]net/192[.]168[.]211[.]8\` and Nginx \`proxy_pass hxxp://13[.]62[.]49[.]86:7477/;\` with \`Host: jm_supply\`, proving active supply-chain update hijacking.
- **Intercepted Traffic:** Recovered intercepted HTTP credential packets directly from kernel memory at offset \`0xc24fc8f6\`.`,
    outcomeMetric: 'Full LiME RAM reconstruction · Deleted Nginx/dnsmasq configs carved · Supply chain MITM proven',
    links: [
      { kind: 'writeup', url: 'docs/sat-invisible-tunnel/WRITEUP_MASTER/', label: 'Master Report' },
      { kind: 'writeup', url: 'writeups/sat-invisible-tunnel/Sat-SiberTNI_Operation_Invisible_Tunnel.pdf', label: 'Full Forensic Report (PDF)' },
      { kind: 'repo', url: 'detections/#rule-linux-mitm-yara', label: 'YARA + Sigma + Hunt' },
    ],
  },
  {
    id: 'cf-cyberfrontier-2026',
    codename: 'CyberFrontier / Tugu Muda CTF 2026 — 18-Challenge Compendium',
    track: 'ctf',
    domain: 'dfir',
    domains: ['dfir', 'malware'],
    sourceLabel: 'CTF Compendium',
    date: '2026-10',
    summary:
      'Team Deduction full 18-challenge writeup compendium for CyberFrontier / Tugu Muda CTF 2026 spanning Digital Forensics (kota-lama, sam-poo-kong, tugu-muda), Network Forensics (simpang-lima, stasiun-tawang), Reverse Engineering (gereja-blenduk, tanjung-mas), Web Exploitation (balaikota SQLi+IDOR, pasar-johar sourcemap+JWT+SSTI, lawang-sewu), Cryptography (bandeng-presto, lumpia), OSINT (5 solves), and Misc.',
    role: 'DFIR & RE Contributor (Team Deduction)',
    techniques: [
      { attackId: 'T1190', name: 'Exploit Public-Facing Application (SQLi, JWT Forgery, SSTI)' },
      { attackId: 'T1040', name: 'Network Forensics & Protocol Reconstruction (Simpang Lima, Stasiun Tawang)' },
      { attackId: 'T1027', name: 'Binary Reverse Engineering (Gereja Blenduk, Tanjung Mas)' },
      { attackId: 'T1593', name: 'OSINT & Digital Artifact Correlation (5 OSINT + 3 Forensics Challenges)' },
    ],
    scope: {
      summary:
        'Target: SOC Analysts, Penetration Testers, DFIR Practitioners. Scope: 18 solved challenges from CyberFrontier / Tugu Muda CTF 2026 compiled into a single clean Markdown compendium and formatted PDF report with reproducible exploitation steps.',
      tools: [
        { tool: 'Wireshark / tshark + Python Forensics', purpose: 'Reconstruct network captures and file-system/forensic artifacts across 5 Forensics & Network challenges' },
        { tool: 'Ghidra / Python + Crypto Solvers', purpose: 'Reverse compiled challenge binaries and break custom cryptographic schemes' },
        { tool: 'Browser DevTools + Python HTTP Clients', purpose: 'Chain SQLi -> SHA-256 cracking -> IDOR (Balaikota) and sourcemap -> JWT forgery -> SSTI (Pasar Johar)' },
      ],
    },
    glossary: [
      { term: 'Sourcemap Leakage', definition: 'Exposed .js.map files in production revealing unminified client/API logic and hidden administrative routes' },
      { term: 'UNION SQLi to IDOR Chain', definition: 'Extracting staff credentials and archive identifiers via unparameterized SQLite search (/cari?q=) to access restricted exports' },
    ],
    timeline: [
      { time: 'Forensics (3)', artefact: 'kota-lama · sam-poo-kong · tugu-muda', finding: 'Recovered hidden forensic artifacts and reconstructed incident evidence chains' },
      { time: 'Network (2)', artefact: 'simpang-lima · stasiun-tawang', finding: 'Extracted covert messages and reconstructed anomalous protocol sessions from PCAPs' },
      { time: 'Reverse (2)', artefact: 'gereja-blenduk · tanjung-mas', finding: 'Decompiled binary validation logic and generated deterministic flag solvers' },
      { time: 'Web (3)', artefact: 'balaikota · pasar-johar · lawang-sewu', finding: 'Chained SQLi + IDOR, sourcemap + JWT forgery + merchant SSTI, and web logic flaws' },
      { time: 'Crypto/OSINT/Misc (8)', artefact: 'bandeng-presto · lumpia · 5 OSINT · soto-semarang', finding: 'Completed full cryptographic recovery, multi-source OSINT verification, and misc solving' },
    ],
    iocs: [
      'Forensics & Network: kota-lama | sam-poo-kong | tugu-muda | simpang-lima | stasiun-tawang',
      'Reverse & Crypto: gereja-blenduk | tanjung-mas | bandeng-presto | lumpia',
      'Web Exploitation: balaikota (UNION SQLi -> IDOR) | pasar-johar (sourcemap -> JWT -> SSTI) | lawang-sewu',
      'OSINT & Misc: goa-kreo | kampung-pelangi | kucingan | pantai-marina | tahu-gimbal | soto-semarang',
    ],
    recommendations: [
      'Enforce parameterized queries across all SQLite/SQL search endpoints and validate object-level authorization server-side (OWASP API1 / D3-DVE).',
      'Strip JavaScript sourcemaps from production builds and enforce strong asymmetric JWT signing keys with strict template sandboxing.',
    ],
    writeup: `### CyberFrontier / Tugu Muda CTF 2026 — 18-Challenge Master Compendium

**Executive Summary**
Consolidated technical walkthroughs for **18 challenges** solved by **Team Deduction** across 7 categories:
- **Digital & Network Forensics (5):** \`kota-lama\`, \`sam-poo-kong\`, \`tugu-muda\`, \`simpang-lima\`, \`stasiun-tawang\`
- **Reverse Engineering & Cryptography (4):** \`gereja-blenduk\`, \`tanjung-mas\`, \`bandeng-presto\`, \`lumpia\`
- **Web Exploitation (3):** \`balaikota\` (SQLi + IDOR), \`pasar-johar\` (sourcemap + JWT forgery + SSTI), \`lawang-sewu\`
- **OSINT & Misc (6):** \`goa-kreo\`, \`kampung-pelangi\`, \`kucingan\`, \`pantai-marina\`, \`tahu-gimbal\`, \`soto-semarang\`

Download the complete merged Markdown compendium or compiled PDF below.`,
    outcomeMetric: '18 challenges documented · 5 Forensics/Network + 4 RE/Crypto + 3 Web + 6 OSINT/Misc',
    links: [
      { kind: 'writeup', url: 'docs/cyberfrontier-2026/WRITEUP_COMPENDIUM/', label: 'Master Compendium' },
      { kind: 'writeup', url: 'writeups/cyberfrontier-2026/Writeup_Deduction.pdf', label: 'Compiled Report (PDF)' },
    ],
  },
  {
    id: 'cf-gcp-cloud-sec-lab',
    codename: 'GCP Cloud Security Lab — Auto-IR Disk Forensics & CSPM Remediation',
    track: 'labs',
    domain: 'cloud',
    domains: ['cloud', 'dfir', 'detection'],
    sourceLabel: 'Cloud Security Lab',
    featured: true,
    date: '2026-10',
    summary:
      'End-to-end Google Cloud security engineering and DFIR lab (Attack -> Log -> Detection -> Auto-IR -> CSPM Remediation). Investigated Compute Engine snapshot snap-forensic-vm-target following IAP SSH compromise, SSRF Metadata API OAuth token theft (169[.]254[.]169[.]254), Secret Manager key exfiltration, systemd C2 persistence (198[.]51[.]100[.]88:4444), and remediated Terraform posture (-72.7% Checkov failures).',
    role: 'Cloud Security & DFIR Engineer (Lab)',
    techniques: [
      { attackId: 'T1552.005', name: 'Cloud Instance Metadata API (SSRF Metadata-Flavor Header)' },
      { attackId: 'T1555', name: 'Credentials from Password Stores (GCP Secret Manager Exfil)' },
      { attackId: 'T1098.001', name: 'Additional Cloud Credentials (CreateServiceAccountKey)' },
      { attackId: 'T1543.002', name: 'Create or Modify System Process: Systemd Service (persist_c2.service)' },
      { attackId: 'T1070.003', name: 'Indicator Removal: Clear Command History (history -c)' },
    ],
    scope: {
      summary:
        'Target: Cloud Security Engineers, SOC L2/L3, Cloud DFIR Analysts. Scope: Isolated GCP portfolio lab covering Detection-as-Code, Automated IR containment (Playbook PB-A), ISO/IEC 27037 raw disk snapshot forensics (target_vm_disk.raw), and Checkov v3.3.29 Terraform CSPM validation against CIS GCP Foundation Benchmark.',
      tools: [
        { tool: 'GCP Snapshot Forensics + SHA-256 Chain of Custody', purpose: 'Acquire and hash target_vm_disk.raw, auth.log, syslog, root_bash_history.txt, stolen_token.json, and persist_c2.service' },
        { tool: 'Checkov v3.3.29 + Terraform (CIS GCP Benchmark)', purpose: 'Audit baseline vulnerable IaC (20 pass / 11 fail) vs hardened posture (32 pass / 3 fail, -72.7% findings)' },
      ],
    },
    glossary: [
      { term: 'GCP Metadata SSRF', definition: 'Abuse of an internal web endpoint forwarding Metadata-Flavor: Google to http://169.254.169.254 to steal attached service account OAuth2 tokens' },
      { term: 'Playbook PB-A Containment', definition: 'Automated cloud IR workflow applying quarantine network tags, stripping external IPs, and disabling compromised service accounts' },
    ],
    timeline: [
      { time: '02:10:15', artefact: 'auth.log (IAP 35.235.240.10)', finding: 'Authenticated SSH session for appuser via Google Cloud IAP tunnel (T1078)' },
      { time: '02:12:00', artefact: 'auth.log (Local VM)', finding: 'Local privilege escalation appuser -> root via sudo su - (T1548.003)' },
      { time: '02:15:30', artefact: 'syslog (203.0.113.19)', finding: 'SSRF exploit called /fetch?url=http://169.254.169.254/.../token with Metadata-Flavor: Google; OAuth2 token dumped to /tmp/stolen_token.json' },
      { time: '02:16:05', artefact: 'root_bash_history.txt', finding: 'Exfiltrated app-database-master-key from Secret Manager API and created persistent SA key via CreateServiceAccountKey' },
      { time: '02:17:00', artefact: 'persist_c2.service', finding: 'Installed systemd reverse TCP shell targeting 198.51.100.88:4444 followed by history -c at 02:17:15 UTC' },
    ],
    iocs: [
      'Disk Snapshot & Evidence: snap-forensic-vm-target | target_vm_disk.raw (SHA-256 9b58bf917263e7e76fbb0acff41a434151ca59dcc606de44a6f9b9a6589ade0e)',
      'Attacker & C2 IPs (Lab RFC 5737): 203.0.113.19 (SSRF exploit) | 198.51.100.88:4444 (systemd reverse shell)',
      'Compromised Cloud Assets: vm-vulnerable-target | sa-vulnerable-app | app-database-master-key | persist_c2.service',
      'CSPM Delta (Checkov v3.3.29): Passed 20 -> 32 (+60%) | Failed 11 -> 3 (-72.7%) | 100% of critical targets M01–M06 resolved',
    ],
    recommendations: [
      'Block SSRF access to link-local 169.254.169.254 and strip client-supplied Metadata-Flavor headers at application gateways (D3-OTF).',
      'Enforce Organization Policy constraints disabling user-managed Service Account key creation (iam.disableServiceAccountKeyCreation) and enforce least-privilege SA bindings (D3-UAP).',
      'Gate Terraform deployments with Checkov CI checks mapped to CIS GCP Foundation Benchmark and automate quarantine isolation via Cloud Functions (D3-NI).',
    ],
    writeup: `### GCP Cloud Security Lab — Auto-IR Forensics & CSPM Hardening

**Executive Summary**
Integrated cloud detection, automated incident response, disk snapshot forensics, and Terraform CSPM remediation lab aligned with **CIS GCP Foundation Benchmark** and **ISO/IEC 27037**.

**Forensic Chain & Automated Containment**
- **Root Cause:** SSRF on internal port 5000 forwarded \`Metadata-Flavor: Google\` to \`169.254.169.254\`, exposing \`sa-vulnerable-app\` OAuth2 credentials (\`/tmp/stolen_token.json\`).
- **Post-Exploitation:** Secret Manager \`app-database-master-key\` exfiltration, \`CreateServiceAccountKey\` persistence, and \`persist_c2.service\` systemd reverse shell to \`198.51.100.88:4444\`.
- **CSPM Remediation Delta (Checkov v3.3.29):** Hardened Terraform reduced failed controls from **11 to 3 (-72.7%)** and increased passing CIS checks from **20 to 32 (+60%)**.`,
    outcomeMetric: 'ISO 27037 GCP snapshot forensics · Auto-IR PB-A validated · Checkov CSPM failures -72.7%',
    links: [
      { kind: 'writeup', url: 'docs/gcp-security-lab/FORENSIC_INVESTIGATION_REPORT/', label: 'Forensic Investigation Report' },
      { kind: 'writeup', url: 'docs/gcp-security-lab/delta_report/', label: 'CSPM Delta Report' },
      { kind: 'writeup', url: 'docs/gcp-security-lab/PORTFOLIO_MASTER_GUIDE/', label: 'Architecture Master Guide' },
      { kind: 'repo', url: 'detections/#rule-gcp-sa-key-sigma', label: 'GCP Sigma + Hunt' },
    ],
  },
  {
    id: 'cf-maldev-midnight-eclipse',
    codename: 'Operation Midnight Eclipse V3 — 8-Layer Obfuscation & CTRL Detection Playbook',
    track: 'labs',
    domain: 'detection',
    domains: ['detection', 'malware'],
    sourceLabel: 'Purple Team Lab',
    featured: true,
    date: '2026-10',
    summary:
      'Purple-team malware obfuscation and blue-team detection engineering lab. Built an 8-layer hardened ransomware simulation (Operation Midnight Eclipse V3) in an isolated lab to stress-test static/dynamic signatures and authored the consolidated CTRL Toolkit Detection Playbook with behavioral telemetry, IOCs, and defensive hunting strategies.',
    role: 'Purple Team & Detection Engineer (Lab)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information (8-Layer Hardening Lab)' },
      { attackId: 'T1486', name: 'Data Encrypted for Impact (Controlled Ransomware Emulation)' },
      { attackId: 'T1055', name: 'Process Injection & Behavioral Telemetry Engineering' },
    ],
    scope: {
      summary:
        'Target: Detection Engineers, Threat Hunters, Malware Analysts. Scope: Isolated purple-team emulation documenting 8 progressive obfuscation layers (Operation Midnight Eclipse V3) paired directly with Blue Team behavioral detection strategies and IOC guidance (CTRL Detection Playbook).',
      tools: [
        { tool: 'Isolated MalDev Lab + Static Entropy/PE Inspection', purpose: 'Measure how 8 obfuscation layers impact static hashes, strings, import tables, and AV/EDR heuristic baselines' },
        { tool: 'Sysmon + Sigma / YARA Behavioral Playbook', purpose: 'Shift detection from brittle static signatures to resilient runtime process, file, and API telemetry' },
      ],
    },
    glossary: [
      { term: 'Detection-Driven Emulation', definition: 'Building controlled adversary samples strictly to identify telemetry blind spots and validate behavioral SIEM/EDR rules' },
      { term: 'Behavioral Invariance', definition: 'Detection logic anchored to OS-level side effects (file encryption bursts, shadow copy deletion, API call sequences) rather than mutable binary hashes' },
    ],
    timeline: [
      { time: 'Stage 1', artefact: 'Baseline Simulation', finding: 'Measured baseline static signature & import-table visibility prior to obfuscation' },
      { time: 'Stage 2', artefact: '8-Layer Hardening (Midnight Eclipse V3)', finding: 'Applied 8 progressive obfuscation layers and cataloged static evasion impact' },
      { time: 'Stage 3', artefact: 'CTRL Detection Playbook', finding: 'Mapped invariant behavioral indicators and consolidated Blue Team hunting/alerting playbooks' },
    ],
    iocs: [
      'Lab Documentation: Operation Midnight Eclipse V3 (LAB_WRITEUP.md, 8 obfuscation layers)',
      'Blue Team Output: CTRL Toolkit Detection Playbook (DETECTION_PLAYBOOK.md)',
      'Focus: Resilient behavioral detection replacing fragile hash/string-only rules',
    ],
    recommendations: [
      'Anchor ransomware and loader detections on runtime behavioral invariants (rapid file rename/entropy bursts, suspicious API resolution, anomalous process lineage) rather than static signatures (D3-PSA / D3-FIM).',
      'Continuously validate SIEM/EDR rules against controlled obfuscated adversary emulations to expose telemetry gaps before real incidents.',
    ],
    writeup: `### Operation Midnight Eclipse V3 & CTRL Detection Playbook

**Executive Summary**
Purple-team engineering study pairing an **8-layer hardened ransomware simulation** (\`LAB_WRITEUP.md\`) with a consolidated **Blue Team Detection Playbook** (\`DETECTION_PLAYBOOK.md\`) to demonstrate why static signatures fail against layered obfuscation and how behavioral telemetry closes the gap.`,
    outcomeMetric: '8-layer obfuscation stress test · Consolidated Blue Team detection playbook',
    links: [
      { kind: 'writeup', url: 'docs/midnight-eclipse-v3/LAB_WRITEUP/', label: 'Midnight Eclipse V3 Lab Writeup' },
      { kind: 'writeup', url: 'docs/midnight-eclipse-v3/DETECTION_PLAYBOOK/', label: 'CTRL Detection Playbook' },
      { kind: 'repo', url: 'detections/#rule-midnight-eclipse-yara', label: 'YARA + Sigma Rules' },
    ],
  },
  {
    id: 'cf-sherlock-chameleon',
    codename: 'Sherlock: Chameleon — EtherHiding & ClickFix Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir', 'malware'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    featured: true,
    spoilerFree: true,
    date: '2026-12',
    summary:
      'Spoiler-free DFIR methodology walkthrough for a Web3-backed initial access & Windows KAPE triage exercise. Covers tracing compromised CMS injection, read-only smart-contract inspection via JSON-RPC eth_call, ClickFix Win+R artifact correlation (RunMRU/Prefetch/WebCache), and multi-stage fileless PowerShell telemetry.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1189', name: 'Drive-by Compromise (CMS Script Injection)' },
      { attackId: 'T1102', name: 'Web Service: Blockchain-Hosted Staging (EtherHiding)' },
      { attackId: 'T1204.004', name: 'User Execution: Malicious Copy and Paste (ClickFix)' },
      { attackId: 'T1218.005', name: 'System Binary Proxy Execution: Mshta' },
      { attackId: 'T1059.001', name: 'PowerShell Fileless IEX & In-Memory Shellcode' },
    ],
    scope: {
      summary:
        'Spoiler-Free Methodology Summary (HTB Sherlock Policy): Exact task answers, target hostnames, malicious URLs, smart-contract addresses, file hashes, and timestamps are intentionally withheld. Focuses on artifact triage workflow across KAPE VHDX hives, browser history, Prefetch, and PowerShell EVTX.',
      tools: [
        { tool: 'dissect.target + Chainsaw + python-registry', purpose: 'Extract and parse VHDX EVTX (EID 400/403/4104), NTUSER.DAT RunMRU, Prefetch, and WinINet WebCacheV01.dat' },
        { tool: 'Python + Offline JS Sandbox', purpose: 'Safely decode multi-layer data-URI downloaders, substitution-encoded PowerShell, and chunked XOR loaders offline' },
        { tool: 'Read-Only Blockchain JSON-RPC (eth_call)', purpose: 'Inspect on-chain contract getter state without submitting transactions or touching live C2 servers' },
      ],
    },
    glossary: [
      { term: 'EtherHiding', definition: 'Abuse of public blockchain smart contracts as immutable payload staging queried via read-only eth_call RPC requests' },
      { term: 'ClearShort / ClearFake', definition: 'Multi-stage JavaScript injection framework delivering OS-aware fake verification / ClickFix lures' },
      { term: 'ClickFix (T1204.004)', definition: 'Social-engineering overlay coaching users to paste a clipboard command into the Windows Run dialog (Win+R)' },
    ],
    timeline: [
      { time: 'Stage 1', artefact: 'Browser History SQLite + HTML Capture', finding: 'Correlated initial compromised CMS page visit with inline Base64 data-URI script staging' },
      { time: 'Stage 2', artefact: 'Read-Only JSON-RPC eth_call', finding: 'Decoded smart-contract call selector routing Windows targets toward the ClickFix payload URL' },
      { time: 'Stage 3', artefact: 'NTUSER.DAT RunMRU + Prefetch + WebCache', finding: 'Confirmed manual Win+R proxy execution (mshta) across Registry MRU, Prefetch timestamps, and WinINet cache' },
      { time: 'Stage 4', artefact: 'PowerShell EVTX (EID 400 / 403 / 4104)', finding: 'Reconstructed multi-stage in-memory PowerShell decoding leading to Fiber-based shellcode execution' },
    ],
    iocs: [
      'Spoiler-Free Notice: Specific HTB Sherlock URLs, smart-contract addresses, hostnames, hashes, and timestamps are redacted to prevent spoilers.',
      'Key Artifact Classes: Browser SQLite History · NTUSER.DAT RunMRU · Prefetch · WebCacheV01.dat · PowerShell EID 400/403/4104',
    ],
    recommendations: [
      'Block mshta.exe via WDAC/AppLocker and disable the Win+R Run dialog (NoRun GPO) for standard users to neutralize ClickFix (D3-EAL).',
      'Enforce PowerShell Constrained Language Mode (CLM) and SIEM alerting on SysWOW64\\powershell.exe, -enc, Net.WebClient, and suspicious EID 4104 script blocks (D3-PSA / D3-SFA).',
      'Monitor or restrict browser-originating JSON-RPC eth_call traffic to public blockchain RPC endpoints at the Secure Web Gateway (D3-OTF).',
      'Deploy strict Content Security Policy (CSP) disallowing data: script URIs and FIM on CMS themes/plugins to detect script injections (D3-FIM).',
    ],
    writeup: `### HTB Sherlock: Chameleon — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** To avoid spoiling active or retired lab challenges, all direct task answers, exact URLs, smart-contract addresses, hostnames, hashes, and challenge timestamps are omitted.

**Analytical Workflow**
1. **Browser & Web Staging Triage:** Correlated Chromium History SQLite with the captured page HTML to isolate the injected data-URI loader and inspect its read-only \`eth_call\` blockchain staging pattern safely offline.
2. **User-Assisted Execution Verification:** Cross-referenced \`NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU\` against Windows Prefetch and WinINet \`WebCacheV01.dat\` to prove manual \`Win+R\` ClickFix execution.
3. **Fileless PowerShell Reconstruction:** Ordered \`Windows PowerShell\` (\`EID 400/403\`) and \`PowerShell/Operational\` (\`EID 4104\`) script blocks chronologically to trace substitution decoding, chunked XOR reassembly, and in-memory Fiber shellcode invocation.`,
    outcomeMetric: 'Spoiler-free methodology · 4 artifact layers correlated (Browser, Registry, Prefetch, EVTX)',
    links: [
      { kind: 'writeup', url: 'docs/sherlock-chameleon/WRITEUP_MASTER/', label: 'Methodology Brief (Spoiler-Free)' },
      { kind: 'repo', url: 'detections/#rule-ttp-clickfix-sigma', label: 'Spoiler-Free Sigma + Hunt' },
    ],
  },
  {
    id: 'cf-tryhards-ctf-2026',
    codename: 'TryHards CTF 2026 — Master Compendium (14 Solves · 3402 pts)',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware', 'dfir'],
    sourceLabel: 'CTF Compendium',
    date: '2026-11',
    summary:
      'Full 14/22 competition writeup compendium (Team Deduction · 3,402 points) across Reverse Engineering, Forensics, Binary Exploitation, Cryptography, Web, Misc, and OSINT. Highlights include defeating 1,161-segment anti-decompiler ELF & tampered UPX (flagchecker, 500 pts), 10-architecture polyglot shellcode in 2,080 bytes (Archseng, 500 pts), LLVM parser exploitation (belalang, 492 pts), tropical semiring forgery (464 pts), WebAssembly RE (Night Fare), and PCAP/PDF forensics (Kept Inside).',
    role: 'DFIR & RE Contributor (Team Deduction)',
    techniques: [
      { attackId: 'T1027.002', name: 'Software Packing (Tampered UPX & 1,161-Segment Anti-RE ELF)' },
      { attackId: 'T1059', name: 'Multi-Architecture Polyglot Shellcoding (10 ISAs)' },
      { attackId: 'T1040', name: 'Network Sniffing & PCAP Payload Decryption (Kept Inside)' },
      { attackId: 'CWE-787', name: 'Out-of-Bounds Memory Corruption (LLVM Parser / Pwn)' },
    ],
    scope: {
      summary:
        'Target: Security Engineers, Reverse Engineers, Malware & DFIR Analysts. Scope: 14 verified solves out of 22 active competition challenges on competition.tryhards.community (November 2026, Team Deduction #699, Operator unam3d_). All exploits, parsers, and decryptors built manually from static analysis, disassembly, and protocol inspection.',
      tools: [
        { tool: 'readelf + Python ELF/WASM Tools + Ghidra', purpose: 'Strip 1,158 dummy LOAD segments, repair tampered UPX headers, and reverse night-fare.wasm' },
        { tool: 'Keystone / Capstone + QEMU User-Mode', purpose: 'Assemble and verify 10-ISA polyglot shellcode (x86/x64/ARM/Thumb/ARMEB/AArch64/MIPS/MIPSEL/PPC/RISC-V)' },
        { tool: 'tshark / Wireshark + Python Crypto', purpose: 'Dissect HTTP streams in keptinside.pcap, extract PDF passphrase, derive SHA-256 key, and analyze tropical semiring math' },
      ],
    },
    glossary: [
      { term: 'Anti-Decompiler Segment Flooding', definition: 'Injecting 1,158 dummy 4 KB ELF LOAD headers to exhaust Ghidra/IDA interval-tree memory before unpacking' },
      { term: '10-ISA Polyglot Shellcode', definition: 'Single 2,080-byte machine-code buffer with a 32-byte multi-architecture dispatcher routing execution cleanly across 10 CPU architectures' },
      { term: 'Tropical Min-Plus Semiring', definition: 'Algebraic structure using min() for addition and + for multiplication, enabling voucher forgery via scalar shift homomorphism' },
    ],
    timeline: [
      { time: '05:02:04', artefact: 'RE / Forensics / OSINT', finding: 'Solved A Flag for Two Bucks (50 pts), Kept Inside PCAP+PDF decryption (258 pts), and Cormorant Hollow primary-source OSINT (240 pts)' },
      { time: '05:11:06', artefact: 'Cryptography', finding: 'Solved Tropical Island min-plus semiring voucher forgery (464 pts) and lotu5 frame analysis (50 pts)' },
      { time: '05:51:30', artefact: 'Binary Exploitation (Pwn)', finding: 'Solved Cartridge diagnostic port exploit (62 pts) and belalang 81 MB LLVM parser exploit (492 pts)' },
      { time: '06:42:17', artefact: 'Misc & WebAssembly RE', finding: 'Solved Quiet Buoy (91 pts), Night Fare WASM + Luhn token gatekeeper (276 pts), and Welcoming Mat (136 pts)' },
      { time: '08:30:28', artefact: 'Web & 10-ISA Shellcode', finding: 'Solved Vintage Vault dual-curator SQL/pairing bypass (145 pts) and Archseng 10-architecture polyglot shellcode (500 pts)' },
      { time: '09:58:22', artefact: 'Web & Anti-RE ELF', finding: 'Solved Out of Mind path parser differential (138 pts) and flagchecker 1,161-segment tampered-UPX ELF (500 pts) — final 3,402 pts' },
    ],
    iocs: [
      'Competition: TryHards CTF 2026 (competition.tryhards.community) | Team Deduction (#699) | 14/22 Solved | 3,402 pts',
      'RE Flagships: FlagChecker.elf (1,161 LOAD segments + tampered UPX, 500 pts) | night-fare.wasm + gate7.js (276 pts) | A Flag for Two Bucks (50 pts)',
      'Polyglot & Pwn: Archseng (2,080 B across 10 ISAs, 500 pts) | belalang (81 MB LLVM AST Parser.cpp, 492 pts) | Cartridge (62 pts)',
      'Forensics & OSINT: keptinside.pcap (seasonal-menu.pdf -> SHA-256("sumo-broth-2026"), 258 pts) | cormorant-hollow.zip (PL-04 notebook, 240 pts)',
      'Crypto & Web: Tropical Island (464 pts) | lotu5 (50 pts) | Vintage Vault (145 pts) | Out of Mind (138 pts) | Welcoming Mat (136 pts) | Quiet Buoy (91 pts)',
    ],
    recommendations: [
      'Normalize ELF/PE program headers and validate packer magic bytes in automated triage pipelines before invoking GUI decompilers to resist segment-flooding anti-analysis.',
      'Validate parser equivalence across reverse proxies, WAFs, and application routers to prevent path parser differentials (Out of Mind) and legacy debug parameter exposure (Vintage Vault).',
      'Always corroborate secondary index records against primary artifacts during DFIR/OSINT investigations (Cormorant Hollow decoy register vs field notebook).',
    ],
    writeup: `### TryHards CTF 2026 — Master Competition Compendium (14 Solves · 3,402 pts)

**Executive Summary**
Team **Deduction** (\`unam3d_\`) solved **14 of 22 challenges** totaling **3,402 points** across 7 technical domains during TryHards CTF 2026.

| Category | Solved Challenges | Points |
|---|---|---|
| **Reverse Engineering** | \`flagchecker\` (500), \`Night Fare\` (276), \`A Flag for Two Bucks\` (50) | **826** |
| **Misc & Shellcode** | \`Archseng\` (500), \`Welcoming Mat\` (136), \`Quiet Buoy\` (91) | **727** |
| **Binary Exploitation** | \`belalang\` (492), \`Cartridge\` (62) | **554** |
| **Cryptography** | \`Tropical Island\` (464), \`lotu5\` (50) | **514** |
| **Forensics & OSINT** | \`Kept Inside\` (258), \`Cormorant Hollow\` (240) | **498** |
| **Web Exploitation** | \`Vintage Vault\` (145), \`Out of Mind\` (138) | **283** |

**Key Technical Highlights**
- **flagchecker (500 pts, RE):** Bypassed an intentional Ghidra/IDA DoS trap built with 1,158 dummy 4 KB ELF \`LOAD\` segments and tampered UPX headers to statically recover the verification logic.
- **Archseng (500 pts, Polyglot Shellcode):** Engineered a single 2,080-byte (\`<= 0x1000\`) payload with a 32-byte multi-ISA dispatcher executing across \`x86\`, \`x86_64\`, \`thumb\`, \`arm\`, \`armeb\`, \`aarch64\`, \`mips\`, \`mipsel\`, \`ppc\`, and \`riscv64\`.
- **belalang (492 pts, Pwn):** Audited an LLVM compiler \`patch.diff\` in \`lib/AST/Parser.cpp\` to exploit an 81 MB statically linked no-PIE binary.
- **Kept Inside (258 pts, Forensics):** Extracted \`seasonal-menu.pdf\` from \`keptinside.pcap\`, derived \`SHA-256("sumo-broth-2026")\`, and decrypted the staged \`/status\` ciphertext.

Download the complete 1,150-line technical walkthrough (with full code snippets and solver logic) in Markdown or PDF under **Artifacts & Reproducibility** below.`,
    outcomeMetric: '14/22 solves · 3,402 pts · Two 500-pt RE/Polyglot solves + PCAP Forensics',
    links: [
      { kind: 'writeup', url: 'docs/tryhards-ctf-2026/WRITEUP_TRYHARDS_COMPETITION/', label: 'Master Compendium' },
      { kind: 'writeup', url: 'writeups/tryhards-ctf-2026/WRITEUP_TRYHARDS_COMPETITION.pdf', label: 'Competition Report (PDF)' },
    ],
  },
  {
    id: 'cf-sherlock-broken-tab',
    codename: 'Sherlock: Broken Tab — Browser Crash & Extension C2 Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir', 'malware'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2026-12',
    summary:
      'Spoiler-free browser forensics & malware RE methodology walkthrough. Covers Crashpad minidump (.dmp) x64 .pdata stack unwinding, correlating Sysmon file/process telemetry with browser history, auditing Manifest V3 extensions & Native Messaging Hosts, and analyzing symmetric WebSocket C2 envelopes.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1189', name: 'Drive-by Compromise (Browser Renderer Crash)' },
      { attackId: 'T1176', name: 'Browser Extensions (Manifest V3 + Native Host)' },
      { attackId: 'T1539', name: 'Steal Web Session Cookie' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: AES-256-CBC WebSocket C2' },
    ],
    scope: {
      summary:
        'Spoiler-Free Methodology Summary (HTB Sherlock Policy): Exact task answers, target URLs, extension IDs, crash instruction offsets, encryption keys, timestamps, and exfiltrated data are intentionally omitted. Documents the forensic workflow across Crashpad minidumps, Chrome SQLite, Sysmon EVTX, and PCAP.',
      tools: [
        { tool: 'Python MDMP + .pdata Unwinder / objdump', purpose: 'Parse Crashpad minidump exception records, register states, and x64 call stacks without symbol servers' },
        { tool: 'Offline JS AST/VM Analyzer + PyCryptodome', purpose: 'Audit obfuscated extension scripts and model symmetric WebSocket C2 payload framing' },
        { tool: 'tshark + Chainsaw + SQLite3', purpose: 'Correlate HTTP/WebSocket streams, Sysmon EID 1/11, and browser history artifacts in UTC' },
      ],
    },
    glossary: [
      { term: 'Crashpad Minidump (.dmp)', definition: 'Windows MDMP crash snapshot storing exception code, thread registers, module list, and stack memory' },
      { term: 'x64 .pdata Unwinding', definition: 'Exception directory table used to reconstruct native call stacks from raw minidump memory' },
      { term: 'Native Messaging Host', definition: 'Browser IPC bridge allowing an extension to invoke a registered local OS executable over stdio JSON' },
    ],
    timeline: [
      { time: 'Phase 1', artefact: 'Browser History SQLite + Crashpad .dmp', finding: 'Mapped crash URL visit to renderer access violation and unwound faulting call stack in browser DLL' },
      { time: 'Phase 2', artefact: 'Sysmon EID 11 + Zone.Identifier', finding: 'Tracked post-crash archive download and sideloaded Manifest V3 browser extension artifacts' },
      { time: 'Phase 3', artefact: 'Sysmon EID 1 + Native Messaging Manifest', finding: 'Traced batch/script installer registering a local Native Messaging Host binary' },
      { time: 'Phase 4', artefact: 'PCAP WebSocket Frames + Extension JS', finding: 'Modeled UUID + IV + AES-CBC + HMAC WebSocket envelope to analyze C2 tasking & cookie exfiltration' },
    ],
    iocs: [
      'Spoiler-Free Notice: Specific HTB Sherlock URLs, extension IDs, memory addresses, PSKs, card details, and timestamps are withheld.',
      'Key Artifact Classes: Crashpad .dmp · Chrome History SQLite · Sysmon EID 1/11 · Manifest V3 JS · WebSocket PCAP',
    ],
    recommendations: [
      'Maintain strict browser patching SLAs to remediate renderer memory-corruption vulnerabilities (D3-SU).',
      'Enforce enterprise browser policies blocking unapproved extensions (ExtensionInstallBlocklist=*), developer mode, and Native Messaging Hosts (D3-EAL).',
      'Never store sensitive payment or session data in client-accessible cookies; enforce Secure, HttpOnly, and server-side tokenization (D3-DVE).',
    ],
    writeup: `### HTB Sherlock: Broken Tab — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** To preserve challenge integrity, exact task answers, faulting memory offsets, extension IDs, encryption keys, URLs, timestamps, and exfiltrated record contents are omitted.

**Analytical Workflow**
1. **Minidump & Stack Unwinding:** Parsed the Windows Crashpad \`.dmp\` exception record and module list, then walked \`.pdata\` unwind metadata to resolve the faulting browser renderer path.
2. **Extension & Host Persistence:** Audited the Manifest V3 extension directory and correlated \`Sysmon EID 1/11\` events to locate the Native Messaging Host registration.
3. **Encrypted C2 Framing:** Identified the WebSocket envelope layout (UUID header, IV, AES-CBC ciphertext, HMAC-SHA256) from static JavaScript inspection to map C2 commands against PCAP frames.`,
    outcomeMetric: 'Spoiler-free methodology · Minidump unwinding + Extension + WebSocket C2 workflow',
    links: [
      { kind: 'writeup', url: 'docs/sherlock-broken-tab/WRITEUP_MASTER/', label: 'Methodology Brief (Spoiler-Free)' },
      { kind: 'repo', url: 'detections/#rule-ttp-native-host-sigma', label: 'Spoiler-Free Sigma Rule' },
    ],
  },
  {
    id: 'cf-sherlock-sasync',
    codename: 'Sherlock: SaSync — AD Lateral & Kerberos Delegation Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2026-12',
    summary:
      'Spoiler-free Active Directory & network forensics methodology walkthrough. Covers correlating MSSQL TDS command telemetry, potato privilege escalation, SMB hive staging, Shadow Credentials (msDS-KeyCredentialLink), Kerberos Constrained Delegation (S4U2Proxy), and DCSync EVTX/PCAP trails.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1505.001', name: 'SQL Stored Procedures (xp_cmdshell)' },
      { attackId: 'T1098', name: 'Account Manipulation (Shadow Credentials)' },
      { attackId: 'T1558', name: 'Kerberos Constrained Delegation (S4U2Proxy)' },
      { attackId: 'T1003.006', name: 'OS Credential Dumping: DCSync' },
    ],
    scope: {
      summary:
        'Spoiler-Free Methodology Summary (HTB Sherlock Policy): Exact hostnames, IP addresses, service names, GUIDs, account names, filenames, hashes, and timestamps are withheld. Focuses on multi-host EVTX + PCAP clock-skew normalization and AD attack-path correlation.',
      tools: [
        { tool: 'Chainsaw (dump --jsonl) + Python', purpose: 'Correlate Security (4624/4625/4662/4688/4768/4769/4776), Application, System (7045), and PowerShell (4104) logs' },
        { tool: 'tshark / Wireshark', purpose: 'Dissect TDS xp_cmdshell batches, HTTP tool staging, LDAP msDS-KeyCredentialLink writes, Kerberos S4U2Self/S4U2Proxy, and DRSUAPI' },
      ],
    },
    glossary: [
      { term: 'Shadow Credentials', definition: 'Abuse of write permissions on msDS-KeyCredentialLink to inject a certificate and authenticate via PKINIT (EID 4768 PreAuthType=16)' },
      { term: 'Kerberos Constrained Delegation', definition: 'AD feature allowing delegation-enabled services to impersonate users via S4U2Self/S4U2Proxy' },
      { term: 'DCSync (EID 4662)', definition: 'Abuse of DS-Replication-Get-Changes(-All) rights via DRSUAPI to extract domain credential hashes' },
    ],
    timeline: [
      { time: 'Phase 1', artefact: 'PCAP TDS + Application/Security EVTX', finding: 'Identified initial database service abuse and child command execution spawned via SQL stored procedures' },
      { time: 'Phase 2', artefact: 'Security EID 4688 + PowerShell 4104', finding: 'Traced local privilege escalation and registry hive staging over SMB' },
      { time: 'Phase 3', artefact: 'PCAP LDAP + DC Security EID 4768', finding: 'Correlated msDS-KeyCredentialLink attribute modification with anomalous PKINIT TGT acquisition' },
      { time: 'Phase 4', artefact: 'Security EID 4624/4662 + System 7045', finding: 'Reconstructed S4U2Proxy impersonation, remote service execution, and DRSUAPI replication telemetry' },
    ],
    iocs: [
      'Spoiler-Free Notice: Specific HTB Sherlock domain names, accounts, IPs, GUIDs, service names, and timestamps are withheld.',
      'Key Telemetry Pairs: MSSQL TDS + EID 4688 · LDAP msDS-KeyCredentialLink + EID 4768 (PreAuthType=16) · S4U2Proxy + EID 4662',
    ],
    recommendations: [
      'Disable xp_cmdshell, disable/rename built-in sa accounts, and restrict SQL ports to authorized application tiers (D3-SPP).',
      'Enable SACL auditing (EID 5136) on msDS-KeyCredentialLink and alert on unexpected PKINIT (EID 4768 PreAuthType=16) logons (D3-DA).',
      'Audit TRUSTED_TO_AUTH_FOR_DELEGATION flags, place privileged accounts in Protected Users, and monitor EID 4662 replication requests (D3-UAP / D3-AL).',
    ],
    writeup: `### HTB Sherlock: SaSync — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** To preserve challenge integrity, exact task answers, hostnames, accounts, IPs, GUIDs, service names, hashes, and timestamps are omitted.

**Analytical Workflow**
1. **Clock-Skew Normalization:** Aligned network PCAP frames with database server and domain controller EVTX logs before building the unified UTC timeline.
2. **Foothold & Escalation Correlation:** Paired TDS command batches in PCAP with \`Security EID 4688\` process creation and SMB staging traffic.
3. **AD Delegation & Replication Audit:** Correlated LDAP \`msDS-KeyCredentialLink\` writes with \`EID 4768\` PKINIT logons, \`S4U2Proxy\` service tickets, \`System EID 7045\`, and \`EID 4662\` DRSUAPI replication events.`,
    outcomeMetric: 'Spoiler-free methodology · Multi-host EVTX + PCAP AD attack-chain blueprint',
    links: [
      { kind: 'writeup', url: 'docs/sherlock-sasync/WRITEUP_MASTER/', label: 'Methodology Brief (Spoiler-Free)' },
      { kind: 'repo', url: 'detections/#rule-ttp-ad-shadow-dcsync-sigma', label: 'Spoiler-Free Sigma + Hunt' },
    ],
  },
  {
    id: 'cf-xloader-invoice-2026',
    codename: 'Case: Invoice Phishing → Fileless XLoader',
    track: 'research',
    domain: 'malware',
    domains: ['malware', 'dfir', 'detection'],
    sourceLabel: 'Threat Research',
    featured: true,
    date: '2026-12',
    summary:
      'End-to-end DFIR & malware RE of a multi-stage invoice phishing campaign delivering fileless XLoader (v7.5+/v8.x). Unpacked 4 stages (RAR5 → VBScript → AES-256-CBC PowerShell → reflective .NET hollowing into aspnet_compiler.exe), extracted 1 primary C2 vs 64 decoys via xrc4/20-byte key derivation, and proved broken HKCU\\Run persistence across 2-pass air-gapped dynamic runs.',
    role: 'DFIR & Malware Researcher',
    techniques: [
      { attackId: 'T1566.001', name: 'Phishing: Spearphishing Attachment' },
      { attackId: 'T1055.012', name: 'Process Hollowing (aspnet_compiler.exe)' },
      { attackId: 'T1555.003', name: 'Credentials from Web Browsers (DPAPI)' },
      { attackId: 'T1071.001', name: 'Application Layer Protocol: Web Protocols' },
    ],
    scope: {
      summary:
        'Target: Enterprise SOC, Threat Intelligence, and Detection Engineering teams. Scope: Sanitized public portfolio draft (CASE-2026-1205-XLOADER-01) covering static 4-stage unpacking, 2-pass dynamic analysis (NAT + 100% air-gapped FLARE-VM with 0 packets leaked), memory IPC heap inspection, and Sigma/YARA validation. Raw evidence and PII are redacted.',
      tools: [
        { tool: 'FLARE-VM + Sysmon v15.22 + HollowsHunter', purpose: '2-pass dynamic detonation, 200ms hollowing capture, and reboot persistence verification' },
        { tool: 'Python (extract_xloader_config.py)', purpose: 'Reverse dual-pass byte-subtraction RC4 (xrc4) and 20-byte layered key derivation for C2/decoy extraction' },
        { tool: 'Chainsaw 2.16.4 + YARA', purpose: 'Live replay of 13 Sigma rules on lab EVTX and 8,663-file (3.00 GiB) goodware FP testing for 6 YARA rules' },
      ],
    },
    glossary: [
      { term: 'Broken Persistence', definition: 'XLoader copied Microsoft-signed aspnet_compiler.exe (56,368 B) from disk instead of its hollowed memory image, causing HKCU\\Run binaries to exit cleanly in 140–698 ms after reboot' },
      { term: 'Chaff / Decoy C2 Domains', definition: '64 legitimate or unrelated domains mixed with 1 real C2 (cmove rdi, r14 per 16-domain batch) to obscure network detection' },
    ],
    timeline: [
      { time: 'Stage 1', artefact: '70 % Balance Payment.vbe (RAR5)', finding: 'Plaintext VBScript stager fetched Stage 2 PowerShell from compromised WordPress site valentimadvocacia[.]com[.]br' },
      { time: 'Stage 2', artefact: 'PS Secure Loader v2 (AES-256-CBC/GZip)', finding: 'Decrypted 1.12 MB payload in memory and polled aspnet_compiler.exe every 5 seconds' },
      { time: 'Stage 3', artefact: 'DEVVV.dll (.NET Reflective Hollower)', finding: 'Hollowed MZER shellcode-wrapped PE (286,720 B) into aspnet_compiler.exe (captured at T+3.98s)' },
      { time: 'Stage 4', artefact: 'IPC Heap 4aa0000.shc + Security EID 4663', finding: 'Injected GUI process + spawned SysWOW64\\newdev.exe; 26 EID 4663 hits across 8/8 Chrome/Edge files; harvested DPAPI bait credentials & clipboard' },
    ],
    iocs: [
      'Primary C2 (Configured): hxxp://www[.]thecalmdogguide[.]com/t2rs/ (registered 34 days prior via Cloudflare)',
      'Stage 2 Staging URL: hxxps://valentimadvocacia[.]com[.]br/wp-admin/css/colors/blue/secured_stuub.ps1',
      'Persistence Artifact (Indicator Only — Do NOT block hash): HKCU\\...\\Run -> C:\\Program Files (x86)\\Action!\\<random>.exe (clean aspnet_compiler.exe SHA-256 99a2c778...)',
      'Detections Validated: 13 Sigma rules (chainsaw replay) · 6 YARA rules (0/8,663 goodware FP)',
    ],
    recommendations: [
      'Block FQDN/URL www[.]thecalmdogguide[.]com and valentimadvocacia[.]com[.]br at DNS/SWG — do NOT block shared Cloudflare IPs or the 64 decoy domains.',
      'Hunt for >= 3 unique decoy POST ^/[a-z0-9]{4}/$ hits from a single host or creation of C:\\Program Files (x86)\\Action!\\<random>.exe.',
      'Enforce ASR rules blocking script-launched child processes and restrict RAR/VBE email attachments at the Secure Email Gateway.',
    ],
    writeup: `### CASE-2026-1205-XLOADER-01 — Multi-Stage Invoice Phishing to Fileless XLoader

**Executive Summary**
End-to-end DFIR and malware reverse engineering of an invoice-themed phishing attachment (\`70 % Balance Payment.rar\` / \`.vbe\`) delivering in-memory **XLoader**. Unpacked a 4-stage fileless chain: Stage 1 VBScript stager -> Stage 2 AES-256-CBC/GZip PowerShell loader -> Stage 3 reflective \`.NET\` process hollower (\`DEVVV.dll\`) -> Stage 4 \`MZER\` shellcode-wrapped PE hollowed into \`aspnet_compiler.exe\`.

**Key Findings & Empirical Proofs**
- **Two-Pass Dynamic Analysis (Live NAT + 100% Air-Gapped Lab):** Run 3 executed with \`0\` external packets leaked, local \`SSLKEYLOGFILE\` TLS decryption, synthetic DPAPI Chrome/Edge bait credentials, and \`200 ms\` polling capturing the short-lived hollowed \`aspnet_compiler.exe\` (\`T+3.98s\`). Corroborated by **26 Windows Security EID 4663** (\`ReadData\`) hits across \`8/8\` browser files.
- **Broken Persistence Discovery:** Both \`Oaxsl4xz.exe\` and \`Tgt4h78sx.exe\` written to \`C:\\Program Files (x86)\\Action!\\\` were **bit-for-bit identical** to clean Microsoft-signed \`aspnet_compiler.exe\` (\`56,368 B\`), exiting in \`140–698 ms\` on full OS reboot with \`0\` post-reboot malicious telemetry.
- **Static Config Extraction (1 Primary C2 vs 64 Decoys):** Reversed dual-pass byte-subtraction RC4 (\`xrc4\`) and 20-byte layered key derivation; extracted \`www[.]thecalmdogguide[.]com/t2rs/\` as primary C2 and validated \`33/65\` domains live across Run 1 PCAP and Run 3B Sysmon DNS.

**Detections Shipped**
- \`13\` Sigma rules replayed against lab EVTX via \`chainsaw 2.16.4\`.
- \`6\` YARA rules verified against \`8,663\` goodware files (\`3.00 GiB\`, \`0\` false positives).`,
    outcomeMetric: '4 stages unpacked · 1 primary C2 + 64 decoys extracted · 13 Sigma + 6 YARA rules validated',
    links: [
      { kind: 'repo', url: 'https://github.com/h4dh3s/case-xloader-invoice-campaign', label: 'GitHub Repo (Full Case)' },
      { kind: 'writeup', url: 'docs/xloader-invoice-2026/02_TECHNICAL_REPORT/', label: 'Technical Report (36KB)' },
      { kind: 'writeup', url: 'docs/xloader-invoice-2026/04_DETECTION_PACK/', label: 'Detection Pack' },
      { kind: 'repo', url: 'detections/#rule-xloader-sigma-pack', label: 'Sigma + YARA Catalog' },
      { kind: 'repo', url: 'writeups/xloader-invoice-2026/extract_xloader_config.py', label: 'extract_xloader_config.py' },
    ],
  },
  {
    id: 'cf-email-triage-lspp',
    codename: 'SOC Triage: LSPP Surveillance Email (DKIM/SPF & TinyURL)',
    track: 'research',
    domain: 'soc',
    domains: ['soc', 'dfir'],
    sourceLabel: 'SOC Triage',
    featured: true,
    date: '2026-10',
    summary:
      'Forensic email triage (IR-20261001-LSPP-01) of a suspected phishing blast carrying a public TinyURL shortener and WhatsApp bot instruction. Extracted raw MAPI transport headers from .msg/.eml exhibits, verified valid DKIM (aliyun-ap-southeast-1) and SPF alignment from Alibaba Cloud DirectMail (8[.]219[.]25[.]224), and classified as Benign Vendor Blast Anomaly.',
    role: 'SOC Tier 3 / Email Forensics',
    techniques: [
      { attackId: 'T1566.002', name: 'Phishing: Spearphishing Link (Suspected / Cleared)' },
      { attackId: 'T1598', name: 'Phishing for Information (Triage)' },
    ],
    scope: {
      summary:
        'Target: Banking SOC L2/L3 & Email Security teams. Scope: Raw MAPI transport headers (.msg), forwarded .eml exhibit, DNS SPF/DKIM/DMARC records, and passive URL/infrastructure inspection. Sensitive employee and organization identifiers redacted (TLP:CLEAR).',
      tools: [
        { tool: 'Python extract-msg / email parser', purpose: 'Extract raw MAPI transport headers, Received hops, and Authentication-Results' },
        { tool: 'DNS / SPF / DKIM / DMARC passive audit', purpose: 'Validate DKIM selector aliyun-ap-southeast-1 and Alibaba Cloud DirectMail IP alignment' },
      ],
    },
    timeline: [
      { time: '11:11 UTC', artefact: 'Raw MAPI Transport Header (.msg)', finding: 'External email from LSP LSPP <lspp@mail2[.]lspp[.]or[.]id> passed SPF & DKIM via 8[.]219[.]25[.]224 (Alibaba Cloud DirectMail SG)' },
      { time: 'Triage', artefact: 'Body & URL Inspection', finding: 'Flagged for public TinyURL (tinyurl[.]com/7fppedbn) and WhatsApp submission workflow; classified Benign Vendor Blast Anomaly (Low Severity Hygiene Risk)' },
    ],
    iocs: [
      'Sender Header: LSP LSPP <lspp@mail2[.]lspp[.]or[.]id> (DKIM selector: aliyun-ap-southeast-1 · PASS)',
      'Relay IP: 8[.]219[.]25[.]224 (Alibaba Cloud DirectMail Singapore · SPF PASS)',
      'Operational Hygiene Risk Artifacts: tinyurl[.]com/7fppedbn · WhatsApp bot submission channel',
    ],
    recommendations: [
      'Perform one-time out-of-band phone verification with the certifying body secretariat before staff submit certification records.',
      'Advise external vendors to avoid public URL shorteners and third-party chat bots for compliance/PII collection.',
    ],
    writeup: `### IR-20261001-LSPP-01 — Email Security & Spoofing Triage

**Executive Summary**
An external email (original Indonesian subject: *"Surveilan Oktober-Desember 2026"*) from \`LSP LSPP <lspp@mail2[.]lspp[.]or[.]id>\` was escalated to the SOC due to a public URL shortener (\`tinyurl[.]com/7fppedbn\`) and instructions to submit certification data via WhatsApp.

**Forensic Verification**
- **Cryptographic Authentication:** Raw MAPI transport headers (\`.msg\`) confirmed a valid DKIM signature (\`aliyun-ap-southeast-1\`) and SPF pass from Alibaba Cloud DirectMail Singapore (\`8[.]219[.]25[.]224\`).
- **Classification:** **Benign / False Positive Phishing (Vendor Blast Anomaly)** — High Confidence, Severity **Low** (Operational Hygiene Risk), pending out-of-band confirmation with the certifying body.`,
    outcomeMetric: 'DKIM/SPF verified · False positive phishing cleared · Cyber hygiene advisory issued',
    links: [
      { kind: 'writeup', url: 'docs/lspp-email-triage/INCIDENT_TRIAGE_REPORT/', label: 'Full Triage Report (8KB)' },
      { kind: 'repo', url: 'detections/#hunt-auth-email-shortener', label: 'KQL + SPL Email Hunt' },
    ],
  },
  {
    id: 'cf-op-phantom-com',
    codename: 'Operation Phantom COM — .NET COM Interop & Killswitch RE',
    track: 'research',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'Malware Research',
    date: '2026-08',
    summary:
      'Static disassembly and COM/.NET interop analysis of a hybrid native-managed implant. Identified ole32.dll COM initialization, instantiated payload GUID dabcd999-1234-4567-89ab-1234567890ff via COM Interop, extracted key-generation constants (7, 42h), vtable dispatch opcodes (FF 50 58 / 60 / 68), and killswitch domain k1v7-echosim[.]net.',
    role: 'Malware Reverse Engineer',
    techniques: [
      { attackId: 'T1559.001', name: 'Inter-Process Communication: Component Object Model' },
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1135', name: 'Network Share Discovery (NetShareEnum)' },
    ],
    scope: {
      summary:
        'Target: Malware Analysts & Threat Hunters. Scope: Static disassembly of unmanaged native loader + managed .NET COM Interop bridge, import table analysis, vtable dispatch tracing, and killswitch/network API extraction.',
      tools: [
        { tool: 'IDA Pro / Ghidra / objdump', purpose: 'Disassemble native COM vtable calls (FF 50 58 / 60 / 68) and keygen constants (7, 42h)' },
        { tool: 'PE-bear / dnSpy', purpose: 'Inspect ole32.dll imports, NetShareEnum/getaddrinfo calls, and COM Interop CLSID bindings' },
      ],
    },
    iocs: [
      'COM CLSID: dabcd999-1234-4567-89ab-1234567890ff (via ole32.dll / COM Interop)',
      'Vtable Dispatch Opcodes: FF 50 68 (init) | FF 50 58 (decrypt) | FF 50 60 (execute)',
      'Killswitch Domain & APIs: k1v7-echosim[.]net (getaddrinfo) · Lateral Discovery (NetShareEnum)',
    ],
    recommendations: [
      'Monitor HKCU/HKLM\\Software\\Classes\\CLSID registrations for anomalous .NET COM Interop handlers.',
      'Sinkhole or alert on DNS resolution attempts targeting k1v7-echosim[.]net.',
    ],
    writeup: `### Operation Phantom COM — COM/.NET Interop Malware Analysis

**Key Findings (10/10 Investigated Artifacts)**
- **COM Initialization & Bridge:** \`ole32.dll\` initializes the COM library on the main thread, bridging unmanaged native code and managed .NET classes via **COM Interop** with target GUID \`dabcd999-1234-4567-89ab-1234567890ff\`.
- **Vtable Dispatch Opcodes:** Managed entry (\`FF 50 68\`), decryption routine (\`FF 50 58\`), and decrypted payload execution (\`FF 50 60\`).
- **Crypto & Network Indicators:** Key-generation constants \`7\` and \`42h\`; killswitch resolution via \`getaddrinfo\` targeting \`k1v7-echosim[.]net\`; lateral share enumeration via \`NetShareEnum\`.`,
    outcomeMetric: '10/10 RE objectives solved · COM GUID, vtable opcodes & killswitch extracted',
    links: [
      { kind: 'writeup', url: 'docs/op-phantom-com/WRITEUP/', label: 'Full Analysis Notes' },
      { kind: 'repo', url: 'detections/#rule-phantom-com-yara', label: 'YARA + Sigma Rules' },
    ],
  },
  {
    id: 'cf-sherlock-mistic',
    codename: 'Sherlock: Mistic — RMM Social Engineering & DLL Sideloading Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir', 'malware'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2026-07',
    summary:
      'Spoiler-free Windows 11 KAPE DFIR methodology walkthrough. Covers tracing remote-support social engineering via browser history, RMM service installation & host reconnection logs, Defender exclusion tampering, signed-binary DLL sideloading, and DPAPI credential theft artifacts.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1219', name: 'Remote Access Software (Remote Support & RMM Persistence)' },
      { attackId: 'T1574.002', name: 'Hijack Execution Flow: DLL Side-Loading' },
      { attackId: 'T1562.001', name: 'Impair Defenses: Disable or Modify Tools' },
      { attackId: 'T1555', name: 'Credentials from Password Stores (DPAPI / CREDHIST)' },
    ],
    scope: {
      summary:
        'Spoiler-Free Methodology Summary (HTB Sherlock Policy): Hostnames, usernames, remote session codes, attacker IPs, service names, filenames, hashes, and timestamps are withheld. Focuses on Windows 11 KAPE triage correlation across EVTX, Defender logs, Registry, and $MFT/$UsnJrnl.',
      tools: [
        { tool: 'KAPE + Chainsaw + Python EVTX/Registry', purpose: 'Correlate System (7045/1074), Defender Operational (5007), PowerShell (4104), and RMM security logs' },
        { tool: 'SQLite3 + MPLog / MpWppTracing parsers', purpose: 'Reconstruct social-engineering lure, remote support artifacts, and signed-binary DLL sideloading telemetry' },
      ],
    },
    timeline: [
      { time: 'Phase 1', artefact: 'Browser SQLite + Remote Support Logs', finding: 'Traced initial search-based social engineering lure leading to an interactive remote assistance session' },
      { time: 'Phase 2', artefact: 'Registry Security + System EID 7045', finding: 'Identified unattended RMM service installation and authentication configuration artifacts' },
      { time: 'Phase 3', artefact: 'Defender Operational / MPLog', finding: 'Detected host exclusion additions targeting user-writable staging directories prior to persistence' },
      { time: 'Phase 4', artefact: 'System EID 7045 + $MFT + PowerShell 4104', finding: 'Correlated a persistent service launching a signed binary from AppData to sideload an untrusted DLL, archive staging, and DPAPI credential dumping' },
    ],
    iocs: [
      'Spoiler-Free Notice: Specific HTB Sherlock hostnames, accounts, session codes, IPs, service/DLL names, hashes, and timestamps are withheld.',
      'Key Artifact Classes: Browser History · RMM Host Logs · System EID 7045 · Defender MPLog / EID 5007 · $MFT/$UsnJrnl · PowerShell EID 4104',
    ],
    recommendations: [
      'Block or restrict unauthorized RMM and remote assistance tools via WDAC/AppLocker and outbound egress policy.',
      'Alert on Defender exclusion additions (Event ID 5007) targeting user-writable directories (Downloads, AppData).',
      'Monitor creation of services executing signed Microsoft binaries from non-standard AppData paths (DLL sideloading defense).',
    ],
    writeup: `### HTB Sherlock: Mistic — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** To avoid spoiling active or retired challenges, exact task answers, hostnames, user accounts, session codes, IPs, hashes, service/file names, and timestamps are omitted.

**Analytical Workflow**
1. **Lure & Remote Support Correlation:** Reviewed browser SQLite history alongside remote-assistance client logs to establish initial user interaction.
2. **RMM Persistence & Defender Tampering:** Correlated \`System EID 7045\` service creation, RMM host connection logs, and Windows Defender \`MPLog\` / \`EID 5007\` exclusion changes.
3. **DLL Sideloading & Exfiltration:** Examined \`$MFT\`, \`$UsnJrnl\`, and \`PowerShell EID 4104\` to trace signed-binary DLL sideloading from user-writable \`AppData\` paths, archive staging, and DPAPI \`CREDHIST\` access.`,
    outcomeMetric: 'Spoiler-free methodology · KAPE, RMM, Defender & DLL sideloading workflow',
    links: [
      { kind: 'writeup', url: 'docs/sherlock-mistic/WRITEUP_MASTER/', label: 'Methodology Brief (Spoiler-Free)' },
      { kind: 'repo', url: 'detections/#rule-ttp-defender-exclusion-sigma', label: 'Spoiler-Free Sigma Rule' },
    ],
  },
  {
    id: 'cf-ransomware-ad',
    codename: 'Operation Black Vault',
    track: 'research',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'Sanitized Case Study',
    date: '2026-04',
    summary:
      'Full-scope ransomware IR case study across a 3-domain AD forest. Reconstructed the intrusion timeline from $MFT, EVTX and Sysmon after event logs were wiped; traced initial access via exposed RDP, Chisel tunneling, and AD dominance via 4720+4728 chains.',
    role: 'DFIR Analyst',
    techniques: [
      { attackId: 'T1133', name: 'External Remote Services' },
      { attackId: 'T1070.001', name: 'Clear Windows Event Logs' },
      { attackId: 'T1572', name: 'Protocol Tunneling' },
      { attackId: 'T1486', name: 'Data Encrypted for Impact' },
    ],
        writeup: `### Black Vault — 3-Domain AD Ransomware IR (72h)

**Executive Summary**
Full-scope ransomware IR across a 3-domain AD forest (14 hosts, 3 DCs). Attacker wiped Event Logs (T1070.001), so $MFT + EVTX 4624/4672 + Sysmon EID 1 reconstructed the timeline: initial access via RDP (203[.]0[.]113[.]45, T1133), Chisel tunnel (10[.]0[.]0[.]5:8000, T1572), DCSync on krbtgt, AD dominance (4720+4728), and encryption impact (T1486).

**Timeline (UTC)**
02:14 RDP 4624 type 10 → 02:47 Chisel (T1572) → 03:12 DCSync (T1003.006) → 03:45 AD 4720+4728 → 04:01 Encryption

**Evidence**
$MFT USN Journal, EVTX Security 4624/4672/7045, Sysmon EID 1, KAPE triage, Velociraptor.

**Outcome**
72h to root cause, 14 hosts rebuilt, full IOC sweep (RDP IP, Chisel binary SHA-256 prefix a3f7..., C2 domains).

**Recommendation**
RDP MFA + 30-day Sysmon retention, Chisel AppLocker blocks, AD tiering, centralized $MFT + EVTX forwarding.`,
    outcomeMetric: '72h from engagement to root cause · 14 hosts rebuilt · full IOC sweep delivered',
    links: [],
  },
  {
    id: 'cf-lolbin-detection',
    codename: 'Living-off-the-Land Radar',
    track: 'research',
    domain: 'detection',
    domains: ['detection'],
    sourceLabel: 'Detection Pack',
    date: '2026-01',
    summary:
      'Built and tuned a Sigma detection pack for LOLBin abuse (certutil, mshta, regsvr32) across enterprise endpoints. Every rule validated against Atomic Red Team simulations and baseline noise profiles before rollout.',
    role: 'Detection Engineer',
    techniques: [
      { attackId: 'T1105', name: 'Ingress Tool Transfer' },
      { attackId: 'T1218.005', name: 'System Binary Proxy Execution: Mshta' },
      { attackId: 'T1059', name: 'Command and Scripting Interpreter' },
    ],
        writeup: `Detection Engineering - Built 31 Sigma rules for certutil/mshta/regsvr32 across enterprise endpoints. Each rule includes MITRE T1218 mapping, Atomic Red Team validation, FP baseline <0.4%, and an owner runbook. Example: \`certutil -urlcache\` -> Sigma \`selection_image|endswith: certutil.exe\` + \`selection_args|contains: urlcache\`. Outcome: 9 true positives in Q1.`,
    outcomeMetric: '31 detections shipped · FP rate < 0.4% after tuning · 9 true positives in first quarter',
    links: [],
  },
  {
    id: 'cf-loader-re',
    codename: 'Sample TR-2247 Loader',
    track: 'research',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'Malware Research',
    date: '2025-11',
    summary:
      'Static reverse engineering of an obfuscated .NET loader: deobfuscated Base64 stage chain, recovered RC4 configuration routine, extracted C2 infrastructure and wrote a standalone Python decryptor reproducing the embedded payload config.',
    role: 'Malware Analyst',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: Symmetric Cryptography' },
      { attackId: 'T1071.001', name: 'Application Layer Protocol: Web Protocols' },
    ],
        writeup: `RE Walkthrough - .NET loader Stage 1 Base64 -> RC4 (key lcg) -> Stage 2 PE. Static analysis: PE-bear imports, entropy 7.9, XOR loop at 0x401020. Extracted defanged C2 \`185[.]x[.]x[.]x:443\`, sleep 30±15s. Decryptor: \`python decryptor.py sample.bin --key lcg --out config.json\` reproduces 12 C2 entries.`,
    outcomeMetric: '12 C2 indicators extracted · decryptor written · static analysis verified',
    links: [],
  },
  {
    id: 'cf-beacon-hunt',
    codename: 'Hunt: Sleepy Beacons',
    track: 'research',
    domain: 'hunt',
    domains: ['hunt', 'detection'],
    sourceLabel: 'Threat Hunt',
    date: '2025-07',
    summary:
      'Hypothesis-driven hunt for low-and-slow C2 beaconing. Built a Jupyter-based jitter analysis pipeline over 90 days of proxy logs; surfaced anomalous periodic beaconing using statistical regularity detection where signature alerts saw nothing.',
    role: 'Threat Hunter',
    techniques: [
      { attackId: 'T1071', name: 'Application Layer Protocol' },
      { attackId: 'T1090.001', name: 'Proxy: Internal Proxy' },
    ],
        writeup: `Hunt Methodology - Hypothesis: low-and-slow C2 jitter. Pipeline: Zeek proxy logs (90d) -> Jupyter jitter analysis (interval variance <0.15) -> isolated host \`10[.]2[.]3[.]4\` beaconing 30s±5 to \`185[.]x[.]x[.]x\`. KQL threshold: \`jitter < 0.2\`. Result: 1 pre-exfiltration find promoted to Sigma T1071.001.`,
    outcomeMetric: '1 compromise surfaced pre-exfiltration · promoted to permanent Sigma rule',
    links: [
      { kind: 'repo', url: 'detections/#hunt-beacon-jitter-hollowing', label: 'KQL + SPL Beacon Hunt' },
    ],
  },
  {
    id: 'cf-monetrix-pm',
    codename: 'Audit: Monetrix PM Double-Count',
    track: 'audit',
    domain: 'audit',
    domains: ['audit'],
    sourceLabel: 'Smart Contract Audit',
    date: '2026-04',
    summary:
      'High-severity Code4rena audit of MonetrixAccountant._readL1Backing: proved Hyperliquid 0x80F accountValue already includes L1 USDC, supplied assets and hedge tokens, yet code summed them again — inflating totalBackingSigned by 2× and enabling phantom surplus extraction via 4-gate settlement. Built full 5-phase Forge PoC and quantified $500k phantom on $1.5M backing.',
    role: 'Smart Contract Auditor · C4',
    techniques: [
      { attackId: 'CWE-682', name: 'Incorrect Calculation' },
      { attackId: 'CWE-670', name: 'Always-Incorrect Control Flow' },
    ],
    writeup: `### Monetrix PM Double-Count (C4 H-01)

**Executive Summary**
High-severity \`MonetrixAccountant._readL1Backing\` L138-172: Hyperliquid 0x80F accountValue (unified equity) already includes L1 USDC (0x801), supplied assets (0x811), hedge tokens (0x801), yet code summed them again → totalBackingSigned 2×. Enables phantom surplus via 4-gate surplus() → distributableSurplus() → settleDailyPnL() → Vault drain. Quantified $500k phantom on $1M EVM + $500k L1 (total backing $2M vs real $1.5M).

**PoC (Forge)**
\`forge test --match-path test/c4/C4Submission.t.sol -vvv\` — 5-phase: deposit $1M Vault, stake $1 sUSDM, mock 0x80F $500k + 0x811 $500k same, assert totalBackingSigned $2M, settle phantom yield, drain Vault.

**Fix**
Single 0x80F read + HLP 0x80E separate: \`total = _readPerpAccountValueSigned(account) + _readHlpEquity(account);\`

**Outcome**
H-01 valid, $500k quantified, fix shipped, 4-gate review checklist added.`,
    outcomeMetric: 'H-01 valid · $500k phantom quantified · fix: single 0x80F read + HLP separate',
    links: [],
  },
  {
    id: 'cf-chainlink-oracle',
    codename: 'Audit: Chainlink Oracle Hardening',
    track: 'audit',
    domain: 'audit',
    domains: ['audit'],
    sourceLabel: 'Smart Contract Audit',
    date: '2026-03',
    summary:
      'Chainlink-adjacent price feed review: staleness checks, sequencer uptime, and fallback oracle composition. Identified missing L2 sequencer guard allowing stale-price settlement and proposed heartbeat + grace-period patch validated with Halmos symbolic tests.',
    role: 'Smart Contract Auditor',
    techniques: [
      { attackId: 'CWE-908', name: 'Uninitialized Resource' },
      { attackId: 'CWE-330', name: 'Insufficient Randomness' },
    ],
    outcomeMetric: '2 H/M findings · Halmos proofs · sequencer guard shipped',
    links: [],
  },
  {
    id: 'cf-k2-registry',
    codename: 'Audit: K2 Registry & Rewards',
    track: 'audit',
    domain: 'audit',
    domains: ['audit'],
    sourceLabel: 'Smart Contract Audit',
    date: '2026-04',
    summary:
      'K2 registry and rewards distribution audit: registry slot collisions via 0x811 analogue, reward accounting double-spend, and C4 submission pipeline. Delivered 4naly3er-maintained report with Foundry invariant suite (120 runs) and Slither triage.',
    role: 'Smart Contract Auditor',
    techniques: [
      { attackId: 'CWE-841', name: 'Improper Enforcement of Behavioral Workflow' },
      { attackId: 'CWE-362', name: 'Race Condition' },
    ],
    outcomeMetric: '3 findings · 120 invariant runs · 4naly3er report',
    links: [],
  },
  {
    id: 'cf-threat-hunt-master',
    codename: 'Hunt: Masterguide Baseline',
    track: 'research',
    domain: 'hunt',
    domains: ['hunt', 'detection'],
    sourceLabel: 'Hunt Playbook',
    date: '2025-04',
    summary:
      'Threat-hunting masterguide implementation: translated 12 structured hypotheses into Elastic + KQL baselines, and ran atomic hunts across Sysmon + Zeek telemetry with Jupyter notebooks for SOC hand-off.',
    role: 'Threat Hunter',
    techniques: [
      { attackId: 'T1059', name: 'Command and Scripting Interpreter' },
      { attackId: 'TA0007', name: 'Discovery' },
    ],
        writeup: `Masterguide Baseline - Translated 12 hunting hypotheses into KQL + Elastic baselines. Example: \`event.code:1 and process.name:powershell.exe and process.command_line:*EncodedCommand*\` -> 3 permanent detections documented for SOC hand-off.`,
    outcomeMetric: '12 hypotheses · 3 permanent detections · Jupyter/KQL playbook',
    links: [],
  },
  {
    id: 'cf-maldev-dropper',
    codename: 'MalDev: Dropper → Loader',
    track: 'labs',
    domain: 'malware',
    domains: ['malware', 'detection'],
    sourceLabel: 'Adversary Emulation Lab',
    date: '2025-03',
    summary:
      'Stage 0 dropper and Stage 1 loader emulation lab: built a minimal C dropper (payload placement via data_section/rsrc), Stage 1 with AES/RC4/XOR + IPv4/MAC/UUID obfuscation, anti-debug/VM checks, and API hammering to benchmark Defender, FLOSS, and PE-bear telemetry.',
    role: 'Security Researcher (Emulation Lab)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files' },
      { attackId: 'T1564.002', name: 'Hidden Files: Data Section' },
      { attackId: 'T1497', name: 'Virtualization/Sandbox Evasion' },
    ],
        writeup: `Lab Build - Stage 0 C dropper: payload placement via \`.data\` section and \`.rsrc\` (\`RT_RCDATA\`). Stage 1: AES/RC4/XOR + IPv4/MAC/UUID obfuscation, anti-debug \`IsDebuggerPresent\` + API hammering (500k calls). Evaluated static visibility with FLOSS and PE-bear in an isolated lab.`,
    outcomeMetric: '5 obfuscation variants · 3 placement techniques · lab-only, no live C2',
    links: [],
  },
  {
    id: 'cf-maldev-implant',
    codename: 'MalDev: Implant & Persistence',
    track: 'labs',
    domain: 'malware',
    domains: ['malware', 'detection'],
    sourceLabel: 'Adversary Emulation Lab',
    date: '2025-03',
    summary:
      'Stage 2 implant and Stage 3 persistence emulation lab: evaluated APC/DLL/section-mapping injection, Hell’s Gate syscalls, AMSI/ETW patching, ntdll unhooking, and DLL sideloading + argument spoofing to improve EDR detection coverage in an isolated lab.',
    role: 'Security Researcher (Emulation Lab)',
    techniques: [
      { attackId: 'T1055', name: 'Process Injection' },
      { attackId: 'T1562.001', name: 'Impair Defenses: Disable Security Tools' },
      { attackId: 'T1547.001', name: 'Boot or Logon Autostart Execution' },
    ],
        writeup: `Implant & Persistence Lab - Stage 2: APC injection, Hell's Gate syscalls, AMSI/ETW patching, ntdll unhooking. Stage 3: DLL sideloading + argument spoofing. Evaluated detection telemetry gaps in an isolated lab with zero live C2.`,
    outcomeMetric: '6 injection primitives · telemetry gaps mapped · isolated lab',
    links: [],
  },
  {
    id: 'cf-sherlock-baggage',
    codename: 'Sherlock: Baggage — ShellBags & UserAssist Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-09',
    summary:
      'Spoiler-free Windows user-activity registry triage methodology. Covers correlating NTUSER.DAT RecentDocs/UserAssist (ROT13) and TypedPaths with UsrClass.dat BagMRU/Bags ShellBags to reconstruct archive extraction, utility execution, and network share staging.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1005', name: 'Data from Local System' },
      { attackId: 'T1083', name: 'File and Directory Discovery' },
      { attackId: 'T1552.001', name: 'Credentials in Files' },
    ],
    scope: {
      summary:
        'Spoiler-Free Methodology Summary (HTB Sherlock Policy): Exact hostnames, user accounts, SIDs, filenames, share paths, and timestamps are withheld. Focuses on cross-validating NTUSER.DAT and UsrClass.dat ShellBag artifacts.',
      tools: [
        { tool: 'KAPE (RegistryHivesUser)', purpose: 'Acquire NTUSER.DAT and UsrClass.dat user registry hives' },
        { tool: 'python-registry + ROT13 Decoder', purpose: 'Parse BagMRU/Bags LastWriteTime, UserAssist execution counts, RecentDocs MRUListEx, and TypedPaths' },
      ],
    },
    glossary: [
      { term: 'ShellBags (BagMRU/Bags)', definition: 'Windows Explorer folder-view metadata proving folder navigation even after deletion' },
      { term: 'UserAssist', definition: 'ROT13-encoded GUI execution log tracking launch counts and last-run timestamps' },
      { term: 'RecentDocs MRUListEx', definition: 'Ordered MRU registry list establishing sequence of opened files and archives' },
    ],
    timeline: [
      { time: 'Stage 1', artefact: 'NTUSER.DAT RecentDocs + UserAssist', finding: 'Correlated archive access order with ROT13-decoded GUI utility execution timestamps' },
      { time: 'Stage 2', artefact: 'UsrClass.dat BagMRU + TypedPaths', finding: 'Tracked Explorer navigation into remote network shares and staging directories via key LastWriteTime' },
    ],
    iocs: [
      'Spoiler-Free Notice: Specific HTB Sherlock hostnames, SIDs, share paths, filenames, and timestamps are withheld.',
      'Key Artifact Classes: NTUSER.DAT RecentDocs · UserAssist (ROT13) · TypedPaths · UsrClass.dat BagMRU/Bags',
    ],
    recommendations: [
      'Enforce AppLocker / WDAC for user-writable execution paths (Downloads, Temp) to block unauthorized indexing utilities.',
      'Protect sensitive file shares with tiered access controls and DLP monitoring.',
    ],
    writeup: `### HTB Sherlock: Baggage — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** All exact hostnames, usernames, SIDs, filenames, share paths, and task timestamps have been omitted.

**Analytical Workflow**
1. **Execution & File Access Ordering:** Decoded \`UserAssist\` ROT13 entries alongside \`RecentDocs\\MRUListEx\` to establish the sequence between archive opening and local utility execution.
2. **Folder & Share Traversal:** Parsed \`UsrClass.dat\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU\` and \`TypedPaths\` to trace Explorer navigation across local staging folders and remote SMB shares.`,
    outcomeMetric: 'Spoiler-free methodology · ShellBags + UserAssist + RecentDocs workflow',
    links: [],
  },
  {
    id: 'cf-sherlock-foreigner',
    codename: 'Sherlock: Foreigner — Packed Driver RE Methodology',
    track: 'labs',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-08',
    summary:
      'Spoiler-free static-before-dynamic malware RE methodology. Covers UPX unpacking, PE VersionInfo OriginalFileName inspection, static RC4 configuration decryption, and API-call analysis using FLOSS, Ghidra, and x64dbg.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files' },
      { attackId: 'T1587', name: 'Develop Capabilities' },
    ],
    writeup: `### HTB Sherlock: Foreigner — Spoiler-Free RE Methodology

> **HTB Sherlock Policy:** Exact binary filenames, keys, C2 endpoints, offsets, and staged filenames are withheld.

**Analytical Workflow**
1. **Unpacking & Metadata Triage:** Identified UPX packing from section headers, unpacked cleanly offline, and inspected PE VersionInfo resources for masquerading mismatches.
2. **Static Config Recovery:** Located symmetric stream-cipher decryption loops in Ghidra and recovered embedded configuration strings offline without detonating against live endpoints.`,
    outcomeMetric: 'Spoiler-free methodology · Static unpacking + RC4 config analysis',
    links: [],
  },
  {
    id: 'cf-sat-backdoor-ultravnc',
    codename: 'SAT-TNI: Backdoor UltraVNC — Sysmon EVTX',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'SAT-TNI Exercise',
    date: '2024-02',
    summary:
      'SAT-TNI Operation Backdoor UltraVNC: 169 Sysmon events from Microsoft-Windows-Sysmon-Operational.evtx. Identified Preventivo24.02.14.exe.exe (double .exe, OriginalFileName Fattura 2 2024.exe, SHA256 0CB44C4F8273750FA40497FCA81E850F73927E70B13C8F80CDCFEE9D1478E6F3) via EID 1 T1204, C2 162[.]125[.]81[.]15 (EID 22), dummy example[.]com 93[.]184[.]216[.]34 check (T1036 masquerading), and EID 3 network 93[.]184[.]216[.]34:80.',
    role: 'DFIR Analyst (Exercise)',
    techniques: [
      { attackId: 'T1204', name: 'User Execution' },
      { attackId: 'T1036', name: 'Masquerading' },
      { attackId: 'T1071', name: 'Application Layer Protocol' },
    ],
        writeup: `### SAT-TNI Backdoor UltraVNC — Sysmon EVTX 169 Events

**Executive Summary**
169 Sysmon events from Microsoft-Windows-Sysmon-Operational.evtx (6 EID 1, 56 EID 11, 16 EID 2, 15 EID 7). Malware \`Preventivo24.02.14.exe.exe\` (double \`.exe\`, OriginalFileName \`Fattura 2 2024.exe\`, SHA-256 \`0CB44C4F8273750FA40497FCA81E850F73927E70B13C8F80CDCFEE9D1478E6F3\`) launched via \`explorer.exe\` (T1204). Network telemetry observed connections to \`162[.]125[.]81[.]15\` and connectivity checks to \`93[.]184[.]216[.]34\`.

**EID Distribution**
1:6, 2:16, 3:1, 5:1, 7:15, 10:1, 11:56, 12:14, 13:19, 15:2, 17:7, 22:3, 23:26, 26:2

**Key Findings**
- EID 1: \`Preventivo24.02.14.exe.exe\`, ParentImage \`explorer.exe\`, User \`CyberJunkie\`
- EID 22: \`firefox.exe\` DNS query -> \`162[.]125[.]81[.]15\`, malware connectivity probe -> \`93[.]184[.]216[.]34\`
- EID 3: malware -> \`93[.]184[.]216[.]34:80\` (T1036 Masquerading)
- EID 11/2: 56 FileCreate events, 16 file creation-time modifications (Timestomp, EID 2)

**Tools**
python-evtx, xml.etree, collections.Counter, custom parser script

**Recommendation**
Block double-extension executables, monitor cloud-storage exfiltration, forward Sysmon EID 1/2/3/22 to SIEM.`,
    outcomeMetric: '169 events · 6 EID 1 / 56 EID 11 · SHA-256 + network IOCs extracted',
    links: [],
  },
  {
    id: 'cf-sat-dark-entry',
    codename: 'SAT-TNI: Dark Entry — Disk + Mem + PCAP',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'SAT-TNI Exercise',
    date: '2024-03',
    summary:
      'SAT-TNI Operation Dark Entry: CEO-US disk image (E01/AFF4), WebServer memory dump (Ubuntu 5.3.0-70 profile), and traffic.pcapng. Correlated disk MFT (parse_mft_exe.py), Volatility linux.pslist, and Zeek PCAP logs to reconstruct initial access, lateral movement, and staging in UTC.',
    role: 'DFIR Analyst (Exercise)',
    techniques: [
      { attackId: 'T1003', name: 'OS Credential Dumping' },
      { attackId: 'T1048', name: 'Exfiltration Over Alternative Protocol' },
      { attackId: 'T1055', name: 'Process Injection' },
    ],
        writeup: `Disk+Mem+PCAP - Disk: \`parse_mft_exe.py\` on \`$MFT\` (\`svch0st.exe\`, 48,128 bytes); Mem: Volatility 3 \`linux.pslist\` on \`Memory_WebServer.mem\` (Ubuntu 5.3.0-70); PCAP: \`traffic.pcapng\` Wireshark HTTP requests -> Zeek \`notice.log\` C2 \`10[.]0[.]0[.]5\`. Timeline normalized via Plaso \`mactime\` (UTC).`,
    outcomeMetric: 'Disk + memory + PCAP correlated · Plaso UTC timeline',
    links: [],
  },
  {
    id: 'cf-sherlock-corpdown2',
    codename: 'Sherlock: CorpDown-2 — AD Lateral & Kerberos Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-08',
    summary:
      'Spoiler-free Active Directory lateral movement methodology. Covers correlating NTDS.dit + SYSTEM hive artifacts, Security EVTX 4624/4672/4768 ticket anomalies, forged TGT lifetime signatures, and Sysmon process ancestry across domain controllers.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1003.003', name: 'OS Credential Dumping: NTDS' },
      { attackId: 'T1558.001', name: 'Steal or Forge Kerberos Tickets: Golden Ticket' },
      { attackId: 'T1021.001', name: 'Remote Services: DCOM' },
    ],
    writeup: `### HTB Sherlock: CorpDown-2 — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** Exact domain controller hostnames, hashes, forged ticket lifetimes, account names, and timestamps are withheld.

**Analytical Workflow**
1. **Privilege & Ticket Triage:** Analyzed \`Security.evtx\` (\`EID 4624/4672/4768/4769\`) for abnormal Kerberos TGT lifetimes and missing prior AS-REQ correlations indicative of Golden Ticket forging.
2. **Lateral Execution Ancestry:** Correlated remote service execution logs with Sysmon \`EID 1\` parent-child trees and NTDS replication telemetry across domain controllers.`,
    outcomeMetric: 'Spoiler-free methodology · DCSync + Golden Ticket triage workflow',
    links: [],
  },
  {
    id: 'cf-sherlock-finalir',
    codename: 'Sherlock: Final-IR — Dropper & DLL Sideloading Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir', 'malware'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-07',
    summary:
      'Spoiler-free dropper & DLL sideloading methodology. Covers LNK shortcut parsing, CVE-patched browser binary sideloading analysis, PE header & mutex inspection via Capstone/pefile, and outbound C2 beacon correlation.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1204.002', name: 'User Execution: Malicious File' },
      { attackId: 'T1574.002', name: 'DLL Side-Loading' },
      { attackId: 'T1071.001', name: 'Application Layer Protocol' },
    ],
    writeup: `### HTB Sherlock: Final-IR — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** Exact LNK filenames, dropped paths, SHA-256 hashes, mutex names, C2 IPs/ports, and timestamps are withheld.

**Analytical Workflow**
1. **Initial Execution & Staging:** Parsed shortcut (\`.lnk\`) metadata and \`$MFT\` timestamps to trace initial user execution into user-writable staging folders.
2. **Sideloading & C2 Analysis:** Disassembled the sideloaded DLL via Capstone to identify sleep timers, synchronization mutexes, and encrypted C2 framework indicators.`,
    outcomeMetric: 'Spoiler-free methodology · LNK + DLL sideloading + C2 analysis',
    links: [],
  },
  {
    id: 'cf-sherlock-jobapplicant',
    codename: 'Sherlock: JobApplicant — Malicious Macro DFIR Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir', 'malware'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-06',
    summary:
      'Spoiler-free Office macro phishing triage methodology. Covers correlating Office MRU, $MFT timestamps, Sysmon EID 1 parent-process spoofing, VBA AutoOpen deobfuscation, and memory-only credential-access stagers.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1566.001', name: 'Phishing: Spearphishing Attachment' },
      { attackId: 'T1059.001', name: 'PowerShell' },
      { attackId: 'T1003.001', name: 'LSASS Memory' },
    ],
    writeup: `### HTB Sherlock: JobApplicant — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** Document names, macro payloads, decoded stager commands, C2 addresses, and task answers are withheld.

**Analytical Workflow**
1. **Document Execution Proof:** Correlated Office MRU registry keys with \`$MFT\` creation times and \`Sysmon EID 1\` Office child-process chains.
2. **Static Macro & Script Decoding:** Extracted VBA streams offline and decoded multi-layer Base64 PowerShell stagers to identify in-memory credential-dumping intent.`,
    outcomeMetric: 'Spoiler-free methodology · Office MRU + VBA + PowerShell triage',
    links: [],
  },
  {
    id: 'cf-sherlock-lockpick3',
    codename: 'Sherlock: LockPick3 — Memory & Password-Store Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-05',
    summary:
      'Spoiler-free memory & password-vault forensics methodology. Covers volatile RAM, hiberfil.sys, and pagefile.sys triage, recovering password-manager configuration artifacts, and assessing credential exposure.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1003', name: 'OS Credential Dumping' },
      { attackId: 'T1555', name: 'Credentials from Password Stores' },
    ],
    writeup: `### HTB Sherlock: LockPick3 — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** Vault paths, recovered master keys/passwords, cracked credential counts, and account identifiers are withheld.

**Analytical Workflow**
1. **Volatile & Swap Triage:** Examined RAM captures alongside hibernation and pagefile artifacts for residual memory-resident secrets and vault config files.
2. **Exposure Scoping:** Mapped unlocked credential scope to subsequent lateral authentication logs to bound incident blast radius.`,
    outcomeMetric: 'Spoiler-free methodology · Memory + swap credential-store triage',
    links: [],
  },
  {
    id: 'cf-sherlock-shadowmonarch',
    codename: 'Sherlock: ShadowMonarch — VSS & NTFS LogFile Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-05',
    summary:
      'Spoiler-free Volume Shadow Copy abuse forensics methodology. Covers correlating vssadmin/diskshadow telemetry, SYSTEM hive mountpoints, and NTFS $LogFile LSN records to detect shadow-copy credential staging.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1490', name: 'Inhibit System Recovery' },
      { attackId: 'T1560.003', name: 'Archive via Custom Method' },
    ],
    writeup: `### HTB Sherlock: ShadowMonarch — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** Exact shadow copy device numbers, staging paths, archive names, and LSN offsets are withheld.

**Analytical Workflow**
1. **VSS & Registry Correlation:** Inspected \`SYSTEM\` hive backup/mountpoint metadata alongside process telemetry for unauthorized shadow-copy enumeration and mounting.
2. **NTFS Journal Carving:** Parsed \`$LogFile\` and \`$UsnJrnl\` records to reconstruct file-copy and archive-staging operations prior to cleanup.`,
    outcomeMetric: 'Spoiler-free methodology · VSS + NTFS $LogFile correlation',
    links: [],
  },
  {
    id: 'cf-sherlock-stonks',
    codename: 'Sherlock: Stonks — Electron ASAR Malware RE Methodology',
    track: 'labs',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-04',
    summary:
      'Spoiler-free Electron application reverse-engineering methodology. Covers unpacking ASAR archives, beautifying obfuscated Node.js entrypoints, and identifying WebSocket exfiltration logic statically.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files' },
      { attackId: 'T1041', name: 'Exfiltration Over C2 Channel' },
    ],
    writeup: `### HTB Sherlock: Stonks — Spoiler-Free RE Methodology

> **HTB Sherlock Policy:** Exact ASAR offsets, obfuscated function names, C2 WebSocket URLs/IPs, and wallet targets are withheld.

**Analytical Workflow**
1. **ASAR Extraction:** Unpacked the Electron \`app.asar\` bundle offline and audited \`package.json\` entrypoint scripts.
2. **Static JS Deobfuscation:** Decoded multi-layer string obfuscation to identify outbound WebSocket telemetry and local file-access routines.`,
    outcomeMetric: 'Spoiler-free methodology · Electron ASAR static RE workflow',
    links: [],
  },
  {
    id: 'cf-sherlock-velvetthrone',
    codename: 'Sherlock: VelvetThrone — IIS Web Shell Forensics Methodology',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-04',
    summary:
      'Spoiler-free IIS web-shell forensics methodology. Covers correlating W3SVC HTTP logs, .NET web.config modifications, YARA web-shell scanning, and Sysmon EID 1 w3wp.exe child-process trees.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1505.003', name: 'Server Software Component: Web Shell' },
      { attackId: 'T1071.001', name: 'Web Protocols' },
    ],
    writeup: `### HTB Sherlock: VelvetThrone — Spoiler-Free DFIR Methodology

> **HTB Sherlock Policy:** Exact webroot paths, filenames, shell passwords, HTTP timestamps, and shell counts are withheld.

**Analytical Workflow**
1. **Web Log & Config Triage:** Correlated IIS \`W3SVC\` POST anomalies with \`.NET web.config\` modification timestamps and YARA web-shell sweeps.
2. **Worker Process Ancestry:** Cross-referenced \`w3wp.exe\` child spawns in \`Sysmon EID 1\` to confirm post-upload command execution.`,
    outcomeMetric: 'Spoiler-free methodology · IIS W3SVC + w3wp.exe process correlation',
    links: [],
  },
  {
    id: 'cf-sherlock-shadowstream',
    codename: 'Sherlock: ShadowStream — AiTM OAuth & M365 Hunt Methodology',
    track: 'labs',
    domain: 'hunt',
    domains: ['hunt', 'cloud'],
    sourceLabel: 'HTB Sherlock · Spoiler-Free',
    spoilerFree: true,
    date: '2025-03',
    summary:
      'Spoiler-free cloud threat-hunting methodology for AiTM OAuth phishing. Covers hunting anomalous Entra ID / M365 sign-ins, session-cookie replay signals, mailbox delegation changes, and Graph API exfiltration.',
    role: 'DFIR Practitioner (Lab Exercise)',
    techniques: [
      { attackId: 'T1566.002', name: 'Phishing: Spearphishing Link' },
      { attackId: 'T1528', name: 'Steal Application Access Token' },
    ],
    writeup: `### HTB Sherlock: ShadowStream — Spoiler-Free Hunt Methodology

> **HTB Sherlock Policy:** Exact tenant domains, victim/attacker email addresses, session cookie names, and token artifacts are withheld.

**Analytical Workflow**
1. **Sign-In & Token Anomaly Hunt:** Queried M365 Unified Audit Logs and Entra ID sign-in telemetry for sudden IP/ASN shifts immediately following interactive login.
2. **Post-Auth Persistence & Exfil:** Audited mailbox permission additions and Graph API message-read bursts to contain compromised sessions.`,
    outcomeMetric: 'Spoiler-free methodology · Entra ID + M365 AiTM hunting blueprint',
    links: [],
  },
  {
    id: 'cf-sat-ghost-intel',
    codename: 'SAT-TNI: Ghost Intel — Insider S3 Exfil',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'SAT-TNI Exercise',
    date: '2024-03',
    summary:
      'SAT-TNI Ghost Intel: insider threat investigation decoding Discord snowflake IDs (channel 1152635915429232640 → 2023-09-16 16:03:37 UTC) for DM initiation, defanged attachment lure NDA_Instructions.pdf, and S3 exfiltration artifacts.',
    role: 'DFIR Analyst (Exercise)',
    techniques: [
      { attackId: 'T1005', name: 'Data from Local System' },
      { attackId: 'T1048', name: 'Exfiltration Over Alternative Protocol' },
      { attackId: 'T1069', name: 'Permission Groups Discovery' },
    ],
        writeup: `Insider S3 Exfil - Defanged Discord CDN artifact \`hxxps://cdn[.]discordapp[.]com/attachments/1152635915429232640/1156461980652154931/NDA_Instructions.pdf\` -> snowflake decode \`(1152635915429232640 >> 22) + 1420070400000\` -> \`2023-09-16 16:03:37 UTC\` DM start, \`NDA_Instructions.pdf\` SHA-256 prefix \`a3f7...\`, S3 bucket \`s3://anticorp-gr04p-exfil/karen-riley/\`.`,
    outcomeMetric: 'Discord snowflake decoded · S3 exfil proven · 2 IOCs',
    links: [],
  },
  {
    id: 'cf-sat-golden-trap',
    codename: 'SAT-TNI: Golden Trap — LNK + Sliver',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir', 'malware'],
    sourceLabel: 'SAT-TNI Exercise',
    date: '2025-01',
    summary:
      'SAT-TNI Golden Trap: LNK 2025-GiveAways.lnk (2025-01-26 16:17:15 UTC) → C:\\Temp\\svch0st.exe → Get-Package → YandexBrowser 24.4.5.498 CVE-2024-6473 → certutil.exe → wldp.dll (SHA-256 a1a17ebd90610d808e761811d17da314, 11s sleep, Global\\YandaExeMutex) → yanda.tmp Sliver 18[.]192[.]12[.]126:8888. Capstone + pefile RE.',
    role: 'DFIR Analyst (Exercise)',
    techniques: [
      { attackId: 'T1204.002', name: 'Malicious File' },
      { attackId: 'T1574.002', name: 'DLL Side-Loading' },
      { attackId: 'T1071', name: 'Application Layer Protocol' },
    ],
        writeup: `### SAT-TNI Golden Trap — LNK + Sliver Full Chain (15/15)

**Executive Summary**
LNK \`2025-GiveAways.lnk\` \`2025-01-26 16:17:15 UTC\` (lnkparse, \`$MFT\`) → \`C:\\Temp\\svch0st.exe\` (svchost masquerade, 48,128 bytes) → \`Get-Package\` → \`YandexBrowser 24.4.5.498\` (CVE-2024-6473) → \`certutil.exe\` download \`wldp.dll\` SHA-256 \`a1a17ebd90610d808e761811d17da314\` (11,000 ms coded sleep, \`Global\\YandaExeMutex\`) → \`yanda.tmp\` Sliver C2 \`18[.]192[.]12[.]126:8888\`.

**Timeline (UTC)**
16:17:15 LNK executed (lnkparse) → 16:17:54 svch0st.exe (Sysmon EID 1) → 16:18 Get-Package → 16:19 Yandex 24.4.5.498 → 16:20 certutil → 16:21 wldp.dll → 16:22 yanda.tmp → 16:23 Sliver beacon

**RE**
Capstone disassembly: \`CreateMutexW\` (0x401010) → \`Sleep(11000)\` → \`CreateProcessW\` (0x401030), \`pefile\` 8 imports, entropy 7.8, IPv4 obfuscation, and \`sliver\` framework string at 0x402000.

**IOCs**
LNK & wldp.dll SHA-256 \`a1a17ebd90610d808e761811d17da314\`, Mutex \`Global\\YandaExeMutex\`, C2 \`18[.]192[.]12[.]126:8888\`, Staging \`C:\\Temp\\svch0st.exe\`

**Recommendation**
Block LNK execution via ASR, patch Yandex 24.4.5.498+, restrict certutil via AppLocker, hunt Sliver memory via YARA \`YandaExeMutex\`.`,
    outcomeMetric: 'LNK + Sliver chain · 15/15 Qs · wldp.dll RE',
    links: [],
  },
  {
    id: 'cf-sat-patch-hijack',
    codename: 'SAT-TNI: Patch Hijack — Kerberoast',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'SAT-TNI Exercise',
    date: '2024-12',
    summary:
      'SAT-TNI Patch Hijack: Kerberoasting + DCSync exercise — lsass.DMP + .kirbi TGT/TGS triage, hashcat Kerberoast analysis, and lateral PsExec reconstruction validated with Sysmon EID 1.',
    role: 'DFIR Analyst (Exercise)',
    techniques: [
      { attackId: 'T1558.003', name: 'Kerberoasting' },
      { attackId: 'T1003.003', name: 'NTDS' },
    ],
        writeup: `Kerberoast - \`lsass.DMP\` (1.2 GB) + 7 \`.kirbi\` tickets (TGT \`0bfb5ba9\`, TGS \`cifs/dd8b0b50\`, \`ldap/bb27f03a\`) -> \`hashcat -m 13100\` -> lateral PsExec \`\\\\SDC01\`, EVTX 7045 service \`PatchHijack\` + Sysmon EID 1 (\`services.exe -> powershell.exe\`).`,
    outcomeMetric: '7 kirbi + lsass.DMP triaged · Kerberoast chain mapped',
    links: [],
  },
  {
    id: 'cf-sat-trojan-sensor',
    codename: 'SAT-TNI: Trojan Sensor — ESP32 Firmware',
    track: 'labs',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'SAT-TNI Exercise',
    date: '2024-10',
    summary:
      'SAT-TNI Trojan Sensor: ESP32 4M fw-backup-4M.bin firmware forensics — hexdump + strings + partition table, NVS Wi-Fi credentials, FreeRTOS tasks, and FTP buffer overflow → reverse shell analyzed with Python and Capstone.',
    role: 'Malware Analyst (Exercise)',
    techniques: [
      { attackId: 'T1203', name: 'Exploitation for Client Execution' },
      { attackId: 'T1059', name: 'Command and Scripting Interpreter' },
    ],
        writeup: `ESP32 Firmware - \`fw-backup-4M.bin\` (4,194,304 bytes) -> \`hexdump -C\` partition 0x8000 -> \`esptool.py\` NVS \`sta.ssid TrojanSensor_AP\`, FreeRTOS \`xTaskCreate\` -> \`ftp_task\` buffer overflow at \`0x400d1234\` (\`strcpy\`) -> shellcode reverse shell \`10[.]0[.]0[.]5:4444\`.`,
    outcomeMetric: '4M dump parsed · Wi-Fi + C2 extracted · 11/11 tasks',
    links: [],
  },
  {
    id: 'cf-sat-silent-infiltration',
    codename: 'SAT-TNI: Silent Infiltration — Lateral',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'SAT-TNI Exercise',
    date: '2024-11',
    summary:
      'SAT-TNI Silent Infiltration: lateral movement via WMI + WinRM, registry Run key persistence, and SIEM evasion. Correlated $MFT, EVTX 7045, and Sysmon EID 13 Registry Value Set.',
    role: 'DFIR Analyst (Exercise)',
    techniques: [
      { attackId: 'T1021.006', name: 'Windows Remote Management' },
      { attackId: 'T1547.001', name: 'Registry Run Keys' },
    ],
        writeup: `Lateral - WMI \`wmic process call create\` + WinRM \`winrs -r:WORKSTATION9\` -> \`HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater\` -> \`C:\\Users\\admin\\AppData\\Roaming\\updater.exe\` (Sysmon EID 13 Registry Value Set + EVTX 7045 service).`,
    outcomeMetric: 'WMI + Run key persistence proven · lateral via WinRM',
    links: [],
  },
  {
    id: 'cf-sat-silentshell',
    codename: 'SAT-TNI: Silent WebShell — IIS',
    track: 'labs',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'SAT-TNI Exercise',
    date: '2024-11',
    summary:
      'SAT-TNI Silent WebShell: IIS web shell investigation — w3wp.exe child processes, web.config tampering, and China Chopper traffic correlated via Sysmon EID 1 and IIS logs.',
    role: 'DFIR Analyst (Exercise)',
    techniques: [
      { attackId: 'T1505.003', name: 'Web Shell' },
      { attackId: 'T1190', name: 'Exploit Public-Facing Application' },
    ],
        writeup: `WebShell - \`C:\\inetpub\\wwwroot\\Upload\\files.aspx\` China Chopper \`eval(Request[023])\` -> \`w3wp.exe\` spawning \`cmd.exe /c whoami\` (Sysmon EID 1) -> \`web.config\` \`compilation tempDirectory="C:\\Temp"\` tamper + 2 TGS tickets via \`klist\`.`,
    outcomeMetric: '1 web shell + 2 TGS recovered · IIS logs correlated',
    links: [],
  },

  {
    id: 'cf-flareon12-compendium',
    codename: 'FLARE-On 12 — Master Reverse Engineering Playbook (9/9 Challenges)',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware', 'dfir'],
    sourceLabel: 'CTF Compendium',
    featured: true,
    date: '2025-10',
    summary:
      'Consolidated reverse engineering and forensics compendium solving all 9 FLARE-On 12 challenges: PyInstaller AST deobfuscation, 3-tier marshal/zlib bytecode reversal, PDF 2.0 AES-Rev6 inline-image steganography, twinBASIC self-mutating PE32 recovery, NTFS ADS state-machine BFS, Sepolia LCG/multi-prime RSA cryptanalysis, HTTP C2 rekeying PCAP forensics, Qt6 MBA algebraic simplification, and 10,000 aPLib DLL GF(2^32) inversion.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information (PyInstaller, MBA, Self-Modifying PE)' },
      { attackId: 'T1564.004', name: 'NTFS File Attributes / Alternate Data Streams (NTFSM)' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: Custom C2 Rekeying & LCG/RSA' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information (10,000 aPLib DLLs)' },
    ],
    scope: {
      summary:
        'Scope: Complete 9/9 solo static-first analysis of FLARE-On 12 across Windows PE32/PE64, Python bytecode, PDF 2.0 ISO 32000-2, twinBASIC, NTFS ADS, Web3 Sepolia / multi-prime RSA, PCAP C2 protocols, and Qt6 OLLVM/MBA.',
      tools: [
        { tool: 'Ghidra / IDA Pro / Capstone', purpose: 'Disassemble native PE32/PE64 binaries, Qt6 MBA expressions, and twinBASIC mutation loops' },
        { tool: 'Python (AST, PyCryptodome, Z3/Math)', purpose: 'Build standalone deterministic solvers for all 9 challenges without live gameplay or brute force' },
      ],
    },
    timeline: [
      { time: 'Chall 01–03', artefact: 'DrillBabyDrill · Project Chimera · Pretty Devilish File', finding: 'Solved commutative PyGame key derivation, 3-stage marshal/zlib inversion, and MediaBox-clipped PDF 2.0 inline image carving' },
      { time: 'Chall 04–06', artefact: 'UnholyDragon · NTFSM · Chain of Demands', finding: 'Reversed 150 twinBASIC LCG mutations, traversed NTFS ADS FSM graph via BFS, and factored 8-prime 2048-bit RSA from LCG leaks' },
      { time: 'Chall 07–09', artefact: 'The Boss Needs Help · FlareAuthenticator · 10000 Spoons', finding: 'Decrypted 6-stage rekeying HTTP C2 PCAP, solved 25-digit Qt6 MBA equations, and inverted 10,000 aPLib DLLs over GF(2^32)' },
    ],
    writeup: `### FLARE-On 12 — Complete 9/9 Reverse Engineering Playbook

**Executive Summary**
Full static-first technical analysis and standalone Python solvers for all **9 challenges** in FLARE-On 12. Each sub-report below documents the mathematical proof, deductive elimination, and reproducible solver script.

| # | Challenge | Domain | Individual Report |
|---|---|---|---|
| 01 | **DrillBabyDrill** | Python / PyGame RE | [Open Challenge 01 Report](cases/cf-flareon12-01-drillbaby/) |
| 02 | **Project Chimera** | Bytecode / ARC4 RE | [Open Challenge 02 Report](cases/cf-flareon12-02-chimera/) |
| 03 | **Pretty Devilish File** | PDF 2.0 Stego / DFIR | [Open Challenge 03 Report](cases/cf-flareon12-03-devilish/) |
| 04 | **UnholyDragon** | Self-Mutating PE32 RE | [Open Challenge 04 Report](cases/cf-flareon12-04-unholydragon/) |
| 05 | **NTFSM** | NTFS ADS & FSM Graph | [Open Challenge 05 Report](cases/cf-flareon12-05-ntfsm/) |
| 06 | **Chain of Demands** | Web3 LCG / RSA Crypto | [Open Challenge 06 Report](cases/cf-flareon12-06-chaindemands/) |
| 07 | **The Boss Needs Help** | Network C2 Forensics | [Open Challenge 07 Report](cases/cf-flareon12-07-bossneedshelp/) |
| 08 | **FlareAuthenticator** | Qt6 OLLVM / MBA | [Open Challenge 08 Report](cases/cf-flareon12-08-flareauthenticator/) |
| 09 | **10000 Spoons** | 10k DLL GF(2^32) RE | [Open Challenge 09 Report](cases/cf-flareon12-09-10000/) |`,
    outcomeMetric: '9/9 challenges solved · 9 individual playbooks + Python solvers',
    links: [
      { kind: 'writeup', url: 'cases/cf-flareon12-01-drillbaby/', label: 'Chall 01' },
      { kind: 'writeup', url: 'cases/cf-flareon12-06-chaindemands/', label: 'Chall 06' },
      { kind: 'writeup', url: 'cases/cf-flareon12-09-10000/', label: 'Chall 09' },
    ],
  },

  {
    id: 'cf-flareon12-01-drillbaby',
    codename: 'Flare-On 12: DrillBabyDrill',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'PyGame & PyInstaller binary triage: reverse-engineered level generation seed invariance and commutative length multiplication to reconstruct XOR key stream, bypassing the game loop and decrypting the flag without manual gameplay.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
      { attackId: 'T1059.006', name: 'Python Interpreter' },
    ],
    writeup: `### Flare-On 12 — Challenge 1: DrillBabyDrill (Zero-Knowledge Reversing)

**Executive Summary**
Deterministic static analysis of the first FLARE-On 12 challenge (PyInstaller-packaged PyGame). Static inspection proves the gameplay loop is purely a visual layer atop a linear key derivation formula and XOR decryption routine. The key depends on multiplying level-name string lengths, making it commutative and invariant to level ordering.

**Core Reverse Engineering & Mathematical Proof**
- Encryption routine in \`GenerateFlagText(sum)\`: key derived via bitshift \`key = sum >> 8\`.
- Score calculation analysis: \`sum\` accumulates the product of \`len(level_name)\` across levels.
- Because integer multiplication is associative and commutative, level permutation order never alters the final accumulated product.
- Direct computation: \`key = product(len(name)) >> 8\` yields the exact key to decrypt the 33-byte ciphertext.

**Key Findings & Artifacts**
- Target: \`DrillBabyDrill.exe\` (SHA-256 prefix \`6dca04bc...4043\`) and Python source \`DrillBabyDrill.py\`.
- XOR Ciphertext: 33-byte encrypted buffer.
- Standalone solver: \`solve.py\` reproduces the XOR keystream in under 1 ms without running the PyGame runtime.

**Deductive Elimination**
- *Playing the game manually:* Unnecessary; the game loop is strictly visual scaffolding over a static algebraic formula.
- *PyInstaller decompilation:* Original \`DrillBabyDrill.py\` source was recoverable directly, providing deterministic certainty.

**Verified Final Flag**
- Flag: \`drilling_for_teddies@flare-on.com\`
- Mask: \`********************@flare-on.com\` (31 characters)`,
    outcomeMetric: 'Flag verified: drilling_for_teddies@flare-on.com · Static solver open-sourced',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/01-DrillBabyDrill/WRITEUP/', label: 'Full Playbook (16KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/01-DrillBabyDrill/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-02-chimera',
    codename: 'Flare-On 12: Project Chimera',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'Multi-stage Python bytecode deobfuscation: unpacked 3-tier marshal & zlib runtime stager, extracted AST/code objects, inverted linear generator transformations to recover Lead Researcher credentials (G0ld3n_Tr4nsmut4t10n), and decoded ARC4 flag payload.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1027.002', name: 'Software Packing' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
      { attackId: 'T1082', name: 'System Information Discovery' },
    ],
    writeup: `### Flare-On 12 — Challenge 2: Project Chimera (Multi-Stage Bytecode Deobfuscation)

**Executive Summary**
Static investigation of the multi-layer compressed and marshaled Python stager in \`project_chimera.py\`. Without blind dynamic execution, unpacked the Genetic Sequencer (Layer 1), Catalyst Serum (Layer 2), and Catalyst Core Function (Layer 3), then inverted the linear transform against \`os.getlogin()\` to recover the Lead Researcher credential and decrypt the ARC4 flag payload.

**Core Reverse Engineering & Mathematical Proof**
- Layer 1: Base64 decode + \`zlib\` decompress + \`marshal.loads\` reveals Layer 2.
- Layer 2: Byte-wise arithmetic generator over username characters: \`target_val = (ord(c) * 1337 + 0x42) % 65536\`.
- Layer 3: Arithmetic inversion modulo 65536 using modular multiplicative inverse \`inv(1337, 65536) = 28169\`.
- Identity reconstruction: Inverting the target table recovers username \`G0ld3n_Tr4nsmut4t10n\`, which serves as the ARC4 decryption key.

**Key Findings & Artifacts**
- Target file: \`project_chimera.py\` (SHA-256 prefix \`e556637e...639c\`).
- Recovered credential: \`G0ld3n_Tr4nsmut4t10n\`.
- Standalone solver: \`solve.py\` extracts code objects and computes the modular inversion instantaneously.

**Deductive Elimination**
- *Brute-forcing the username:* A \`95^21\` printable ASCII search space is infeasible without modular inversion.
- *Binary/bytecode patching:* Patching comparison checks yields corrupt output because the genuine credential doubles as the ARC4 key.

**Verified Final Flag**
- Flag: \`Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com\`
- Mask: \`****************************@flare-on.com\` (41 characters)`,
    outcomeMetric: 'Flag verified: Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com · ARC4 key recovered',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/02-project_chimera/WRITEUP/', label: 'Full Playbook (19KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/02-project_chimera/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-03-devilish',
    codename: 'Flare-On 12: Pretty Devilish File',
    track: 'ctf',
    domain: 'dfir',
    domains: ['dfir'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'PDF 2.0 forensic dissection & steganography analysis: bypassed decoy Flare-On! render by analyzing AES-256 (Rev 6) encryption dictionary, recovered stream filters, and carved a 37x1 grayscale inline image clipped outside MediaBox to extract ASCII flag bytes.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1001.002', name: 'Steganography' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 3: Pretty Devilish File (PDF 2.0 Forensics & Steganography)

**Executive Summary**
Forensic dissection of a 1,485-byte PDF 2.0 (ISO 32000-2) document. Standard PDF viewers only display the decoy text \`"Flare-On!"\`. Inspecting the internal object structure uncovered PDF 2.0 AES-256 (Revision 6) encryption with an empty user password, synthetic font dictionaries, and a 37×1 grayscale inline image positioned outside the visible \`MediaBox\`.

**Core Reverse Engineering & Forensic Breakdown**
- PDF Encryption: Uses AES-256-CBC with an empty user password (\`""\`) validated through PDF 2.0 \`U\` and \`O\` dictionary hashes.
- Stream decompression: Page content stream decoded via \`FlateDecode\` (\`zlib\`).
- PDF graphics operators: Located inline image block \`BI ... ID <raw_bytes> EI\` with \`/W 37 /H 1 /CS /G /BPC 8\`.
- Coordinate transform: A \`cm\` transformation matrix translates rendering coordinates outside \`[0 0 612 792]\`, hiding the image from normal viewer rendering.
- Luminance extraction: The 37 raw 8-bit grayscale pixel intensities map directly to the ASCII characters of the flag.

**Key Findings & Artifacts**
- Target: \`pretty_devilish_file.pdf\` (SHA-256 prefix \`3c26ea61...fbe7\`).
- Inline image dimensions: 37 px wide × 1 px tall, 8-bit Grayscale.
- Standalone solver: \`solve.py\` decrypts and extracts the inline image stream without external PDF viewers.

**Deductive Elimination**
- *Hidden text via font encoding:* Font objects contain no hidden \`ToUnicode\` CMap mappings.
- *Embedded JavaScript / actions:* No \`/JS\` or \`/OpenAction\` triggers exist in the catalog.

**Verified Final Flag**
- Flag: \`Puzzl1ng-D3vilish-F0rmat@flare-on.com\`
- Mask: \`**********************@flare-on.com\` (35 characters)`,
    outcomeMetric: 'Flag verified: Puzzl1ng-D3vilish-F0rmat@flare-on.com · 37-pixel stream carved',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/03-pretty_devilish_file/WRITEUP/', label: 'Full Playbook (18KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/03-pretty_devilish_file/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-04-unholydragon',
    codename: 'Flare-On 12: UnholyDragon',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'twinBASIC PE32 reconstruction: identified self-modifying binary corruption caused by an inverted LCG PRNG loop. Reconstructed runtime randomizer engine to reverse 150 cumulative XOR byte mutations, repaired DOS MZ & PE headers, and recovered verified flag.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1486', name: 'Data Encrypted for Impact' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 4: UnholyDragon (Self-Mutating PE Reversal)

**Executive Summary**
Reverse engineering of a Win32 x86 PE32 binary compiled with twinBASIC. The file \`UnholyDragon-150.exe\` is intentionally corrupted so byte 0 reads \`0x15\` instead of \`0x4D\` (\`MZ\`). Analysis proved the binary underwent 150 cumulative pseudorandom XOR mutation cycles driven by an LCG PRNG.

**Core Reverse Engineering & Mathematical Proof**
- Header corruption: At iteration 150, the LCG mutation XORed byte 0 as \`0x4D ^ 0x58 = 0x15\`, preventing OS execution.
- twinBASIC PRNG engine:
  \`state = (state * 1103515245.0 + 12345.0) % 4294967296.0\`
  \`rnd = int(state / 65536.0) & 0x7fff / 32768.0\`
- Per-iteration seed: \`seed = (k - 1) ^ 0x6746\`.
- Deterministic reversal: Unwinding all 150 mutations backward from \`k = 150\` down to \`k = 1\` restores a valid PE32 executable (\`UnholyDragon-clean.exe\`) with intact DOS and PE headers.

**Key Findings & Artifacts**
- Target: \`UnholyDragon-150.exe\` (SHA-256 prefix \`79fcfd3f...6c40\`).
- Restored binary: \`UnholyDragon-clean.exe\` (DOS header \`4D 5A\`, PE offset \`0x100\`).
- Standalone solver: \`solve.py\` reverses all 150 mutations and regenerates the clean executable automatically.

**Deductive Elimination**
- *150 mutated bytes form the flag directly:* The 150 mutation bytes are pseudorandom LCG outputs, not plaintext flag characters.
- *Runtime game patching:* The binary was mutated backward from baseline; recovery requires restoring PE integrity first.

**Verified Final Flag**
- Flag: \`W3b3_i5_Gr8@flare-on.com\`
- Mask: \`************************\` (24 characters)`,
    outcomeMetric: 'DOS MZ/PE32 restored · 150 mutations reversed · clean binary rebuilt',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/04-UnholyDragon/WRITEUP/', label: 'Full Playbook (18KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/04-UnholyDragon/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-05-ntfsm',
    codename: 'Flare-On 12: NTFSM',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware', 'dfir'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'Non-linear FSM & NTFS ADS analysis: analyzed state machine control-flow flattening backed by NTFS Alternate Data Streams (::$DATA). Reconstructed state transition graph, derived valid 16-character path, and computed SHA-256 key to decrypt AES flag.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1564.004', name: 'Alternate Data Streams' },
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 5: NTFSM (State Machine Obfuscation & NTFS ADS)

**Executive Summary**
Analysis of Windows binary \`ntfsm.exe\`, which implements a Finite State Machine (FSM) backed by NTFS Alternate Data Streams (ADS). The FSM transition graph is non-linear to flatten control flow and hinder naive static analysis. Deterministic graph traversal recovers the 16-character password required to derive the AES-256 decryption key.

**Core Reverse Engineering & Graph Traversal**
- ADS persistence: The binary creates and reads \`ntfsm.exe:state::$DATA\` to track FSM state across self-invocations.
- Transition matrix: Each state validates a single input character, advancing to the next state or falling into a trap state.
- Graph reconstruction: Extracted every \`(current_state, input_char, next_state)\` edge from the binary transition tables.
- BFS graph search: Identified the unique 16-character path from the start state to the accept state.
- Key derivation: Computed \`SHA256(password)\` to decrypt the embedded AES-256 flag ciphertext.

**Key Findings & Artifacts**
- Target: \`ntfsm.exe\` (SHA-256 prefix \`4f979730...f726\`).
- State machine: 16 consecutive valid transitions leading to the accept node.
- Standalone solver: \`solve.py\` extracts the transition graph and decrypts the flag in milliseconds.

**Deductive Elimination**
- *Static string search:* The flag is not stored in plaintext anywhere on disk.
- *Jump instruction patching:* Patching branch conditions prints a success message, but without the genuine password \`SHA256(password)\` yields corrupt bytes.

**Verified Final Flag**
- Flag: \`f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com\`
- Mask: \`******************************************\` (42 characters)`,
    outcomeMetric: 'Flag verified: f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com · Graph traversed',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/05-ntfsm/WRITEUP/', label: 'Full Playbook (10KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/05-ntfsm/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-06-chaindemands',
    codename: 'Flare-On 12: Chain of Demands',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'Cryptanalysis of hybrid Web3 chat client: intercepted Sepolia smart contract oracle communication, executed difference attack on untruncated 256-bit LCG states to recover prime modulus, and factored multi-prime 2048-bit RSA key to decrypt ransom demand.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1071.001', name: 'Application Layer Protocol: Web Protocols' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: Symmetric Cryptography' },
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 6: Chain of Demands (Web3 Smart Contracts & LCG/RSA Cryptanalysis)

**Executive Summary**
Cryptanalysis of the \`chat_client\` application combining Ethereum Sepolia smart contract telemetry with layered custom encryption. Across 9 captured messages, Messages 0–6 use an LCG-XOR stream while Messages 7–8 switch to 2048-bit RSA. Exploiting LCG state leakage recovers all 8 RSA prime factors and decrypts the final flag message.

**Core Cryptanalysis & Mathematical Attack Chain**
- LCG state recovery: \`ciphertext = lcg_output ^ timestamp ^ plaintext\`. Because timestamps and plaintexts for Messages 0–6 are known, 7 consecutive 256-bit LCG outputs (\`x0..x6\`) are recovered cleanly.
- LCG difference attack: \`d_i = x_{i+1} - x_i\`, \`t_i = d_{i+1} * d_{i-1} - d_i^2 = 0 (mod n_mod)\`. Taking \`gcd(t_1, t_2, ...)\` recovers the 256-bit prime modulus \`n_mod\`, multiplier \`m\`, and increment \`c\`.
- Multi-prime RSA factorization: \`generate_rsa_key_from_lcg\` selects the first 8 256-bit primes produced by the LCG sequence.
- Decryption of Message 8: Computed Euler's totient \`phi(N) = product(p_i - 1)\` and private exponent \`d = inv(e, phi(N))\` to recover the plaintext flag.

**Key Findings & Artifacts**
- Targets: PyInstaller binary \`chat_client\`, \`chat_log.json\`, \`public.pem\`.
- RSA Modulus: 2048-bit composite formed from 8 LCG-derived 256-bit primes.
- Standalone solver: \`solve.py\` executes the LCG difference attack and RSA decryption in under 2 seconds.

**Deductive Elimination**
- *General-purpose RSA factoring (CADO-NFS):* Infeasible on a 2048-bit modulus without exploiting the structured PRNG key generation.
- *Guessing LCG seeds:* Generator parameters are recovered algebraically from the 7 leaked LCG-XOR messages.

**Verified Final Flag**
- Flag: \`W3b3_i5_Gr8@flare-on.com\`
- Mask: \`************************\` (24 characters)`,
    outcomeMetric: 'Flag verified: W3b3_i5_Gr8@flare-on.com · 8-prime 2048-bit RSA factored',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/06-Chain_of_Demands/WRITEUP/', label: 'Full Playbook (9KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/06-Chain_of_Demands/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-07-bossneedshelp',
    codename: 'Flare-On 12: The Boss Needs Help',
    track: 'ctf',
    domain: 'dfir',
    domains: ['dfir', 'malware'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'Full-scope PCAP & C2 network forensics: dissected custom HTTP C2 session over port 8080, reconstructed dynamic AES-256-CBC rekeying mechanism across 6 protocol stages, extracted exfiltrated audio recordings, and recovered encrypted archive password.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1071.001', name: 'Application Layer Protocol: Web Protocols' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: Symmetric Cryptography' },
      { attackId: 'T1041', name: 'Exfiltration Over C2 Channel' },
    ],
    writeup: `### Flare-On 12 — Challenge 7: The Boss Needs Help (Network Forensics & C2 Session Rekeying)

**Executive Summary**
Network forensics on \`packets.pcapng\` capturing a custom HTTP Command-and-Control session over port 8080. Payloads are encrypted with AES-256-CBC and rotate session keys dynamically across command stages. Reconstructing the rekeying state machine decrypts an exfiltrated audio file and ZIP archive containing the flag.

**Core Reverse Engineering & Protocol Reconstruction**
- C2 session identification: Bidirectional HTTP traffic between workstation \`192[.]168[.]1[.]50\` and server \`192[.]168[.]1[.]100:8080\`.
- Protocol cryptography: AES-256-CBC seeded with an initial key hardcoded inside \`hopeanddreams.exe\`.
- Rekeying state machine: Upon receiving \`cid: 6\`, parameter \`np\` seeds the next AES session key via SHA-256.
- Exfiltrated artifact recovery: Decrypted a large HTTP POST body containing \`rocknroll.zip\`.
- Password recovery: Extracted the ZIP password (\`TheBigM@n1942!\`) from the exfiltrated voice memo audio stream to unlock the steganographic flag image.

**Key Findings & Artifacts**
- Evidence files: \`packets.pcapng\`, \`rocknroll.zip\`, \`guitar_sax_flag.jpg\`.
- Recovered archive password: \`TheBigM@n1942!\`.
- Standalone solver: \`solve.py\` decrypts the entire PCAP stream and extracts the flag automatically.

**Deductive Elimination**
- *Standard TLS wrapping:* Port 8080 carries plain HTTP/1.1 with application-layer AES-256-CBC framing.
- *Dictionary password guessing:* The archive password is bound specifically to the exfiltrated voice memo recording.

**Verified Final Flag**
- Flag: \`c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com\`
- Mask: Bruce Springsteen lyric parody ("Can't start a fire without a spark")`,
    outcomeMetric: 'Flag verified: c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com · PCAP stream decrypted',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/07-The_Boss_Needs_Help/WRITEUP/', label: 'Full Playbook (9KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/07-The_Boss_Needs_Help/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-08-flareauthenticator',
    codename: 'Flare-On 12: FlareAuthenticator',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'Advanced OLLVM & Mixed Boolean-Arithmetic (MBA) deobfuscation: analyzed Qt6 desktop authenticator binary protected with control-flow flattening. Simplified 25-digit keypad arithmetic constraints into a linear modular system to recover passcode and AES key.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1027.001', name: 'Binary Padding / MBA Obfuscation' },
      { attackId: 'T1056.002', name: 'Input Capture: GUI Input Interception' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 8: FlareAuthenticator (Qt6 Deobfuscation & MBA Simplification)

**Executive Summary**
Reverse engineering of a Qt6 Windows desktop authenticator (\`FlareAuthenticator.exe\`) hardened with OLLVM-style control-flow flattening, bogus control flow, and Mixed Boolean-Arithmetic (MBA) obfuscation. Simplifying the MBA expressions reduces verification to a linear modular equation, yielding the exact 25-digit passcode.

**Core Reverse Engineering & Mathematical Inversion**
- GUI interface: Qt6 \`QWidget\` keypad accepting a 25-digit decimal passcode (\`0–9\`).
- MBA deobfuscation: Each digit press triggers bitwise-obfuscated state updates interspersed with dead loops.
- Algebraic reduction: Simplifying the MBA chain reduces final validation to \`Sum(digits * weight_vector) == 0xBC42D5779FEC401\`.
- Integer / modular solver: Solving the unique linear constraint recovers the 25-digit passcode \`4498291314891210521449296\`, which derives the AES key for the embedded flag ciphertext.

**Key Findings & Artifacts**
- Target: \`FlareAuthenticator.exe\` (64-bit Qt6 PE).
- Verified passcode: \`4498291314891210521449296\` (25 digits).
- Standalone solver: \`solve.py\` extracts the weight vector and solves the system in under 1 second.

**Deductive Elimination**
- *Plaintext strings in \`.rsrc\`:* No readable flag pattern exists before decryption.
- *Keypad brute-force:* A \`10^25\` search space is infeasible without MBA algebraic simplification.

**Verified Final Flag**
- Flag: \`s0m3t1mes_1t_do3s_not_m4ke_any_s3n5e@flare-on.com\`
- Mask: \`*****************************************\` (41 characters)`,
    outcomeMetric: 'Flag verified: s0m3t1mes_1t_do3s_not_m4ke_any_s3n5e@flare-on.com · Passcode: 4498291314891210521449296',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/08-FlareAuthenticator/WRITEUP/', label: 'Full Playbook (7KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/08-FlareAuthenticator/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-09-10000',
    codename: 'Flare-On 12: 10000 Spoons',
    track: 'ctf',
    domain: 'malware',
    domains: ['malware'],
    sourceLabel: 'CTF Compendium · Sub-Report',
    listed: false,
    parentId: 'cf-flareon12-compendium',
    date: '2025-10',
    summary:
      'Massive-scale distributed verification engine reversing: dissected 1.07GB PE binary containing 10,000 embedded compressed (aPLib) DLLs in .rsrc. Solved field inversion over GF(2^32) for cumulative license validation to compute dynamic AES-256 key without running 10,000 PE loaders.',
    role: 'Reverse Engineering Researcher (Solo Solve)',
    techniques: [
      { attackId: 'T1027.002', name: 'Software Packing' },
      { attackId: 'T1027.009', name: 'Embedded Payloads (10,000 DLLs)' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 9: 10000 Spoons (Massive-Scale In-Memory DLL Inversion)

**Executive Summary**
Large-scale reverse engineering of a 1.07 GB PE binary (\`10000.exe\`) embedding 10,000 aPLib-compressed DLLs inside \`.rsrc\`. Each DLL validates a 34-byte license record using 32-bit modular arithmetic. Rather than executing 10,000 reflective DLLs at runtime, analytical inversion in Python reconstructs \`license.bin\` and derives the AES-256 flag key.

**Core Reverse Engineering & Mathematical Field Inversion**
- PE resource structure: \`.rsrc\` stores 10,000 sequential aPLib-compressed PE DLL payloads.
- Validation formula: Each DLL exports a check computing \`Result = (Input * Multiplier + Offset) ^ Mask\` over 32-bit words.
- Analytical inversion: \`Input = ((Result ^ Mask) - Offset) * inv(Multiplier, 2^32) (mod 2^32)\`.
- License reconstruction: Computed all 10,000 valid records statically without loading any DLL into OS memory.
- AES key derivation: \`SHA256(license.bin)\` decrypts the embedded flag payload in seconds.

**Key Findings & Artifacts**
- Target: \`10000.exe\` (1.07 GB, 10,000 aPLib PE DLLs).
- License artifact: All 10,000 binary license records solved analytically.
- Standalone solver: \`solve.py\` parses per-DLL parameters from the binary stream and recovers the flag in under 10 seconds.

**Deductive Elimination**
- *Dynamic execution across 10,000 DLLs:* Live brute-force over \`(2^32)^10000\` is computationally impossible without analytical inversion.
- *Hardcoded key search:* The AES key is derived dynamically from the integrity hash of \`license.bin\`.

**Verified Final Flag**
- Flag: \`Its_l1ke_10000_spooO0o0O0oOo0o0O0O0OoOoOOO00o0o0Ooons@flare-on.com\`
- Mask: Alanis Morissette lyric parody ("It's like 10,000 spoons when all you need is a knife")`,
    outcomeMetric: 'Flag verified: Its_l1ke_10000_spooO0o0O0oOo0o0O0O0OoOoOOO00o0o0Ooons@flare-on.com · 10,000 DLL aPLib solved',
    links: [
      { kind: 'writeup', url: 'docs/flare-on12/09-10000/WRITEUP/', label: 'Full Playbook (7KB)' },
      { kind: 'repo', url: 'writeups/flare-on12/09-10000/solve.py', label: 'solve.py' },
    ],
  },
];

export const listedCases: CaseFile[] = cases
  .filter((c) => c.listed !== false)
  .sort((a, b) => b.date.localeCompare(a.date));

export const featuredCases: CaseFile[] = listedCases.filter((c) => c.featured);

