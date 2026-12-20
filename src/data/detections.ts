export interface DetectionRule {
  id: string;
  title: string;
  kind: 'sigma' | 'yara';
  status: 'validated' | 'experimental';
  severity: 'critical' | 'high' | 'medium';
  platform: string;
  tactics: string[];
  caseId: string;
  caseLabel: string;
  spoilerFree?: boolean;
  summary: string;
  falsePositives: string;
  fileUrl: string;
  snippet: string;
}

export interface HuntPlaybook {
  id: string;
  title: string;
  platform: string;
  tactics: string[];
  caseId: string;
  caseLabel: string;
  spoilerFree?: boolean;
  hypothesis: string;
  telemetry: string;
  kql: string;
  spl: string;
  tuning: string;
  pivot: string;
}

export const detectionRules: DetectionRule[] = [
  {
    id: 'rule-clickfix-legionloader-sigma',
    title: 'ClickFix Decimal-IP Curl, WPF Nibble Loader & LegionLoader C2 Sigma Pack (5 Rules)',
    kind: 'sigma',
    status: 'validated',
    severity: 'critical',
    platform: 'Windows · Sysmon / PS EID 4104 / Proxy',
    tactics: ['T1204.004 ClickFix', 'T1027.004 Compile After Delivery', 'T1071.001 C2'],
    caseId: 'cf-clickfix-framextv-legionloader',
    caseLabel: 'ClickFix (framextv[.]app) → LegionLoader',
    summary:
      '5 custom Sigma rules logic-verified against captured FLARE-VM Run-1/Run-2 EVTX & proxy telemetry: decimal-IP curl staging (9–10 digit IPv4), PowerShell EID 4104 dictionary nibble / WPF #F38020 shellcode loader, hidden PowerShell -> csc.exe Add-Type compilation, LegionLoader Vivaldi 5.3 UA + /nfront.php C2, and Chrome ABE IElevator named-pipe abuse.',
    falsePositives: 'Near-zero expected; decimal IPv4 curl downloads into %TEMP% and CreateDelegate([Func[string, scriptblock]]) nibble loops do not occur in standard enterprise administration.',
    fileUrl: 'detections/sigma/win_clickfix_legionloader_pack.yml',
    snippet: `title: ClickFix Obfuscated CMD Curl Staging with Decimal IP Address
logsource:
    category: process_creation
    product: windows
detection:
    selection_cmd:
        Image|endswith: '\\cmd.exe'
        CommandLine|contains|all: ['set ', 'for /f', 'call %']
    selection_curl_decimal:
        Image|endswith: '\\curl.exe'
        CommandLine|contains: ['-sLo', '-Lo']
        CommandLine|re: '\\b[0-9]{9,10}/'
    condition: selection_cmd or selection_curl_decimal
level: critical`,
  },
  {
    id: 'rule-clickfix-legionloader-yara',
    title: 'ClickFix → 7-Stage LegionLoader & Stage-7 Chrome ABE YARA Pack (7 Rules)',
    kind: 'yara',
    status: 'validated',
    severity: 'critical',
    platform: 'Windows Scripts / PE64 / Live RAM',
    tactics: ['T1027.010 Obfuscation', 'T1620 Reflective Loading', 'T1555.003 Chrome ABE'],
    caseId: 'cf-clickfix-framextv-legionloader',
    caseLabel: 'ClickFix (framextv[.]app) → LegionLoader',
    summary:
      '7 custom YARA rules covering all stages of the framextv[.]app ClickFix chain: Stage-1 nibble loader, Stage-2 WPF CloudTrust decoy, Stage-3 XTEA PIC stub, Stage-4 MinGW Routine Viewer Pro crypter, Stage-5 VMware SVGA Anti-VM + AES byte-reversal shellcode (matched live in Volatility 3 RAM dump), Stage-6 LegionLoader RC4/SHA-256 binary, and Stage-7 48-round Feistel Chrome ABE shellcode.',
    falsePositives: '7/7 true positives + live RAM RWX match; benchmarked against 4,102 genuine Windows C:\\Windows\\System32 binaries with 0 false positives (0.000%).',
    fileUrl: 'detections/yara/clickfix_legionloader_v11.yar',
    snippet: `rule ClickFix_Stage1_DictionaryNibble_PowerShell {
    meta:
        mitre_attack = "T1059.001, T1027.010, T1204.004"
    strings:
        $s1 = "RemoveEmptyEntries" ascii wide
        $s2 = "CreateDelegate([Func[string, scriptblock]])" ascii wide
        $s3 = "[Array]::IndexOf(" ascii wide
        $s4 = "-shl" ascii wide
        $s5 = "-bor" ascii wide
    condition:
        filesize < 2MB and all of them
}`,
  },
  {
    id: 'rule-xloader-sigma-pack',
    title: 'Fileless XLoader 4-Stage Behavioral Sigma Pack (13 Rules)',
    kind: 'sigma',
    status: 'validated',
    severity: 'critical',
    platform: 'Windows · Sysmon / Security EVTX',
    tactics: ['T1055.012 Process Hollowing', 'T1555.003 Browser Credentials', 'T1071.001 C2'],
    caseId: 'cf-xloader-invoice-2026',
    caseLabel: 'Invoice Phishing → Fileless XLoader',
    summary:
      'Empirically validated 13-rule Sigma pack covering RAR5/VBE staging, PowerShell AES loader polling, aspnet_compiler.exe process hollowing, Security EID 4663 browser DPAPI access, and decoy C2 sweeps.',
    falsePositives: 'Verified via Chainsaw replay on 2-pass air-gapped FLARE-VM EVTX; tune Action! path exclusions only if legitimate Mirillis Action! screen recorder is deployed.',
    fileUrl: 'docs/xloader-invoice-2026/04_DETECTION_PACK/',
    snippet: `title: Suspicious aspnet_compiler Execution Outside MSBuild/IIS Parent
status: validated
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\aspnet_compiler.exe'
    filter_legit_parent:
        ParentImage|endswith:
            - '\\msbuild.exe'
            - '\\w3wp.exe'
            - '\\devenv.exe'
    condition: selection and not filter_legit_parent
level: critical`,
  },
  {
    id: 'rule-xloader-yara-pack',
    title: 'XLoader Multi-Stage & xrc4 Dual-Pass YARA Pack (6 Rules)',
    kind: 'yara',
    status: 'validated',
    severity: 'critical',
    platform: 'Windows PE / Memory',
    tactics: ['T1027 Obfuscation', 'T1140 Deobfuscate', 'T1055.012 Hollowing'],
    caseId: 'cf-xloader-invoice-2026',
    caseLabel: 'Invoice Phishing → Fileless XLoader',
    summary:
      '6 YARA rules covering VBE stager, PS Secure Loader v2, DEVVV.dll .NET hollower, MZER shellcode wrapper, and cross-arch (x86/x64) unpacked XLoader xrc4 memory signatures.',
    falsePositives: 'Tested against 8,663 clean Windows goodware binaries (3.00 GiB) with 0 false positives.',
    fileUrl: 'writeups/xloader-invoice-2026/detection_rules.yar',
    snippet: `rule MZER_Shellcode_PE_Wrapper {
    meta:
        mitre_attack = "T1055.012, T1027"
    strings:
        $mzer_stub = { 4D 5A 45 52 E8 00 00 00 00 58 83 E8 09 8B C8 83 C0 3C 8B 00 03 C1 83 C0 28 03 08 FF E1 }
    condition:
        $mzer_stub at 0
}`,
  },
  {
    id: 'rule-phantom-com-yara',
    title: 'Hybrid Native/.NET COM Interop Loader Heuristic',
    kind: 'yara',
    status: 'experimental',
    severity: 'high',
    platform: 'Windows PE32 / PE64',
    tactics: ['T1559.001 COM Interop', 'T1027 Obfuscated Files'],
    caseId: 'cf-op-phantom-com',
    caseLabel: 'Operation Phantom COM',
    summary:
      'Detects unmanaged Windows PE loaders initializing ole32.dll COM objects with indirect vtable dispatch opcodes (FF 50 58/60/68) paired with NetShareEnum or DNS discovery APIs.',
    falsePositives: 'Rare enterprise .NET/C++ mixed-mode admin tools using identical vtable slot offsets; pair with signer verification.',
    fileUrl: 'detections/yara/op_phantom_com.yar',
    snippet: `rule Hybrid_DotNet_COM_Interop_Loader {
    strings:
        $ole = "ole32.dll" ascii nocase
        $coinit = "CoInitializeEx" ascii
        $clsid = "CoCreateInstance" ascii
        $share = "NetShareEnum" ascii
        $dns = "getaddrinfo" ascii
        $vtable_dispatch = { FF 50 (58|60|68) }
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and
        $ole and ($coinit or $clsid) and $vtable_dispatch and ($share or $dns)
}`,
  },
  {
    id: 'rule-phantom-com-sigma',
    title: 'Anomalous User-Writable COM CLSID Registration',
    kind: 'sigma',
    status: 'experimental',
    severity: 'high',
    platform: 'Windows · Sysmon EID 13',
    tactics: ['T1546.015 COM Hijacking', 'Persistence'],
    caseId: 'cf-op-phantom-com',
    caseLabel: 'Operation Phantom COM',
    summary:
      'Monitors registry writes under Software\\Classes\\CLSID pointing InprocServer32 or LocalServer32 handlers to binaries inside user-writable paths.',
    falsePositives: 'Per-user developer tools or IDE extensions under AppData\\Local\\Programs; filter by signed publisher.',
    fileUrl: 'detections/sigma/win_com_interop_clsid_hijack.yml',
    snippet: `title: Anomalous User-Writable COM CLSID InprocServer32 Registration
logsource:
    category: registry_set
    product: windows
detection:
    selection_key:
        TargetObject|contains: '\\Software\\Classes\\CLSID\\'
        TargetObject|endswith: ['\\InprocServer32\\', '\\LocalServer32\\']
    selection_path:
        Details|contains: ['\\Users\\', '\\AppData\\', '\\ProgramData\\', '\\Temp\\']
    condition: selection_key and selection_path`,
  },
  {
    id: 'rule-midnight-eclipse-yara',
    title: 'Layered Dropper / CTRL Behavioral Staging Heuristic',
    kind: 'yara',
    status: 'experimental',
    severity: 'high',
    platform: 'Windows Scripts / Binaries',
    tactics: ['T1027 Obfuscated Files', 'T1055 Process Injection'],
    caseId: 'cf-maldev-midnight-eclipse',
    caseLabel: 'Midnight Eclipse V3 & CTRL',
    summary:
      'Behavioral YARA signature targeting hidden PowerShell execution flags paired with named-pipe IPC prefixes, Run-key strings, or schtasks persistence markers.',
    falsePositives: 'Custom IT automation wrappers combining bypass flags with task creation; exclude signed internal deployment scripts.',
    fileUrl: 'detections/yara/midnight_eclipse_behavioral.yar',
    snippet: `rule Behavioral_Layered_Dropper_CTRL_Staging {
    strings:
        $ps_bypass = "-ExecutionPolicy Bypass" ascii wide nocase
        $win_hidden = "-WindowStyle Hidden" ascii wide nocase
        $pipe_prefix = "\\\\\\\\.\\\\pipe\\\\" ascii wide
        $run_key = "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run" ascii wide nocase
    condition:
        (uint16(0) == 0x5A4D or filesize < 2MB) and
        ($ps_bypass and $win_hidden) and (1 of ($pipe_prefix, $run_key))
}`,
  },
  {
    id: 'rule-midnight-eclipse-sigma',
    title: 'Hidden PowerShell Staging & Task Persistence',
    kind: 'sigma',
    status: 'experimental',
    severity: 'high',
    platform: 'Windows · Process Creation',
    tactics: ['T1059.001 PowerShell', 'Persistence'],
    caseId: 'cf-maldev-midnight-eclipse',
    caseLabel: 'Midnight Eclipse V3 & CTRL',
    summary:
      'Flags cmd.exe spawning hidden PowerShell downloaders or schtasks.exe persistence pointing at user-writable AppData/Temp paths.',
    falsePositives: 'Software deployment tools or RMM agents creating scheduled tasks; baseline known management parent processes.',
    fileUrl: 'detections/sigma/win_midnight_eclipse_staging.yml',
    snippet: `title: Hidden PowerShell Staging With Scheduled Task or Run Key Persistence
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith: '\\cmd.exe'
        Image|endswith: ['\\powershell.exe', '\\pwsh.exe']
        CommandLine|contains|all: ['-WindowStyle', 'Hidden']
    condition: selection_parent`,
  },
  {
    id: 'rule-gcp-sa-key-sigma',
    title: 'GCP Service Account Key Creation Audit Alert',
    kind: 'sigma',
    status: 'experimental',
    severity: 'high',
    platform: 'GCP Cloud Audit Logs',
    tactics: ['T1098.001 Additional Cloud Credentials', 'Persistence'],
    caseId: 'cf-gcp-cloud-sec-lab',
    caseLabel: 'GCP Cloud Security Lab',
    summary:
      'Alerts on CreateServiceAccountKey API calls outside Google-managed service accounts, catching metadata SSRF credential persistence.',
    falsePositives: 'Authorized Terraform/IaC service principals if iam.disableServiceAccountKeyCreation org policy is not yet enforced.',
    fileUrl: 'detections/sigma/gcp_metadata_ssrf_sa_key_abuse.yml',
    snippet: `title: GCP Service Account Key Creation After Secret Access or Metadata Query
logsource:
    product: gcp
    service: gcp.audit
detection:
    selection_iam:
        data.protoPayload.methodName:
            - 'google.iam.admin.v1.CreateServiceAccountKey'
            - 'google.iam.admin.v1.CreateServiceAccount'
    condition: selection_iam`,
  },
  {
    id: 'rule-linux-mitm-yara',
    title: 'Linux RAM Carving: Rogue dnsmasq & Nginx Proxy',
    kind: 'yara',
    status: 'experimental',
    severity: 'high',
    platform: 'Linux Volatile Memory (LiME)',
    tactics: ['T1557 AiTM / DNS Spoofing', 'T1090 Proxy'],
    caseId: 'cf-sat-invisible-tunnel',
    caseLabel: 'SAT-TNI: Operation Invisible Tunnel',
    summary:
      'Volatile memory carving YARA rule designed to recover deleted rogue dnsmasq address=/ directives and ephemeral Nginx proxy_pass configurations from Linux RAM dumps.',
    falsePositives: 'Authorized split-horizon dnsmasq forwarders or reverse-proxy containers running on dedicated gateway hosts.',
    fileUrl: 'detections/yara/linux_mitm_memory_carve.yar',
    snippet: `rule Linux_Volatile_Memory_Rogue_Dnsmasq_Nginx_MITM {
    strings:
        $dns_redir = /address=\\/[a-zA-Z0-9._-]{4,80}\\/\\d{1,3}(\\.\\d{1,3}){3}/ ascii
        $ngx_server = "proxy_pass http" ascii
        $ngx_host = "proxy_set_header Host" ascii
    condition:
        $dns_redir or ($ngx_server and $ngx_host)
}`,
  },
  {
    id: 'rule-linux-mitm-sigma',
    title: 'Linux Host-Networked Container & Rogue DNS/Sysctl',
    kind: 'sigma',
    status: 'experimental',
    severity: 'medium',
    platform: 'Linux · auditd / eBPF',
    tactics: ['T1557 AiTM', 'T1090 Proxy'],
    caseId: 'cf-sat-invisible-tunnel',
    caseLabel: 'SAT-TNI: Operation Invisible Tunnel',
    summary:
      'Detects docker run --network host, sysctl net.ipv4.ip_forward=1 changes, and ad-hoc dnsmasq address overrides on Linux servers.',
    falsePositives: 'Kubernetes CNI pods, Docker ingress nodes, or NetworkManager local dnsmasq daemons.',
    fileUrl: 'detections/sigma/linux_mitm_systemd_container_abuse.yml',
    snippet: `title: Linux Host-Networked Container or Rogue DNS/Systemd MITM Persistence
logsource:
    product: linux
    category: process_creation
detection:
    selection_docker_host:
        Image|endswith: '/docker'
        CommandLine|contains|all: ['run', '--network', 'host']
    condition: selection_docker_host`,
  },
  {
    id: 'rule-ttp-clickfix-sigma',
    title: 'Generic ClickFix Proxy Execution via Explorer (Win+R)',
    kind: 'sigma',
    status: 'experimental',
    severity: 'high',
    platform: 'Windows · Process Creation',
    tactics: ['T1204.004 Malicious Copy & Paste', 'T1218.005 Mshta'],
    caseId: 'cf-sherlock-chameleon',
    caseLabel: 'Sherlock: Chameleon (Spoiler-Free)',
    spoilerFree: true,
    summary:
      'Spoiler-free generic behavioral Sigma rule detecting explorer.exe spawning mshta, powershell, or cmd with remote URL fetchers or Invoke-Expression.',
    falsePositives: 'Administrators running manual remote installer one-liners from Win+R on non-hardened endpoints.',
    fileUrl: 'detections/sigma/win_clickfix_runmru_mshta.yml',
    snippet: `title: ClickFix User-Assisted Proxy Execution via Explorer RunMRU
logsource:
    category: process_creation
    product: windows
detection:
    selection_explorer:
        ParentImage|endswith: '\\explorer.exe'
    selection_lolbin_url:
        Image|endswith: ['\\mshta.exe', '\\powershell.exe', '\\cmd.exe']
        CommandLine|contains: ['http://', 'https://', 'Invoke-Expression']
    condition: selection_explorer and selection_lolbin_url`,
  },
  {
    id: 'rule-ttp-native-host-sigma',
    title: 'Unauthorized Browser Native Messaging Host Registration',
    kind: 'sigma',
    status: 'experimental',
    severity: 'high',
    platform: 'Windows · Registry Set',
    tactics: ['T1176 Browser Extensions', 'Persistence'],
    caseId: 'cf-sherlock-broken-tab',
    caseLabel: 'Sherlock: Broken Tab (Spoiler-Free)',
    spoilerFree: true,
    summary:
      'Spoiler-free behavioral Sigma rule alerting when Chrome or Edge NativeMessagingHosts registry keys reference user-writable profile paths.',
    falsePositives: 'Per-user password manager or developer extension helpers installed outside Program Files.',
    fileUrl: 'detections/sigma/win_browser_native_messaging_host.yml',
    snippet: `title: Unauthorized Chromium Native Messaging Host Registry Registration
logsource:
    category: registry_set
    product: windows
detection:
    selection_reg:
        TargetObject|contains:
            - '\\Google\\Chrome\\NativeMessagingHosts\\'
            - '\\Microsoft\\Edge\\NativeMessagingHosts\\'
    condition: selection_reg`,
  },
  {
    id: 'rule-ttp-ad-shadow-dcsync-sigma',
    title: 'AD Shadow Credentials, PKINIT & Non-DC DCSync',
    kind: 'sigma',
    status: 'experimental',
    severity: 'critical',
    platform: 'Windows · Domain Controller Security EVTX',
    tactics: ['T1098 Account Manipulation', 'T1003.006 DCSync'],
    caseId: 'cf-sherlock-sasync',
    caseLabel: 'Sherlock: SaSync (Spoiler-Free)',
    spoilerFree: true,
    summary:
      'Spoiler-free generic Active Directory rule combining msDS-KeyCredentialLink writes (EID 5136), PKINIT TGT requests (4768 PreAuthType 16), and non-DC replication (EID 4662).',
    falsePositives: 'Windows Hello for Business enrollment workflows and authorized AD sync/backup accounts; exclude expected machine accounts.',
    fileUrl: 'detections/sigma/win_ad_shadow_creds_dcsync.yml',
    snippet: `title: Active Directory Shadow Credentials (msDS-KeyCredentialLink) or DCSync Activity
logsource:
    product: windows
    service: security
detection:
    selection_shadow_creds:
        EventID: 5136
        AttributeLDAPDisplayName: 'msDS-KeyCredentialLink'
    selection_pkinit:
        EventID: 4768
        PreAuthType: '16'
    condition: selection_shadow_creds or selection_pkinit`,
  },
  {
    id: 'rule-ttp-defender-exclusion-sigma',
    title: 'Defender Exclusion in User-Writable Path (EID 5007)',
    kind: 'sigma',
    status: 'experimental',
    severity: 'high',
    platform: 'Windows · Defender Operational EVTX',
    tactics: ['T1562.001 Impair Defenses', 'T1574.002 DLL Side-Loading'],
    caseId: 'cf-sherlock-mistic',
    caseLabel: 'Sherlock: Mistic (Spoiler-Free)',
    spoilerFree: true,
    summary:
      'Spoiler-free generic rule catching Windows Defender path exclusions targeting Users, Downloads, AppData, or Temp prior to RMM/DLL sideloading.',
    falsePositives: 'IT-approved developer build directory exclusions deployed via endpoint management.',
    fileUrl: 'detections/sigma/win_rmm_defender_exclusion_sideload.yml',
    snippet: `title: Windows Defender Path Exclusion Followed by User-Path Service Sideloading
logsource:
    product: windows
    service: windefend
detection:
    selection_exclusion:
        EventID: 5007
        NewValue|contains: '\\Windows Defender\\Exclusions\\Paths\\'
        NewValue|contains|any: ['\\Users\\', '\\AppData\\', '\\Downloads\\', '\\Temp\\']
    condition: selection_exclusion`,
  },
];

export const huntPlaybooks: HuntPlaybook[] = [
  {
    id: 'hunt-clickfix-legionloader-chain',
    title: 'ClickFix Decimal-IP Curl, Add-Type C# Compilation & LegionLoader JA3/UA Mismatch',
    platform: 'Windows Sysmon / PowerShell 4104 + Proxy / Zeek',
    tactics: ['T1204.004 ClickFix', 'T1027.004 Compile After Delivery', 'T1573.001 RC4 C2'],
    caseId: 'cf-clickfix-framextv-legionloader',
    caseLabel: 'ClickFix (framextv[.]app) → LegionLoader',
    hypothesis:
      'ClickFix lures bypass DNS logging via 9–10 digit decimal IPv4 curl downloads, then spawn hidden PowerShell -> csc.exe (Add-Type) and Stage-6 LegionLoader beacons pairing a hardcoded Vivaldi 5.3 User-Agent with Windows WinHTTP JA3.',
    telemetry: 'Sysmon EID 1/3/11, PowerShell Operational EID 4104, and TLS/HTTP Proxy or Zeek ssl.log/http.log.',
    kql: `// Hunt 1: Decimal-IP curl staging or hidden PowerShell -> csc.exe
DeviceProcessEvents
| where Timestamp > ago(14d)
| where (FileName =~ "curl.exe" and ProcessCommandLine matches regex @"\\b[0-9]{9,10}/")
   or (InitiatingProcessFileName =~ "powershell.exe" and FileName =~ "csc.exe"
       and InitiatingProcessCommandLine has_all ("-w h", "-ep bypass"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine`,
    spl: `(index=windows OR index=sysmon) (EventCode=1 OR EventCode=4688)
(
    (Image="*\\\\curl.exe" (CommandLine="*-sLo*" OR CommandLine="*-Lo*"))
    OR (ParentImage="*\\\\powershell.exe" Image="*\\\\csc.exe" ParentCommandLine="*-ep bypass*")
)
| eval cmd=coalesce(CommandLine, Process_Command_Line)
| where match(cmd, "\\b[0-9]{9,10}/") OR like(lower(Image), "%\\\\csc.exe")
| stats count values(ParentImage) as parents values(cmd) as commands by host, User, Image`,
    tuning: 'Exclude signed internal DevOps build hosts running automated Roslyn/csc.exe tasks; pair proxy hunts for Vivaldi/5.3.2679.68 or POST /nfront.php & /nback.php with WinHTTP JA3 a0e9f5d64349fb13191bc781f81f42e1.',
    pivot: 'Inspect PowerShell EID 4104 for CreateDelegate([Func[string, scriptblock]]) / #F38020 WPF decoy, NTUSER.DAT RunMRU, Prefetch (CURL.EXE-*.pf), and volatile RAM for unbacked RWX VADs.',
  },
  {
    id: 'hunt-auth-email-shortener',
    title: 'Authenticated External Email With URL Shorteners & Chat Redirects',
    platform: 'Microsoft Defender XDR / Splunk Email Telemetry',
    tactics: ['T1566.002 Phishing Link', 'T1598 Phishing for Info'],
    caseId: 'cf-email-triage-lspp',
    caseLabel: 'SOC Triage: LSPP Email',
    hypothesis:
      'Legitimate external vendors or compromised ESP accounts that pass SPF/DKIM may still use public URL shorteners and off-band chat redirects that bypass standard spoofing filters.',
    telemetry: 'EmailEvents + EmailUrlInfo (Defender for Office 365) or SEG/Exchange message tracking logs.',
    kql: `EmailEvents
| where Timestamp > ago(14d)
| where EmailDirection == "Inbound"
| where AuthenticationDetails has "dkim=pass" and AuthenticationDetails has "spf=pass"
| join kind=inner (
    EmailUrlInfo
    | where UrlDomain has_any ("tinyurl.com", "bit.ly", "t.co", "wa.me", "t.me")
) on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, Url, UrlDomain`,
    spl: `index=email_gateway sourcetype=o365:message_trace direction="Inbound" spf="pass" dkim="pass"
| where match(url_domain, "(?i)(tinyurl\\.com|bit\\.ly|wa\\.me|t\\.me)")
| stats count values(url) as urls by sender, subject, recipient`,
    tuning: 'Exclude internal marketing/CRM newsletters and verified HR communication domains.',
    pivot: 'Verify raw MAPI headers + out-of-band sender validation before clearing as benign operational hygiene anomaly.',
  },
  {
    id: 'hunt-clickfix-rpc-mshta',
    title: 'ClickFix Execution & Browser-Initiated Public Blockchain RPC Calls',
    platform: 'EDR / Sysmon + Secure Web Gateway',
    tactics: ['T1204.004 ClickFix', 'T1102 EtherHiding'],
    caseId: 'cf-sherlock-chameleon',
    caseLabel: 'Sherlock: Chameleon (Spoiler-Free)',
    spoilerFree: true,
    hypothesis:
      'Adversaries using ClickFix overlays and EtherHiding trigger explorer.exe -> LOLBin execution shortly after browser JSON-RPC calls (eth_call) to public blockchain nodes.',
    telemetry: 'DeviceProcessEvents / Sysmon EID 1 + DeviceNetworkEvents / SWG proxy logs.',
    kql: `let rpcHosts = DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("chrome.exe", "msedge.exe", "firefox.exe")
| where RemotePort == 8545 or RemoteUrl has_any ("bsc-testnet", "binance.org", "bnbchain.org")
| project DeviceId, RpcTime = Timestamp, RemoteUrl;
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "explorer.exe"
| where FileName in~ ("mshta.exe", "powershell.exe", "cmd.exe")
| where ProcessCommandLine has_any ("http://", "https://", "Invoke-Expression")
| join kind=inner rpcHosts on DeviceId
| where Timestamp between (RpcTime .. (RpcTime + 5m))`,
    spl: `index=edr (EventCode=1 ParentImage="*\\\\explorer.exe" Image IN ("*\\\\mshta.exe","*\\\\powershell.exe","*\\\\cmd.exe"))
| search CommandLine="*http*" OR CommandLine="*Invoke-Expression*"
| table _time host user ParentImage Image CommandLine`,
    tuning: 'Baseline Web3 developer endpoints that legitimately query RPC nodes via browser wallets.',
    pivot: 'Check NTUSER.DAT RunMRU, Prefetch, and PowerShell EID 4104 script blocks on any matched host within ±5 minutes.',
  },
  {
    id: 'hunt-ad-shadow-kcd',
    title: 'AD Shadow Credentials, PKINIT Logons & Non-DC Replication',
    platform: 'Windows Security EVTX (Domain Controllers)',
    tactics: ['T1098 Shadow Credentials', 'T1003.006 DCSync'],
    caseId: 'cf-sherlock-sasync',
    caseLabel: 'Sherlock: SaSync (Spoiler-Free)',
    spoilerFree: true,
    hypothesis:
      'Attackers escalating inside Active Directory write msDS-KeyCredentialLink (5136), authenticate via certificate PKINIT (4768 PreAuthType 16), and invoke DRSUAPI replication (4662) from non-DC accounts.',
    telemetry: 'Domain Controller Security Event Logs (EID 5136, 4768, 4662).',
    kql: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID in (5136, 4768, 4662)
| where (EventID == 5136 and EventData has "msDS-KeyCredentialLink")
   or (EventID == 4768 and EventData has "PreAuthType\\">16")
   or (EventID == 4662 and EventData has_any ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") and SubjectAccount !endswith "$")
| project TimeGenerated, Computer, EventID, SubjectAccount, TargetUserName, IpAddress`,
    spl: `index=wineventlog source="WinEventLog:Security" (EventCode=5136 AttributeLDAPDisplayName="msDS-KeyCredentialLink")
  OR (EventCode=4768 PreAuthType=16)
  OR (EventCode=4662 Properties IN ("*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*","*1131f6ad-9c07-11d1-f79f-00c04fc2dcd2*") NOT SubjectUserName="*$")
| table _time host EventCode SubjectUserName TargetUserName IpAddress`,
    tuning: 'Allowlist known PKINIT smartcard / Windows Hello for Business OU accounts and Azure AD Connect sync service accounts.',
    pivot: 'Pivot to inbound Kerberos S4U2Proxy (4769) and System EID 7045 remote service creations on target servers.',
  },
  {
    id: 'hunt-linux-container-mitm',
    title: 'Linux Host-Networked Containers, IP Forwarding & Rogue DNS',
    platform: 'Linux auditd / Sysmon for Linux / Zeek',
    tactics: ['T1557 AiTM', 'T1090 Proxy'],
    caseId: 'cf-sat-invisible-tunnel',
    caseLabel: 'SAT-TNI: Operation Invisible Tunnel',
    hypothesis:
      'Compromised Linux jump hosts turned into stealthy AiTM proxies leave traces of docker --network host, sysctl ip_forward changes, or unauthorized dnsmasq invocations.',
    telemetry: 'Linux auditd EXECVE logs or Sysmon for Linux EID 1.',
    kql: `LinuxAuditLog
| where TimeGenerated > ago(14d)
| where ProcessCommandLine has_all ("docker", "--network", "host")
   or ProcessCommandLine has "net.ipv4.ip_forward=1"
   or (ProcessName == "dnsmasq" and ProcessCommandLine has "address=/")
| project TimeGenerated, Computer, User, ProcessName, ProcessCommandLine`,
    spl: `index=linux_audit (exe="/usr/bin/docker" "*--network*host*")
  OR (exe="/usr/sbin/sysctl" "*ip_forward=1*")
  OR (exe="/usr/sbin/dnsmasq" "*address=*")
| table _time host uid exe cmdline`,
    tuning: 'Exclude dedicated Kubernetes worker nodes and sanctioned reverse-proxy/router appliances.',
    pivot: 'Inspect running containers (docker ps), /etc/dnsmasq.conf, iptables NAT rules, and acquire volatile RAM via LiME if deleted files are suspected.',
  },
  {
    id: 'hunt-gcp-ssrf-persistence',
    title: 'GCP Secret Access Bursts Followed by Service Account Key Creation',
    platform: 'GCP Cloud Audit Logs / BigQuery',
    tactics: ['T1552.005 Metadata API', 'T1098.001 Cloud Creds'],
    caseId: 'cf-gcp-cloud-sec-lab',
    caseLabel: 'GCP Cloud Security Lab',
    hypothesis:
      'Following metadata SSRF OAuth token theft, attackers rapidly enumerate Secret Manager secrets and mint persistent user-managed Service Account keys.',
    telemetry: 'GCP Cloud Audit Logs (cloudaudit.googleapis.com/data_access & activity).',
    kql: `// Cloud Logging / Sentinel GCP connector
GCPAuditLogs
| where TimeGenerated > ago(7d)
| where MethodName in ("google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
                       "google.iam.admin.v1.CreateServiceAccountKey")
| summarize Methods=make_set(MethodName), Events=count() by PrincipalEmail, CallerIp, bin(TimeGenerated, 15m)
| where array_length(Methods) >= 2 or Events > 10`,
    spl: `index=gcp_audit protoPayload.methodName IN ("*AccessSecretVersion", "*CreateServiceAccountKey")
| stats dc(protoPayload.methodName) as distinct_methods count values(protoPayload.requestMetadata.callerIp) as ips by protoPayload.authenticationInfo.principalEmail
| where distinct_methods >= 2 OR count > 10`,
    tuning: 'Exclude CI/CD service accounts and Secret Manager sync controllers bound to known corporate NAT IPs.',
    pivot: 'Correlate CallerIp with VPC Flow Logs and VM auth.log/syslog for local SSRF or systemd C2 persistence.',
  },
  {
    id: 'hunt-beacon-jitter-hollowing',
    title: 'Low-Jitter C2 Beaconing & Anomalous .NET Child Hollowing',
    platform: 'Zeek / Proxy Logs + EDR Process Telemetry',
    tactics: ['T1071.001 Web Protocols', 'T1055.012 Process Hollowing'],
    caseId: 'cf-beacon-hunt',
    caseLabel: 'Hunt: Sleepy Beacons + XLoader',
    hypothesis:
      'Low-and-slow C2 beacons exhibit low inter-arrival variance (jitter < 0.20) across long windows even when using decoy domains or hollowed signed binaries.',
    telemetry: 'Zeek conn.log / HTTP proxy logs + Sysmon EID 1/3.',
    kql: `DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteIPType == "Public"
| sort by DeviceId, RemoteUrl, Timestamp asc
| extend PrevTime = prev(Timestamp, 1), PrevHost = prev(DeviceId, 1), PrevUrl = prev(RemoteUrl, 1)
| where DeviceId == PrevHost and RemoteUrl == PrevUrl
| extend DeltaSec = datetime_diff('second', Timestamp, PrevTime)
| where DeltaSec between (5 .. 3600)
| summarize Hits=count(), AvgInt=avg(DeltaSec), StdevInt=stdev(DeltaSec) by DeviceName, InitiatingProcessFileName, RemoteUrl
| extend CoV = StdevInt / AvgInt
| where Hits >= 20 and CoV < 0.20`,
    spl: `index=zeek sourcetype=zeek:conn id.orig_h=*
| sort 0 id.orig_h id.resp_h _time
| streamstats current=f last(_time) as prev_t by id.orig_h id.resp_h
| eval delta=_time-prev_t
| where delta>=5 AND delta<=3600
| stats count avg(delta) as mean stdev(delta) as sd by id.orig_h id.resp_h id.resp_p
| eval cov=sd/mean
| where count>=20 AND cov<0.20`,
    tuning: 'Filter NTP, telemetry heartbeats, Microsoft/Apple update endpoints, and Slack/Teams long-polling.',
    pivot: 'Inspect process ancestry (e.g., aspnet_compiler.exe without MSBuild/IIS) and memory sections for hollowed PE headers.',
  },
];
