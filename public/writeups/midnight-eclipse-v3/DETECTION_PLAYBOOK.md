# CTRL Toolkit — Detection Playbook

Consolidated detection strategies and IOCs for blue team analysts.

---

## Phase 1: Initial Access & Delivery

### IOCs
| Type | Indicator | Description |
|---|---|---|
| File | `Private Keys.lnk` | Weaponized LNK file |
| Process | `cmd.exe /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden` | LNK execution chain |
| Network | `GET /download/s.ps1` | Stage 1 download |
| Network | `GET /download/ctrl_implant.exe` | Stage 2 download |
| File | `%TEMP%\ctrl_implant.exe` | Dropped implant binary |

### Detection Rules
- **Sysmon Event ID 1**: Process creation with `powershell.exe` spawned by `cmd.exe` with `-WindowStyle Hidden`
- **Sysmon Event ID 11**: File creation of `.exe` in `%TEMP%`
- **Network**: HTTP GET to `/download/` path from internal host
- **PowerShell ScriptBlock Logging**: Look for `DownloadString`, `DownloadFile`, obfuscated string concatenation

---

## Phase 2: Persistence & Implant

### IOCs
| Type | Indicator | Description |
|---|---|---|
| Registry | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\CTRLToolkit` | Registry persistence |
| Scheduled Task | `CTRLToolkitUpdate` | Task persistence |
| Named Pipe | `\\.\pipe\ctrl` | Inter-module IPC |
| File | `%TEMP%\ctrl.log` | Implant activity log |

### Detection Rules
- **Sysmon Event ID 13**: Registry value set under `...\Run` keys
- **Sysmon Event ID 17/18**: Named pipe creation/connection for `\ctrl`
- **Event ID 4698**: Scheduled task created with name `CTRLToolkitUpdate`
- **Sysmon Event ID 1**: `schtasks.exe` with `/create` and `/sc onlogon`

---

## Phase 3: C2 Communication

### IOCs
| Type | Indicator | Description |
|---|---|---|
| Network | TCP connection to port `4444` | C2 callback |
| Network | XOR-encoded traffic pattern | Encrypted beaconing |
| Process | Periodic `cmd.exe` child processes | Command execution |
| Network | Regular interval connections (~5-8s) | Beacon with jitter |

### Detection Rules
- **Network**: Outbound TCP to non-standard ports (4444, 6000, 7000)
- **Network**: Regular beaconing pattern (fixed interval ± jitter)
- **Sysmon Event ID 3**: Network connections from unknown executables
- **Sysmon Event ID 1**: `cmd.exe /c` spawned by non-interactive process

---

## Phase 4: Advanced Modules

### Browser Mimicry
| Type | Indicator | Description |
|---|---|---|
| Process | PowerShell loading `System.Windows.Forms` | Toast notification creation |
| Network | `http://127.0.0.1:8443/` | Local phishing page |
| Behavior | Chrome-branded notification from non-Chrome process | Spoofed toast |

### FRP Tunneling
| Type | Indicator | Description |
|---|---|---|
| File | `frpc.ini` | FRP client config artifact |
| Process | `frpc.exe` or Python TCP relay | Tunnel process |
| Network | Outbound to port `7000` | FRP server connection |
| File | `frp_tunnel.log` | Tunnel activity log |

### RDP Hijacking
| Type | Indicator | Description |
|---|---|---|
| Process | `qwinsta.exe` / `query session` | Session enumeration |
| Process | `tscon.exe` | Session hijacking tool |
| Process | `sc create` with `tscon` in binpath | Service-based hijack |
| Event | Event ID 25, 1149 | RDP reconnection/auth |
| File | `rdp_sim_report.json` | Simulation report artifact |

---

## Sigma Rules Reference

```yaml
# Example: Detect CTRL implant persistence
title: CTRL Toolkit Registry Persistence
logsource:
    product: windows
    category: registry_set
detection:
    selection:
        TargetObject|contains: '\CurrentVersion\Run\CTRLToolkit'
    condition: selection
level: high

---
# Example: Detect suspicious named pipe
title: CTRL Toolkit Named Pipe
logsource:
    product: windows
    category: pipe_created
detection:
    selection:
        PipeName: '\ctrl'
    condition: selection
level: medium
```

---

## Log Sources to Enable

| Log Source | Purpose |
|---|---|
| Sysmon | Process, network, registry, pipe, file creation events |
| PowerShell ScriptBlock Logging | Detect obfuscated scripts |
| Windows Security (4688) | Process creation with command line |
| Windows Security (4698) | Scheduled task creation |
| Windows RDP Events (1149, 25) | RDP authentication and reconnection |
| Network Firewall Logs | Outbound connections to non-standard ports |
