/*
 * Newly Developed Custom YARA Rules (Original — Not Existing Public Rules)
 * Case: CASE-2026-12-19-CLICKFIX-FRAMEXTV
 * Coverage: Complete 7-Stage ClickFix -> LegionLoader (Satacom) + Stage-7 Chrome ABE Chain
 */

rule ClickFix_Stage1_DictionaryNibble_PowerShell {
    meta:
        description = "Detects ClickFix Stage-1 PowerShell loader using 16-word dictionary nibble encoding and CreateDelegate ScriptBlock execution"
        author = "Sentinel-0x DFIR Lab"
        date = "2026-12-19"
        origin = "Newly Developed"
        reference = "CASE-2026-12-19-CLICKFIX-FRAMEXTV (J68.ps1)"
        mitre_attack = "T1059.001, T1027.010, T1204.004"
        false_positives = "None expected; combination of CreateDelegate([Func[string, scriptblock]]) and nibble bit-shifting is specific to this loader family"
    strings:
        $s1 = "RemoveEmptyEntries" ascii wide
        $s2 = "CreateDelegate([Func[string, scriptblock]])" ascii wide
        $s3 = "[Array]::IndexOf(" ascii wide
        $s4 = "-shl" ascii wide
        $s5 = "-bor" ascii wide
        $s6 = "[System.Text.Encoding]::UTF8.GetString(" ascii wide
    condition:
        filesize < 2MB and all of them
}

rule ClickFix_Stage2_CloudTrust_WPF_Decoy_ShellcodeLoader {
    meta:
        description = "Detects ClickFix Stage-2 PowerShell WPF CloudTrust Auth Cloudflare decoy with AES-256-CBC shellcode loader"
        author = "Sentinel-0x DFIR Lab"
        date = "2026-12-19"
        origin = "Newly Developed"
        reference = "CASE-2026-12-19-CLICKFIX-FRAMEXTV (stage2_decoded.ps1)"
        mitre_attack = "T1059.001, T1620, T1027.010, T1564.003"
        false_positives = "None expected; benign WPF scripts do not combine Cloudflare #F38020 XAML with AES-CBC and VirtualAlloc/CreateThread"
    strings:
        $xaml1 = "PresentationFramework" ascii wide
        $xaml2 = "Windows.Markup.XamlReader" ascii wide
        $xaml3 = "#F38020" ascii wide
        $xaml4 = "DispatcherTimer" ascii wide
        $aes1 = "System.Security.Cryptography.Aes" ascii wide
        $aes2 = "CipherMode]::CBC" ascii wide
        $api1 = "Marshal]::Copy(" ascii wide
        $api2 = "VirtualAlloc(" ascii wide
        $api3 = "VirtualProtect(" ascii wide
        $api4 = "CreateThread(" ascii wide
    condition:
        filesize < 500KB and (all of ($xaml*) and all of ($aes*) and (3 of ($api*) or $api1))
}

rule ClickFix_Stage3_XTEA_PIC_ReflectiveLoader {
    meta:
        description = "Detects Stage-3 x64 position-independent shellcode stub using CRC32 API hashing and 32-round XTEA decryption"
        author = "Sentinel-0x DFIR Lab"
        date = "2026-12-19"
        origin = "Newly Developed"
        reference = "CASE-2026-12-19-CLICKFIX-FRAMEXTV (stage3_decrypted.bin)"
        mitre_attack = "T1140, T1620"
        false_positives = "None expected; exact delta-PC prologue at offset 0 combined with CRC32 polynomial and XTEA delta/rounds"
    strings:
        $stub_entry = { EB 15 50 E8 0A 00 00 00 48 83 E8 08 48 01 04 24 58 C3 }
        $crc32_poly = { 81 E1 20 83 B8 ED }
        $xtea_delta = { C7 44 24 18 B9 79 37 9E }
        $xtea_rounds = { C7 44 24 14 20 00 00 00 }
    condition:
        $stub_entry at 0 and $crc32_poly and $xtea_delta and $xtea_rounds
}

rule ClickFix_Stage4_Threadpool_StateMachine_Crypter {
    meta:
        description = "Detects Stage-4 MinGW-w64 bloated PE64 crypter using CreateThreadpoolWork jmp-rdx trampoline"
        author = "Sentinel-0x DFIR Lab"
        date = "2026-12-19"
        origin = "Newly Developed"
        reference = "CASE-2026-12-19-CLICKFIX-FRAMEXTV (stage4_unpacked.exe / Routine Viewer Pro)"
        mitre_attack = "T1027.001, T1027.002, T1620"
        false_positives = "Very low; requires MinGW runtime + Threadpool API trio + aligned jmp rdx trampoline or spoofed Schemafresh metadata"
    strings:
        $imp1 = "CreateThreadpoolWork" ascii
        $imp2 = "SubmitThreadpoolWork" ascii
        $imp3 = "WaitForThreadpoolWorkCallbacks" ascii
        $mingw = "Mingw-w64 runtime failure:" ascii
        $trampoline = { 48 FF E2 66 66 66 66 2E 0F 1F 84 00 00 00 00 00 }
        $ver1 = "Schemafresh Logic" wide
        $ver2 = "Routine Viewer Pro" wide
    condition:
        uint16(0) == 0x5A4D and all of ($imp*) and $mingw and ($trampoline or any of ($ver*))
}

rule ClickFix_Stage5_AntiVM_AES256_ByteReverse_Shellcode {
    meta:
        description = "Detects Stage-5 reflective PE shellcode using CryptoAPI CALG_AES_256 (0x6610) decryption and byte reversal"
        author = "Sentinel-0x DFIR Lab"
        date = "2026-12-19"
        origin = "Newly Developed"
        reference = "CASE-2026-12-19-CLICKFIX-FRAMEXTV (stage5_rdx_0x24b85d60000.bin)"
        mitre_attack = "T1497.001, T1140, T1620"
        false_positives = "None expected; exact stack-built PLAINTEXTKEYBLOB + CALG_AES_256 + custom shellcode prologue"
    strings:
        $aes_blob = { C6 45 B0 08 C6 45 B1 02 66 C7 45 B2 00 00 C7 45 B4 10 66 00 00 C7 45 B8 20 00 00 00 }
        $loader_ep = { 59 55 48 89 E5 48 83 E4 F0 48 83 EC 20 E8 05 00 00 00 }
    condition:
        $aes_blob and $loader_ep
}

rule Malware_LegionLoader_Satacom_Stage6_PE64 {
    meta:
        description = "Detects unpacked LegionLoader (Satacom / CurlyGate) x64 PE payload with RC4 opaque predicates and Feistel Stage-7 loader"
        author = "Sentinel-0x DFIR Lab"
        date = "2026-12-19"
        origin = "Newly Developed"
        reference = "CASE-2026-12-19-CLICKFIX-FRAMEXTV (stage6_final_malware.exe)"
        mitre_attack = "T1071.001, T1573.001, T1140"
        false_positives = "Very low; combines uncommon Winhttp.H/Crypt32.H inline artifacts with 5 specific KERNEL32 imports and 300KB-1MB size window"
    strings:
        $h1 = "Winhttp.H" ascii
        $h2 = "Crypt32.H" ascii
        $imp1 = "EnumSystemFirmwareTables" ascii
        $imp2 = "Wow64SetThreadContext" ascii
        $imp3 = "GetSystemDefaultUILanguage" ascii
        $imp4 = "GlobalMemoryStatusEx" ascii
        $imp5 = "QueueUserAPC" ascii
    condition:
        uint16(0) == 0x5A4D and filesize > 300KB and filesize < 1MB and all of ($h*) and all of ($imp*)
}

rule Malware_LegionLoader_Stage7_ChromeABE_IElevator_Shellcode {
    meta:
        description = "Detects decrypted Stage-7 PIC x64 shellcode embedded in LegionLoader targeting Chrome App-Bound Encryption IElevator COM interface over named pipe"
        author = "Sentinel-0x DFIR Lab"
        date = "2026-12-19"
        origin = "Newly Developed"
        reference = "CASE-2026-12-19-CLICKFIX-FRAMEXTV (stage7_chrome_abe_shellcode.bin)"
        mitre_attack = "T1555.003"
        false_positives = "None expected; raw shellcode (<64KB, non-PE) combining APPB header, app_bound_encrypted_key, named pipe, and IElevator COM IID"
    strings:
        $s1 = "app_bound_encrypted_key" ascii
        $s2 = "\\Google\\Chrome\\User Data\\Local State" ascii
        $s3 = "\\\\.\\pipe\\" ascii
        $s4 = "CoSetProxyBlanket" ascii
        $s5 = "APPB" ascii
        $iid = "{1BF5208B-295F-4992-B5F4-3A9BB6494838}" wide
    condition:
        uint16(0) != 0x5A4D and filesize < 64KB and all of ($s*) and $iid
}
