rule VBE_Stager_Faktur_Campaign {
    meta:
        description = "Detects Stage 1 VBScript stager masquerading as .vbe from Faktur phishing campaign"
        author = "Sentinel-0x"
        date = "2026-12-05"
        scope = "campaign-specific"
        sha256 = "05eb597386b89a988ae483186e260daad23f0214a2d7e19d690177cf4bf80ed3"
        mitre_attack = "T1059.005, T1105"
    strings:
        $url = "valentimadvocacia.com.br/wp-admin/css/colors/blue/secured_stuub.ps1" ascii nocase
        $s1 = "Class Stager" ascii
        $s2 = "CreateObject(\"MSXML2.XMLHTTP\")" ascii nocase
        $s3 = "powershell.exe -nop -ep bypass -file" ascii nocase
        $s4 = "MakeTag(8)" ascii
    condition:
        filesize < 50KB and ($url or (3 of ($s*)))
}

rule PS_Secure_Loader_v2_Layered_Engine {
    meta:
        description = "Detects Stage 2 PowerShell AES-CBC/GZip layered loader (PS Secure Loader v2)"
        author = "Sentinel-0x"
        date = "2026-12-05"
        scope = "loader-family + campaign key"
        sha256 = "e738ec59d12caebeaae8cc1a52238f27d9b383db65ad82a7eaf86b496866a4d5"
        mitre_attack = "T1059.001, T1027, T1140"
    strings:
        $h1 = "PS Secure Loader v2 - Layered Engine" ascii
        $h2 = "Pipeline (runtime): B64 -> AES-CBC/PKCS7 -> GZip -> ScriptBlock" ascii
        $f1 = "Decrypt-AesCbc" ascii
        $f2 = "Expand-GzipBytes" ascii
        $k1 = "k2jPtfeewzpZEMv0MP+ORBntShKp0XCt+rcN0Ose5tA=" ascii
    condition:
        filesize < 2MB and (all of ($h*) or $k1 or (all of ($f*) and $h1))
}

rule DotNet_DEVVV_WHORE_Hollower {
    meta:
        description = "Detects Stage 3 .NET reflective process hollowing assembly (DEVVV.dll)"
        author = "Sentinel-0x"
        date = "2026-12-05"
        scope = "crypter/loader-specific"
        sha256 = "d38b8138d1a96127770d4d49811664ef3d1916d1277c21c3072f612657797702"
        mitre_attack = "T1055.012, T1620"
    strings:
        $s1 = "DEVVV.dll" ascii
        $s2 = "DEVVV.pdb" ascii
        $s3 = "WHORE" ascii
        $s4 = "LAUNCHER" ascii
    condition:
        uint16(0) == 0x5A4D and all of ($s*)
}

rule MZER_Shellcode_PE_Wrapper {
    meta:
        description = "Detects shellcode-wrapped PE loader with MZER dual-purpose MZ/x86 prologue"
        author = "Sentinel-0x"
        date = "2026-12-05"
        scope = "packer-family"
        sha256 = "5547fa8c4fc76486cd99a98bd9e33ffedd980c848430c494322e18ad3d6284f1"
        mitre_attack = "T1055.012, T1027"
    strings:
        $mzer_stub = { 4D 5A 45 52 E8 00 00 00 00 58 83 E8 09 8B C8 83 C0 3C 8B 00 03 C1 83 C0 28 03 08 FF E1 }
    condition:
        $mzer_stub at 0
}

rule XLoader_Campaign_TheCalmDog_RealC2 {
    meta:
        description = "Campaign-specific memory rule matching encrypted real-C2 getter stack DWORDs (www.thecalmdogguide.com) in x86/x64 unpacked XLoader"
        author = "Sentinel-0x"
        date = "2026-12-05"
        scope = "campaign-specific (breaks when C2 or L1/L2 keys change)"
        mitre_attack = "T1027, T1071.001"
    strings:
        $c2_stack_dwords = { C7 45 ?? B8 ED 08 A0 C7 45 ?? E4 9E 5B 2A C7 45 ?? 45 3E 95 FA C7 45 ?? E8 47 D8 F8 C7 45 ?? 03 E3 0C D1 C7 45 ?? 41 24 67 71 }
    condition:
        $c2_stack_dwords
}

rule XLoader_Family_Unpacked_XRC4_DualPass {
    meta:
        description = "Family-level cross-arch (x86/x64) memory rule detecting XLoader modified RC4 dual-pass byte add/sub routines (mode flag 0x75) independent of C2/keys"
        author = "Sentinel-0x"
        date = "2026-12-05"
        scope = "family-level (unpacked XLoader x86/x64 memory images)"
        reference = "https://www.zscaler.com/blogs/security-research/technical-analysis-xloader-versions-6-and-7-part-2"
        mitre_attack = "T1027, T1140, T1055.012"
    strings:
        // x86 backward pass: cmp byte [eax+off], 0x75; jne +8; mov cl,[ecx+edx]; add [edi+edx],cl; jmp +7; add edi,edx; mov dl,[ecx+edx]; sub [edi],dl; inc [eax+off]
        $x86_bwd = { 80 78 ?? 75 75 08 8A 0C 11 00 0C 17 EB 07 03 FA 8A 14 11 28 17 FF 40 ?? }
        // x86 forward pass: cmp byte [eax+off], 0x75; jne +8; mov cl,[ecx+edx]; add [esi+edx],cl; jmp +7; add esi,edx; mov dl,[ecx+edx]; sub [esi],dl; inc [eax+off]
        $x86_fwd = { 80 78 ?? 75 75 08 8A 0C 11 00 0C 16 EB 07 03 F2 8A 14 11 28 16 FF 40 ?? }
        // x86 obfuscated RC4 struct offsets (add [esi+off], -0xd6; add [esi+off], 3; add [esi+off], 0x78)
        $x86_rc4_init = { 81 46 ?? 2A FF FF FF 83 46 ?? 03 83 46 ?? 78 }
        // x64 inlined pre/post-RC4 backward pass (cmp byte [rbx+off], 0x75; jne +6; add [rax+r8],cl; jmp +4; sub [rax+r8],cl; inc [rbx+off])
        $x64_bwd = { 80 7B ?? 75 75 06 42 00 0C 00 EB 04 42 28 0C 00 FF 43 ?? }
        // x64 inlined pre/post-RC4 forward pass (cmp byte [rbx+off], 0x75; jne +5; add [rcx+rdx],al; jmp +3; sub [rcx+rdx],al; inc [rbx+off])
        $x64_fwd = { 80 7B ?? 75 75 05 00 04 11 EB 03 28 04 11 FF 43 ?? }
    condition:
        ($x86_bwd and $x86_fwd) or ($x86_rc4_init and ($x86_bwd or $x86_fwd)) or (#x64_bwd >= 2 and #x64_fwd >= 2)
}
