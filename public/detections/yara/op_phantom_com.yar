rule Hybrid_DotNet_COM_Interop_Loader {
    meta:
        description = "Detects hybrid native/.NET loader patterns combining ole32 COM initialization, vtable dispatch stubs, and share/DNS discovery APIs"
        author = "h4dh3s"
        date = "2026-12-06"
        status = "experimental"
        mitre_attack = "T1559.001, T1027"
    strings:
        $ole = "ole32.dll" ascii nocase
        $coinit = "CoInitializeEx" ascii
        $clsid = "CoCreateInstance" ascii
        $share = "NetShareEnum" ascii
        $dns = "getaddrinfo" ascii
        // Indirect COM vtable call pattern: call qword/dword ptr [rax+58h/60h/68h]
        $vtable_dispatch = { FF 50 (58|60|68) }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        $ole and ($coinit or $clsid) and
        $vtable_dispatch and
        ($share or $dns)
}
