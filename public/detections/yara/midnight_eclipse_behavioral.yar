rule Behavioral_Layered_Dropper_CTRL_Staging {
    meta:
        description = "Behavioral heuristics for multi-layer Windows dropper/staging tooling exhibiting high-entropy overlays or suspicious persistence + IPC markers"
        author = "h4dh3s"
        date = "2026-12-06"
        status = "experimental"
        mitre_attack = "T1027, T1055"
    strings:
        $ps_bypass = "-ExecutionPolicy Bypass" ascii wide nocase
        $win_hidden = "-WindowStyle Hidden" ascii wide nocase
        $pipe_prefix = "\\\\.\\pipe\\" ascii wide
        $run_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $schtasks = "schtasks" ascii wide nocase
    condition:
        (uint16(0) == 0x5A4D or filesize < 2MB) and
        ($ps_bypass and $win_hidden) and
        (1 of ($pipe_prefix, $run_key, $schtasks))
}
