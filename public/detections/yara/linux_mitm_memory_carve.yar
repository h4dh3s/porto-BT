rule Linux_Volatile_Memory_Rogue_Dnsmasq_Nginx_MITM {
    meta:
        description = "Memory-carving YARA rule to surface deleted rogue dnsmasq address-hijack directives and nginx proxy_pass configs in Linux RAM images"
        author = "h4dh3s"
        date = "2026-12-06"
        status = "experimental"
        mitre_attack = "T1557, T1090"
    strings:
        $dns_redir = /address=\/[a-zA-Z0-9._-]{4,80}\/\d{1,3}(\.\d{1,3}){3}/ ascii
        $dns_noforward = "no-resolv" ascii
        $ngx_server = "proxy_pass http" ascii
        $ngx_host = "proxy_set_header Host" ascii
        $ip_fwd = "net.ipv4.ip_forward=1" ascii
    condition:
        ($dns_redir and ($dns_noforward or $ip_fwd)) or
        ($ngx_server and $ngx_host)
}
