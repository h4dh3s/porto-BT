#!/usr/bin/env python3
"""
Standalone Sample-Specific XLoader Configuration & String Verification Extractor
Case: CASE-2026-1205-XLOADER-01

SCOPE / GENERALIZATION NOTE:
  This script is a SAMPLE-SPECIFIC verification extractor using offsets obtained
  by reverse-engineering this incident's unpacked XLoader memory dumps
  (e.g., 0x2630..0x3ee0 decoy getters, 0x87f0 real C2 getter, 0x8760 string
  decryptor, 0x20b8 IPC seed). It has NOT been generalized or validated against
  unrelated public XLoader builds (e.g., MalwareBazaar samples).

Targets:
  - dynamic/hh_7344_5196/process_5196/3080000.shc (x86 unpacked XLoader core)
  - dynamic/hh_7344_5196/process_5196/5400000.shc (IPC/heap dump holding 0x00efb98c at offset 0x20b8)
  - reports/pcap_triage.txt (Run 1 live PCAP cross-validation)
"""

from pathlib import Path
import base64
import re
import struct
import sys

CASE_DIR = Path(__file__).resolve().parent.parent
X86_DUMP = CASE_DIR / "dynamic/hh_7344_5196/process_5196/3080000.shc"
IPC_DUMP = CASE_DIR / "dynamic/hh_7344_5196/process_5196/5400000.shc"
PCAP_TRIAGE = CASE_DIR / "reports/pcap_triage.txt"
OUT_REPORT = CASE_DIR / "reports/xloader_config_decrypted.txt"


def defang(s: str) -> str:
    """Defang URLs and domain/IP strings for safe DFIR reporting."""
    return (
        s.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def step_41c0(buf: bytes, add: bool = False) -> bytearray:
    """Reverse/forward adjacent byte delta from end to start (0x41c0 / 0x7ed0)."""
    b = bytearray(buf)
    n = len(b)
    for i in range(1, n):
        if add:
            b[n - 1 - i] = (b[n - 1 - i] + b[n - i]) & 0xFF
        else:
            b[n - 1 - i] = (b[n - 1 - i] - b[n - i]) & 0xFF
    return b


def step_4210(buf: bytes, add: bool = False) -> bytearray:
    """Reverse/forward adjacent byte delta from start to end (0x4210 / 0x7f20)."""
    b = bytearray(buf)
    n = len(b)
    for i in range(1, n):
        if add:
            b[i - 1] = (b[i - 1] + b[i]) & 0xFF
        else:
            b[i - 1] = (b[i - 1] - b[i]) & 0xFF
    return b


def rc4(buf: bytes, key: bytes) -> bytes:
    """Standard RC4 stream cipher."""
    s_box = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s_box[i] + key[i % klen]) & 0xFF
        s_box[i], s_box[j] = s_box[j], s_box[i]
    out = bytearray(len(buf))
    i = j = 0
    for idx, ch in enumerate(buf):
        i = (i + 1) & 0xFF
        j = (j + s_box[i]) & 0xFF
        s_box[i], s_box[j] = s_box[j], s_box[i]
        out[idx] = ch ^ s_box[(s_box[i] + s_box[j]) & 0xFF]
    return bytes(out)


def xloader_rc4(buf: bytes, key: bytes, mode: int = 0x8F) -> bytes:
    """XLoader modified RC4 (0x43f0 / 0x8050 / 0x8178): sub/add passes wrapping RC4."""
    add = mode == 0x75
    b = step_41c0(buf, add)
    b = step_4210(b, add)
    b = rc4(b, key)
    b = step_41c0(b, add)
    b = step_4210(b, add)
    return bytes(b)


def build_key_20(dwords: list[int], xor_dword: int, xor_byte: int = 0) -> bytes:
    """Reconstruct a 20-byte XLoader key from 5 XOR-encoded DWORDs and optional byte XOR."""
    raw = b"".join(struct.pack("<I", d ^ xor_dword) for d in dwords)
    return bytes(b ^ xor_byte for b in raw) if xor_byte else raw


def extract_8760_strings(data: bytes, k_11e0: bytes) -> list[tuple[int, int, int, bytes]]:
    """
    Find all 175 callers of string-decryptor 0x8760 in 3080000.shc,
    reconstruct stack-loaded ciphertext + per-caller XOR byte bl, and decrypt.
    """
    callers = [
        i
        for i in range(0x1000, 0x2E500)
        if data[i] == 0xE8 and i + 5 + struct.unpack("<i", data[i + 1 : i + 5])[0] == 0x8760
    ]
    results = []
    failures = []

    for c in callers:
        fstart = data.rfind(b"\x55\x8b\xec", max(0x1000, c - 0x350), c)
        if fstart == -1:
            failures.append((hex(c), "no prologue"))
            continue

        chunk = data[fstart:c]
        stack: dict[int, int] = {}
        regs8: dict[int, int] = {}
        regs32_zero: set[int] = set()
        bl_val: int | None = None
        buf_off: int | None = None

        j = 0
        L = len(chunk)
        while j < L:
            b = chunk[j]
            # xor reg, reg (33 c0/c9/d2/db)
            if b == 0x33 and j + 1 < L and chunk[j + 1] in (0xC0, 0xC9, 0xD2, 0xDB):
                reg = (chunk[j + 1] - 0xC0) // 9
                regs32_zero.add(reg)
                if reg == 3:
                    bl_val = 0
                j += 2
                continue
            # xor bl, bl (32 db)
            if b == 0x32 and j + 1 < L and chunk[j + 1] == 0xDB:
                bl_val = 0
                j += 2
                continue
            # mov r8, imm8 (b0..b3)
            if 0xB0 <= b <= 0xB3 and j + 1 < L:
                reg = b - 0xB0
                regs8[reg] = chunk[j + 1]
                if reg == 3:
                    bl_val = chunk[j + 1]
                j += 2
                continue
            # or bl, imm8 (80 cb imm8)
            if b == 0x80 and j + 2 < L and chunk[j + 1] == 0xCB:
                bl_val = (bl_val or 0) | chunk[j + 2]
                j += 3
                continue
            # mov byte [ebp+disp8], r8
            if b == 0x88 and j + 2 < L and (chunk[j + 1] & 0xC7) == 0x45:
                reg = (chunk[j + 1] >> 3) & 7
                disp = struct.unpack("<b", chunk[j + 2 : j + 3])[0]
                if reg in regs8:
                    stack[disp] = regs8[reg]
                j += 3
                continue
            # mov dword [ebp+disp8], reg32 (when reg32 == 0)
            if b == 0x89 and j + 2 < L and (chunk[j + 1] & 0xC7) == 0x45:
                reg = (chunk[j + 1] >> 3) & 7
                disp = struct.unpack("<b", chunk[j + 2 : j + 3])[0]
                if reg in regs32_zero:
                    for k in range(4):
                        stack[disp + k] = 0
                j += 3
                continue
            # mov dword [ebp+disp8], imm32
            if b == 0xC7 and j + 6 < L and chunk[j + 1] == 0x45:
                disp = struct.unpack("<b", chunk[j + 2 : j + 3])[0]
                for k in range(4):
                    stack[disp + k] = chunk[j + 3 + k]
                j += 7
                continue
            # mov dword [ebp+disp32], imm32
            if b == 0xC7 and j + 9 < L and chunk[j + 1] == 0x85:
                disp = struct.unpack("<i", chunk[j + 2 : j + 6])[0]
                for k in range(4):
                    stack[disp + k] = chunk[j + 6 + k]
                j += 10
                continue
            # mov word [ebp+disp8], imm16
            if b == 0x66 and j + 5 < L and chunk[j + 1] == 0xC7 and chunk[j + 2] == 0x45:
                disp = struct.unpack("<b", chunk[j + 3 : j + 4])[0]
                for k in range(2):
                    stack[disp + k] = chunk[j + 4 + k]
                j += 6
                continue
            # mov word [ebp+disp32], imm16
            if b == 0x66 and j + 8 < L and chunk[j + 1] == 0xC7 and chunk[j + 2] == 0x85:
                disp = struct.unpack("<i", chunk[j + 3 : j + 7])[0]
                for k in range(2):
                    stack[disp + k] = chunk[j + 7 + k]
                j += 9
                continue
            # mov byte [ebp+disp8], imm8
            if b == 0xC6 and j + 3 < L and chunk[j + 1] == 0x45:
                disp = struct.unpack("<b", chunk[j + 2 : j + 3])[0]
                stack[disp] = chunk[j + 3]
                j += 4
                continue
            # mov byte [ebp+disp32], imm8
            if b == 0xC6 and j + 6 < L and chunk[j + 1] == 0x85:
                disp = struct.unpack("<i", chunk[j + 2 : j + 6])[0]
                stack[disp] = chunk[j + 6]
                j += 7
                continue
            # lea eax, [ebp+disp8]
            if b == 0x8D and j + 2 < L and chunk[j + 1] == 0x45:
                buf_off = struct.unpack("<b", chunk[j + 2 : j + 3])[0]
                j += 3
                continue
            # lea eax, [ebp+disp32]
            if b == 0x8D and j + 5 < L and chunk[j + 1] == 0x85:
                buf_off = struct.unpack("<i", chunk[j + 2 : j + 6])[0]
                j += 6
                continue
            j += 1

        # Extract push length right before `push esi` (`56`)
        buf_len = None
        for off in range(c - 10, c - 1):
            if data[off] == 0x6A and off + 2 < c and data[off + 2] == 0x56:
                buf_len = data[off + 1]
                break
        if buf_len is None and data[c - 5] == 0x6A and data[c - 3] == 0x56:
            buf_len = data[c - 4]

        if bl_val is None or buf_len is None or buf_off is None:
            failures.append((hex(fstart), f"bl={bl_val} len={buf_len} off={buf_off}"))
            continue

        try:
            ct = bytes(stack[buf_off + k] for k in range(buf_len))
        except KeyError as exc:
            failures.append((hex(fstart), f"missing stack offset {exc}"))
            continue

        pt = xloader_rc4(ct, bytes(byte ^ bl_val for byte in k_11e0), 0x8F)
        results.append((fstart, bl_val, buf_len, pt))

    if failures:
        raise RuntimeError(f"Failed to parse {len(failures)} callers of 0x8760: {failures[:5]}")
    return results


def main() -> int:
    data = X86_DUMP.read_bytes()
    ipc = IPC_DUMP.read_bytes()
    ipc_seed = struct.unpack("<I", ipc[0x20B8 : 0x20BC])[0]
    if ipc_seed != 0x00EFB98C:
        raise ValueError(f"Unexpected IPC seed at 5400000.shc+0x20b8: {hex(ipc_seed)}")

    # Derive all static 20-byte keys from 3080000.shc / 4e40000.shc constants
    k_11e0 = build_key_20([0xC40008E1, 0x330677DD, 0xD2249F49, 0xB43EB5D3, 0x026E57E5], 0xFCE5AF8C, 0xF9)
    k_1260 = build_key_20([0x4DD93090, 0x6366AEC9, 0x4DDFCB64, 0x8CBA6CDC, 0xF97EBD44], 0xB87249FC, 0x58)
    k_12d0 = build_key_20([0xD7B24108, 0x3207A6D6, 0xB49AF2C6, 0xE821FF06, 0x11814054], 0xEE9231F0, 0xA4)
    k_1340_base = build_key_20([0x48EDCA0D, 0xE64EFBC5, 0xDE53EF76, 0xC0475FB5, 0xDDF19868], 0xF9338914, 0x19)
    k_1340_x = b"".join(
        struct.pack("<I", struct.unpack("<I", k_1340_base[i : i + 4])[0] ^ 0x4D3A082E)
        for i in range(0, 20, 4)
    )
    key_real_c2_l1 = bytes(b ^ 0x73 for b in k_1340_x)
    key_real_c2_l2 = k_12d0

    key_decoy_l1_base = build_key_20([0xC84B626F, 0xCE12E103, 0xA3164B67, 0x6FA3A889, 0x0BB03F13], 0x73966E12, 0x31)
    key_decoy_l2 = build_key_20([0x71048011, 0xF44C90F2, 0x23EE2EBD, 0x1D45A881, 0x90FA58F2], ipc_seed, 0x00)
    key_c2_resp_master = xloader_rc4(k_1260, k_12d0, 0x8F)
    k_1420 = build_key_20([0xBF97A7B6, 0xAC293257, 0x77A828C1, 0x82A35934, 0x166D434D], 0x48C5F7C0, 0x13)
    k_14a0 = build_key_20([0x6C55A110, 0x03B7133C, 0x3EDB35AF, 0x35407AFC, 0x94A5C240], 0x57618200, 0x00)

    # Extract all 175 strings from 0x8760 callers
    strings_8760 = extract_8760_strings(data, k_11e0)

    # Partition into: 64 decoy getters (0x2630..0x3ee0), 1 real C2 getter (0x87f0), 110 operational strings
    decoy_entries = []
    real_c2_b64 = None
    op_strings = []

    decoy_idx = 0
    for fstart, bl_val, buf_len, pt in strings_8760:
        if 0x2600 <= fstart < 0x4000:
            decoy_idx += 1
            raw_ct = base64.b64decode(pt)
            mid = xloader_rc4(raw_ct, bytes(b ^ decoy_idx for b in key_decoy_l1_base), 0x8F)
            dom_bytes = xloader_rc4(mid, key_decoy_l2, 0x8F)
            dom_str = dom_bytes.decode("ascii")
            if not all(32 <= ord(ch) < 127 for ch in dom_str) or "." not in dom_str:
                raise ValueError(f"Decoy #{decoy_idx} at {hex(fstart)} failed ASCII validation: {dom_bytes!r}")
            decoy_entries.append((decoy_idx, fstart, pt.decode("ascii"), f"www.{dom_str}"))
        elif fstart == 0x87F0:
            real_c2_b64 = pt.decode("ascii")
        else:
            op_strings.append((fstart, bl_val, pt))

    if decoy_idx != 64 or real_c2_b64 is None:
        raise RuntimeError(f"Expected 64 decoys + 1 real C2, got {decoy_idx} decoys, real={real_c2_b64}")

    real_ct = base64.b64decode(real_c2_b64)
    real_c2_domain = "www." + xloader_rc4(xloader_rc4(real_ct, key_real_c2_l1, 0x8F), key_real_c2_l2, 0x8F).decode("ascii")
    # Note: 0x87f0 already contains "www." in plaintext; strip duplicate prefix if present
    raw_real = xloader_rc4(xloader_rc4(real_ct, key_real_c2_l1, 0x8F), key_real_c2_l2, 0x8F).decode("ascii")
    real_c2_domain = raw_real if raw_real.startswith("www.") else f"www.{raw_real}"

    # Extract UTF-16LE hollowed binary path at 0x2c557 (decrypted via 0x19c0 using k_14a0)
    hollow_blob = xloader_rc4(data[0x2C557 : 0x2C557 + 0x104], k_14a0, 0x8F)
    term = next(
        (i for i in range(0, len(hollow_blob) - 1, 2) if hollow_blob[i : i + 2] == b"\x00\x00"),
        len(hollow_blob),
    )
    hollow_path = hollow_blob[:term].decode("utf-16le", errors="replace")

    # Cross-validate against PCAP triage
    pcap_txt = PCAP_TRIAGE.read_text(encoding="utf-8", errors="replace")
    pcap_domains = sorted(set(re.findall(r"www\.[a-z0-9.-]+", pcap_txt)))
    decoy_set = {d for _, _, _, d in decoy_entries}
    all_config_set = decoy_set | {real_c2_domain}
    missing = sorted(set(pcap_domains) - all_config_set)
    if missing:
        raise AssertionError(f"PCAP domains missing from decrypted config: {missing}")

    pcap_meta: dict[str, tuple[str, str]] = {}
    for line in pcap_txt.splitlines():
        parts = line.split("\t")
        if len(parts) >= 6 and parts[3] in ("POST", "GET") and parts[4].startswith("www."):
            host = parts[4]
            ip = parts[1]
            uri = parts[5].split("?")[0]
            pcap_meta[host] = (ip, uri)

    # Write clean defanged report
    out_lines = [
        "FormBook / XLoader Static Configuration Extraction Report",
        "Case: CASE-2026-1205-XLOADER-01",
        f"Source x86 Binary: {X86_DUMP}",
        f"Source IPC Dump  : {IPC_DUMP} (0x20b8 = {hex(ipc_seed)})",
        f"Callers of 0x8760: {len(strings_8760)}/175 decrypted (0 failures)",
        "",
        "=== DERIVED 20-BYTE CRYPTOGRAPHIC KEYS ===",
        f"k_10f0 (code decryptor base)    : {build_key_20([0x0D885AAA, 0xB43BEB98, 0xA08A2AD7, 0x8F67F9AA, 0x91A2A617], 0x839ADE0E).hex()}",
        f"k_11e0 (0x8760 stack string key): {k_11e0.hex()}",
        f"k_1420 (C2 beacon base key)     : {k_1420.hex()}",
        f"KEY_REAL_C2_L1                  : {key_real_c2_l1.hex()}",
        f"KEY_REAL_C2_L2                  : {key_real_c2_l2.hex()}",
        f"KEY_DECOY_L1_BASE               : {key_decoy_l1_base.hex()}",
        f"KEY_DECOY_L2                    : {key_decoy_l2.hex()}",
        f"KEY_C2_RESP_MASTER              : {key_c2_resp_master.hex()}",
        "",
        "=== REAL C2 DOMAIN (1/1) ===",
        f"0x87f0 (base64={real_c2_b64}): {defang(real_c2_domain)} | PCAP={defang(pcap_meta.get(real_c2_domain, ('',''))[1])} IP={defang(pcap_meta.get(real_c2_domain, ('',''))[0])}",
        "",
        "=== HOLLOWED TARGET PATH (0x19c0 -> 0x2c557) ===",
        f"{hollow_path}",
        "",
        f"=== PCAP CROSS-VALIDATION ({len(pcap_domains)}/{len(pcap_domains)} MATCHED) ===",
        f"Real C2 matched   : 1/1 ({defang(real_c2_domain)})",
        f"Decoys matched    : {len(set(pcap_domains) & decoy_set)}/{len(decoy_set)}",
        f"Uncontacted decoys: {len(decoy_set) - len(set(pcap_domains) & decoy_set)}/64 newly recovered from static config",
        "",
        "=== ALL 64 HARDCODED DECOY DOMAINS ===",
    ]
    for idx, fstart, b64, dom in decoy_entries:
        obs = "YES" if dom in pcap_meta else "NO"
        ip, uri = pcap_meta.get(dom, ("-", "-"))
        out_lines.append(
            f"[{idx:02d}] {hex(fstart)} | {defang(dom):<36} | PCAP={obs:<3} | IP={defang(ip):<20} | URI={defang(uri)}"
        )

    out_lines.extend(["", f"=== ALL {len(op_strings)} OPERATIONAL STRINGS (0x8760) ==="])
    for fstart, bl_val, pt in op_strings:
        s = pt.decode("latin1")
        out_lines.append(f"  {hex(fstart)} (bl={hex(bl_val)}): {defang(s)!r}")

    OUT_REPORT.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    print(f"Real C2 (1/1): {defang(real_c2_domain)}")
    print(f"Decoy Domains (64/64): 64 valid ASCII domains")
    print(
        f"PCAP Cross-Validation: {len(pcap_domains)}/{len(pcap_domains)} matched "
        f"(1 Real C2 + {len(set(pcap_domains) & decoy_set)} Decoys), "
        f"{len(decoy_set) - len(set(pcap_domains) & decoy_set)} newly recovered decoys"
    )
    print(f"Operational Strings: {len(op_strings)}/{len(op_strings)} (total 0x8760={len(strings_8760)}/175)")
    print(f"Wrote: {OUT_REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
