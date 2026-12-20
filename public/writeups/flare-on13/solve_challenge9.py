#!/usr/bin/env python3
"""
FLARE-On 13 - Challenge 9: NeonOutRun
Standalone Reproducible Solver (Authentic V8 Native Hook Solver)

V8 JavaScript Built-in Hooks:
- Array.prototype.sort (0x67deb2): sets up accumulator target1 = sum(splits[i] * multiplier)
- Math.min (0x67eb83): takes lapSecs, appends as byte to buffer, computes angle xmm3,
  evaluates sin(xmm3 * PI / 180), accumulates target2 += splits[i] * multiplier * sin(xmm3)
- String.prototype.replaceAll (0x67e81e): checks abs(target1 - target2) < 1e-06.
  When true, overwrites neon[0:28] with buffer bytes, and mutates neon[30] ('1' -> 'l').

Condition: sin(angle) == 1.0 requires angle == 90 degrees (mod 360).
"""

import struct
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import *

def solve() -> str:
    with open("neon_outrun", "rb") as f:
        binary = f.read()

    uc = Uc(UC_ARCH_X86, UC_MODE_64)

    # Map PT_LOAD segments
    e_phoff = struct.unpack_from("<Q", binary, 32)[0]
    e_phnum = struct.unpack_from("<H", binary, 56)[0]

    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", binary, e_phoff + i*56)
        if p_type == 1:
            page_start = p_vaddr & ~0xfff
            page_end = (p_vaddr + p_memsz + 0xfff) & ~0xfff
            seg_size = page_end - page_start
            uc.mem_map(page_start, seg_size)
            uc.mem_write(p_vaddr, binary[p_offset:p_offset+p_filesz])

    # Apply R_X86_64_RELATIVE relocations (type 8)
    rela = binary[0x8680:0x8680+0xfbbc8]
    for i in range(0, len(rela), 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", rela, i)
        if (r_info & 0xffffffff) == 8:
            val = r_addend
            uc.mem_write(r_offset, struct.pack("<Q", val))

    STACK_BASE = 0x2000000
    STACK_SIZE = 0x100000
    uc.mem_map(STACK_BASE, STACK_SIZE)
    STACK_TOP = STACK_BASE + STACK_SIZE - 0x1000

    RET_ADDR = 0x3000000
    uc.mem_map(RET_ADDR, 0x1000)
    uc.mem_write(RET_ADDR, b"\xf4")

    # Step 1: Compute intermediate values for all 28 laps via 0x67f9d8
    vals_from_prev = []
    for lap in range(28):
        sp = STACK_TOP - 8
        uc.mem_write(sp, struct.pack("<Q", RET_ADDR))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RDI, lap)
        uc.reg_write(UC_X86_REG_RSI, 0x5a)
        uc.emu_start(0x67f9d8, RET_ADDR)
        rax = uc.reg_read(UC_X86_REG_RAX)
        vals_from_prev.append(rax & 0xff)

    # Step 2: Run 0x68003e to obtain (rax, dl) for each lap
    results = []
    for val in vals_from_prev:
        sp = STACK_TOP - 8
        uc.mem_write(sp, struct.pack("<Q", RET_ADDR))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RDI, val)
        uc.emu_start(0x68003e, RET_ADDR)
        rax = uc.reg_read(UC_X86_REG_RAX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        if rax >= (1 << 63):
            rax -= (1 << 64)
        dl = rdx & 0xff
        results.append((rax, dl))

    # Step 3: Solve for lapSecs such that angle == 90 degrees (mod 360)
    # dl & 1 == 1: xmm3 = rax - lapSecs == 90 (mod 360) => lapSecs = (rax - 90) % 360
    # dl & 1 == 0: xmm3 = rax + lapSecs == 90 (mod 360) => lapSecs = (90 - rax) % 360
    flag_bytes = []
    for rax, dl in results:
        if dl & 1:
            c = (rax - 90) % 360
        else:
            c = (90 - rax) % 360
        flag_bytes.append(c)

    prefix = "".join(chr(c) for c in flag_bytes)
    domain = "@flare-on.com"
    flag = prefix + domain
    return flag

if __name__ == "__main__":
    flag = solve()
    print("Recovered Flag:", flag)
