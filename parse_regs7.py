#!/usr/bin/env python3
"""Find large arrays/tables in .data that could be the register address table"""
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    symtab = sections['.symtab']
    data_sec = sections['.data']
    data_data = data_sec.data()
    
    # Find large symbols in .data (possible reg tables)
    large_syms = []
    for sym in symtab.iter_symbols():
        if sym['st_shndx'] == 17 and sym['st_size'] > 100:  # .data section idx
            large_syms.append((sym['st_size'], sym['st_value'], sym.name))
    
    large_syms.sort(reverse=True)
    print("Large .data symbols:")
    for size, val, name in large_syms[:30]:
        print(f"  size={size:#8x} ({size:6d}) off={val:#8x}  {name}")
    
    print("\n--- Looking for RTL8371C register table ---")
    # The reg address table: each entry 32 bytes, reg_id max ~3061
    # So table size ~= 3061 * 32 = ~96KB - too big for .data (93KB)
    # Maybe entries are smaller - 8 bytes?
    # 3061 * 8 = 24488 bytes = 0x5FB8
    
    # Look for any symbol sized around 24000-100000 bytes
    for size, val, name in large_syms:
        if 20000 < size < 105000:
            print(f"  Candidate: size={size:#x} ({size}) off={val:#x}  {name!r}")
            raw = data_data[val:val+32]
            print(f"    First 32 bytes: {raw.hex()}")

