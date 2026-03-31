#!/usr/bin/env python3
"""
Dump .rodata structure with relocations to understand the register table layout.
"""
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)

    rodata = elf.get_section_by_name('.rodata')
    rodata_str = elf.get_section_by_name('.rodata.str1.8')
    rela_rodata = elf.get_section_by_name('.rela.rodata')
    rela_data = elf.get_section_by_name('.rela.data')
    data_sec = elf.get_section_by_name('.data')

    rodata_data = rodata.data()
    str_data = rodata_str.data()
    data_data = data_sec.data()

    def get_str(offset):
        try:
            end = str_data.index(b'\x00', offset)
            return str_data[offset:end].decode('ascii', errors='replace')
        except:
            return f'<str@{offset:#x}>'

    # Build reloc maps
    rodata_relocs = {}
    if rela_rodata:
        symtab = elf.get_section(rela_rodata['sh_link'])
        for rel in rela_rodata.iter_relocations():
            sym = symtab.get_symbol(rel['r_info_sym'])
            rodata_relocs[rel['r_offset']] = (sym.name if sym else '', rel['r_addend'])

    data_relocs = {}
    if rela_data:
        symtab = elf.get_section(rela_data['sh_link'])
        for rel in rela_data.iter_relocations():
            sym = symtab.get_symbol(rel['r_info_sym'])
            data_relocs[rel['r_offset']] = (sym.name if sym else '', rel['r_addend'])

    print("=== .rodata relocations (first 60) ===")
    for i, (off, (sym, add)) in enumerate(sorted(rodata_relocs.items())[:60]):
        name = get_str(add) if 'str' in sym else sym
        # show raw bytes before this relocation
        raw = rodata_data[max(0,off-8):off]
        raw_hex = raw.hex()
        print(f"  rodata+{off:#06x}: [{raw_hex}] -> {name!r}")

    print("\n=== .data relocations (first 40, str targets only) ===")
    for i, (off, (sym, add)) in enumerate(sorted(data_relocs.items())[:40]):
        if 'str' in sym:
            name = get_str(add)
            raw = data_data[max(0,off-16):off]
            raw_hex = ' '.join(f'{b:02x}' for b in raw)
            print(f"  data+{off:#06x}: [{raw_hex}] -> {name!r}")

