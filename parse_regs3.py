#!/usr/bin/env python3
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    
    sections = {s.name: s for s in elf.iter_sections()}
    rodata = sections['.rodata']
    rodata_str = sections['.rodata.str1.8']
    rela_rodata = sections['.rela.rodata']
    
    rodata_data = rodata.data()
    str_data = rodata_str.data()

    def get_str(offset):
        try:
            end = str_data.index(b'\x00', offset)
            return str_data[offset:end].decode('ascii', errors='replace')
        except:
            return f'<str@{offset:#x}>'
    
    # Dump first few relocs with their sym type and addend
    symtab = elf.get_section(rela_rodata['sh_link'])
    print("First 10 .rela.rodata entries:")
    for i, rel in enumerate(rela_rodata.iter_relocations()):
        if i >= 10: break
        sym = symtab.get_symbol(rel['r_info_sym'])
        print(f"  off={rel['r_offset']:#x} type={rel['r_info_type']} sym={sym.name!r} sym_shndx={sym['st_shndx']} add={rel['r_addend']:#x}")
        if rel['r_addend'] < len(str_data):
            print(f"    -> str: {get_str(rel['r_addend'])!r}")

