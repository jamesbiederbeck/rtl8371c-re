#!/usr/bin/env python3
"""
Parse RTL8371C register field table from rtl8366ub-mdio.ko ELF.
Each field entry in .rodata is: u32 addr, u16 lsb, u16 len (or similar packing)
followed by a u64 pointer (relocation) to a name string in .rodata.str1.8
"""
import struct
import sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

with open('/home/victor/code/ansible/openwrt/rtl8371c-re/rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)

    # Get sections
    rodata = elf.get_section_by_name('.rodata')
    rodata_str = elf.get_section_by_name('.rodata.str1.8')
    rela_rodata = elf.get_section_by_name('.rela.rodata')

    rodata_data = rodata.data()
    str_data = rodata_str.data()

    def get_str(offset):
        end = str_data.index(b'\x00', offset)
        return str_data[offset:end].decode('ascii', errors='replace')

    # Build relocation map for .rodata: offset -> (name, addend)
    relocs = {}
    if rela_rodata:
        symtab = elf.get_section(rela_rodata['sh_link'])
        for rel in rela_rodata.iter_relocations():
            sym = symtab.get_symbol(rel['r_info_sym'])
            relocs[rel['r_offset']] = (sym.name if sym else '', rel['r_addend'])

    # Each register field struct in .rodata appears to be:
    # offset 0: u32 reg_addr
    # offset 4: u8 lsb  
    # offset 5: u8 len (number of bits)
    # offset 6: u16 pad?
    # offset 8: u64 ptr -> name string (relocation)
    # Total: 16 bytes per entry
    
    entries = []
    stride = 16
    for off in range(0, len(rodata_data) - stride, stride):
        if off in relocs or (off+8) in relocs:
            ptr_off = off + 8
            if ptr_off in relocs:
                sym_name, addend = relocs[ptr_off]
                if 'rodata.str1.8' in sym_name or sym_name == '':
                    # Try to get the string
                    try:
                        name = get_str(addend)
                        if 'RTL8371C' in name or 'RTL8366' in name:
                            reg_addr = struct.unpack_from('<H', rodata_data, off)[0]
                            lsb = rodata_data[off+2]
                            blen = rodata_data[off+3]
                            entries.append((reg_addr, lsb, blen, name))
                    except:
                        pass

    entries.sort(key=lambda x: x[0])
    
    print(f"Found {len(entries)} register field entries\n")
    print(f"{'Reg Addr':<10} {'LSB':<6} {'Len':<6} Name")
    print("-" * 80)
    for addr, lsb, blen, name in entries:
        mask = ((1 << blen) - 1) << lsb if blen < 32 else 0xFFFFFFFF
        print(f"0x{addr:04X}      {lsb:<6} {blen:<6} {name}")

