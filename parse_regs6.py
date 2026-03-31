#!/usr/bin/env python3
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    
    sections = {s.name: s for s in elf.iter_sections()}
    symtab = sections['.symtab']
    rodata = sections['.rodata']
    data = sections['.data']
    
    rodata_data = rodata.data()
    data_data = data.data()
    
    # Find all RTL8371C_*_FIELDS symbols
    fields = []
    for sym in symtab.iter_symbols():
        if 'RTL8371C' in sym.name and 'FIELDS' in sym.name:
            shndx = sym['st_shndx']
            val = sym['st_value']
            size = sym['st_size']
            fields.append((sym.name, shndx, val, size))
    
    fields.sort(key=lambda x: (x[1], x[2]))
    
    print(f"Found {len(fields)} RTL8371C_FIELDS symbols\n")
    print(f"{'Name':60} {'Sec':>5} {'Offset':>8} {'Size':>6}  Raw bytes")
    print("-"*120)
    
    for name, shndx, val, size in fields[:40]:
        if shndx == rodata['sh_name'] or shndx == 8:  # .rodata
            raw = rodata_data[val:val+size] if val+size <= len(rodata_data) else b''
            section_name = '.rodata'
        elif shndx == data['sh_name'] or shndx == 17:  # .data
            raw = data_data[val:val+size] if val+size <= len(data_data) else b''
            section_name = '.data'
        else:
            raw = b''
            section_name = f'sec{shndx}'
        
        raw_hex = raw.hex() if raw else '?'
        print(f"{name:60} {section_name:>8} {val:#8x} {size:>6}  {raw_hex}")

