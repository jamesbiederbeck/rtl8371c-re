#!/usr/bin/env python3
"""Inspect specific field structs to understand the layout"""
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    symtab = sections['.symtab']
    data_sec = sections['.data']
    rela_data = sections['.rela.data']
    data_data = data_sec.data()
    
    # Build rela.data map
    relocs = {}
    strtab = sections['.symtab']
    if rela_data:
        sym_sec = elf.get_section(rela_data['sh_link'])
        for rel in rela_data.iter_relocations():
            sym = sym_sec.get_symbol(rel['r_info_sym'])
            relocs[rel['r_offset']] = (sym.name, rel['r_addend'], rel['r_info_type'])
    
    # Find specific field symbols by name
    targets = [
        'MODEL_NAME_ID_RTL8371C_FIELDS',
        'MODEL_NAME_INFO_RTL8371C_FIELDS', 
        'CHIP_RL_INFO_RTL8371C_FIELDS',
        'RLDP_LOOP_PORT_RTL8371C_FIELDS',
        'RLDP_LOOP_STS1_RTL8371C_FIELDS',
        'RLDP_LOOP_STS0_RTL8371C_FIELDS',
        'IND_ACC_RDATA_RTL8371C_FIELDS',
        'INDACC_CTRL_RTL8371C_FIELDS',
    ]
    
    for sym in symtab.iter_symbols():
        if sym.name in targets and sym['st_shndx'] == 17:
            off = sym['st_value']
            size = sym['st_size']
            raw = data_data[off:off+size]
            
            print(f"\n{'='*70}")
            print(f"Symbol: {sym.name}")
            print(f"  offset={off:#x}, size={size}")
            print(f"  Raw: {raw.hex()}")
            
            # Dump as different interpretations
            for stride in [2, 4, 8]:
                vals = []
                for i in range(0, min(size, 32), stride):
                    if stride == 2:
                        v = struct.unpack_from('<H', raw, i)[0] if i+2 <= len(raw) else None
                    elif stride == 4:
                        v = struct.unpack_from('<I', raw, i)[0] if i+4 <= len(raw) else None
                    else:
                        v = struct.unpack_from('<Q', raw, i)[0] if i+8 <= len(raw) else None
                    if v is not None:
                        vals.append(f"0x{v:0{stride*2}x}")
                print(f"  As u{stride*8}: {' '.join(vals)}")
            
            # Check for relocations within this symbol's range
            rela_in_range = [(off2, sym_name, add, typ) 
                             for off2, (sym_name, add, typ) in relocs.items() 
                             if off <= off2 < off+size]
            if rela_in_range:
                print(f"  Relocations:")
                for roff, rsym, radd, rtype in sorted(rela_in_range):
                    print(f"    [{roff-off:#x}] type={rtype} sym={rsym!r} add={radd:#x}")

