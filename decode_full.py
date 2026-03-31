#!/usr/bin/env python3
"""
Full register map extraction:
- rtk_rtl8371c_reg_list: maps reg_list_index -> (hw_addr, field_count)
- _FIELDS symbols: (reg_list_index_or_addr, lsb, ?, width)

Cross-reference to build complete register map.
"""
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    symtab = sections['.symtab']
    data_sec = sections['.data']
    data_data = data_sec.data()

    # Build reg address table: hw_addr -> reg_list_idx
    reg_list_off = None
    field_syms = {}
    
    for sym in symtab.iter_symbols():
        if sym.name == 'rtk_rtl8371c_reg_list':
            reg_list_off = sym['st_value']
            reg_list_size = sym['st_size']
        elif 'RTL8371C' in sym.name and 'FIELDS' in sym.name and sym['st_shndx'] == 17:
            field_syms[sym['st_value']] = (sym.name, sym['st_size'])
    
    num_entries = reg_list_size // 32
    
    # reg_list: addr (u16 at offset 0) is the HW register address
    # u16 at offset 4 is field_count
    addr_to_idx = {}
    idx_to_addr = {}
    for i in range(num_entries):
        off = reg_list_off + i * 32
        addr = struct.unpack_from('<H', data_data, off)[0]
        fc = struct.unpack_from('<H', data_data, off+4)[0]
        addr_to_idx[addr] = i
        idx_to_addr[i] = (addr, fc)
    
    # Now decode field symbols
    # Size-8 field: u32 key, u16 lsb, u16 width
    # The u32 key might be: directly the HW address (if in addr_to_idx) 
    # OR: reg_list_idx (if key < num_entries)
    # Let's check both
    
    results = []
    for sym_off, (name, size) in sorted(field_syms.items()):
        if size < 8:
            continue
        raw = data_data[sym_off:sym_off+8]
        if len(raw) < 8:
            continue
        
        key_u16 = struct.unpack_from('<H', raw, 0)[0]
        key_u32 = struct.unpack_from('<I', raw, 0)[0]
        lsb_raw = struct.unpack_from('<H', raw, 4)[0]  
        width_raw = struct.unpack_from('<H', raw, 6)[0]
        
        # Try resolving as HW address
        hw_addr = None
        if key_u16 in addr_to_idx:
            hw_addr = key_u16
            method = 'addr'
        elif key_u32 < num_entries:
            hw_addr = idx_to_addr[key_u32][0]
            method = 'idx'
        
        results.append((hw_addr, lsb_raw, width_raw, name, key_u16, key_u32))
    
    # Stats
    resolved = sum(1 for r in results if r[0] is not None)
    print(f"Field symbols: {len(results)}, resolved: {resolved}")
    
    # Show address method distribution
    by_addr = sum(1 for r in results if r[0] is not None and r[4] in addr_to_idx)
    by_idx = sum(1 for r in results if r[0] is not None and r[4] not in addr_to_idx)
    print(f"Resolved by addr: {by_addr}, by idx: {by_idx}")
    
    # Sample: show first 20 resolved entries
    print("\nSample register fields (hw_addr, lsb, width, name):")
    count = 0
    for hw_addr, lsb, width, name, k16, k32 in sorted(results, key=lambda x: (x[0] or 0xFFFF, x[1])):
        if hw_addr is not None and width > 0:
            print(f"  0x{hw_addr:04X}[{lsb:2d}:{lsb+width-1:2d}]  ({width:2d}b)  {name}")
            count += 1
            if count >= 30:
                break

