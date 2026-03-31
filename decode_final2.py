#!/usr/bin/env python3
"""Final register map: resolve field names to hw addresses via reglist"""
import struct, csv
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    symtab = sections['.symtab']
    data_sec = sections['.data']
    data_data = data_sec.data()

    for sym in symtab.iter_symbols():
        if sym.name == 'rtk_rtl8371c_reg_list':
            reg_list_off = sym['st_value']
            reg_list_size = sym['st_size']
            break
    
    STRIDE = 16
    num_entries = reg_list_size // STRIDE
    
    def get_reg_addr(idx):
        if idx >= num_entries: return None
        off = reg_list_off + idx * STRIDE
        addr = struct.unpack_from('<H', data_data, off)[0]
        return addr if addr != 0 else None
    
    field_syms = {}
    for sym in symtab.iter_symbols():
        if 'RTL8371C' in sym.name and 'FIELDS' in sym.name and sym['st_shndx'] == 17:
            field_syms[sym['st_value']] = (sym.name, sym['st_size'])
    
    results = []
    for sym_off, (name, size) in field_syms.items():
        if size < 8:
            continue
        start_entry = 1 if size > 8 else 0  # skip header for compound fields
        for i in range(start_entry * 8, size, 8):
            raw = data_data[sym_off+i:sym_off+i+8]
            if len(raw) < 8: break
            reg_idx = struct.unpack_from('<H', raw, 0)[0]  # u16, not u32!
            lsb = struct.unpack_from('<H', raw, 4)[0]
            width = struct.unpack_from('<H', raw, 6)[0]
            if width == 0 or width > 16: continue
            hw_addr = get_reg_addr(reg_idx)
            if hw_addr is not None:
                mask = ((1 << width) - 1) << lsb
                results.append((hw_addr, lsb, width, mask, name, reg_idx))
    
    results.sort(key=lambda x: (x[0], x[1]))
    
    with open('field_map.csv', 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['hw_addr_hex','lsb','width','mask_hex','field_name','reg_list_idx'])
        for hw_addr, lsb, width, mask, name, idx in results:
            w.writerow([f'0x{hw_addr:04X}', lsb, width, f'0x{mask:04X}', name, idx])
    
    unique_regs = len(set(r[0] for r in results))
    print(f"Total field entries: {len(results)}, unique registers: {unique_regs}")
    
    # Print key registers relevant to DSA upstreaming
    key_patterns = ['VLAN', 'STP', 'MSTP', 'FID', 'PORT', 'PVID', 'L2_', 'MAC', 
                    'MIB', 'CHIP', 'MODEL', 'RESET', 'CPU', 'INDACC', 'IND_ACC']
    
    print("\nKey registers for DSA driver:")
    seen_regs = set()
    for hw_addr, lsb, width, mask, name, idx in results:
        for pat in key_patterns:
            if pat in name and hw_addr not in seen_regs:
                print(f"  0x{hw_addr:04X}[{lsb}+{width}]  {name}")
                seen_regs.add(hw_addr)
                break

