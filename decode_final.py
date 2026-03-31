#!/usr/bin/env python3
"""
Try stride=16 for reg_list and verify against known field data.
Also dump the complete register map to a CSV.
"""
import struct, csv
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    symtab = sections['.symtab']
    data_sec = sections['.data']
    data_data = data_sec.data()

    # Get reg_list location
    for sym in symtab.iter_symbols():
        if sym.name == 'rtk_rtl8371c_reg_list':
            reg_list_off = sym['st_value']
            reg_list_size = sym['st_size']
            break
    
    # Try stride=16: 51328/16 = 3208 entries
    STRIDE = 16
    num_entries = reg_list_size // STRIDE
    
    def get_reg_addr_s16(idx):
        if idx >= num_entries: return None
        off = reg_list_off + idx * STRIDE
        return struct.unpack_from('<H', data_data, off)[0]
    
    def get_reg_addr_s32(idx):
        if idx*2 >= num_entries: return None  # stride=32 → 1604 entries
        off = reg_list_off + idx * 32
        return struct.unpack_from('<H', data_data, off)[0]
    
    # Test with known data points
    print("Stride=16 test:")
    print(f"  idx=0  → 0x{get_reg_addr_s16(0):04X}  (expected 0x0004)")
    print(f"  idx=10 → 0x{get_reg_addr_s16(10):04X}  (CHIP_RL_INFO)")
    print(f"  idx=3021 → 0x{get_reg_addr_s16(3021):04X}  (RLDP_LOOP_PORT)")
    
    print("\nStride=32 test:")
    print(f"  idx=0  → 0x{get_reg_addr_s32(0):04X}  (expected 0x0004)")
    print(f"  idx=10 → 0x{get_reg_addr_s32(10):04X}  (CHIP_RL_INFO)")
    
    # Also test INDACC_CTRL which has 0x07F0 entry:
    print(f"\n  INDACC_CTRL has reg_idx=0x07F0=2032:")
    print(f"  Stride=16: idx=2032 → 0x{get_reg_addr_s16(2032):04X}")
    
    # Build complete map: field_name → (hw_addr, lsb, width)
    field_syms = {}
    for sym in symtab.iter_symbols():
        if 'RTL8371C' in sym.name and 'FIELDS' in sym.name and sym['st_shndx'] == 17:
            field_syms[sym['st_value']] = (sym.name, sym['st_size'])
    
    results = []
    for sym_off, (name, size) in field_syms.items():
        if size < 8:
            continue
        # Process each 8-byte sub-entry
        for i in range(0, size, 8):
            raw = data_data[sym_off+i:sym_off+i+8]
            if len(raw) < 8:
                break
            reg_idx = struct.unpack_from('<I', raw, 0)[0]
            lsb = struct.unpack_from('<H', raw, 4)[0]
            width = struct.unpack_from('<H', raw, 6)[0]
            
            # Skip header entries (size>8 fields have a header at idx 0 with count info)
            if size > 8 and i == 0:
                # This appears to be a count/meta entry, skip
                continue
            
            hw_addr = get_reg_addr_s16(reg_idx)
            if hw_addr is not None and width > 0 and width <= 16:
                results.append((hw_addr, lsb, width, name, reg_idx))
    
    results.sort(key=lambda x: (x[0], x[1]))
    
    print(f"\nTotal decoded fields: {len(results)}")
    
    # Sample - check for known registers
    print("\nSample (first 20 valid entries):")
    count = 0
    for hw_addr, lsb, width, name, idx in results:
        if count >= 20: break
        print(f"  0x{hw_addr:04X}[{lsb:2d}+{width:2d}] (idx={idx:4d}) {name}")
        count += 1
    
    # Write CSV
    with open('register_map.csv', 'w', newline='') as csvf:
        w = csv.writer(csvf)
        w.writerow(['hw_addr_hex', 'hw_addr', 'lsb', 'width', 'mask_hex', 'field_name', 'reg_list_idx'])
        for hw_addr, lsb, width, name, idx in results:
            mask = ((1 << width) - 1) << lsb
            w.writerow([f'0x{hw_addr:04X}', hw_addr, lsb, width, f'0x{mask:04X}', name, idx])
    
    print(f"\nWrote {len(results)} entries to register_map.csv")
    
    # Write sorted unique register addresses
    unique_addrs = sorted(set(r[0] for r in results))
    print(f"Unique registers: {len(unique_addrs)}")
    print(f"Address range: 0x{min(unique_addrs):04X} - 0x{max(unique_addrs):04X}")

