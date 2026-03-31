#!/usr/bin/env python3
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    symtab = sections['.symtab']
    data_sec = sections['.data']
    data_data = data_sec.data()

    # Get reg list
    for sym in symtab.iter_symbols():
        if sym.name == 'rtk_rtl8371c_reg_list':
            reg_table_off = sym['st_value']
            reg_table_size = sym['st_size']
            break
    
    num_entries = reg_table_size // 32
    
    # Dump ALL register addresses (u16 at offset 0 of each 32-byte entry)
    reg_addrs = []
    for i in range(num_entries):
        off = reg_table_off + i * 32
        addr = struct.unpack_from('<H', data_data, off)[0]
        field_count = struct.unpack_from('<H', data_data, off+4)[0]
        reg_addrs.append((i, addr, field_count))
    
    # Show distribution
    print(f"Total entries: {num_entries}")
    
    # Find entries that match addresses from switch_init
    target_addrs = [0xA46A, 0xB820, 0xB800, 0xBCC2, 0xA87E, 0xB87C, 0xB87E, 0x0BF2, 0x0BCE]
    print("\nSearching for specific addresses:")
    for tgt in target_addrs:
        found = [(i, a, f) for i, a, f in reg_addrs if a == tgt]
        if found:
            print(f"  0x{tgt:04X}: found at index {found[0][0]}")
        else:
            print(f"  0x{tgt:04X}: NOT FOUND")
    
    # Show address ranges
    addrs_only = [a for _, a, _ in reg_addrs]
    print(f"\nAddress range: 0x{min(addrs_only):04X} - 0x{max(addrs_only):04X}")
    
    # Group by high nibble
    from collections import Counter
    groups = Counter(a >> 12 for a in addrs_only)
    print("Distribution by page (high 4 bits of addr):")
    for page, count in sorted(groups.items()):
        print(f"  0x{page:X}xxx: {count} entries")
    
    # Show first and last few
    print("\nFirst 10 entries: idx  addr  field_count")
    for i, a, f in reg_addrs[:10]:
        print(f"  {i:4d}  0x{a:04X}  {f}")
    print("Last 10 entries:")
    for i, a, f in reg_addrs[-10:]:
        print(f"  {i:4d}  0x{a:04X}  {f}")

