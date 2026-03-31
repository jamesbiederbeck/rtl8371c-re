#!/usr/bin/env python3
"""Dump full reg_list with stride=16 — write to file"""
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

    with open('reglist.csv', 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['idx', 'hw_addr_hex', 'hw_addr', 'raw_bytes'])
        for i in range(num_entries):
            off = reg_list_off + i * STRIDE
            raw = data_data[off:off+STRIDE]
            addr = struct.unpack_from('<H', raw, 0)[0]
            if addr != 0:  # skip empty entries
                w.writerow([i, f'0x{addr:04X}', addr, raw.hex()])
    
    non_zero = sum(1 for i in range(num_entries) 
                   if struct.unpack_from('<H', data_data, reg_list_off+i*STRIDE)[0] != 0)
    print(f"Wrote {non_zero} non-zero entries to reglist.csv (of {num_entries} total)")

