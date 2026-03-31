#!/usr/bin/env python3
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    
    print("All sections:")
    for i, s in enumerate(elf.iter_sections()):
        print(f"  [{i:2d}] {s.name!r:30} size={s.data_size:#x} type={s['sh_type']}")
    print()
    
    # Find which section contains RTL8371C
    for s in elf.iter_sections():
        if s.data_size > 0:
            try:
                d = s.data()
                if b'RTL8371C' in d:
                    idx = d.index(b'RTL8371C')
                    print(f"Section {s.name!r} contains RTL8371C at offset {idx:#x}")
                    print(f"  Context: {d[idx:idx+60]!r}")
            except:
                pass

