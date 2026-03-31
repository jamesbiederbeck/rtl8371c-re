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
            return ''

    symtab = elf.get_section(rela_rodata['sh_link'])
    
    # Collect all relocations with their target strings
    relocs = []
    for rel in rela_rodata.iter_relocations():
        sym = symtab.get_symbol(rel['r_info_sym'])
        s = get_str(rel['r_addend']) if rel['r_addend'] < len(str_data) else ''
        relocs.append((rel['r_offset'], rel['r_addend'], s))
    
    # Find RTL8371C field entries
    print("Register field entries (RTL8371C_FIELDS):")
    print(f"{'Off':>8}  {'Raw 8B Before':>20}  {'Addr':>6}  {'LSB':>4}  {'Len':>4}  Name")
    print("-"*90)
    for off, add, name in relocs:
        if 'RTL8371C' not in name:
            continue
        # The struct might have the reg addr + bit info in the 8 bytes before the ptr
        if off >= 8:
            raw = rodata_data[off-8:off]
            # Try layout: u32 addr, u8 lsb, u8 len, u16 pad  (8 bytes)
            addr = struct.unpack_from('<H', raw, 0)[0]   # lower 16 bits = reg addr
            lsb  = raw[4]
            blen = raw[5]
            # Also try u32 addr, u32 bits_packed
            addr2 = struct.unpack_from('<I', raw, 0)[0]
            bits = struct.unpack_from('<I', raw, 4)[0]
            lsb2 = bits & 0x1f
            len2 = (bits >> 8) & 0x1f
            raw_hex = raw.hex()
            print(f"{off:>#8x}  {raw_hex:>20}  0x{addr:04x}  {lsb:>4}  {blen:>4}  {name}")
    
