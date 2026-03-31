#!/usr/bin/env python3
"""
Decode rtk_rtl8371c_reg_list and correlate with _FIELDS symbols.
Each reg entry is 32 bytes:
  u32 addr      // register address (confirmed by switch_init usage)
  ... (28 more bytes, includes field range, bit width)
"""
import struct
from elftools.elf.elffile import ELFFile

with open('rtl8366ub-mdio.ko', 'rb') as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    symtab = sections['.symtab']
    data_sec = sections['.data']
    rela_data = sections['.rela.data']
    rodata_str = sections['.rodata.str1.8']
    
    data_data = data_sec.data()
    str_data = rodata_str.data()

    def get_str(offset):
        try:
            end = str_data.index(b'\x00', offset)
            return str_data[offset:end].decode('ascii', errors='replace')
        except:
            return ''

    # Find rtk_rtl8371c_reg_list location
    reg_list_sym = None
    field_syms = {}
    
    for sym in symtab.iter_symbols():
        if sym.name == 'rtk_rtl8371c_reg_list':
            reg_list_sym = sym
        elif 'RTL8371C' in sym.name and 'FIELDS' in sym.name:
            # field_syms[data_offset] = name
            if sym['st_shndx'] == 17:  # .data
                field_syms[sym['st_value']] = sym.name

    reg_table_off = reg_list_sym['st_value']
    reg_table_size = reg_list_sym['st_size']
    entry_size = 32
    num_entries = reg_table_size // entry_size
    
    print(f"rtk_rtl8371c_reg_list: off={reg_table_off:#x}, size={reg_table_size:#x}, entries={num_entries}")
    print()
    
    # Decode each reg entry
    # Layout based on reg16_read analysis:
    #   u16  addr       [0:2]  - register address
    #   u16  ???        [2:4]
    #   u16  lsb_min    [8:10] - min field index / lsb
    #   u16  lsb_max    [10:12]
    #   u16  ???        [12:14]
    #   u16  ???        [14:16]
    #   u16  ???        [16:18]
    #   u16  bit_width  [18:20] - total register bit width
    #   (plus possibly pointer fields via relocations)
    
    print(f"{'Idx':>5}  {'Addr':>6}  {'[2]':>6}  {'[4]':>6}  {'[6]':>6}  {'[8]':>6}  {'[10]':>6}  {'[12]':>6}  {'[14]':>6}  {'[16]':>6}  {'[18]':>6}")
    print("-"*100)
    
    for i in range(min(num_entries, 30)):
        off = reg_table_off + i * entry_size
        raw = data_data[off:off+20]
        vals = struct.unpack_from('<10H', raw)  # 10 x u16
        print(f"{i:>5}  0x{vals[0]:04x}  {'%6d'%vals[1]}  {'%6d'%vals[2]}  {'%6d'%vals[3]}  {'%6d'%vals[4]}  {'%6d'%vals[5]}  {'%6d'%vals[6]}  {'%6d'%vals[7]}  {'%6d'%vals[8]}  {'%6d'%vals[9]}")

