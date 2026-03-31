# RTL8371C Reverse Engineering Analysis

## Overview

Module: `rtl8366ub-mdio.ko` from GL.iNet Brume (GL-MV1000)
- Kernel: 5.4.281, aarch64
- Module depends on: `swconfig` (old OpenWrt switch framework)
- Actual silicon: **Realtek RTL8371C** (branded as rtl8366ub for historical reasons)

## Files

| File | Description |
|------|-------------|
| `rtl8366ub-mdio.ko` | Original kernel module binary |
| `disasm.txt` | Full llvm-objdump disassembly |
| `symbols.txt` | Symbol table sorted by address |
| `strings.txt` | All strings from the binary |
| `register_fields.txt` | Sorted list of 1592 RTL8371C register field names |
| `reglist.csv` | 1604 non-zero entries from `rtk_rtl8371c_reg_list` (hw_addr per idx) |
| `field_map.csv` | 1624 field entries mapped to hw register addresses |
| `rodata.txt` | Disassembled .rodata and .rodata.str1.8 sections |

## Register Access Protocol

The RTL8371C is accessed over the MDC/MDIO bus using an **indirect register access** protocol layered on top of standard MDIO clause 22 reads/writes.

Set via `rtk_set_mdc_mdio(mdio_bus_ptr, phy_addr)` at module load.

### Read sequence (SMI-over-MDIO)
```
mdiobus_write(bus, phy_addr, 0x1F, 0x000E)  // select indirect access page
mdiobus_write(bus, phy_addr, 0x17, reg_addr) // set target register address
mdiobus_write(bus, phy_addr, 0x15, 0x0001)   // issue READ command
val = mdiobus_read(bus, phy_addr, 0x19)      // read data register
```

### Write sequence
```
mdiobus_write(bus, phy_addr, 0x1F, 0x000E)  // select indirect access page
mdiobus_write(bus, phy_addr, 0x17, reg_addr) // set target register address
mdiobus_write(bus, phy_addr, 0x18, value)    // write data register
mdiobus_write(bus, phy_addr, 0x15, 0x0003)   // issue WRITE command
```

Both `reg_smi_read/write` and `reg_mdcmdio_read/write` converge to this same sequence.
The lock is acquired via `mutex_lock/unlock` on `mdio_bus + 112`.

## Chip Identification

Read via MDIO using the indirect protocol.

Register `0x0004` = MODEL_NAME_ID (full 16-bit chip ID)
- Chip IDs checked in `switch_probe`:
  - `0x8366` = RTL8366 family (with extra version check on ID2)
  - `0x8371` = RTL8371C (sets port_count = 7)

Version check for RTL8366 family (read from a second register):
- Bits [9:13] must equal 21
- Bits [4:8] must equal 2

## Initialization Sequence (`dal_rtl8371c_switch_init`)

Pseudocode based on disassembly at offset 0x11450:

```c
// Phase 1: Find the switch on the MDIO bus
for (port = 0; port < 32; port++) {
    if (!is_valid_port(port)) continue;
    
    // Read chip ID register
    reg_smi_read(unit, 0xA46A, &val);  // OUI/chip type register
    chip_variant = (val >> 8) & 0x7;   // bits [8:10]
    if (chip_variant - 3 & ~0x2) {     // only variants 3 and 5 valid
        // not this chip, try next port
        continue;
    }
    
    // Trigger chip init
    reg_smi_write(unit, 0xB820, 16);   // write 0x10 to init trigger
    
    // Wait for init done (poll bit 6, timeout=200)
    for (i = 0; i < 200; i++) {
        reg_smi_read(unit, 0xB800, &val);
        if (val & (1 << 6)) break;      // init complete
    }
    // timeout → return RT_ERR_TIMEOUT (10)
    break;
}

// Phase 2: SERDES/port init
reg_smi_write(unit, 0x01DE, 0xA5);     // magic init byte
for (port = 0; port < 32; port++) {
    // per-port SGMII/SERDES setup
    reg_smi_write(unit, 0xBCC2, 1);    // enable something per port
}

// Phase 3: Per-port config from table
// Writes entries from a 10-entry table (80 bytes) to each port
// Table entries: {reg_addr, value} pairs
// Applies mask 0xFFFFE0FF and sets bits 0x1000 on reg 0xA87E per port

// Phase 4: PHY init
reg_smi_write(unit, 0xB87C, 0x84F8);  // 34040
reg_smi_write(unit, 0xB87E, 0x031E);  // 798

// Phase 5: More port init (similar loop structure)
for (port = 0; port < 32; port++) {
    reg_smi_write(unit, 0xB87C, 0x8500 | port_bits);  // port-specific PHY config
    reg_smi_write(unit, 0xB87E, 0x031E);
    reg_smi_write(unit, 0xB800, 0);   // clear status
}
```

### Key Init Registers (direct addresses, not via reg_list)
| Register | Value | Purpose |
|----------|-------|---------|
| 0xA46A   | read  | Chip variant ID (bits [8:10]: 3 or 5 = valid) |
| 0xB820   | 0x10  | Chip init trigger |
| 0xB800   | read  | Init status (poll bit 6 = done) |
| 0x01DE   | 0xA5  | Magic init sequence value |
| 0xBCC2   | 0x01  | Per-port enable |
| 0xA87E   | r/m/w | SGMII config (mask 0xFFFFE0FF, set 0x1000) |
| 0xB87C   | 0x84F8 | PHY init value 1 |
| 0xB87E   | 0x031E | PHY init value 2 |

## Register Address Map

Decoded from `rtk_rtl8371c_reg_list` (in `.data` at offset 0x1608, 51328 bytes).

- Format: 3208 slots of 16 bytes each, `u16 hw_addr` at offset 0 per slot
- 1604 non-zero entries (gaps = registers not present in this variant)
- Address range: 0x0004 – 0x6604

### Register Layout Summary

Field struct format (8 bytes per sub-field):
```c
struct rtk_regField {
    uint16_t reg_list_idx;  // index into rtk_rtl8371c_reg_list (stride=16)
    uint16_t lsb;           // LSB position within the 16-bit register
    uint16_t unknown;       // possibly bit stride for array fields
    uint16_t width;         // bit width of this field
};
```

### Selected Key Registers

| HW Addr | Field | Description |
|---------|-------|-------------|
| 0x0004  | MODEL_NAME_ID | Full 16-bit chip model ID |
| 0x0006-0x000C | MODEL_NAME_INFO | Compound chip model info |
| 0x000A  | CHIP_MODE_INFO | Chip operating mode |
| 0x000C  | RTL8371C_VLAN_TBL | VLAN table entry |
| 0x000E  | CHIP_RL_INFO | Chip release info |
| 0x0132-0x0136 | CFG_GPHY_RESET | PHY reset control |
| 0x09C2  | MIB_ADR | MIB counter address |
| 0x09C4-0x09E0 | MIB_CMD_REG | MIB command register fields |

## Switch MAC Address Registers

`dal_rtl8371c_switch_mac_get/set` uses 3 consecutive 16-bit registers:
- Accessed via table read at "page" 0x037E (894), registers 0x07C2, 0x07C3, 0x07C4 (1986-1988)
- Each stores 2 bytes of the 6-byte MAC, byte-swapped via `rev16`

## Port Topology

- 7 ports total (set in switch_probe when chip ID = 0x8371)
- Port types detected via: `isUtpPort`, `isSgmiiPort`, `isComboPort`, `isHsgPort`, `isUsxgPort`, `isExtPort`, `isCPUPort`, `isPtpPort`
- Port map functions: `portmask_P2L_get`, `portmask_L2P_get`, `port_P2L_get`, `port_L2P_get`
- CPU port: `rtksw_cpu_tagPort_get/set`, `rtksw_cpu_enable_get/set`
- CPU tag length and position configurable

## IRQ Support

- `rtl8366ub_irq_enable` / `rtl8366ub_irq_worker`
- Uses interrupt status registers: `rtksw_int_status_get/set`, `rtksw_int_control_get/set`, `rtksw_int_polarity_get/set`, `rtksw_int_advanceInfo_get`

## Protocol Support Summary

Based on `rtksw_*` function names present in the module:

| Feature | Functions |
|---------|-----------|
| VLAN | get/set/init/reset, tagMode, portPvid, portAcceptFrameType, portIgrFilter, egrFilter, mbrCfg, protoAndPortBased, transparent, keep, stg, portFid, UntagDscpPriority, realKeepRemark |
| STP/MSTP | mstpState_get/set |
| Port isolation | isolation_get/set |
| PHY control | autoNego, forceMode, phyStatus, phyReg, phyOCPReg, phyMdx, phyTestMode, phyGreenEthernet, phyLinkDownPowerSaving, phyMdxStatus, phyEnableAll, phyComboPortMedia |
| MAC | macForceLink, macForceLinkExt, macStatus, macLocalLoopback |
| Port config | adminEnable, backpressure, maxPacketLength, rgmiiDelay, efid, autoDos |
| SerDes | sgmiiNway, sgmiiLinkStatus, serdesPolarity, serdesReg, sds_reset, fiberAbility, fiberAbilityExt |
| MIB counters | stat_port_get/reset, stat_global_get/reset/getAll, stat_logging |
| CPU | tagPort, awarePort, tagPosition, tagLength, acceptLength, priRemap, enable |
| Green Ethernet | greenEthernet_get/set |
| RTCT (cable test) | rtctEnable/Disable, rtctResult |
| RLDP | (loop detection protocol) |
| DoS protection | autoDos_get/set |
| PTP | isPtpPort |
| WAN | rtl8366ub_wan_status_update (GL.iNet specific) |

## Upstreaming Plan

The RTL8371C driver should be added to `drivers/net/dsa/realtek/` using the existing `rtl8366rb` as a template.

Key differences from RTL8366RB:
1. **More ports**: 7 total (RTL8366RB has 6)
2. **SerDes/SGMII ports**: RTL8371C has SGMII, USXG, HSG port types
3. **Same register protocol**: SMI-over-MDIO (identical to RTL8366RB)
4. **swconfig → DSA**: Must be rewritten for DSA (kernel 5.4+ mainline requirement)

Reference:
- Existing mainline driver: `drivers/net/dsa/realtek/rtl8366rb.c`
- RTL8366RB ops: `drivers/net/dsa/realtek/realtek.h`
- SMI protocol: `drivers/net/dsa/realtek/realtek-mdio.c` (or `realtek-smi.c`)
