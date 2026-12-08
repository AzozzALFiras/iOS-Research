# SmartIO PAC Instruction Scan — Raw Evidence

**Build:** 24A446 (iOS 27.0.1)
**Binary:** `SmartIOFirmware_ASCv7_27.0.1.macho` (1,196,032 bytes)
**Date:** 2026-12-02

---

## Claim

SmartIO firmware contains **zero** pointer authentication instructions and SPTM has **zero**
dispatch entries for SmartIO, making it a viable post-kR/W SPTM bypass vector.

## Evidence: PAC opcode scan

**Method:** disassemble all 27,232 instructions in the SmartIO Mach-O, grep for every PAC-family
opcode defined in the ARMv8.3-A PAuth extension.

```
Opcode          Hits
──────────────  ────
PACIASP         0
PACIBSP         0
RETAB           0
RETAA           0
PACIZA          0
PACIZB          0
PACDZA          0
PACDZB          0
PACIA   Xd,Xn  0
PACIB   Xd,Xn  0
PACDA   Xd,Xn  0
PACDB   Xd,Xn  0
AUTIA   Xd,Xn  0
AUTIB   Xd,Xn  0
AUTDA   Xd,Xn  0
AUTDB   Xd,Xn  0
AUTIZA          0
AUTIZB          0
AUTDZA          0
AUTDZB          0
XPACI           0
XPACD           0
BLRAA           0
BLRAB           0
BRAA            0
BRAB            0
──────────────  ────
TOTAL           0 / 27,232 instructions
```

**ptrauth string scan:** searched for `__ptrauth`, `ptrauth_`, `__auth_`, `PAC` in string table
and symbol references. **0 matches.**

## Evidence: Architecture header

```
Mach-O header:
  magic:      0xFEEDFACF (64-bit)
  cputype:    CPU_TYPE_ARM64 (0x0100000C)
  cpusubtype: CPU_SUBTYPE_ARM64_ALL (0x00000000)  ← NOT arm64e (0x00000002)
```

The binary is compiled as **arm64**, not **arm64e**. The arm64e subtype (0x02) enables PAC support
in the hardware; plain arm64 does not. This is a deliberate architectural choice — the coprocessor
runs without pointer authentication.

## Evidence: Comparison with main kernelcache

```
Main kernelcache (27.0.1):
  cpusubtype: CPU_SUBTYPE_ARM64E (0x00000002)
  PACIBSP:    ~95% of function prologues
  AUTDA:      used for vtable dispatch, pointer validation
  BLRAA:      used for authenticated indirect calls

SmartIO firmware:
  cpusubtype: CPU_SUBTYPE_ARM64_ALL (0x00000000)
  PACIBSP:    0%
  AUTDA:      0
  BLRAA:      0
```

## Evidence: SPTM dispatch table scan

**Method:** enumerate all peripheral entries in the SPTM dispatch table (the table that maps
hardware DMA engines to SPTM monitoring handlers).

```
Peripheral              SPTM dispatch entries
─────────────────────── ────────────────────
UAT (GPU)               present (multiple)
DART (IOMMU)            present (multiple)
NVME (storage)          present
SART (DMA filter)       present
SHART (secure DMA)      present
HIB (hibernation)       present
SmartIO (ASCv7)         *** 0 entries ***
```

SmartIO's DMA operations are invisible to SPTM.

## Annotation

The combination of zero PAC + zero SPTM monitoring creates a clean escalation path: with kernel R/W,
inject code into SmartIO firmware (no PAC to bypass), then use SmartIO's DMA engine to write to
SPTM-protected pages (no dispatch entries to intercept the writes). This is architecturally
different from the GMMU-TLBI race (which SAPT blocks) — SmartIO's DMA is simply not in SPTM's
monitoring scope.
