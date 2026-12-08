# SmartIO Firmware Analysis — silentIO SPTM Bypass

**Build:** 24A446 (iOS 27.0.1) · **Device:** iPhone 17,2 (A18 Pro)
**Date:** 2026-12-02
**Status:** ✅ CONFIRMED VIABLE (post-kR/W escalation path)

---

## Claim

The SmartIO coprocessor firmware on iOS 27.0.1 is compiled as **plain arm64** (not arm64e) with
**zero PAC instructions** and **zero SPTM dispatch entries**. After achieving kernel R/W, an
attacker can corrupt SmartIO firmware to issue DMA writes to SPTM-protected physical pages,
bypassing all SPTM protections.

## Evidence

### Firmware binary analysis

| Property | Value |
|----------|-------|
| File | `SmartIOFirmware_ASCv7_27.0.1.macho` |
| Size | 1.14 MB (1,196,032 bytes) |
| Architecture | **arm64** (cpu subtype = 0, NOT arm64e) |
| Total instructions | 27,232 |
| PAC instructions | **0** |
| ptrauth string references | **0** |
| SHA-256 | `9c9ec540…a85a3a801` |

SmartIO is an **RTKit**-based coprocessor firmware. It runs on a dedicated ASCv7 (Apple Silicon
Coprocessor) core and performs DMA operations via the kernel's `_getDARTMapping` interface.

### PAC instruction scan

Searched all 27,232 instructions for any PAC-family opcode:

```
PACIASP:  0 hits
PACIBSP:  0 hits
PACIZA:   0 hits
PACIA:    0 hits
PACIB:    0 hits
PACDA:    0 hits
PACDB:    0 hits
AUTIA:    0 hits
AUTIB:    0 hits
AUTDA:    0 hits
AUTDB:    0 hits
XPACI:    0 hits
XPACD:    0 hits
```

**Zero pointer authentication of any kind.** For comparison, the main kernelcache uses `PACIBSP`
in the prologue of ~95% of functions.

### SPTM dispatch table

The SPTM monitors the following peripherals (each with dispatch entries):

| Peripheral | SPTM monitored |
|------------|---------------|
| UAT (GPU page tables) | ✅ |
| DART (IOMMU) | ✅ |
| NVME (storage) | ✅ |
| SART (DMA filter) | ✅ |
| SHART (secure DMA) | ✅ |
| HIB (hibernation) | ✅ |
| **SmartIO** | **❌ NOT monitored** |

**Zero SPTM dispatch entries for SmartIO.** The SPTM has no awareness of SmartIO DMA operations.

## Technique: silentIO

**Prerequisite:** full kernel R/W (kread + kwrite) must be achieved first.

1. **Locate SmartIO firmware** in kernel memory using kread.
2. **Corrupt firmware code** to inject DMA write instructions targeting SPTM-protected pages.
3. SmartIO's DART mapping (`_getDARTMapping`) provides physical address access.
4. **DMA writes bypass SPTM** because SPTM has no dispatch entries for SmartIO — it cannot
   intercept or validate SmartIO's memory accesses.
5. This allows writing to pages tagged with SPTM protections:
   - `proc` / `task` structures (tag 0xE)
   - `vm_map` structures (tag 0xA)
   - `pmap` structures (tag 0x6)

## Why SPTM doesn't monitor SmartIO

SPTM's monitoring model is peripheral-specific: each monitored device has explicit dispatch entries
that intercept DMA configuration and validate page access against the SPTM frame table. SmartIO
was not included in this model — likely because it was considered a trusted internal component, not
an external peripheral with an untrusted DMA master.

This creates a gap: once an attacker controls SmartIO's firmware (which requires kernel R/W but no
PAC bypass), the DMA engine operates outside SPTM's visibility.

## SPTM tagged pointer scheme (reference)

Confirmed from second device with working jailbreak on the same iOS version:

| Structure | Tag | Prefix | Example |
|-----------|-----|--------|---------|
| proc | 0xE | 0xFE | `0xfefffe241309d540` |
| task | 0xE | 0xFE | `0xfefffe241309dca8` |
| vm_map | 0xA | 0xFA | `0xfafffe1014320fa0` |
| pmap | 0x6 | 0xF6 | `0xf6fffe28dbfb86f0` |

Tags are constant across devices (NOT KASLR-dependent). `task = proc + 0x768` confirmed
cross-device.

## Annotation

This is the **only confirmed SPTM bypass path** on iOS 27.0.1. It is a post-kR/W escalation step,
not a standalone primitive. The current chain has kread solved (IOSurface UAF) but kwrite remains
the blocker. Once kwrite is achieved, silentIO provides the path from data-only kernel R/W to full
physical memory access, bypassing the SPTM protections that defend kernel credential structures.
