# SPTM Bypass — SmartIO (silentIO) DMA Attack

**Status:** ✅ CONFIRMED VIABLE (post-kRW) (2026-12-02)
**Device:** iPhone 16 Pro Max (iPhone17,2 / A18 Pro) — iOS 27.0.1 (24A446)

## SmartIO firmware analysis

| Metric | Value |
|--------|-------|
| File | SmartIOFirmware_ASCv7_27.0.1.macho (1.14 MB) |
| Architecture | **arm64** (cpusubtype=0, NOT arm64e) |
| PAC instructions | **0** out of 27,232 instructions |
| ptrauth strings | **0** |
| SPTM dispatch entries for SmartIO | **0** |

SmartIO runs RTKit firmware with DMA via `_getDARTMapping` (in kernel). SPTM monitors
UAT/DART/NVME/SART/SHART/HIB — but **NOT SmartIO**.

## The technique (silentIO)

With kernel R/W achieved:
1. Corrupt SmartIO firmware → inject DMA instructions
2. SmartIO DMA writes to SPTM-protected physical pages
3. This bypasses ALL SPTM protections for tagged pointers:
   - proc/task (tag 0xE)
   - vm_map (tag 0xA)
   - pmap (tag 0x6)

## SPTM tagged pointer scheme (confirmed)

| Structure | Tag | Address Prefix | Example |
|-----------|-----|----------------|---------|
| proc | 0xE | 0xFE | 0xfefffe241309d540 |
| task | 0xE | 0xFE | 0xfefffe241309dca8 |
| vm_map | 0xA | 0xFA | 0xfafffe1014320fa0 |
| pmap | 0x6 | 0xF6 | 0xf6fffe28dbfb86f0 |

Tags are constant across devices (NOT KASLR-dependent). Confirmed from second device with working
jailbreak on same iOS version. `task = proc + 0x768` confirmed cross-device.

## GMMU-TLBI race — alternative SPTM bypass (DEAD)

The GMMU-TLBI race was tested as an alternative SPTM bypass:
- Race **93.75% reliable** (30/32 hit)
- But **SAPT is a hardware check independent of TLB** — blocks ALL stale reads
- Warmup disproved TLB-cached SAPT hypothesis
- 3 runs (v1: miss, v2: hit+SAPT blocks, v3: warmup+SAPT blocks)

The GMMU-TLBI fix (Dekker lock + MMIO readback, ~0x1A4 bytes per function, 24 `dmb ish` barriers)
confirms the bug is real. SAPT prevents exploitation.

## Prerequisite

**Full kernel R/W (kread + kwrite) must be achieved FIRST.** This is the post-kR/W escalation step,
not a standalone primitive.

Current chain status:
- kread: ✅ (IOSurface UAF + vm_remap + CopyAllValues)
- kwrite: ❌ BLOCKER (IGMP UAF is the only alive candidate)

## Reports

- [`reports/smartio-analysis.md`](reports/smartio-analysis.md) — firmware analysis details
- [`reports/gmmu-tlbi-device-test.md`](reports/gmmu-tlbi-device-test.md) — SAPT blocking results
- [`evidence/smartio-pac-scan.md`](evidence/smartio-pac-scan.md) — 0/27232 PAC instruction scan

## Related

- [`../sptm/`](../sptm/) — SPTM architecture and GL1 attack surface
- [`../kread-primitive/`](../kread-primitive/) — existing kread (prerequisite)
- [`../kwrite-research/`](../kwrite-research/) — kwrite investigation (blocker)
