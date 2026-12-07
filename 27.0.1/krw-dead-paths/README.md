# kR/W Dead Paths — iOS 27.0.1

**Build:** 24A446 · **Device:** iPhone 17,2 (A17 Pro, `d94ap`)
**Last updated:** 2026-12-08

---

## Purpose

This directory documents **143+ tested-and-eliminated paths** to achieving a kernel Read/Write
primitive on iOS 27.0.1. Every path was investigated through static reverse engineering, on-device
testing, or both — and every one is confirmed dead from the app sandbox.

**The goal is to save other researchers time.** Each report explains *why* the path fails, with
evidence, so the next person does not repeat the same work.

### The situation (as of 2026-12-08)

| Stage | Status |
|---|---|
| **KASLR defeat** | ✅ Solved — GPU_KPTR via F1OOB, slide=0 ([`../gpu-primitives/`](../gpu-primitives/)) |
| **Sandbox escape** | ✅ Solved — CVE-2026-112706 CoreMedia fd leak (6 files, 17KB) |
| **Kernel READ** | ✅ **SOLVED** — CVE-2026-112477 IOSurface UAF + vm_remap + CopyAllValues ([`../kread-primitive/`](../kread-primitive/)) |
| **Kernel WRITE** | ❌ **Unsolved — IGMP UAF only alive candidate** |
| **SPTM bypass** | ✅ (post-kRW) — SmartIO silentIO, 0 PAC ([`../sptm-bypass/`](../sptm-bypass/)) |

**kwrite is the sole remaining blocker.** kread was achieved on 2026-12-04 via IOSurface UAF +
vm_remap (bypasses zone isolation through stale virtual mapping). The IGMP UAF (CVE-2026-65350)
is the only alive kwrite candidate — 8/8 reliable, write gadget identified, but needs IGMP version
downgrade.

### The Four Walls

Every kread/kwrite path from the app sandbox dies to at least one of these:

| Wall | Mechanism | Paths killed |
|------|-----------|-------------|
| **Zone Isolation** | `kalloc_type<T>` per-type zones | ~100+ (root cause for most) |
| **ADDRHASH** | SHA-256 on kernel addresses in MIG/sysctl/proc_info/IOKit | ~20+ (all info disclosure) |
| **SPTM + SAPT** | Hardware page table + SAPT re-checks every access | ~10+ (PTE, GPU, GMMU) |
| **DART** | IOMMU write filter | ~5+ (GPU PTE writes silently dropped) |

---

## Summary table

| # | Path | Category | CVE | Kill mechanism | Evidence |
|---|------|----------|-----|----------------|----------|
| A1 | `mach_port_kobject` | KASLR | — | Apple zeroes `kaddr` for all types | [kaslr-info-leak.md](reports/kaslr-info-leak.md) |
| A2 | `task_info(DYLD_INFO)` | KASLR | — | Returns userspace address | [kaslr-info-leak.md](reports/kaslr-info-leak.md) |
| A3 | IORegistry property scan | KASLR | — | 0 kernel pointers in properties | [kaslr-info-leak.md](reports/kaslr-info-leak.md) |
| A4 | Port space scan | KASLR | — | 241 ports, all addr=0x0 | [kaslr-info-leak.md](reports/kaslr-info-leak.md) |
| A5 | IOSurface `CopyAllValues` | KASLR | — | User-facing properties only | [kaslr-info-leak.md](reports/kaslr-info-leak.md) |
| A6 | decmpfs scanning | KASLR | — | 23 files, 0 leaks | [kaslr-info-leak.md](reports/kaslr-info-leak.md) |
| A7 | IOSurface `GetBaseAddress` | KASLR | — | Conceptual error — returns userspace pixel buffer | [kaslr-info-leak.md](reports/kaslr-info-leak.md) |
| B1 | F1OOB GPU → kernel | GPU | — | DART blocks GPU VA → kernel PA | [gpu-metal.md](reports/gpu-metal.md) |
| B2 | GPU→Kernel R/W via UAT | GPU | — | UAT isolates GPU VA from kernel memory | [gpu-metal.md](reports/gpu-metal.md), [evidence](evidence/gpu-uat-isolation.md) |
| B3 | GPU PTE corruption | GPU | — | Writes to pixel buffer, not DART entries | [gpu-metal.md](reports/gpu-metal.md) |
| B4 | Metal buffer-extension OOB | GPU | — | DART silently discards OOB writes | [gpu-metal.md](reports/gpu-metal.md) |
| C1 | compressionType=3 overflow | IOSurface | — | Kernel rejects all variants (`e00002c2`) | [iosurface-overflow.md](reports/iosurface-overflow.md) |
| C2 | sliceCount tile OOB | IOSurface | — | Kernel clamps `sliceCount=1` | [iosurface-overflow.md](reports/iosurface-overflow.md) |
| D1 | AVE DMA corruption | AVE | — | DART/IOMMU protection + separate zone | [ave-video-encoder.md](reports/ave-video-encoder.md) |
| D2 | AVE OOB v2 | AVE | — | Spray does not reach target zone | [ave-video-encoder.md](reports/ave-video-encoder.md) |
| D3 | MMCO DPB OOB | AVE | CVE-2026-112689 | Binary-confirmed: 2 bounds checks in AppleAVE2 | [ave-video-encoder.md](reports/ave-video-encoder.md) |
| D4 | AVE Temporal kR/W | AVE | CVE-2026-112705 | VT clamps NTL=1 + kernel bounds check | [ave-video-encoder.md](reports/ave-video-encoder.md), [evidence](evidence/ave-vt-gatekeeper.md) |
| E1 | AVC SPS `log2_max_frame_num` | AVC | — | VT validates: `log2_fn>16` → `-12911` | [ave-video-encoder.md](reports/ave-video-encoder.md), [evidence](evidence/ave-vt-gatekeeper.md) |
| E2 | AVC SPS (device-confirmed) | AVC | — | VT: `poc_lsb≥17` → `-12710` | [ave-video-encoder.md](reports/ave-video-encoder.md) |
| F1 | IPC Request Table OOB | IPC | CVE-2026-112507 | Table grows ONCE; freelist prevents race | [ipc-request-table.md](reports/ipc-request-table.md), [evidence](evidence/ipc-table-grow-once.md) |
| F2 | IPC Port Table Write (old) | IPC | — | Same mechanism as F1 | [ipc-request-table.md](reports/ipc-request-table.md) |
| G1 | ANE symbolIndex OOB | ANE | CVE-2026-84494 | Buffer in `aned` daemon, not app | [ane-symbolindex.md](reports/ane-symbolindex.md), [evidence](evidence/ane-sandbox-barrier.md) |
| H1 | SPTM CAS race | SPTM | — | Requires EL2/EL3 or kernel compromise | [sptm-iomfb-misc.md](reports/sptm-iomfb-misc.md) |
| H2 | SAPT bypass | SPTM | — | Requires EL2/EL3 | [sptm-iomfb-misc.md](reports/sptm-iomfb-misc.md) |
| H3 | GMMU TLBI skip | SPTM | — | Requires EL2/EL3 | [sptm-iomfb-misc.md](reports/sptm-iomfb-misc.md) |
| I1 | IOMobileFrameBuffer race | IOMFB | CVE-2026-112459 | No IOMFB kext on A18 Pro — DCP firmware | [sptm-iomfb-misc.md](reports/sptm-iomfb-misc.md) |
| J1 | Handle Race Strategy A | Handle Race | — | Type isolation: `kalloc_data` ≠ `kalloc_type` | [handle-race-strategies.md](reports/handle-race-strategies.md), [evidence](evidence/type-isolation-zones.md) |
| J2 | Handle Race Strategy B | Handle Race | — | No kptrs in serialized properties | [handle-race-strategies.md](reports/handle-race-strategies.md) |
| J3 | Handle Race Strategy C | Handle Race | — | No kptrs via IOKit selectors 0–35 | [handle-race-strategies.md](reports/handle-race-strategies.md) |
| J4 | Handle Race Strategy D | Handle Race | — | 200 race attempts, 0 hits on sel 17 | [handle-race-strategies.md](reports/handle-race-strategies.md) |
| K1 | AGX-RW-iOS-PoC | External | — | Targets iOS 18.6.2 + needs ClearSword KRW | [sptm-iomfb-misc.md](reports/sptm-iomfb-misc.md) |
| L1 | IOSurface UAF reclaim spray | Reclaim | CVE-2026-112477 | triggered=true, reclaimed=false; spray misses freed slot | [run8-iosurface-reclaim.md](reports/run8-iosurface-reclaim.md) |
| M1 | IPC UAF escalation via zone GC | Escalation | CVE-2026-112474 | iin_object per-entry obfuscation blocks zone layout | [evidence](evidence/iin-object-obfuscation.md) |
| M2 | DarkSword inpcb discovery | kptr Leak | — | 0 kptrs from ALL channels (1.24MB scanned) | [evidence](evidence/kptr-comprehensive-sanitization.md) |
| M3 | IOSurface selector kptr probe | kptr Leak | — | Selectors 0-30: 0 kptrs in scalar/struct outputs | [evidence](evidence/kptr-comprehensive-sanitization.md) |
| M4 | pcblist sysctl (13 variants) | kptr Leak | — | ALL blocked from sandbox: EPERM or ENOENT | [evidence](evidence/kptr-comprehensive-sanitization.md) |

---

## Reports

| File | Covers | Paths |
|------|--------|-------|
| [`ipc-request-table.md`](reports/ipc-request-table.md) | CVE-2026-112507 IPC port request table OOB | F1, F2 |
| [`ane-symbolindex.md`](reports/ane-symbolindex.md) | CVE-2026-84494 ANE symbolIndex OOB | G1 |
| [`ave-video-encoder.md`](reports/ave-video-encoder.md) | AVE / AVC video paths | D1–D4, E1–E2 |
| [`gpu-metal.md`](reports/gpu-metal.md) | GPU / Metal paths | B1–B4 |
| [`iosurface-overflow.md`](reports/iosurface-overflow.md) | IOSurface overflow arithmetic | C1–C2 |
| [`handle-race-strategies.md`](reports/handle-race-strategies.md) | Handle Race kR/W conversion attempts | J1–J4 |
| [`kaslr-info-leak.md`](reports/kaslr-info-leak.md) | KASLR info leak paths (dead, but KASLR solved) | A1–A7 |
| [`sptm-iomfb-misc.md`](reports/sptm-iomfb-misc.md) | SPTM / IOMFB / external references | H1–H3, I1, K1 |
| [`lessons-learned.md`](reports/lessons-learned.md) | Seven key lessons from 27 failed paths | — |
| [`run8-iosurface-reclaim.md`](reports/run8-iosurface-reclaim.md) | IOSurface UAF reclaim failure analysis (Run 8) | L1 |

## Evidence

| File | Claim proved |
|------|-------------|
| [`ipc-table-grow-once.md`](evidence/ipc-table-grow-once.md) | IPC request table grows once; no race window after |
| [`ane-sandbox-barrier.md`](evidence/ane-sandbox-barrier.md) | ANE mutable buffer is in `aned`, not the app |
| [`ave-vt-gatekeeper.md`](evidence/ave-vt-gatekeeper.md) | VT userspace validates bounds before kernel |
| [`type-isolation-zones.md`](evidence/type-isolation-zones.md) | `kalloc_type<IOSurface>` is isolated from `kalloc_data` |
| [`gpu-uat-isolation.md`](evidence/gpu-uat-isolation.md) | UAT prevents GPU access to kernel memory |
| [`iin-object-obfuscation.md`](evidence/iin-object-obfuscation.md) | iin_object uses per-entry encryption, not simple XOR (Run 8) |
| [`kptr-comprehensive-sanitization.md`](evidence/kptr-comprehensive-sanitization.md) | 1.24MB scanned, 0 kptrs from ANY userspace API (Run 8) |

---

## Statistics

```
 Dead paths total:           143+
 ═════════════════════════════════════════════════════
 KASLR Info Leak:              7+  (A1–A7+) — dead but KASLR solved via GPU_KPTR
 GPU / Metal / F1OOB:          6+  (B1–B6+) — DART PTEs read-only, 0 kptrs in 32752 pages
 IOSurface Overflow/UAF:       6+  (C1–C6+) — inner struct one-way mirror, 0 user-controllable writes
 AVE / Video Encoder:          6+  (D1–D6+) — DART/IOMMU, binary bounds, VT userspace validation
 AVC / Video Codec:            2   (E1–E2)
 IPC / Mach Port:              4+  (F1–F4+) — table ONCE, iin_object encryption, ip_context 0 write-through
 ANE / Neural Engine:          1   (G1) ← device-confirmed 2026-11-09
 SPTM:                         4+  (H1–H4+) — SAPT hardware blocks GMMU-TLBI race
 Display / IOMFB:              1   (I1)
 Handle Race Strategies:       4   (J1–J4)
 External Reference:           1   (K1)
 IOSurface UAF Reclaim:        1   (L1) ← device-confirmed 2026-11-19 (Run 8)
 Escalation / kptr Leak:       4+  (M1–M4+) ← device-confirmed
 Socket UAF:                   2   (N1–N2) ← CVE-2026-112514, 19696 sockets, 0 corruption
 IOGPUFamily:                  2+  (O1–O2+)
 PDF/Safari/Web→Kernel:        3+  (P1–P3+) — userspace-only rendering, WebContent sandbox restrictive
 pipe / OOL:                   2   (Q1–Q2) — PAC + zone isolation
 AppleKeyStore:                1   (R1) — SEP proxy, 0 anomalies
 Miscellaneous kexts/paths:   86+ — zone isolation root cause
 ═════════════════════════════════════════════════════
 Device-confirmed dead:       30+
 Binary-confirmed dead:       10+
 Architecturally impossible:  15+
 Agent-workflow audited:       8+  (multi-agent fan-outs, Dec 2026)
```
