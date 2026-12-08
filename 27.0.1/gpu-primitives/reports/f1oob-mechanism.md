# F1OOB — GPU Cross-Object OOB via Integer Overflow

**Build:** 24A446 · **Device:** iPhone 17,2 (A18 Pro, `AGXAcceleratorG17P`)
**Date:** 2026-11-25 · **Status:** ✅ CONFIRMED LIVE

---

## The overflow

IOSurface accepts `compressionType=4` from userspace. The kernel computes per-plane allocation as:

```
total = (dataPerSlice + headerPerSlice) × sliceCount
```

With attacker-controlled parameters:

| Parameter | Value | Note |
|-----------|-------|------|
| compressionType | 4 | accepted by kernel without validation |
| sliceCount | 4 | |
| dataPerSlice | 0x4000 | 16 KiB |
| headerPerSlice | 0x40000000 | 1 GiB |

```
(0x4000 + 0x40000000) × 4 = 0x100010000
```

This exceeds 32 bits. The kernel truncates to `uint32`:

```
0x100010000 & 0xFFFFFFFF = 0x10000  (64 KiB)
```

The kernel allocates a 64 KiB backing buffer, but the GPU's view (via DART mapping) spans far
beyond — the mapping extends to **16× allocSize** (256 KiB for a 16 KiB alloc), giving the GPU
shader access to adjacent objects in physical memory.

## Device results

```
F1 surface: id=214, base=0x1093b4000, alloc=0x10000 (64KB), planes=1
MTLBuffer gpuAddress: 0x10000080000
AGX class: AGXAcceleratorG17P (A18 Pro)
```

**Cross-object hit on `fc=0`:** GPU compute shader wrote marker `0x43434343` at
`gpuAddress + 0x18000` (delta = 0x18000 = 96 KiB beyond allocation). The marker was read back
from the victim Metal buffer in userspace — confirming cross-object OOB.

**Total time:** 160 ms (surface creation + shader dispatch + readback).

## Mapping geometry

| Metric | Value |
|--------|-------|
| allocSize (kernel-reported) | 0x10000 (64 KiB) |
| Actual readable range from GPU | 0x40000 (256 KiB) — 16× allocSize |
| Non-zero pages in OOB region | 4 out of 32,752 scanned |
| Kernel pointers found | **0** |

The 16× ratio means each F1 surface gives OOB access to ~192 KiB of adjacent GPU-mapped memory.
Adjacent objects are other Metal buffers and IOSurface pixel buffers — no kernel data structures
are GPU-mapped on this device.

## Capabilities

| Primitive | Status | Evidence |
|-----------|--------|----------|
| Cross-object OOB write (Metal buffers) | ✅ | marker 0x43434343 at delta=0x18000 |
| Cross-object OOB read | ✅ | victim buffer content readable |
| GPU PTE read | ✅ | PTE values observable at f1+0x300d0 |
| GPU PTE write | ❌ | DART enforces read-only — see [`dart-pte-readonly.md`](dart-pte-readonly.md) |

## Evidence

- [`../evidence/gpu-oob-scan.md`](../evidence/gpu-oob-scan.md) — 32,752-page OOB scan results
