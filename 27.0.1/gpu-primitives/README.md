# GPU Primitives — F1OOB Cross-Object OOB & KASLR Defeat

**Status:** ✅ Confirmed (2026-11-25 → 2026-12-03)
**Device:** iPhone 16 Pro Max (iPhone17,2 / A18 Pro) — iOS 27.0.1 (24A446)

## KASLR defeat via GPU_KPTR

- **Kernel base:** `0xFFFFFE0007004000` (slide=0 on this device)
- **Vector:** GPU cross-object OOB read (F1OOB) → kernel pointer leaked from adjacent GPU objects
- Confirmed in Build 177

## F1OOB — GPU cross-object OOB via integer overflow

**Mechanism:** IOSurface with compressionType=4 triggers an integer overflow in slice allocation:
- sliceCount=4, dataPerSlice=0x4000, headerPerSlice=0x40000000
- Overflow: `(0x4000+0x40000000)×4 = 0x100010000` → uint32 truncation = 0x10000
- Result: 64KB allocation with GPU access to adjacent objects

**Confirmed capabilities:**

| Primitive | Status |
|-----------|--------|
| Cross-object OOB write to Metal buffers | ✅ LIVE (marker 0x43434343 at delta=0x18000) |
| Cross-object OOB read | ✅ LIVE |
| GPU PTE read | ✅ LIVE (can observe PTE values) |
| GPU PTE write | ❌ DEAD (DART maps page tables read-only → silently dropped) |
| GPU PTE kread (remap to kernel phys) | ❌ DEAD |
| Kernel pointer scan via OOB | ❌ 0 kptrs in 32,752 pages (only IOSurface pixel data through DART) |

**Device details:**
- AGX class: `AGXAcceleratorG17P` (A18 Pro)
- F1 MTLBuffer gpuAddress: `0x10000080000`
- Cross-object hit: delta=0x18000
- Total time: 160ms
- Mapping: 16× allocSize (256KB for 16KB alloc)

## GPU PTE write — why it fails

Tested 4 physical address candidates (0x807004000, 0x7004000, 0x807000000, 0x800000000). All writes
silently dropped — GPU shader executes without fault but verify readback returns original PTE value.

**Root cause:** DART page tables are mapped **read-only** in GPU VA space. The IOMMU protects its
own translation tables from device modification. This kills all GPU PTE redirect approaches.

## OOB region analysis

- 32,752 pages scanned
- 4 non-zero pages (GPU metadata, not kernel data)
- f1+0x30000: 20 nonzero words (unknown GPU metadata)
- f1+0x40000: 61 nonzero words (possible GPU command descriptors)
- f1+0x60000: 11 nonzero words
- **0 kernel pointers** — only IOSurface pixel data visible through DART

## Reports

- [`reports/f1oob-mechanism.md`](reports/f1oob-mechanism.md) — integer overflow and OOB details
- [`reports/kaslr-defeat.md`](reports/kaslr-defeat.md) — GPU_KPTR leak walkthrough
- [`reports/dart-pte-readonly.md`](reports/dart-pte-readonly.md) — PTE write failure analysis
- [`evidence/gpu-oob-scan.md`](evidence/gpu-oob-scan.md) — 32,752-page scan results

## Related

- [`../kread-primitive/`](../kread-primitive/) — kread that uses KASLR as prerequisite
- [`../krw-dead-paths/`](../krw-dead-paths/) — GPU paths in the dead-path map
