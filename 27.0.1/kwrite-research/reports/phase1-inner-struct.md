# Phase 1 — Kernel reads metadata from shared inner struct

**Date:** 2026-12-07
**Build:** iOS 27.0.1 (24A446) · iPhone 17,2 (A18 Pro)

---

## Claim

After achieving kread via CVE-2026-112477 IOSurface UAF + vm_remap, corrupting specific fields
in the IOSurface inner struct (through the stale remap) is **reflected** in userspace API return
values — proving the IOSurface framework reads these fields directly from the shared mapping, not
through an IOKit call.

## Evidence — reflected fields

| Offset | Field | API | Original | Corrupted | Reflected? |
|--------|-------|-----|----------|-----------|------------|
| +0x088 | surfaceID | `IOSurfaceGetID` | 283 | 0xCAFE0002 | ✅ YES |
| +0x090 | allocSize (8B) | `IOSurfaceGetAllocSize` | 65536 | 262144 | ✅ YES |
| +0x098 | width (4B) | `IOSurfaceGetWidth` | 128 | 0xCAFE0000 | ✅ YES |
| +0x0a0 | height (4B) | `IOSurfaceGetHeight` | 128 | 0xCAFE0001 | ✅ YES |
| +0x0a8 | bytesPerRow (4B) | `IOSurfaceGetBytesPerRow` | 256 | 2048 | ✅ YES |

**Mechanism:** The IOSurface userspace library (`IOSurface.framework`) reads dimension fields
directly from the shared inner struct memory mapping. No IOKit trap is involved — the framework
dereferences the mapped pointer. Since we have R/W to this mapping via UAF+remap, we control what
the framework (and anything using these APIs) sees.

## Evidence — NOT reflected fields

| Offset | Field | Observation |
|--------|-------|-------------|
| +0x008 | useCount | Writes do not change `IOSurfaceGetUseCount` return |
| +0x020 | genCounter | Increments independently on each operation |
| +0x0c0 | allocSize copy | Kernel-side copy, not read by framework |

These fields are either maintained by the kernel independently or are kernel-private copies that
the framework does not consult.

## Evidence — pixel buffer OOB already accessible

Without any corruption applied, the pixel buffer virtual mapping extends far beyond `allocSize`:

```
baseAddr  = 0x10c7c0000 (from GetBaseAddress after Lock)
allocSize = 0x10000 (64KB)

Probes WITHOUT corruption:
  base             → readable ✅
  base+alloc       → readable ✅  ← BEYOND allocation
  base+alloc+0x1000→ readable ✅  ← 1 page beyond
  base+alloc×2     → readable ✅  ← 2× beyond
```

The kernel maps a VM region much larger than `allocSize`. Adjacent surfaces' pixel buffers are
accessible without any corruption — this is an inherent property of the mapping, not a bug we
introduced.

After corrupting allocSize (65536 → 262144):
- `IOSurfaceGetAllocSize` returns 262144
- `baseAddr` unchanged — the mapping was already large

## Evidence — CopyAllValues kread from kernel __DATA

Redirecting inner struct +0x058 to `allproc` (0xfffffff00b790280):
- `IOSurfaceCopyAllValues` returned **3 dictionary entries**
- Kernel read from `__DATA` segment confirmed
- Entries: `IOSurfaceName`, `CreationProperties`, `HorizontalDisparityAdjustment`

However, `GetWidth`/`GetHeight` were **NOT affected** by the +0x058 redirect — they read from the
inner struct at +0x098/+0x0a0, not through the +0x058 pointer. The +0x058 redirect affects only
the property dictionary source, not individual dimension fields.

## Annotation

This establishes that we have **read-side control** over what the IOSurface framework reports for
surface dimensions. The question for kwrite is whether the **kernel** ever reads these fields back
from the shared mapping for a write operation (copy, DMA setup, etc.). Phase 2 and the subsequent
4-path audit answer this: **no** — the kernel maintains its own private copies in the C++ object
and never reads back from the shared mapping. See
[`4path-audit.md`](4path-audit.md) and
[`../evidence/inner-struct-layout.md`](../evidence/inner-struct-layout.md).
