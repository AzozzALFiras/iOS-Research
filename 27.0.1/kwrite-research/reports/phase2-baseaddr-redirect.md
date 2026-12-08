# Phase 2 — baseAddr redirect and cross-surface write

**Date:** 2026-12-07
**Build:** iOS 27.0.1 (24A446) · iPhone 17,2 (A18 Pro)

---

## Claim

Corrupting the inner struct's `baseAddr` field (+0x070) redirects `IOSurfaceGetBaseAddress` and
`IOSurfaceLock` behavior, enabling an **arbitrary userspace write redirect** between surfaces.
This is a userspace-to-userspace primitive, not a kernel write.

## Evidence — baseAddr redirect (P3)

```
Setup:
  surf[0].inner+0x070 ← surf[1]'s pixel buffer address

Result:
  IOSurfaceLock(surf[0], kIOSurfaceLockWrite) → returns surf[1]'s base address
  Write 0xCAFEBABE through surf[0] → visible at surf[1]'s pixel buffer
```

**Mechanism:** `IOSurfaceGetBaseAddress` reads `baseAddr` directly from the shared inner struct at
+0x070. Since we control the remap, we can point surf[0]'s baseAddr at any userspace address. The
Lock call returns this redirected address, and writes go there.

This is an **arbitrary userspace write redirect**, not kernel write — the kernel is not involved in
the data copy after Lock returns the base address.

## Evidence — cross-surface write via OOB (P2)

Pixel buffers are allocated contiguously:

```
surf[0] = 0x1123f4000
surf[1] = 0x1123f8000
delta   = 0x4000 = allocSize (16KB, 64×64 BGRA)
```

Writing at `surf[0]+16384` (one allocSize beyond) appears at `surf[1]+0`. No corruption needed —
the VM mapping is inherently larger than `allocSize`.

## Evidence — surface density on remap page (P1)

- 32 independent surfaces fit on one remap page
- Inner struct spacing = 0x1C0 (448 bytes)
- Each surface has a unique kernel pointer at +0x058
- Independent corruption confirmed: modifying surf[0].width leaves surf[1] unaffected

## Evidence — mapping size (P6)

```
alloc = 16KB (64×64 BGRA)
base+0x40000 accessible → 256KB mapping for 16KB alloc → 16× ratio
4 non-zero pages in OOB region
0 kernel pointers in OOB region (all userspace data)
```

## Evidence — CopyAllValues NOT useful for kread64 (P5)

Regardless of where +0x058 is redirected:
- CopyAllValues always returns the same 3 entries: `IOSurfaceName`, `CreationProperties`,
  `HorizontalDisparityAdjustment`
- These are the surface's OWN properties, not raw data from the redirect target
- CopyAllValues reads the property *dictionary* from wherever +0x058 points, but the dict IS the
  surface's props — not arbitrary memory

## Evidence — bytesPerRow OOB caveat (P4)

After corrupting bytesPerRow (256 → 512) and doing Lock(write)+write+Unlock:
- 16 bytes changed at `base+0x4000`

**CAVEAT:** The test code writes at `base + row × big_bpr` itself — the observed change could be
OUR write through the extended mapping (which we proved is 16× allocSize), NOT a kernel-side copy
using the corrupted stride. Phase 3 isolation (write only within bounds, corrupt stride, Unlock,
check OOB) was designed but superseded by the 4-path audit proving the kernel never reads
bytesPerRow from the shared struct.

## Annotation

The baseAddr redirect is a powerful **userspace** primitive but does not cross the user/kernel
boundary. The kernel's IOSurface Lock/Unlock path only increments `use_count` via atomic CAS on
`inner+0x018` and sends notification `0x8521000C` — it does NOT create mappings or perform copies
using the shared struct's metadata. See [`4path-audit.md`](4path-audit.md) for the definitive proof
that no kernel write path exists through the inner struct.
