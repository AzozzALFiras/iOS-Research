# IOSurface Inner Struct & C++ Object Layout

**Build:** iOS 27.0.1 (24A446) · iPhone 17,2 (A18 Pro)
**Kext:** `com.apple.iokit.IOSurface` (stripped arm64e)

---

## Inner struct (shared mapping) — ONE-WAY MIRROR

The sync function at `0xfffffff00a3390a8` uses a **22-bit bitmask** to selectively copy fields
FROM the C++ kernel object TO the inner struct. The kernel has **ZERO reads** of dimension/size
fields back from the shared mapping.

**Verification:** 53,639 instructions scanned in the IOSurface kext:
- 15 reads of allocSize → all from C++ `+0x090`
- 2 reads of bytesPerRow → all from C++ `+0x068`
- 0 reads from shared mapping offsets for any size/dimension field

```
+0x000 - 0x00B : Header / magic / type info
+0x00C         : Status counter (uint32) — kernel R/W
+0x010         : Status counter (uint32) — kernel R/W
+0x018         : Atomic use_count (lower32) + seed (upper32) — CAS ops (Lock/Unlock)
+0x020         : Operation status flags — self-contained ORR/ADD/STR
+0x024         : Operation flags — branch selection, all branches read from C++ private fields
+0x028         : 'MUTZ' magic marker
+0x034 - 0x0B6 : Display metadata block (~130 bytes)
+0x050         : 0xFFFFFFFFFFFFFFFF sentinel
+0x058         : Kernel physmap VA back-pointer — kread oracle (CopyAllValues reads through it)
                 NEVER WRITTEN THROUGH. Per-surface, non-PAC.
+0x060         : 'MUTZMUTZ' magic marker
+0x070         : Pixel buffer BASE ADDRESS (userspace ptr, e.g. 0x10c7c0000)
                 Redirectable → arbitrary userspace write redirect (NOT kernel write)
+0x078         : props_buf_ptr (userspace ptr)
+0x080         : userspace ptr
+0x088         : surfaceID (uint32) — WRITTEN by sync. Framework reads directly. Reflected in GetID.
+0x090         : allocSize (uint64) — WRITTEN by sync (bit 13). NEVER READ BACK by kernel.
+0x098         : width (uint32) — WRITTEN by sync. NEVER READ BACK. Reflected in GetWidth.
+0x0a0         : height (uint32) — WRITTEN by sync. NEVER READ BACK. Reflected in GetHeight.
+0x0a8         : bytesPerRow (uint32) — WRITTEN by sync (bit 19). NEVER READ BACK.
+0x0b8         : pixelFormat (0x42475241 = 'BGRA')
+0x0c0         : allocSize copy — NOT reflected (kernel-side private copy)
+0x0d0         : flags (0x01010004)
+0x0d8         : Use count field — from IncUseCount
+0x100         : PAC-protected callback (BLRAA, BRK 0xC472 on failure) — DEAD for hijack
```

**Spacing:** 32 inner structs fit on one remap page at 0x1C0 (448 byte) intervals.

---

## C++ kernel object (IOSurfaceClient) — private, type-isolated

**Object size:** ~0x358 bytes → `kalloc.1024` (type-specific zone via `kalloc_type`)
**Init function:** `0xfffffff00a374244` (3132 instructions)
**Destroy function:** `0xfffffff00a38bed8` area

```
+0x000 : vtable                (PAC AUTDA disc=0xcda1) — cannot fake
+0x010 : PAC-signed linked list (PAC AUTDA disc=0xbc70) — cannot corrupt chain
+0x018 : Lock pointer
+0x020 : Internal data structure ptr (+0xf8: region list, +0x100: plane regions)
+0x040 : Data sub-struct ptr   (PAC AUTDA disc=0x1bf6)
+0x050 : Lock (IOLockLock target)
+0x058 : Width                 (3 kernel reads, NO PAC) — creation-only writes
+0x060 : Height                (4 kernel reads, NO PAC) — creation-only writes
+0x068 : BytesPerRow           (2 kernel reads, NO PAC) — THE source for stride
+0x070 : BytesPerElement (2B) + ElementWidth (1B) + ElementHeight (1B)
+0x078 : IOSurfaceOffset       (getter at 0xfffffff00a37b7fc)
+0x080 : PixelFormat (uint32)
+0x090 : AllocSize             (15 kernel reads!, NO PAC) — THE source for size calcs
+0x098 : PlaneCount            (20+ reads, NO PAC, bounds check for plane accessor)
+0x140 : Lock object pointer
+0x150 : IOSurfaceAddress      (6 reads, NO PAC) — base addr for uncompressed
+0x158 : Page-aligned base of IOSurfaceAddress
+0x160 : End address (base + allocSize, page-aligned)
+0x168 : Offset within page
+0x178 : Inner struct ptr      (PAC AUTDA disc=0xa39b) — cannot redirect
+0x180 : PlaneTable ptr        (8 reads, ZERO PAC — but poison bits 0xc8a2)
+0x188 : PlaneStride/count     (9 reads, NO PAC)
+0x1a8 : PAC object (vtable+0x138 vcall, AUTDA)
+0x308 : Compression region ptr (NULL = uncompressed)
+0x330 : Lock token storage
+0x3A0 : IOMemoryDescriptor    (PAC AUTDA disc=0xda2b+shift) — cannot redirect mapping
+0x3D0 : Error/status/flags bitfield
```

---

## PAC protection summary

| Field | Offset | PAC | Exploit impact |
|-------|--------|-----|----------------|
| vtable | +0x00 | AUTDA 0xcda1 | Cannot fake — PAC fault |
| linked list | +0x10 | AUTDA 0xbc70 | Cannot corrupt chain |
| data sub-struct | +0x40 | AUTDA 0x1bf6 | Cannot redirect |
| inner struct ptr | +0x178 | AUTDA 0xa39b | Cannot redirect |
| IOMemoryDescriptor | +0x3A0 | AUTDA 0xda2b+shift | Cannot redirect mapping |
| **allocSize** | **+0x90** | **NO PAC** | Corrupt → affects reporting only (kernel reads C++ copy) |
| **PlaneTable** | **+0x180** | **NO PAC** | Could redirect → but poison bits 0xc8a2 + plane_table is WRITE-ONCE |
| **IOSurfaceAddress** | **+0x150** | **NO PAC** | Corrupt → kernel uses IOMemoryDescriptor for actual mapping, not this |
| **PlaneCount** | **+0x098** | **NO PAC** | Corrupt → OOB plane accessor, but plane_table is creation-only |

**Key insight:** Non-PAC fields are writable in theory, but the useful ones (allocSize,
PlaneTable, IOSurfaceAddress) are either never read back for write ops (one-way mirror) or
immutable after creation (write-once at init). PAC protects every pointer the kernel follows
for memory operations.
