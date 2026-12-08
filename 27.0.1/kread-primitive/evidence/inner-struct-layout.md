# Evidence: IOSurface inner struct and C++ kernel object layout

**Build:** 24A446 (iPhone 17,2, A18 Pro, `d94ap`)
**Claim:** Full field map of the IOSurface shared inner struct and the kernel-side C++ object,
with per-field determination of which are readable/writable from userspace and which the kernel
reads from for API return values.

---

## IOSurface Shared Inner Struct (vm_remap accessible)

This is the shared memory region that `vm_remap` gives us R/W access to after the UAF. The kernel
sync function at `0xfffffff00a3390a8` uses a **22-bit bitmask** to selectively copy fields FROM
the C++ object TO this struct. The kernel has **ZERO reads** of allocSize, bytesPerRow, width, or
height back from this struct — it is a **one-way mirror** (kernel → userspace only).

```
Offset  Size  Field                        R/W    API Reflected?    Notes
──────  ────  ───────────────────────────  ─────  ──────────────    ─────────────────────────
+0x000  4     flags/refcount               R      —                 Initial value: 1
+0x00C  4     status counter               R/W    —                 Kernel R/W
+0x010  4     status counter               R/W    —                 Kernel R/W
+0x018  8     atomic use_count(lo32)       R/W    —                 CAS ops: use_count + seed
              + seed(hi32)
+0x020  4     gen counter                  R      —                 NOT reflected (kernel-side)
+0x024  4     operation flags              R      —                 Branch selection
+0x028  4     'MUTZ' magic                 R      —                 0x4D55545A
+0x034  ~82   display metadata block       R      —                 ~130 bytes total
+0x050  8     sentinel                     R      —                 0xFFFFFFFFFFFFFFFF
+0x058  8     ★ KERNEL POINTER             R      CopyAllValues     Non-PAC, per-surface physmap VA
              (kread oracle)                                        NEVER written through by kernel
+0x060  8     'MUTZMUTZ' magic             R      —                 0x4D55545A4D55545A
+0x070  8     pixel buffer BASE ADDRESS    R/W    GetBaseAddress    Userspace VA (e.g. 0x10c7c0000)
+0x078  8     props_buf_ptr                R      —                 Userspace VA
+0x080  8     userspace ptr                R      —                 —
+0x088  4     surfaceID                    R/W    ✅ GetID          Reflected: 283 → 0xCAFE0002
+0x090  8     allocSize                    R/W    ✅ GetAllocSize   Reflected: 65536 → 262144
+0x098  4     width                        R/W    ✅ GetWidth       Reflected: 128 → 0xCAFE0000
+0x0A0  4     height                       R/W    ✅ GetHeight      Reflected: 128 → 0xCAFE0001
+0x0A8  4     bytesPerRow                  R/W    ✅ GetBytesPerRow Reflected: 256 → 2048
+0x0B8  4     pixelFormat                  R      —                 0x42475241 = 'BGRA'
+0x0C0  8     allocSize copy               R      —                 NOT reflected (kernel-side copy)
+0x0D0  4     flags                        R      —                 0x01010004
+0x0D8  4     use count field              R/W    —                 Changed by IncUseCount
+0x100  8     PAC-protected callback       R      —                 BLRAA, BRK 0xC472 on failure
```

**"Reflected"** means the IOSurface framework reads this field DIRECTLY from the shared mapping
(no IOKit RPC). We control these values via the stale vm_remap.

**One-way mirror confirmation:** 53,639 instructions scanned in IOSurface kext. All 15 reads of
allocSize come from C++ `+0x090`. All 2 reads of bytesPerRow come from C++ `+0x068`. **ZERO**
reads from shared mapping offsets for size calculations.

---

## C++ Kernel Object Layout (IOSurfaceClient, ~0x358 bytes → kalloc.1024)

This is the kernel-private object. Fields here are the **authoritative source** for all kernel
computations. PAC-signed fields are marked.

```
Offset  Size  Field                        PAC?              Notes
──────  ────  ───────────────────────────  ────────────────  ─────────────────────────
+0x000  8     vtable / ISA                 AUTDA (0xcda1)    IOKit standard
+0x00C  4     refcount / lock state        —                 caller adds 0xc
+0x010  8     linked list ptr              AUTDA (0xbc70)    caller/mapping chain
+0x018  8     lock pointer                 —                 IOLockLock target
+0x020  8     internal data sub-struct     —                 +0xf8: regions, +0x100: planes
+0x028  8     per-plane mapping list #1    —                 mapping function output
+0x030  8     per-plane mapping list #2    —                 mapping function output
+0x040  1     flags (bit0 = mapping mode)  —                 —
+0x050  8     lock object                  —                 IOLockLock target
+0x058  8     ★ Width                      —                 3 kernel reads (THE REAL source)
+0x060  8     ★ Height                     —                 4 kernel reads
+0x068  8     ★ BytesPerRow                —                 2 kernel reads (THE REAL source)
+0x070  2     BytesPerElement              —                 init
+0x072  1     ElementWidth                 —                 init
+0x073  1     ElementHeight                —                 init
+0x078  8     IOSurfaceOffset              —                 getter at 0xfffffff00a37b7fc
+0x080  4     PixelFormat                  —                 init
+0x090  8     ★ AllocSize                  —                 15 kernel reads! (THE REAL source)
+0x098  4     PlaneCount                   NO PAC            20+ reads; bounds check: poison 0xc8a2
+0x140  8     lock object pointer          —                 mapping / destroy
+0x150  8     ★ IOSurfaceAddress           NO PAC            6 reads; base addr for uncompressed
+0x158  8     page-aligned base            —                 post-init calculation
+0x160  8     end address                  —                 base + allocSize, page-aligned
+0x178  8     inner struct ptr             AUTDA (0xa39b)    shared mapping pointer
+0x180  8     ★ PlaneTable ptr             NO PAC            8 reads; bounds: poison bits 0xc8a2
+0x188  4     PlaneStride/count            NO PAC            9 reads
+0x1A8  8     PAC object                   AUTDA             vtable+0x138 virtual call
+0x308  8     compression region ptr       —                 NULL = uncompressed
+0x330  8     lock token storage           —                 —
+0x3A0  8     IOMemoryDescriptor           AUTDA (0xda2b)    memory region pointer
+0x3B4  4     flags                        —                 init
+0x3C8  8     PAC-protected object         AUTDA             —
+0x3D0  4     error/status bitfield        —                 written many times in init
```

**Mapping flow:** `IOSurfaceLock` → `createMappingInTask()` on `IOMemoryDescriptor` at `+0x3A0` →
`getVirtualAddress()` at vtable+0x78. The mapping is controlled by `IOMemoryDescriptor` (PAC
protected), not by `+0x150` (IOSurfaceAddress). Corrupting `+0x150` does NOT redirect the mapping.

---

## Non-PAC fields summary (potential targets)

| Offset | Field | Writes through? |
|--------|-------|----------------|
| +0x058 | Width | Kernel reads for calculations — kread oracle via CopyAllValues |
| +0x060 | Height | Kernel reads for calculations |
| +0x068 | BytesPerRow | Kernel reads for stride calculations |
| +0x090 | AllocSize | IMMUTABLE after creation (all 10 STR in creation callers only) |
| +0x098 | PlaneCount | Bounds checked with poison bits |
| +0x150 | IOSurfaceAddress | Mapping uses IOMemoryDescriptor, not this field |
| +0x180 | PlaneTable | 8 reads, 0 writes through user-triggerable paths |

**Verdict:** No non-PAC field produces a kernel write when corrupted. kread via CopyAllValues
(+0x058) is the only achievable primitive through this object.

---

## Annotation

The layout was confirmed through three independent methods:
1. Static RE of the IOSurface kext init function at `0xfffffff00a374244` (3,132 instructions)
2. On-device corruption probes (AstraSaw v5.3, Phase 1 and Phase 2 kwrite research)
3. Cross-reference with the 6-agent inner struct workflow (53,639 instructions scanned)

The one-way mirror finding — kernel writes to inner struct but never reads back — was the key
insight that eliminated all inner-struct-based kwrite approaches.
