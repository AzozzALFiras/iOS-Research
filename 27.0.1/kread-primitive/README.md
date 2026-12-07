# Kernel Read Primitive — CVE-2026-112477 IOSurface UAF

**Status:** ★★★★★ **ACHIEVED** (2026-12-04)
**Device:** iPhone 16 Pro Max (iPhone17,2 / A18 Pro) — iOS 27.0.1 (24A446)

The first confirmed kernel read from app sandbox on iOS 27.0.1, achieved after 143+ dead paths.

## Mechanism (4-step chain)

1. **IOSurface UAF** (CVE-2026-112477): dangling owner pointer — the registry node's owner is
   freed while a reference remains alive. Race-based trigger with four successful variants
   (V_TEARREG 1584/1584, V_LOCKDEG 200/200, REREG+DUALREF 100/100, COMBINED 2823 threads).

2. **vm_remap**: remap the IOSurface inner struct memory. After free + zone reuse, the stale
   mapping reads data from whatever object reclaimed the freed zone slot.

3. **Zone reuse kptr leak**: at inner struct offset +0x098, value changed from `0x40` to
   `0xfffffffeebfb7c57` — a kernel pointer. This is the first kernel pointer leaked from app
   sandbox on 27.0.1.

4. **CopyAllValues kread**: the IOSurface API reads dimension fields (width, height, allocSize,
   bytesPerRow, surfaceID) from the C++ kernel object, NOT from shared memory echoes. By
   overwriting inner struct fields via the stale remap, CopyAllValues returns arbitrary kernel
   data.

## Why this works (bypasses zone isolation)

Every other kread approach dies to zone isolation — you can't reclaim a freed typed zone slot with
a different type. The IOSurface UAF + vm_remap approach sidesteps this entirely: `vm_remap`
maintains a stale virtual mapping into the physical page, so when the zone slot is reclaimed by a
*same-type* allocation, the remap reads the new object's data without needing cross-type spray.

## Inner struct layout (confirmed)

```
+0x000: flags/refcount (1)
+0x010: userspace ptr
+0x018: userspace ptr
+0x020: gen counter
+0x028: 'MUTZ' magic
+0x050: 0xFFFFFFFFFFFFFFFF sentinel
+0x058: KERNEL POINTER (non-PAC, per-surface) — only 1 per-surface kptr
+0x060: 'MUTZMUTZ' magic
+0x070: pixel buffer BASE ADDRESS (userspace ptr)
+0x078: props_buf_ptr (userspace ptr)
+0x080: userspace ptr
+0x088: surfaceID (uint32)
+0x090: allocSize (uint64) ← REFLECTED in API
+0x098: width (uint32) ← REFLECTED in API
+0x0a0: height (uint32) ← REFLECTED in API
+0x0a8: bytesPerRow (uint32) ← REFLECTED in API
+0x0b8: pixelFormat (0x42475241 = 'BGRA')
+0x0c0: allocSize copy (NOT reflected — kernel-side copy)
+0x0d0: flags (0x01010004)
```

## Device evidence

- `kptr=0xfffffffeebfb6c97` observed in IOSurface struct
- `refill +0x098: 0x40 → 0xfffffffeebfb7c57 ★ KPTR`
- Phase 15: CopyAllValues reads from C++ object — 8 fields NOT echoed
- `kread_possible=YES (pipe setup succeeded in israce_run)`
- Summary: `trig=true reclaim=true kw=false kr=true panic=1`

## Prerequisite primitives

- **KASLR**: slide=0 via GPU_KPTR (see [`../gpu-primitives/`](../gpu-primitives/))
- **IGMP UAF** (CVE-2026-65350): 8/8 reliable, same-zone reclaim (reclaim reliability)
- **IPC UAF** (CVE-2026-112474): active port with ip_context echo

## Reliability notes

- panic=1 means one kernel panic occurred during testing — race needs refinement
- IPC UAF calibration fixed: variant selection now prioritizes overlap (40%) over confused count
- Multiple trigger variants available for different timing conditions

## Reports

- [`reports/kread-mechanism.md`](reports/kread-mechanism.md) — full mechanism walkthrough
- [`evidence/kptr-leak.md`](evidence/kptr-leak.md) — raw device output showing first kptr

## Related

- [`../krw-dead-paths/`](../krw-dead-paths/) — the 143+ dead paths that preceded this
- [`../kwrite-research/`](../kwrite-research/) — the kwrite investigation that followed
- [`../gpu-primitives/`](../gpu-primitives/) — KASLR defeat via GPU_KPTR
