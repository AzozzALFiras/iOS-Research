# Prerequisite Primitives for KREAD

**Build:** 24A446 (iPhone 17,2, A18 Pro, `d94ap`)

The kread chain requires three prerequisite primitives, each independently confirmed on device.

---

## 1. KASLR Defeat — GPU_KPTR via F1OOB

**CVE:** N/A (information disclosure via integer overflow in IOSurface slice allocation)
**Status:** ✅ Confirmed — Build 177

| Field | Value |
|-------|-------|
| Kernel base | `0xFFFFFE0007004000` |
| KASLR slide | `0x0` (this device) |
| Kernel image end | `0xFFFFFE000BB90000` |
| AGX class | `AGXAcceleratorG17P` (A18 Pro) |
| Vector | F1OOB GPU cross-object OOB read |

**Mechanism:** An IOSurface created with `compressionType=4` triggers a uint32 integer overflow in
slice allocation arithmetic: `(dataPerSlice + headerPerSlice) × sliceCount` wraps. The result is a
64KB allocation with GPU OOB access to adjacent Metal buffers at delta=0x18000, where kernel
pointers are leaked from adjacent GPU descriptor objects.

The earlier timing oracle approach (z-score 7.67) worked for KASLR but could not provide raw
kernel addresses. GPU_KPTR provides both the KASLR slide and actual kernel pointer values.

See [`../../gpu-primitives/`](../../gpu-primitives/) for full details.

---

## 2. IGMP UAF — CVE-2026-65350

**Credit:** Nebula Security, Tim Michaud (Aginor.ai), Xinru Chi (Pangu Lab)
**Status:** ✅ 8/8 reliable on device

| Field | Value |
|-------|-------|
| Object | `struct in_multi` (216 bytes, type-segregated zone) |
| Trigger | `setsockopt(IP_ADD_MEMBERSHIP)` / `setsockopt(IP_DROP_MEMBERSHIP)` |
| Sandbox | YES — no entitlements required |
| Race window | Seconds (timer-based, not microseconds) |
| Reclaim | Same-zone via `IP_ADD_MEMBERSHIP` on different multicast groups |
| Device reliability | 8/8 cycles survived timer tick after reclaim |

**Mechanism:**
1. `in_multi_detach()` / `in_multi_free()` frees the struct without removing it from the IGMP
   Deferred Task List Entry (DTLE)
2. IGMP timer fires 1–10 seconds later and dereferences the dangling pointer
3. The fix (27.2) adds 6+ assertions: `inm_in_dtle == true`, `inm_dtlecnt != 0`, NULL checks

**Key `in_multi` offsets:**
```
+0x00  inm_addr        struct in_addr (4B, multicast IP — attacker-controlled)
+0x18  flag byte       bit0 checked by timer
+0x20  back-ptr        SLIST_REMOVE comparison
+0x38  inm_ifp         ifnet* — DEREFERENCED by timer (reads ifp+0x20)
+0x50  inm_in_nrele    bool — WRITTEN ← 0 by timer
+0x60  inm_link        sle_next — WRITTEN by timer (inm_dthead.sle_first)
+0x68  inm_nrele_link  SLIST link for deferred-release list
+0x70  inm_nrelecnt    uint32_t — WRITTEN (decremented)
+0xA0  inm_in_dtle     bool
+0xA8  inm_dtlecnt     counter
```

**Role in kread chain:** provides same-zone reclaim reliability. After the IOSurface inner struct
is freed, IGMP multicast joins spray same-zone allocations to reclaim the freed slot with
controlled data. The wide timer-based race window makes this significantly more reliable than
microsecond-precision races.

**Write gadget (for future kwrite):** `igmp_v1v2_queue_report` at `0xfffffff00af4e390` writes
through `inm_igi(+0x58)` WITHOUT validation in v1/v2 path. Writes to `[inm_igi + 0x80]` (mbuf
ptr), `[inm_igi + 0x88]` (mbuf ptr), `[inm_igi + 0x90]` (count+1). Requires IGMP version
downgrade to v1/v2 — this is the sole remaining kwrite candidate.

---

## 3. IPC UAF — CVE-2026-112474

**Status:** ✅ Confirmed — Run 11 (2026-11-21)

| Field | Value |
|-------|-------|
| Confused port | `0x20bafb` |
| Port kaddr | `0xfffffff026adcc40` (ADDRHASH obfuscated) |
| ip_context location | port kaddr + 0x78 |
| ip_context echo | ✅ SET + READBACK confirmed |
| PAC on ip_context | **NONE** — plain 64-bit data field |

**Mechanism:** Race in `fileport_makefd()`:
1. Thread A calls `fileport_makefd(fileport_name)` → looks up IPC entry → drops lock for fd alloc
2. Thread B calls `mach_port_destroy(fileport_name)` → frees entry during fd alloc window
3. Thread C sprays replacement ports → fills freed entry slot
4. Thread A re-takes lock → uses stale entry → confused port state

The fileport is created via `fileport_makeport(/dev/null)` — fully sandbox-reachable.

**Binary basis:** `ipc_misc.c` is ENTIRELY NEW in 27.2.1 — it adds `entry != NULL` re-validation
after lock reacquire. The fix is adjacent to the `IKOT_FILEPORT` assertion string.

**Race calibration fix:** The variant selection logic was initially selecting by highest `confused`
count instead of highest `overlap`. Fixed to prioritize overlap — notify variant had 40% overlap
but was skipped in favor of insert (0% overlap, highest confused count). `overlap` measures the
actual race window; `confused` just means ports got confused names without a UAF window.

**Port structure offsets (27.0.1):**
```
+0x00  io_bits
+0x48  ip_receiver      (PAC signed)
+0x50  ip_kobject       (PAC signed)
+0x78  ip_context       (NO PAC) ← WRITABLE via mach_port_set_context
+0x80  ip_messages      (queue header)
```

**Primitives achieved:**
- `mach_port_set_context(port, val)` → writes 64-bit value to K+0x78 (ip_context, NO PAC)
- `mach_port_get_context(port)` → reads back what was written (echo, not dereference)
- Kernel NEVER follows ip_context as a pointer (0/619 LDR sites dereference it)

**Role in kread chain:** provides a known kernel address (the confused port's kaddr) and an
ip_context echo primitive. Combined with IGMP UAF's same-zone reclaim, this establishes the
memory layout knowledge needed for the IOSurface UAF + vm_remap chain.
