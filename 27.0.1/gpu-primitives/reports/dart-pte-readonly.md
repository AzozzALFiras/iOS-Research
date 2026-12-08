# DART PTE Write Failure — GPU OOB is Read-Only

**Build:** 24A446 · **Device:** iPhone 17,2 (A18 Pro)
**Dates:** 2026-12-03 (PTE test), 2026-11-28 (Run 2 — full page sweep)
**Status:** ❌ GPU PTE kread via F1OOB is **DEAD**

---

## Hypothesis

If the GPU can write to its own DART page table entries (PTEs), we could remap a GPU VA to an
arbitrary physical address (e.g. kernel `__DATA`), then read kernel memory through the remapped GPU
buffer. This would give a kernel read primitive entirely from GPU shader code.

## Test 1 — PTE write (2026-12-03)

**PTE location:** `f1 + 0x300d0` — 6 valid PTEs found by GPU read scan.

```
PTE[26] = 0x100000001  (phys = 0x100000000, flags = 0x1)
```

**4 physical address candidates written:**

| Target phys | Constructed PTE | Result |
|-------------|----------------|--------|
| 0x807004000 | flags=0x3 (R/W) | readback = original PTE (unchanged) |
| 0x007004000 | flags=0x3 | readback = original PTE (unchanged) |
| 0x807000000 | flags=0x3 | readback = original PTE (unchanged) |
| 0x800000000 | flags=0x3 | readback = original PTE (unchanged) |

GPU shader executed without fault (no GPU hang, no DART error). The write was **silently dropped**
— readback returned the original PTE value. The GPU can READ PTEs but CANNOT WRITE them.

## Test 2 — full adjacent page sweep (Run 2, 2026-11-28)

Extended the test beyond PTEs to ALL adjacent pages:

| Offset range | Pages tested | Write marker | Readback |
|-------------|-------------|-------------|----------|
| f1+0x10000 | 1 | 0x4B524541444F4F42 | unchanged (0x0) |
| f1+0x18000 | 1 (PTE page) | PTE modification | unchanged |
| f1+0x20000–0x80000 | 12 offsets | 0x4B524541444F4F42 | ALL unchanged |

**12 non-PTE offsets tested — ALL writes silently dropped.** The write filter is not PTE-specific;
DART maps ALL adjacent pages as read-only for GPU access.

## Root cause

**DART (Device Address Resolution Table) enforces read-only permissions** on pages that are not
explicitly GPU-writable. The IOMMU protects:
- Its own translation tables (PTEs) from device modification
- Adjacent pages mapped for GPU read access from device writes

This is a hardware-level protection — no software bypass exists from the GPU side.

## Conclusion

F1OOB is exclusively an **information-gathering primitive**:
- ✅ Read adjacent Metal buffers
- ✅ Read PTE values (observe physical address mappings)
- ✅ Read GPU metadata / descriptors
- ❌ Write to ANY adjacent page (silently dropped)
- ❌ Remap GPU VA to arbitrary physical address
- ❌ GPU PTE kread (the original hypothesis)

The researcher advice to "combine HandleRace + F1OOB" assumed F1OOB writes work from GPU. It does
not — F1OOB writes only land in the F1 surface's own allocation, and the cross-object delta
addresses are read-only.
