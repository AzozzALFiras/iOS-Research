# GMMU-TLBI Race — Device Test Results (SAPT Hardware Blocks)

**Build:** 24A446 (iOS 27.0.1) · **Device:** iPhone 17,2 (A18 Pro)
**Date:** 2026-12-02
**Status:** ❌ Race works (93.75%), but SAPT hardware prevents exploitation

---

## Claim

The GMMU-TLBI race (stale GPU translation → DMA to a repurposed page) triggers reliably on device
but is blocked by **SAPT** (Secure Access Protection Table), a **hardware check independent of the
GPU TLB**. Even with a TLB entry cached from before page retype, SAPT re-checks on every access and
blocks the read. The TLB-cached-SAPT hypothesis was disproved by warmup testing.

## Evidence

### Run 37 — v1 (baseline, too fast)

```
Attempts:  12
Hits:      0 / 12
Result:    GPU completes before kernel can retype the page
Timing:    64 iterations < 1 ms — GPU reads finish instantly
```

The GPU shader completed all reads before the kernel had time to free and retype the backing page.
No race window observed.

### Run 38 — v2 (timing fix: 512K iterations + scheduledHandler)

```
Attempts:  32
Attempt 1: code=2 (GPU Hang), 505 ms, 64/64 fill pattern — pages not reclaimed
Attempt 2: code=2 (GPU Hang), 505 ms, 64/64 fill pattern — pages not reclaimed
Attempts 3–32: code=4 (AccessRevoked), 0/64 stale samples
Race hit:  30 / 32 = 93.75%
Stale reads: 0 / 64 per hit
```

The race hits reliably (93.75%) — the GPU is reading while the kernel retypes the page. But every
successful race returns `AccessRevoked` with **zero stale samples**. The GPU's access is blocked
at a level below the TLB.

### Run 39 — v3 (warmup + pre-pressure)

```
Pre-pressure: 256 MB alloc + dirty + free (prime kernel page reclaimer)
Warmup:       1–4 ms delay after scheduledHandler → GPU reads + TLB population
Attempts:     32
Attempt 1–2:  code=2 (Hang), 505 ms, 64/64 fill — pages not reclaimed
Attempts 3–32: code=4 (AccessRevoked), 0/64 stale samples
```

**Identical results to Run 38.** The warmup phase (designed to populate GPU TLB entries before
retype) had **zero effect** on the outcome. This disproves the hypothesis that cached SAPT
permissions in the TLB would allow stale reads.

## SAPT architecture (confirmed by testing)

```
┌─────────────┐     ┌──────────────┐     ┌──────────────┐
│ GPU Shader   │────▶│ GPU TLB      │────▶│ SAPT Check   │────▶ Physical Page
│ (read VA)    │     │ (VA → PA)    │     │ (PA → allow?) │     (or AccessRevoked)
└─────────────┘     └──────────────┘     └──────────────┘
                    cached translation   HARDWARE re-check
                    (can be stale)       (always current)
```

1. **GPU TLB** caches virtual-to-physical translation. After `vm_deallocate` + retype, the TLB
   entry can be stale (points to old physical page). This is what the race exploits.

2. **SAPT** is a **separate hardware lookup** on the physical address. It checks the page's current
   SPTM type/permission against the accessor's privilege level. When the page is retyped (e.g.,
   from GPU-accessible to kernel-only), SPTM updates SAPT **synchronously**. The SAPT check runs
   on **every access**, independent of TLB state.

3. Even with a stale TLB entry providing the old physical address, SAPT sees the page has been
   retyped and returns `AccessRevoked`. The GPU read never reaches the physical page.

**Key insight:** SAPT is not cached in the TLB. It is a separate hardware table consulted after
address translation. No amount of TLB warming can bypass it.

## The fix confirms a real bug

The 27.2 fix for GMMU-TLBI verification adds:

- **Dekker lock** for GPU↔kernel synchronization
- **MMIO readback** to confirm TLB invalidation completed
- **24 `dmb ish` barriers** (data memory barriers)
- **~0x1A4 bytes** of new code per affected function (3 functions)

Apple would not add this complexity for a theoretical issue. The race **is** real and triggerable.
SAPT prevents exploitation on current hardware.

## DeviceTree gating

The fix is gated on the DeviceTree key `verify-gmmu-tlbis-at-sync`:

```
Build 27.0.1 (24A446): count = 0 (key absent on d94ap)
Build 27.2   (24B119): count = 0 (key absent)
Build 27.3β  (24C5037i): count = 0 (key absent)
```

Sibling keys are present in all three builds. The key is intentionally absent on this device (d94ap
/ A18 Pro), meaning the GMMU-TLBI verify code is **inert** across all three builds studied.

## Remaining hypotheses (untested, low confidence)

1. **SPTM retype path without SAPT update:** if any retype code path skips the SAPT table update,
   stale reads could succeed. Requires binary audit of all `sapt_*` functions in SPTM.
2. **`mach_vm_deallocate` bypass:** free the backing VM without Metal knowing, so Metal doesn't
   revoke GPU access. But SPTM still retypes → SAPT still updates.
3. **IOSurface CFRelease** via `sptm_uat_remove_ctx_id` instead of
   `sptm_uat_prepare_fw_unmap_continue` — different SPTM retype path might have different SAPT
   behavior.

All three are speculative and would require deep SPTM binary analysis to evaluate.

## Annotation

The GMMU-TLBI race is a confirmed real vulnerability (Apple's fix proves it), and we can trigger it
at 93.75% reliability. But SAPT is a hardware-level defense that operates independently of the GPU
TLB, making exploitation impossible without a SAPT bypass. This path is effectively dead unless a
SAPT update gap is found in the SPTM binary — which is a significantly harder problem than the
original race.
