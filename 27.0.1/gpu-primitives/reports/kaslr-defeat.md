# KASLR Defeat — GPU_KPTR via F1OOB

**Build:** 24A446 · **Device:** iPhone 17,2 (A18 Pro)
**Date:** 2026-11-25 (Build 177) · **Status:** ✅ CONFIRMED

---

## Result

| | |
|---|---|
| Kernel base | `0xFFFFFE0007004000` |
| Kernel image end | `0xFFFFFE000BB90000` |
| KASLR slide | `0x0` (this device) |

The KASLR slide was leaked via a **GPU kernel pointer** (GPU_KPTR) found by the F1OOB cross-object
OOB read primitive. The pointer appeared in adjacent GPU-mapped memory and was validated against the
known kernelcache image size.

## Vector

1. Create an F1OOB surface (compressionType=4, integer overflow — see
   [`f1oob-mechanism.md`](f1oob-mechanism.md)).
2. Dispatch a GPU compute shader that reads beyond the allocation boundary (delta=0x18000+).
3. Scan the OOB region for values in the kernel VA range (`0xFFFFFE0007000000`–`0xFFFFFE000C000000`).
4. Subtract known kernel image base offset to derive the KASLR slide.

## What was ruled out

**Inner struct +0x178 (41 fields tested):** every field in the IOSurface inner struct's shared
mapping was corrupted and checked for kernel-side effects. Zero fields caused the kernel to reflect
a kernel pointer back to userspace. The inner struct is a **one-way mirror** — the kernel writes to
it but never reads back metadata fields for computation.

GPU_KPTR via F1OOB is the only confirmed KASLR leak vector on 27.0.1 from the app sandbox.

## Key addresses (iOS 27.0.1 / 24A446 / iPhone17,2)

See [`../evidence/kaslr-addresses.md`](../evidence/kaslr-addresses.md) for the full confirmed
address table including allproc, proc_iterate, kernproc, and SPTM tag scheme.
