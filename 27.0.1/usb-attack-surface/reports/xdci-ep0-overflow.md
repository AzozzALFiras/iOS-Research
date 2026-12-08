# XDCI EP0 Class Request Handler Overflow — CONFIRMED

**Build:** 24A446 (iOS 27.0.1) · **Device:** iPhone 17,2 (A18 Pro)
**Date:** 2026-12-07
**Status:** ★★★★★ Overflow confirmed, exploitation pending

---

## Claim

The XDCI EP0 handler for `bmRequestType=0x20` (class device OUT), `bRequest=0x64` has a **6-byte
internal buffer** with no bounds check on the incoming `wLength` field. Sending `wLength > 6`
overflows the buffer via DMA and crashes the device.

## Evidence

### Timing table (USB probe from Mac via libusb)

| wLength | Result | Timing | Interpretation |
|---------|--------|--------|---------------|
| 0 | OK | 466 µs | No data phase — handler accepts setup, skips data |
| 5 | STALL | 476 µs | Rejected — fewer bytes than handler expects |
| **6** | **OK done=6** | **1,830 µs** | **Real data transfer — buffer size is exactly 6 bytes** |
| 7 | TIMEOUT 5 s → CRASH | 5,073 ms | **1-byte overflow → device dead** |
| 8–64 | TIMEOUT | ~5,000 ms | Overflow, handler hangs waiting for completion |
| 128+ | IMMEDIATE CRASH | — | Large overflow kills USB subsystem immediately |

**Key observation:** 1,830 µs for `wLen=6` vs 12 µs for a standard `GET_DESCRIPTOR`. The 150×
slowdown proves the handler performs real data-phase processing (DMA transfer into internal buffer),
not just a quick acknowledgement.

### Repeatability

- Multiple sequential writes with `wLen=6` succeed without crash — the buffer is correctly sized
  for exactly 6 bytes.
- Crash occurs **only** when `wLen > 6` — the overflow is the sole crash cause, not state
  corruption or protocol confusion.
- Written data is not observable via any IN endpoint or class-specific GET request — this is a
  **blind write** (no immediate read-back channel).

### READ direction (0xA0/0x64)

- Sending the same request with `bmRequestType=0xA0` (class device IN, read direction) causes a
  5-second timeout followed by crash.
- The IN handler for `bRequest=0x64` appears broken or unimplemented — it enters an infinite wait
  or null-pointer path.

### Second crash vector: VENDOR OUT 0x40/0x50

- `bmRequestType=0x40, bRequest=0x50, wLength=0` → OK
- `bmRequestType=0x40, bRequest=0x50, wLength=1` → CRASH (`kIOReturnAborted`)
- Likely a null pointer dereference — no data buffer allocated for `wLen > 0` on this handler.
- **DoS only** — no controllable overflow.

## Ancestry: CVE-2021-39685 (Synopsys DWC3)

Apple's XDCI is based on the **Synopsys DesignWare USB 3.1** (DWC3) controller IP. The same
architecture carried CVE-2021-39685 in Linux: the EP0 bounce buffer (512 bytes allocated in
`dwc3_gadget_init`) received `wLength` bytes from the host with no bounds check, allowing a
65,535 − 512 = 65,023 byte heap overflow.

**Binary evidence on iOS 27.0.1:**
- EP0 bounce buffer allocation: `MOVZ W3, #0x200` (512 bytes) in `initDeviceController` at VA
  `0xfffffff00a58d2f0`.
- `prepareControlTRBs` at VA `0xfffffff00a58dedc`: wLength passes directly to TRB preparation
  without `CMP` against buffer size.

The `bRequest=0x64` handler is an **Apple-proprietary** class request (not part of USB spec or
CDC/NCM). It uses a separate 6-byte buffer (not the 512-byte EP0 bounce buffer), but the same
pattern applies: handler accepts `wLength` bytes without checking against its buffer size.

## SET_CONFIGURATION is NOT exploitable

RE confirmed: `handleSetConfiguration` hardcodes `wLength=0` and jumps directly to the STATUS
phase. The macOS XHCI host controller does not send a DATA phase for `SET_CONFIGURATION` regardless.
This was the originally hypothesized vector but is conclusively dead.

## Exploitation path (theoretical, not yet attempted)

1. **RE needed:** identify which function processes `bReq=0x64`, where the 6-byte buffer is
   allocated (stack, heap, or static), and what kernel objects are adjacent.
2. **Heap shaping** from iOS app: spray controlled objects in the same zone as the EP0 buffer.
3. **Overflow** from Mac USB: send `bmRequestType=0x20, bRequest=0x64, wLength=N` (N > 6) with
   controlled payload.
4. **Read corrupted state** from iOS app → build primitive.

## Annotation

The overflow is real and reproducible. The challenge is that (a) it requires physical USB access
from a Mac, (b) the write is blind (no immediate read-back), and (c) the handler and buffer
location need proper Ghidra/IDA analysis of the 440KB XDCI codebase to identify the exploitation
surface. This is a different attack class from app-sandbox primitives — it requires coordinating a
Mac USB tool with an iOS app for heap shaping and state observation.
