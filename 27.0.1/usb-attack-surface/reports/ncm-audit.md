# NCM NTB Parser Audit — HARDENED

**Build:** 24A446 (iOS 27.0.1) · **Device:** iPhone 17,2 (A18 Pro)
**Date:** 2026-12-06
**Status:** ✅ Hardened — proper bounds checking throughout

---

## Claim

The NCM (Network Control Model) NTB parser in `usb.cdc.ncm` / `AppleUSBDeviceNCM` is comprehensively
hardened against malformed input. All parsing paths validate signatures, bounds, alignment, and
integer overflow before processing.

## Evidence

### NTB parser (usb.networking at 0xfffffff009b29d04)

The parser handles four NTB (Network Transfer Block) formats and validates each:

| Format | Signature check | Bounds check | Alignment check | Overflow check |
|--------|----------------|-------------|-----------------|---------------|
| NTH16 | ✅ 0x484D434E | ✅ wBlockLength vs buffer | ✅ — | ✅ — |
| NTH32 | ✅ 0x686D636E | ✅ dwBlockLength vs buffer | ✅ — | ✅ — |
| NDP16 | ✅ 0x304D434E | ✅ wLength, wDatagramIndex, wDatagramLength | ✅ 4-byte aligned | ✅ 16-bit add |
| NDP32 | ✅ 0x306D636E | ✅ dwLength, dwDatagramIndex, dwDatagramLength | ✅ 8-byte aligned | ✅ 32-bit add |

**Packet submission:** allocates a **new buffer per datagram** with validated size. No shared-buffer
index arithmetic that could lead to OOB.

**Vtable calls:** all virtual dispatch in the NCM path uses **PAC-authenticated** calls (AUTDA +
BLRAA). Vtable hijacking requires PAC bypass.

### Class control requests (device-tested)

| Request | bmRequestType | wLength accepted | Readable | Bounded |
|---------|--------------|-----------------|----------|---------|
| SET_NET_ADDRESS | 0x21/0x82 | Exactly 6 B | ✅ via GET_NET_ADDRESS | ✅ STALL at wLen=7 |
| SET_NTB_INPUT_SIZE | 0x21/0x86 | Exactly 4 B | ✅ via GET_NTB_INPUT_SIZE | ✅ STALL at wLen=5 |
| GET_NTB_PARAMETERS | 0x80 | 28 B (read) | — | ✅ returns exact struct |

**GET_NTB_PARAMETERS response (28 bytes):**
- `wNtbFormatsSupported = 0x3` (NTB-16 + NTB-32)
- `dwNtbInMaxSize = 0x7FFC` (32,764 bytes)
- `dwNtbOutMaxSize = 0x7FFC`

Both `SET_NET_ADDRESS` and `SET_NTB_INPUT_SIZE` reject any wLength exceeding their expected size
with a STALL handshake — proper bounds enforcement.

### Exhaustive class request scan

All 256 `bRequest` values (0x00–0xFF) tested on `bmRequestType=0x21` (class interface OUT):

- **Zero** accept `wLength=64` — every unrecognized request returns STALL.
- Only the documented CDC/NCM requests accept data, and each with strict size enforcement.

## Annotation

The NCM data path is locked down. Apple implemented proper per-format signature verification,
bounds checking against the containing buffer, alignment enforcement, and per-datagram buffer
allocation. The control path enforces exact expected sizes. This is not a viable attack surface.

The XDCI controller layer (440KB, handling raw USB setup packets and DMA) is the unexplored
target — see [`xdci-ep0-overflow.md`](xdci-ep0-overflow.md).
