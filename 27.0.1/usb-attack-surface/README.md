# USB Attack Surface — XDCI EP0 Overflow

**Status:** ★★★★★ Overflow confirmed, exploitation pending (2026-12-06 → 2026-12-07)
**Device:** iPhone 16 Pro Max (iPhone17,2 / A18 Pro) — iOS 27.0.1 (24A446)

## Attack surface analysis

| Component | Size | Status |
|-----------|------|--------|
| AppleUSBXDCIARM | 307 KB | **PRIMARY TARGET** — unexplored kernel code |
| AppleUSBXDCI | 126 KB | **PRIMARY TARGET** — EP0 state machine |
| IOUSBHostFamily | ~320 KB | Supporting framework |
| IOUSBDeviceFamily | ~192 KB | Supporting framework |
| usb.cdc.ncm | 56 KB | ✅ HARDENED — proper bounds checking |
| AppleUSBDeviceNCM | 39 KB | ✅ HARDENED — proper bounds checking |
| WiFi (BCM) | userspace | NOT kernel attack surface (DriverKit) |

**XDCI** is based on **Synopsys DesignWare USB 3.1 (DWC3)** — the same controller with known CVEs
(CVE-2021-39685: DWC3 EP0 bounce buffer overflow, 65535−512=65023B overflow potential).

## EP0 Class Request Handler Overflow — CONFIRMED

`bmRequestType=0x20 (class device OUT), bRequest=0x64, wValue=0, wIndex=0`:

| wLen | Result | Timing | Interpretation |
|------|--------|--------|---------------|
| 0 | OK | 466µs | No data phase |
| 5 | STALL | 476µs | Rejected — too few bytes |
| **6** | **OK done=6** | **1830µs** | **Real data transfer — buffer size is exactly 6 bytes** |
| 7 | TIMEOUT → CRASH | 5073ms | **1-byte overflow → device dead** |
| 8–64 | TIMEOUT | ~5000ms | Overflow, handler hangs |
| 128+ | IMMEDIATE CRASH | — | Large overflow kills USB subsystem |

**Key evidence:**
- 1830µs for wLen=6 proves real data transfer (GET_DESCRIPTOR = 12µs)
- Multiple writes with wLen=6 succeed (no crash) — crash is ONLY from overflow
- Written data not observable via any other IN endpoint (blind write)
- READ direction (0xA0/0x64) causes 5s timeout → crash (broken handler)

**Second crash vector:** VENDOR OUT 0x40/0x50 — wLen=1 → CRASH (kIOReturnAborted). Likely null
pointer dereference, DoS only.

## SET_CONFIGURATION is NOT exploitable

RE confirmed: `handleSetConfiguration` hardcodes wLength=0 and jumps to STATUS phase. macOS XHCI
doesn't send DATA phase for SET_CONFIGURATION regardless.

## NCM paths — properly bounded (reference)

| Request | Bytes | Readable | Bounded |
|---------|-------|----------|---------|
| SET_NET_ADDRESS (0x21/0x82) | 6 | ✅ via GET_NET_ADDRESS | ✅ STALL at wLen+1 |
| SET_NTB_INPUT_SIZE (0x21/0x86) | 4 | ✅ via GET_NTB_INPUT_SIZE | ✅ STALL at wLen+1 |

## USB configuration layout (config 5 active)

| Interface | Class | Protocol | Description |
|-----------|-------|----------|-------------|
| 0 | 0x06/0x01/0x01 | PTP | Picture Transfer Protocol |
| 1 | 0xFF/0xFE/0x02 | usbmuxd | Apple proprietary |
| 2 | 0x02/0x0D | NCM control | Interrupt EP 0x86 |
| 3 | 0x0A | NCM data | Bulk EP 0x87/0x05 (alt 1) |
| 4 | 0x02/0x0D | NCM control #2 | — |
| 5 | 0x0A | NCM data #2 | Bulk EP 0x88/0x06 (alt 1) |

## Exploitation path (theoretical)

1. **RE needed**: find which handler processes bReq=0x64 → where is the 6-byte buffer? what's adjacent?
2. **Heap shaping** from iOS app: spray controlled objects in same zone as EP0 buffer
3. **Overflow** via 0x20/0x64 wLen=7+ from Mac USB (using libusb)
4. **Read corrupted state** from iOS app → primitive
5. Chain: kread → allproc → credentials → jailbreak

## What was scanned (comprehensive)

- ALL 256 bRequests on bmRequestType=0x21: zero accept wLen=64
- Standard IN descriptors: properly clamped
- Vendor requests (0xC0/0x40): ALL STALL
- Interface/endpoint OUT (0x21, 0x22, 0x41): nothing accepts >6B
- Phase 4 (state confusion): device survived 100 rapid-fire + 50 interleave rounds
- Phase 5 (config switch): caused USB disconnect (SET_CONFIGURATION stress)

## Reports

- [`reports/xdci-ep0-overflow.md`](reports/xdci-ep0-overflow.md) — overflow confirmation + timing data
- [`reports/ncm-audit.md`](reports/ncm-audit.md) — NCM NTB parser hardening analysis
- [`reports/usb-driver-stack.md`](reports/usb-driver-stack.md) — full driver stack map
- [`evidence/ep0-timing.md`](evidence/ep0-timing.md) — raw timing data from USB probe

## Related

- [`../kread-primitive/`](../kread-primitive/) — existing kread (different vector)
- [`../krw-dead-paths/`](../krw-dead-paths/) — 143+ dead app-based paths that led to USB research
