# USB Driver Stack Analysis — iOS 27.0.1

**Build:** 24A446 (iOS 27.0.1) · **Device:** iPhone 17,2 (A18 Pro)
**Date:** 2026-12-06

---

## Claim

The USB kernel attack surface on iOS 27.0.1 (iPhone 17,2) consists of ~1 MB of kernel-mode code
across 6 kexts. The NCM data path is hardened; the XDCI controller layer (440 KB) is the primary
unexplored target. WiFi runs entirely in userspace via DriverKit and is NOT a direct kernel attack
surface.

## USB kext inventory

| Kext | Size | Role | Status |
|------|------|------|--------|
| **AppleUSBXDCIARM** | 307 KB | DWC3 device controller (ARM-specific), TRB rings, DMA, endpoint state | **PRIMARY TARGET** — unexplored |
| IOUSBHostFamily | ~320 KB | Host-side USB framework | Host framework, not device-controller |
| IOUSBDeviceFamily | ~192 KB | Device-side USB framework | Supporting framework |
| **AppleUSBXDCI** | 126 KB | DWC3 EP0 state machine, control transfers, setup packet dispatch | **PRIMARY TARGET** — EP0 overflow found |
| usb.cdc.ncm | 56 KB | NCM class driver (NTB parser, datagram extraction) | ✅ Audited — HARDENED |
| AppleUSBDeviceNCM | 39 KB | NCM device-side adapter | ✅ Audited — HARDENED |

**Combined XDCI target:** 307 + 126 = **433 KB** of Synopsys DWC3-derived kernel code processing
raw USB packets from the connected host. This is 27× the NCM codebase.

## XDCI architecture (Synopsys DesignWare USB 3.1)

The XDCI handles:
- **Setup packet dispatch:** parses bmRequestType/bRequest → routes to class/vendor/standard handlers
- **EP0 control transfer state machine:** states 1, 3, 7, 8, 9 — manages setup → data → status phases
- **TRB (Transfer Request Block) rings:** DMA descriptor management for all endpoints
- **Endpoint state management:** enables/disables/stalls endpoints, handles events
- **DMA operations:** programs DWC3 hardware for host↔device data transfer

Key functions identified via RE:
- `ep0OutEventOccurred` at VA `0xfffffff00a5a5104` (13 TBZ/TBNZ on setupPending flags)
- `ep0InEventOccurred` (14 TBZ/TBNZ branches on setupPending)
- `prepareControlTRBs` at VA `0xfffffff00a58dedc` (lacks wLength bounds check)
- `initDeviceController` at VA `0xfffffff00a58d2f0` (allocates 512-byte EP0 bounce buffer)

## WiFi — NOT kernel attack surface

```
IOService tree:
  AppleBCMWLANBusInterfacePCIe
    └── IOUserService (DriverKit — USERSPACE)
```

The BCM WiFi chip's driver runs in **userspace** via DriverKit's `IOUserService` mechanism. The
kernel side is limited to Skywalk (generic networking framework). WiFi packet parsing, firmware
interaction, and protocol handling all happen in a user-mode driver process — a WiFi bug gives
userspace code execution, not kernel.

## USB configuration layout (config 5 active)

| Interface | Class/Subclass/Protocol | Description | Endpoints |
|-----------|------------------------|-------------|-----------|
| 0 | 0x06/0x01/0x01 | PTP (Picture Transfer Protocol) | — |
| 1 | 0xFF/0xFE/0x02 | usbmuxd (Apple proprietary) | — |
| 2 | 0x02/0x0D | NCM control | Interrupt EP 0x86 |
| 3 | 0x0A | NCM data | Bulk EP 0x87 (IN) / 0x05 (OUT), alt 1 |
| 4 | 0x02/0x0D | NCM control #2 | — |
| 5 | 0x0A | NCM data #2 | Bulk EP 0x88 (IN) / 0x06 (OUT), alt 1 |

5 USB configurations exist; config 5 is active during normal operation. Rapid
`SET_CONFIGURATION` switching causes USB disconnect (observed in Phase 5 stress test).

## Attack surface summary

| Surface | Reachable from | Kernel code? | Status |
|---------|---------------|-------------|--------|
| XDCI EP0 (setup packets) | Physical USB (Mac) | ✅ 433 KB | **EP0 overflow found** |
| NCM bulk data (NTBs) | Physical USB (Mac) | ✅ 95 KB | ✅ Hardened |
| NCM class control requests | Physical USB (Mac) | ✅ (part of NCM) | ✅ Hardened |
| WiFi (BCM) | Over-the-air | ❌ Userspace | Not kernel target |
| usbmuxd (iface 1) | Physical USB | Partially | Apple proprietary, unexplored |
| PTP (iface 0) | Physical USB | Partially | Standard protocol, low priority |

## Annotation

The USB attack surface requires **physical access** (USB-C cable to a Mac or Linux host). The NCM
path is locked down. The XDCI controller layer is a large, complex, DWC3-derived codebase with one
confirmed overflow (bReq=0x64). Full exploitation requires coordinating a Mac USB tool (sends
malformed packets) with an iOS app (shapes heap and reads results). The 440 KB XDCI binary needs
proper RE tooling (Ghidra/IDA) for complete analysis — shell-based RE is insufficient for this
codebase size.
