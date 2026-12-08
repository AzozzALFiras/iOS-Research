# 4-Agent kwrite Path Audit — ALL DEAD

**Date:** 2026-12-07
**Build:** iOS 27.0.1 (24A446) · iPhone 17,2 (A18 Pro)
**Method:** 4-agent parallel workflow, each agent auditing one path independently

---

## Summary

Every remaining kwrite path through IOSurface and IPC was exhaustively audited. All four are dead.
Combined with the inner-struct one-way mirror and +0x058 redirect audit, the IOSurface+IPC kwrite
surface is **completely eliminated**.

---

## Path 1: IOSurface dispatch table — DEAD

**Claim:** No user-controllable write exists through IOSurface's external method dispatch.

**Evidence:**
- `externalMethod` at `0xfffffff00a32015c`
- 33 selectors (bounds: `CMP #33` at `0xfffffff00a320344`)
- 3 PAC-authenticated vtables: 30-entry (UserClient), 33-entry (internal), 42-entry (protocol)
- Full scan: 422 STR/STP instructions → 114 stack saves → **84 real object writes**

Field write breakdown:
| Field | Writes | Reachable from dispatch? |
|-------|--------|--------------------------|
| +0x058 width | 15 | ALL internal creation paths only |
| +0x060 height | 18 | ALL internal creation paths only |
| +0x068 bytesPerRow | 15 | ALL internal creation paths only |
| +0x090 allocSize | 9 | sel[0] creation only |
| +0x098 baseAddr | 18 | sel[1] kernel alloc / sel[2] clears to 0 |

**Reachability analysis:** 0 user-controllable writes through dispatch (direct call, 1-level BL,
2-level BL — all checked). Every object write happens during surface creation or kernel-internal
allocation, never from a post-creation external method on an existing surface.

---

## Path 2: allocSize post-creation mutation — DEAD

**Claim:** `allocSize` at +0x90 is immutable after surface creation.

**Evidence:**
- The STR to +0x90 at `0xfffffff00a330784` is inside `parse_properties` (`0xfffffff00a32e174`,
  4946 instructions)
- Call chain: `parse_properties` ← `init` (`0xfffffff00a32db74`) ← `create/alloc`
  (`0xfffffff00a346e94`) ← 4 creation callers ONLY
- All 3 `"IOSurfaceAllocSize"` string references are in creation paths
- All 10 STR to `[reg, #0x90]` examined: **NONE** reachable from external method on existing surface

**Verdict:** `allocSize` is set once during `parse_properties` in the creation flow and never
modified afterward. No selector, no property set, no internal path mutates it post-creation.

---

## Path 3: ip_context write-through — DEAD

**Claim:** No code path in the Mach IPC subsystem dereferences `ip_context` (+0x78) as a write
destination.

**Evidence:**
- 384KB of IPC code scanned (`0xfffffff00ab20000` – `0xfffffff00abc0000`)
- 19 `LDR [Xm, #0x78]` hits total:
  - 7 = PAC vtable dispatches (`autda` + `blraa`), NOT ip_context
  - 2 = waitqueue linked-list surgery with sanity check (`brk` on failure)
  - 3 = actual ip_context uses:
    1. `mach_port_set_context`: writes value TO +0x78
    2. Notification handler: passes ip_context as MSG argument (read-only)
    3. Comparison: checks ip_context against expected value

**Verdict:** `ip_context` is pure data storage. The kernel stores a 64-bit value there and reads
it back, but **never follows it as a pointer** and **never uses it as a write destination**.
`mach_port_set_context` writes TO the field — it doesn't write THROUGH it.

---

## Path 4: thread+0x3c8 — DEAD (premise false)

**Claim:** `thread+0x3c8` is NOT `ip_context` — it is a **turnstile pointer**.

**Evidence:**
- `thread+0x3c8` = turnstile pointer (zalloc type=5, flags=0x8004)
- 49 `LDR` hits at this offset, 35+ in scheduler code with zone validation + back-pointer check
- IPC thread fields are at `+0x370` – `+0x390`, NOT +0x3c8
- Entire Mach IPC range (512KB): **ZERO** `STR` to `[reg, #0x3c8]`
- The original hypothesis that ip_context could chain through thread+0x3c8 to reach a writable
  target is based on an incorrect field identification

---

## Supporting evidence: inner-struct one-way mirror

A separate 6-agent workflow confirmed the inner struct is a **one-way mirror**:
- Sync function at `0xfffffff00a3390a8` uses a 22-bit bitmask to selectively copy fields FROM the
  C++ object TO the inner struct
- 53,639 instructions scanned in IOSurface kext: **ZERO reads** of allocSize, bytesPerRow, width,
  or height back from the inner struct through any AUTDA-authenticated path
- All 15 reads of allocSize come from C++ `+0x090`
- All 2 reads of bytesPerRow come from C++ `+0x068`

This kills any strategy that depends on the kernel reading corrupted size/stride values from the
shared mapping.

## Supporting evidence: +0x058 redirect dead for writes

- 16 framework functions tested (Lock/Unlock read/write, SetValue, CopyValue, CopyAllValues,
  RemoveValue, RemoveAllValues, IncUseCount, DecUseCount, GetUseCount, GetSeed, GetWidth,
  GetHeight, CreateMachPort)
- 31 IOKit selectors tested (sel 0–30)
- Dual-remap setup: surface A (source) + surface B (target), each with own vm_remap
- Redirect A's +0x058 → B's kptr value
- Monitor B's inner struct for changes
- **Result: 0 writes through the +0x058 redirect from any trigger**

## Annotation

The combined evidence from 4 independent agents + the one-way mirror workflow + the +0x058 audit
constitutes an **exhaustive elimination** of the IOSurface and IPC kwrite surface. The kernel's
IOSurface implementation maintains strict separation: the shared inner struct is a read-only
(from kernel's perspective) echo of the C++ object's state, never consulted for write operations.
The IPC subsystem treats `ip_context` as opaque data storage, never as a pointer to follow.

The only surviving kwrite candidate is the IGMP UAF — see
[`device-test-4path.md`](device-test-4path.md).
