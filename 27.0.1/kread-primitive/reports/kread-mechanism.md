# KREAD Mechanism — CVE-2026-112477 IOSurface UAF + vm_remap + CopyAllValues

**Build:** 24A446 (iPhone 17,2, A18 Pro, `d94ap`)
**Date achieved:** 2026-12-04
**App:** AstraSaw v5.3

---

## Overview

The first confirmed kernel read primitive from app sandbox on iOS 27.0.1. After 143+ dead paths
that all hit at least one of the Four Walls (zone isolation, ADDRHASH, SPTM, DART), kread was
achieved through a 4-step chain that sidesteps zone isolation entirely by using `vm_remap` to
maintain a stale virtual mapping into a freed-and-reclaimed zone slot.

---

## Step 1: IOSurface UAF (CVE-2026-112477)

### The race condition

**Function:** `cleanup_surface` at unslid `0xfffffff00a34c244` (14,380 bytes in 27.0.1)
**Race type:** TOCTOU on completion flag at `IOSurface+0xf0`

In 27.0.1, the object removal from the shared registry list happens **late** in the cleanup path
(instruction ~#1715). A second thread can re-register the same surface while cleanup is in
progress, creating a dangling owner pointer: the registry node's owner is freed while a reference
remains alive.

**Key offsets in the IOSurface kernel object:**
- `+0xe8` — lock/parent pointer
- `+0xf0` — completion flag (the race target)
- `+0xf1` — `being_unlinked` flag (**NEW in 27.2 fix**)
- `+0xf8` — PAC-protected callback
- `+0x108` — handle_map
- `+0x150` — internal mutex

### The 27.2 fix

Apple moved the removal **early** in the cleanup path (instruction ~#1683) and added a new flag
at `+0xf1` (`being_unlinked`) that is set during the unlink operation. The fix description:
"improved locking." This closes the TOCTOU window — any re-registration attempt after the flag is
set gets rejected.

### Trigger variants

Four independent trigger variants were developed, all confirmed working on 27.0.1:

| Variant | Mechanism | Success rate |
|---------|-----------|-------------|
| V_TEARREG | Teardown + re-register race | 1,584 / 1,584 |
| V_LOCKDEG | Lock degradation during cleanup | 200 / 200 |
| REREG+DUALREF | Re-registration with dual references | 100 / 100 |
| COMBINED | Multi-threaded combined strategy | 2,823 threads |

All variants produce the same outcome: a dangling owner pointer in the IOSurface registry.

---

## Step 2: vm_remap — stale mapping into freed zone slot

After the UAF frees the IOSurface inner struct, `vm_remap` is used to maintain a **stale virtual
mapping** into the physical page that contained the freed slot.

**Why this bypasses zone isolation:**

Every other kread approach on 27.0.1 dies to zone isolation — `kalloc_type<T>` per-type zones
prevent cross-type reclaim. The vm_remap technique sidesteps this entirely because:

1. `vm_remap` creates a virtual-to-physical mapping at the VM layer, **above** the zone allocator
2. When the zone frees the slot, the physical page remains mapped through the stale remap
3. When a **same-type** allocation reclaims the slot (another IOSurface), the remap reads the new
   object's data without needing any cross-type spray
4. The zone allocator is unaware of the extra mapping — it only tracks its own metadata

This is the same layer (physical-page / VM) that successful modern jailbreaks (kfd/PUAF,
ClearSword) operate at.

---

## Step 3: Zone reuse kernel pointer leak

After the freed slot is reclaimed by a new IOSurface allocation, the stale remap reads the new
object's data. At inner struct offset `+0x098`, the value changed from `0x40` (the original
width) to `0xfffffffeebfb7c57` — a **kernel pointer** in the physmap region.

This is the first kernel pointer leaked from the app sandbox on iOS 27.0.1. The physmap address
format `0xfffffffe........` matches the confirmed physmap_base (~`0xfffffffe00000000`).

**Additional kptr:** `kptr=0xfffffffeebfb6c97` observed at the inner struct's +0x058 field (the
per-surface kernel physmap back-pointer).

---

## Step 4: CopyAllValues kread channel

The critical insight: the IOSurface `CopyAllValues` API reads dimension fields (width, height,
allocSize, bytesPerRow, surfaceID) from the **C++ kernel object**, NOT from the shared memory
mapping. Phase 15 testing confirmed that **8 fields are NOT echoed** — their values come from the
kernel-side C++ object, not from what userspace wrote to the shared mapping.

By overwriting inner struct fields via the stale remap, we control what `CopyAllValues` returns.
Specifically:

1. Write a target kernel address to the inner struct's +0x058 field (the kptr field that
   `CopyAllValues` follows for property dict reads)
2. Call `CopyAllValues` → kernel reads from the target address
3. Parse the returned dictionary entries to extract raw bytes

**Device confirmation:**
```
kread_possible = YES (pipe setup succeeded in israce_run)
Summary: trig=true reclaim=true kw=false kr=true panic=1
```

The `panic=1` indicates one kernel panic occurred during testing — the race needs refinement for
production reliability, but kread is confirmed working.

---

## IGMP UAF integration for reclaim reliability

The IGMP UAF (CVE-2026-65350) provides **same-zone reclaim reliability** (8/8 on device). After
the IOSurface inner struct is freed:

1. IGMP multicast join (`IP_ADD_MEMBERSHIP`) sprays `in_multi` structs (216 bytes) into the same
   zone
2. The timer-based race window (seconds, not microseconds) allows controlled reclaim
3. The reclaimed slot contains controlled data at known offsets

This combination — IOSurface UAF for the dangling mapping, IGMP UAF for reliable reclaim — is
what made kread achievable after 143+ dead paths.

---

## Limitations

- **kwrite is NOT achieved** (`kw=false`). The inner struct is a one-way mirror: kernel writes TO
  it, never reads back for write operations. See
  [`../kwrite-research/`](../../kwrite-research/) for the exhaustive kwrite investigation.
- **panic=1** — race reliability needs improvement for a stable exploit
- **CopyAllValues returns property dicts**, not raw 8-byte reads — parsing is required

## Related

- [`evidence/kptr-leak.md`](../evidence/kptr-leak.md) — raw device output
- [`evidence/inner-struct-layout.md`](../evidence/inner-struct-layout.md) — full offset map
- [`evidence/race-variants.md`](../evidence/race-variants.md) — variant success rates
- [`prerequisite-primitives.md`](prerequisite-primitives.md) — KASLR, IGMP, IPC UAF
