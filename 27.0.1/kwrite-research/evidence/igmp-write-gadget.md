# IGMP Write Gadget — CVE-2026-65350

**Build:** iOS 27.0.1 (24A446) · iPhone 17,2 (A18 Pro)
**Component:** XNU BSD networking — `igmp.c`, `in_mcast.c`

---

## struct in_multi layout (216 bytes, type-segregated zone)

```
+0x00  : inm_addr        (struct in_addr, 4 bytes) — multicast IP address (WE CONTROL)
+0x04  : padding
+0x14  : inm_debug        (uint32_t)
+0x18  : flag byte        — bit 0 checked by timer (gate for processing)
+0x20  : back-ptr         — SLIST_REMOVE comparison target
+0x38  : inm_ifp          (ifnet*) — DEREFERENCED by timer (reads ifp+0x20)
+0x50  : inm_in_nrele     (bool) — WRITTEN ← 0 by timer (clear nrele flag)
+0x58  : inm_igi          (igmp_ifinfo*) — FOLLOWED by write gadget (NO validation in v1/v2)
+0x60  : inm_link.sle_next (ptr) — WRITTEN by timer (← inm_dthead.sle_first, splices lists)
+0x68  : inm_nrele_link   (SLIST link for deferred-release list)
+0x70  : inm_nrelecnt     (uint32_t) — WRITTEN (decremented, may underflow to 0xFFFFFFFF)
+0xA0  : inm_in_dtle      (bool) — present in DTLE flag
+0xA8  : inm_dtlecnt      (counter)
         ...
+0xD8  : (end of struct, 216 bytes total)
```

## Write gadget: igmp_v1v2_queue_report

**Address:** `0xfffffff00af4e390`

In the IGMPv1/v2 report path, the timer function calls `igmp_v1v2_queue_report` which writes
through the `inm_igi` pointer at +0x58 **without validation**:

```
Writes performed:
  [inm_igi + 0x80] ← mbuf pointer     (attacker-controlled if inm_igi is fake)
  [inm_igi + 0x88] ← mbuf pointer     (attacker-controlled if inm_igi is fake)
  [inm_igi + 0x90] ← count + 1        (attacker-controlled if inm_igi is fake)
```

After reclaiming the freed `in_multi` with controlled data, we control `+0x58` (`inm_igi`). The
write gadget follows this pointer and writes to offsets +0x80, +0x88, +0x90 from it. If we set
+0x58 to point at a kernel object we want to corrupt, the timer writes our data there.

## Timer writes to reclaimed in_multi

Only if `inm_in_nrele == true` (nrele flag is set):

| Target | Value written | Effect |
|--------|---------------|--------|
| +0x50 | ← 0 | Clear nrele flag |
| +0x60 | ← `inm_dthead.sle_first` | Kernel heap pointer — splices list heads |
| +0x70 | ← original − 1 | Decrement (may underflow to 0xFFFFFFFF) |

Freshly reclaimed `in_multi` has `nrele=false`, `timer=0`, `state=IDLE` → timer **SKIPS** it.
The timer only modifies entries with active timers or nrele flags. This means:

- **Reclaim alone is not enough** — need to trigger timer activity on the reclaimed entry
- Need IGMPv3 retransmission timers or router queries to activate the modification path

## Blocker: IGMP version downgrade required

The write gadget at `igmp_v1v2_queue_report` only fires in the **v1/v2 report path**. The v3 path
uses a different function with proper validation.

- `igi_version` lives at `igi+0x30` (the `igmp_ifinfo` struct for the interface)
- Current default: IGMPv3
- Downgrade options:
  1. **kwrite to igi struct** — circular dependency (need kwrite to get kwrite)
  2. **Network IGMP query injection** — `SOCK_RAW` blocked from app sandbox
  3. **sysctl igmp version** — likely blocked from sandbox

## Active strategy

Using the existing kread (IOSurface CopyAllValues):
1. Walk `allproc` → find our process → find network interface → find `igi` struct
2. Use kread to locate `igi+0x30` (igi_version field)
3. Use the IGMP UAF itself to corrupt `igi_version` to v1/v2 (the reclaimed `in_multi` is in the
   same linked structure — a carefully placed reclaim spray could overlap the igi struct if it's
   in the same zone, or use the +0x60 list-splice to corrupt adjacent data)
4. Once v1/v2 mode: trigger report → write gadget fires → controlled write through fake `inm_igi`

## Device test results (2026-12-07)

| Metric | Result |
|--------|--------|
| UAF reliability | 8/8 cycles survived |
| v3 timer cycle | Completed safely |
| Same-zone reclaim | ✅ via IP_ADD_MEMBERSHIP |
| List corruption | Not observed (Δ=0 in ifmaddr enumeration) |
| Kernel faults | Δfaults=+150 (timer traverses, doesn't modify) |

## Annotation

The IGMP UAF is the **only surviving kwrite candidate** on iOS 27.0.1. The bug mechanism
(deferred-task-list dangling pointer, seconds-wide timer window, same-zone reclaim via standard
BSD socket API) is sound and device-confirmed reliable. The version downgrade blocker is the
remaining engineering challenge — it requires creative use of the existing kread primitive to
locate kernel data structures and bootstrap the write gadget.
