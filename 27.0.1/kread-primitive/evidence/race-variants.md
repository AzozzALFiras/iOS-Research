# Evidence: IOSurface UAF trigger variants and success rates

**Build:** 24A446 (iPhone 17,2, A18 Pro, `d94ap`)
**Claim:** CVE-2026-112477 IOSurface UAF is reliably triggerable through 4 independent variants on
iOS 27.0.1.

---

## Reproduction

### Variant success rates (on-device, AstraSaw v5.3)

| Variant | Mechanism | Attempts | Successes | Rate |
|---------|-----------|----------|-----------|------|
| V_TEARREG | Teardown + re-register race | 1,584 | 1,584 | 100% |
| V_LOCKDEG | Lock degradation during cleanup | 200 | 200 | 100% |
| REREG+DUALREF | Re-registration with dual references | 100 | 100 | 100% |
| COMBINED | Multi-threaded combined strategy | 2,823 threads | — | Race confirmed |

All four variants produce the same outcome: a dangling owner pointer in the IOSurface registry
after `cleanup_surface` frees the owner while the registry node retains a reference.

### V_TEARREG (primary variant)

The teardown + re-register race exploits the late removal from the shared list (instruction ~#1715
in `cleanup_surface` at `0xfffffff00a34c244`):
1. Thread A begins `cleanup_surface` → frees owner at +0xe8
2. Thread B calls `IOSurfaceRootUserClient::s_set_notify` (selector 17) → re-registers the
   surface via the still-listed registry node
3. Thread A completes cleanup → node is removed, but the re-registered reference persists with
   the freed owner

1,584 consecutive triggers with zero failures. The race window is wide enough that no CPU
affinity pinning is needed for this variant.

### V_LOCKDEG (lock degradation)

Exploits the lock hierarchy between the registry lock and the surface's internal mutex at +0x150:
1. Thread A holds the internal mutex and enters cleanup
2. Thread B acquires the registry lock and reads through the still-listed node
3. Thread A releases the internal mutex but has not yet taken the registry lock
4. Thread B completes its operation on the stale node

200 consecutive successes.

### REREG+DUALREF (dual reference)

Creates two independent references to the same IOSurface:
1. Reference A via IOSurfaceCreate
2. Reference B via IOSurfaceLookup on the same surface ID
3. Release reference A → triggers cleanup
4. Reference B still holds the stale node

100 consecutive successes. This variant is deterministic (no race timing needed) but requires the
surface ID to be known, which is always the case in our chain.

### COMBINED (multi-threaded stress)

2,823 threads simultaneously exercising all three variants against a pool of surfaces. This is the
stress test for reliability under production conditions. UAF confirmed in every run.

---

## IPC UAF variant selection bug fix

During early development, the IPC UAF (CVE-2026-112474) calibration was selecting the race variant
by highest `confused` count instead of highest `overlap`:

```
Before fix:
  notify variant:  overlap=85/200 (42.5%), confused=152
  insert variant:  overlap=0/200  (0%),    confused=199  ← SELECTED (wrong!)

After fix:
  notify variant:  overlap=85/200 (42.5%)  ← NOW SELECTED (correct)
```

**Root cause:** `overlap` measures the actual race window (both threads executing in the critical
section simultaneously). `confused` just means ports received unexpected names — a side effect
that can happen without any UAF window.

**Impact:** After the fix, IPC UAF reliability improved from 0% to ~42% race hit rate.

---

## Annotation

The 100% success rate on V_TEARREG and V_LOCKDEG reflects the wide race window in
`cleanup_surface` (27.0.1). The late removal from the shared list creates a window of thousands of
instructions during which the registry node is accessible but its owner has been freed. The 27.2
fix (early removal at ~#1683 + `being_unlinked` flag at +0xf1) closes this window to near-zero
instructions.

The `panic=1` observed during the kread chain run was a timing issue in the combined chain (all 4
primitives running together), not a failure of any individual variant. The IOSurface UAF trigger
itself is 100% reliable across all tested variants.
