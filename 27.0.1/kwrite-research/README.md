# Kernel Write Research — IOSurface Inner Struct Exploitation

**Status:** ❌ All paths dead (2026-12-07)
**Device:** iPhone 16 Pro Max (iPhone17,2 / A18 Pro) — iOS 27.0.1 (24A446)

After achieving kread via IOSurface UAF + vm_remap, this track investigated every path from the
kread primitive to a kernel write. Result: the IOSurface and IPC kwrite surface is **exhaustively
dead**.

## Phase 1 — kernel reads metadata from shared inner struct (2026-12-07)

Corrupting these fields in the inner struct (via vm_remap) IS reflected in API return values:

| Offset | Field | Reflected In | Original → Corrupted |
|--------|-------|-------------|---------------------|
| +0x088 | surfaceID | GetID | 283 → 0xCAFE0002 |
| +0x090 | allocSize (8B) | GetAllocSize | 65536 → 262144 |
| +0x098 | width (4B) | GetWidth | 128 → 0xCAFE0000 |
| +0x0a0 | height (4B) | GetHeight | 128 → 0xCAFE0001 |
| +0x0a8 | bytesPerRow (4B) | GetBytesPerRow | 256 → 2048 |

NOT reflected: +0x008 (useCount), +0x020 (genCounter), +0x0c0 (second allocSize copy — kernel-side).

**Pixel buffer OOB already accessible:** the pixel buffer VM mapping extends FAR beyond allocSize.
Adjacent surfaces' pixel buffers are readable without corruption (`base+alloc`, `base+alloc+0x1000`,
`base+alloc×2` all readable before any corruption).

## Phase 2 — baseAddr redirect WORKS (2026-12-07)

- Corrupting +0x070 redirects `GetBaseAddress` and Lock behavior
- `Lock(write)` on surf[0] with redirected baseAddr → returns surf[1]'s base
- Writing through surf[0] modifies surf[1]'s pixel buffer (CAFEBABE visible)
- **This is an arbitrary userspace write redirect**, not kernel write
- 32 independent surfaces on one remap page (spacing 0x1C0)
- Mapping is 16× allocSize (256KB for 16KB alloc)
- Cross-surface pixel write: contiguous buffers at 0x4000 intervals

**CopyAllValues +0x058 redirect:** pointing +0x058 at allproc → CopyAllValues returned 3 entries,
but always the surface's OWN property dict (IOSurfaceName, CreationProperties,
HorizontalDisparityAdjustment), not raw bytes from the target. Not useful for kread64.

## 4-Agent kwrite path audit — ALL DEAD (2026-12-07)

| Path | Method | Kill mechanism |
|---|---|---|
| IOSurface dispatch | 33 selectors, 422 STR/STP → 84 real object writes | 0 user-controllable writes through dispatch |
| allocSize (+0x90) | Post-creation mutation | IMMUTABLE after init (all 10 STR in creation callers only) |
| ip_context write-through | 384KB IPC code, 19 LDR hits | 0 code paths dereference ip_context as write destination |
| thread+0x3c8 | Hypothesized ip_context chain | PREMISE FALSE — it's a turnstile pointer (zalloc type=5) |

Combined with:
- Inner-struct one-way mirror: kernel never reads back corrupted fields for write operations
- +0x058 redirect: 16 framework funcs + 31 IOKit selectors = 0 writes through

## 4-Path device test (2026-12-07)

| Path | Status | Detail |
|---|---|---|
| IGMP UAF | ✅ **ALIVE** | 8/8 reliable, write gadget at `igmp_v1v2_queue_report` (+0x58 → +0x80/+0x88/+0x90). Blocker: needs IGMP v1/v2 downgrade |
| pipe buffer | ❌ DEAD | Zone isolation confirmed (0 corruption). Buffer ptr PACDA disc=0xab80 |
| OOL descriptor | ❌ DEAD | PAC + zone isolation. OOL PACDA disc=0x5D4F |
| AppleKeyStore | ❌ DEAD | Hardened SEP proxy. 67+ selectors, 3 accessible, 0 anomalies |

**Alive alternative:** `vm_map_copy.cpy_data` has NO PAC, allocates from kalloc.256 (not type-isolated).

## Reports

- [`reports/phase1-inner-struct.md`](reports/phase1-inner-struct.md) — metadata corruption results
- [`reports/phase2-baseaddr-redirect.md`](reports/phase2-baseaddr-redirect.md) — cross-surface write
- [`reports/4path-audit.md`](reports/4path-audit.md) — exhaustive kwrite path elimination
- [`evidence/inner-struct-layout.md`](evidence/inner-struct-layout.md) — full offset map

## Related

- [`../kread-primitive/`](../kread-primitive/) — the kread that enabled this investigation
- [`../krw-dead-paths/`](../krw-dead-paths/) — the broader 143+ dead-path map
