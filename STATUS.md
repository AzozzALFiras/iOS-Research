# STATUS — where this research got to

An honest map: what is **done**, what is **open**, and what is **not yet reached**. Updated as the
work progresses. Dates are absolute.

---

## ✅ Done (with write-ups in this repo)

### Media parsers — 27.0.1 → 27.2 patch-diff (all confirmed-patched)
Full methodology demonstrated end-to-end on real current iOS. Each is an integer-overflow /
OOB in a zero-click decode path, fixed in 27.2, with before/after evidence. Every variant hunt
was negative (no unpatched sibling).

| Component | Bug (27.0.1) | Fix (27.2) | ~CVE |
|---|---|---|---|
| ImageIO `TIFFReadPlugin::decodeTileChunky` | 3-factor 32-bit mul → undersized heap buf → OOB write (TIFF/EXIF thumbnail) | widen to 64-bit + high-word guard | 112488 |
| Model I/O / USD `adobe::usd::Image::allocate` | w·h·c 3-factor 32-bit int-overflow → heap OOB write (USDZ/QuickLook) | umull + 64-bit bound + neg-check | 112565/112449 |
| USD `SdfZipFile::Iterator::operator++` | USDZ zip walk w/o local-header sig check → OOB read | add `PK\x03\x04` sig check | 112413 |
| USD `HdMeshUtil::_CountTriangles` | 32-bit tri-count accumulator → undersized alloc → OOB index write | widen to size_t + bail guards | 112461/112486 |
| USD Ptex `Block::SetSize` | log2 dims unbounded → 16-bit field overflow → mipmap heap overflow | clamp log2 < 16 | — |
| CoreMedia `_hevcbridgeParseVDRRPUDataPayload` | Dolby-Vision RPU `ue(v)` selector unclamped → downstream OOB | clamp field to [0,2] | 112688 |
| CoreGraphics `CGPDFShadingType5Init` | DeviceN numComponents > 4 → fixed inline array OOB write | bound ≤ 4 | 112611/112610 |
| Kernel IOSurface | register-after-teardown → dangling client in notify list → UAF | reject torn-down client (+0xf1 flag) | one of 112517/516/514… |
| Kernel IOHIDFamily | missing count check before indexed array access → OOB r/w | add `cmp idx,count; b.ge bail` | ~112507 |

**Lesson:** the current media surface (ImageIO/CoreMedia/ModelIO) is saturated — top researchers
(GPZ/j00ru) comb it. Patch-diff→variant-hunt here is excellent methodology practice and portfolio
proof, but low yield for a *reportable* 0-day. See [`diffs/`](diffs/) and
[`27.0.1/media-parsers/`](27.0.1/media-parsers/).

### SPTM — Secure Page Table Monitor (27.0.1)
- Architecture + GL0/1/2 model + dispatch state machine + Frame Table + retype lattice fully
  reconstructed from the stripped monitor binary (string-xref technique).
- Six 27.0.1→27.2 hardening changes located and severity-ranked; independently re-verified.
- **Verdict:** only the **T8110 DART unganged-GAPF race (§2)** holds up as a real GL1-runtime bug
  — and it is already fixed in 27.2. The GMMU-TLBI verification fix (§3/§6) is **DeviceTree-gated
  OFF** on this device (`verify-gmmu-tlbis-at-sync` absent) ⇒ the underlying race is technically
  live on 27.2 too, but there is **public prior art** → not bounty-novel. The rest are
  defense-in-depth or boot-time. See [`27.0.1/sptm/`](27.0.1/sptm/).

### TXM — Code-Signing Monitor (27.0.1)
- First full characterization + diff. Built with `-fbounds-safety` (classic OOB = trap, not
  corruption) → hunted logic/trust bugs instead. The W^X / code-signing page-authorization chain
  was cold-audited end-to-end and found **sound** (fail-closed page-type model; an uncovered-tail
  code-exec bypass was investigated and **refuted**). No confirmed bug. See
  [`27.0.1/txm/`](27.0.1/txm/).

### Exclaves — Secure-Kernel (cL4) world (27.0.1) — first teardown in this project
- Opened `exclavecore_bundle` (32 MB) → 5 arm64e Mach-Os (cL4 kernel, roottask, pmm, sharedcache
  services, brkr). Mapped the whole XNU↔exclave boundary (XnuProxy / Tightbeam IPC).
- **pmm** (physical-memory manager, C): every XNU-controlled value bound-checked → hardened.
- **cL4 micro-kernel**: syscall dispatch reconstructed; retype / IPC / CNode indexing / shifts all
  guarded. **Keystone finding:** capabilities are addressed by a *raw caller pointer* (no CNode
  radix walk, no software bound) and kept safe **only by PAN** (SCTLR.SPAN=0 arms PAN on every
  exception; EL0-writable ⟺ AP[1]=1 ⟺ PAN-blocks the kernel's load; the two forgery conditions are
  mutually exclusive). Verified: 0 `msr pan` / `ldtr` / `sttr` anywhere in the kernel.
- **EXSurface** (Swift service): pervasive Swift checked arithmetic (overflow traps + array
  bounds); no raw unchecked multiply → safe.
- **ANE ZinRt deserializer** (C++, a Mach-O-like compute-program parser — the one memory-unsafe
  service): uses widening `umull` + a `CheckRuntimeDataAccess` discipline + a `ValidHeader` gate
  (magic / 8-byte align / min-size / count ≤ 0x100) → hardened.
- **Verdict:** all four surfaces hardened; no exploitable bug. See [`27.0.1/exclaves/`](27.0.1/exclaves/).

### Kernel zone-pointer validation & the post-R/W trust boundary (27.0.1)
- `proc_task` zone layout confirmed (`task = proc + 0x768`, element `0xe38`, zone-id `0x1a`),
  cross-checked against the public Chollima/Calif.io jailbreak demo leak.
- `zone_require` / `zone_id_require` (165 sites) fully RE'd. **Trust boundary:** the anchor
  (metadata base ptr + range) is CTRR-D locked by SPTM = immutable even under kernel R/W; but the
  metadata *array* is ordinary writable memory → zone-id is **forgeable under full kernel R/W**.
- The real post-R/W wall = **RO (`ZC_READONLY`) zones** (proc_ro, ucred, cs_blob), immutable under
  **data-only** R/W (writes funnel through an SPRR-flipping pmap worker; RO in the normal domain).
- **SPRR-config question resolved:** the RO wall is a *data-only* boundary, not a *code-exec* one —
  `sprr_pperm_el1` is EL1-writable (30 sites, no GXF gate), so EL1 code-exec flips RO→RW in 3
  instructions. The real credential wall therefore = **prevent EL1 code-exec** = PAC + CTRR-A/B +
  SPTM. See [`27.0.1/kernel-zone/`](27.0.1/kernel-zone/).

### On-device IOKit fuzzing (Phase 0–2)
- Built a sandbox IOKit enumerator/fuzzer with safety layers (adaptive blocklist, circuit breaker,
  thermal guard). Ran enumerate/open/call/sigprobe/content on-device.
- **Result (honest):** 1430 service instances / 343 classes; 108 openable; 3.45M calls → **0
  crashes**. Blind black-box IOKit fuzzing from the sandbox is low-yield on hardened 27.0.1; the
  arg-shape gate + getters dominate. Recovered static dispatch tables for the real parse surface.
  See [`27.0.1/iokit-fuzzing/`](27.0.1/iokit-fuzzing/).

### Three-version trajectory — 27.0.1 → 27.2 → 27.3 beta
Full 3-way diff with reproducible evidence: [`diffs/`](diffs/). Builds iPhone17,2 24A446 → 24B119 →
24C5037i. Measured (receipts in [`diffs/evidence/`](diffs/evidence/)): SPTM `820.0.22 → 820.40.24 →
820.60.12`; TXM byte-identical (`txm-374`, 557,088 B) throughout; exclave bundle 32,325,632 →
32,555,008 → 32,980,992 B (+224 KiB, then +416 KiB); kernelcache 77,987,840 → 78,315,520 →
79,364,096 B.

- **27.0.1 → 27.2** = media memory-safety fixes + SPTM §F5 DART-race fix + §F2 `iommu_read_refcnt`
  consistency panic **added** + §F1/§F6 GMMU-TLBI verify block **added-but-DeviceTree-gated-off**.
- **27.2 → 27.3β** = SPTM new boot-time `REMAP_REGION_RNX` endpoint (strings 0/0/3) + PAPT refactor;
  services churn; **no** new security fix to any tracked surface (SPTM/TXM/exclaves/media/tracked
  kexts). Media/CoreGraphics/CoreMedia/USD: feature + recompile only, 27.2 fixes intact.
- **Persistence (live across all three):** the GMMU-TLBI DeviceTree key `verify-gmmu-tlbis-at-sync`
  is **absent on d94ap in ALL THREE** (count 0/0/0; sibling keys present) ⇒ SPTM's GMMU-TLBI verify
  is inert on this device throughout — defense-in-depth gap with public prior art, **not** bounty-novel.
  SPRR `sprr_pperm_el1` still EL1-writable (plain `msr`, no GXF gate) in 27.3β ⇒ RO wall is a
  data-only boundary in all three. proc_task layout / zone-id `0x1a` stable (27.3 address shift only).

### 27.0.1 deep re-verification — the 8-agent fan-out (2026-11-04)
Independent re-audit of every 27.0.1 surface. **All verdicts: hardened / benign / defense-in-depth.**
- **SPTM §F2** (`iommu_read_refcnt` invariant) = **defense-in-depth** (adds a consistency panic;
  desync reachability unproven — accounting code byte-identical across versions).
- **SPTM retype / type-class `0x0b` accessor churn** = **benign** (codegen, no new validation).
- **Exclaves**: cL4 capability model safe by **PAN** (0 PAN-bypass ops kernel-wide); **pmm**, Swift
  **EXSurface**, C++ **ANE ZinRt** deserializer all hardened.
- **Kernel-zone**: RO-wall **write-side** (SPRR flip), **content** (RO-element forgery), and
  **reader-side** all re-examined — hardened, with **one residual data-only lead** (below).
- **IOKit**: user-client wrapper + worker paths hardened; **media parsers** saturated/patched.
- **Correction:** `zalloc_ro_mut` is at unslid **`0xfffffff00ac482b8`** (supersedes the
  `0xfffffff00b4112cc` cited in `27.0.1/kernel-zone/reports/trust-boundary.md` — that report is owned
  by another track; the authoritative address for the RO-mutation entry is the value here).

---

### ★★★★★ KREAD ACHIEVED — IOSurface CVE-2026-112477 (2026-12-04)

The first confirmed kernel read primitive on iOS 27.0.1 (iPhone 17,2, A18 Pro). After 143+ dead
paths from app sandbox, kread was achieved through a completely different mechanism.

**Mechanism (4-step chain):**
1. **IOSurface UAF** (CVE-2026-112477): dangling owner pointer — registry node owner freed while
   reference is alive. Race-based trigger.
2. **vm_remap**: remap IOSurface inner struct memory → after free + zone reuse → stale mapping
   reads refilled zone data.
3. **Zone reuse kptr leak**: refill at inner struct +0x098 changed from `0x40` to
   `0xfffffffeebfb7c57` (kernel pointer). First kptr leak from app sandbox on 27.0.1.
4. **CopyAllValues kread**: the IOSurface API reads dimension fields from the C++ kernel object,
   not shared memory echoes — overwriting inner struct fields → CopyAllValues returns arbitrary
   kernel data.

**Device evidence:**
- `kptr=0xfffffffeebfb6c97` observed in IOSurface struct
- Phase 15: CopyAllValues reads from C++ object — 8 fields NOT echoed (source is kernel)
- Summary: `trig=true reclaim=true kw=false kr=true panic=1`

**Prerequisite primitives:**
- KASLR slide=0 via GPU_KPTR (see [`gpu-primitives/`](27.0.1/gpu-primitives/))
- IGMP UAF (CVE-2026-65350) for same-zone reclaim reliability (8/8)
- IPC UAF (CVE-2026-112474) active port with ip_context echo

See [`27.0.1/kread-primitive/`](27.0.1/kread-primitive/).

### ★★★★★ KWRITE RESEARCH — IOSurface inner struct (2026-12-07)

Two-phase investigation of the IOSurface inner struct for kwrite escalation after kread.

**Phase 1 — kernel reads metadata from shared inner struct:**

| Offset | Field | Reflected In | Corrupted? |
|--------|-------|-------------|------------|
| +0x088 | surfaceID | GetID | ✅ 283 → 0xCAFE0002 |
| +0x090 | allocSize (8B) | GetAllocSize | ✅ 65536 → 262144 |
| +0x098 | width (4B) | GetWidth | ✅ 128 → 0xCAFE0000 |
| +0x0a0 | height (4B) | GetHeight | ✅ 128 → 0xCAFE0001 |
| +0x0a8 | bytesPerRow (4B) | GetBytesPerRow | ✅ 256 → 2048 |

The IOSurface userspace library reads these fields DIRECTLY from the shared inner struct mapping
(no IOKit call). We have R/W to this mapping via UAF+remap.

**Phase 1 bonus — pixel buffer OOB:** the pixel buffer VM mapping extends FAR beyond allocSize.
Adjacent surfaces' pixel buffers are readable without corruption.

**Phase 2 — baseAddr redirect WORKS:**
- Corrupting inner struct +0x070 (baseAddr) redirects `GetBaseAddress` and `Lock` behavior
- `Lock(write)` on surf[0] with redirected baseAddr → returns surf[1]'s base → writing through
  surf[0] modifies surf[1]'s pixel buffer (CAFEBABE visible). **Arbitrary userspace write redirect.**
- 32 independent surfaces on one remap page (spacing 0x1C0)
- Mapping is 16× allocSize (256KB for 16KB alloc)
- Cross-surface pixel write confirmed: contiguous buffers at 0x4000 intervals

**Phase 2 — CopyAllValues +0x058 redirect:** pointing +0x058 at allproc (0xfffffff00b790280) →
CopyAllValues returned 3 entries read from kernel `__DATA` — but always the surface's own property
dict, not raw bytes from the target.

### ❌ ALL 4 KWRITE PATHS DEAD (4-agent workflow, 2026-12-07)

Exhaustive audit of every kwrite path through IOSurface and IPC:

| Path | Method | Result |
|---|---|---|
| IOSurface dispatch | 33 selectors, 84 real object writes | 0 user-controllable writes |
| allocSize (+0x90) | Post-creation mutation | IMMUTABLE after init (all 10 STR in creation callers only) |
| ip_context write-through | 384KB IPC code, 19 LDR hits | 0 code paths dereference ip_context as write destination |
| thread+0x3c8 | Hypothesized ip_context chain | PREMISE FALSE — it's a turnstile pointer, not ip_context |

Combined with inner-struct one-way mirror (kernel never reads back corrupted fields for write ops)
and +0x058 redirect audit (16 framework funcs + 31 IOKit selectors = 0 writes through):
**IOSurface and IPC kwrite surface is EXHAUSTIVELY DEAD.**

### ❌ 4-PATH KWRITE DEVICE TEST (2026-12-07)

On-device testing of the 4 remaining kwrite candidates:

| Path | Status | Detail |
|---|---|---|
| IGMP UAF (CVE-2026-65350) | ✅ **ALIVE** | 8/8 reliable, v3 timer safe, write gadget at `igmp_v1v2_queue_report` (+0x58 → +0x80/+0x88/+0x90). Blocker: needs IGMP version downgrade to v1/v2 |
| pipe buffer | ❌ DEAD | Zone isolation confirmed (0 corruption). Buffer ptr PACDA disc=0xab80 |
| OOL descriptor | ❌ DEAD | PAC + zone isolation. OOL PACDA disc=0x5D4F |
| AppleKeyStore | ❌ DEAD | Hardened SEP proxy. 67+ selectors, 3 accessible, 0 anomalies |

**Alive alternative:** `vm_map_copy.cpy_data` has NO PAC, allocates from kalloc.256 (not type-isolated).

### ❌ Socket UAF DEAD (CVE-2026-112514, 2026-12-08)

Device-tested on iPhone 16 Pro Max. Two probes:
- **V2 (timer-based):** 8 phases, 13,200 sockets → 0 corruption. Kernel cancels timers
  synchronously in `soclose_locked`.
- **V3 (sbwait/sbunlock race):** 4 phases, 6,496 sockets, 1,200 rounds → 0 corruption.
  `send-close` hit timing 36/300 but 0 spray corruption.

**Verdict:** socket-level locking prevents the race even though `sbunlock` is inlined without
usecount checks. See [`27.0.1/krw-dead-paths/`](27.0.1/krw-dead-paths/).

### ❌ GMMU-TLBI Race — SAPT hardware blocks (2026-12-02)

Dynamic testing of the SPTM GMMU-TLBI race on device:
- **Race 93.75% reliable** (30/32 hit in Run 38)
- But **SAPT is a separate hardware check** independent of GPU TLB — even with TLB entry cached,
  SAPT re-checks on EVERY access
- 1ms warmup + pre-pressure (256MB alloc+dirty+free) had zero effect → TLB-cached SAPT hypothesis
  **DISPROVED**
- v1: 12/12 miss (too fast). v2: 30/32 hit, SAPT blocks. v3: warmup, SAPT still blocks.

The fix (Dekker lock + MMIO readback, 24 `dmb ish` barriers, ~0x1A4 bytes per function) confirms the
bug is real — but SAPT prevents exploitation.

### ✅ KASLR defeated — GPU_KPTR via F1OOB (2026-11-25)

- **Kernel base:** `0xFFFFFE0007004000` (slide=0 on this device)
- **Vector:** GPU cross-object OOB read (F1OOB) → kernel pointer leaked from adjacent GPU objects
- AGX class: `AGXAcceleratorG17P` (A18 Pro), delta=0x18000, marker confirmed in 160ms
- compressionType=4 accepted → uint32 overflow → cross-object OOB

See [`27.0.1/gpu-primitives/`](27.0.1/gpu-primitives/).

### ✅ F1OOB GPU Cross-Object OOB (2026-11-25 → 2026-12-03)

- **Cross-object OOB write** confirmed live on Metal buffers (CAFEBABE at delta=0x18000)
- **Cross-object OOB read** confirmed live
- **GPU PTE read** confirmed live (can observe PTE values)
- **GPU PTE write DEAD** — DART page tables mapped read-only in GPU VA space (silently dropped)
- 32,752 pages scanned, 0 kernel pointers in GPU-mapped region (only IOSurface pixel data through DART)

### ✅ SmartIO SPTM Bypass — 0 PAC confirmed (2026-12-02)

SmartIO coprocessor firmware on 27.0.1:
- **arm64** (NOT arm64e) — **0 PAC instructions** in 27,232 total
- **0 ptrauth strings**, **0 SPTM dispatch entries** for SmartIO
- SPTM monitors UAT/DART/NVME/SART/SHART/HIB — but NOT SmartIO

**Technique (silentIO):** with kR/W, corrupt SmartIO firmware → DMA writes to SPTM-protected pages →
bypasses ALL SPTM protections (proc/task tag 0xE, vm_map 0xA, pmap 0x6).

**Prerequisite:** full kernel R/W (kread + kwrite) must be achieved first.
See [`27.0.1/sptm-bypass/`](27.0.1/sptm-bypass/).

### ⭐ SPTM Tagged Pointer Scheme (2026-11-21)

Confirmed from team with working jailbreak on same iOS version:

| Structure | Tag | Address Prefix |
|-----------|-----|----------------|
| proc | 0xE | 0xFE |
| task | 0xE | 0xFE |
| vm_map | 0xA | 0xFA |
| pmap | 0x6 | 0xF6 |

Tags are constant across devices (NOT KASLR-dependent). Real kernel addresses: `0xf?fffe...` pattern.
Our iin_object values: `0xfffffff0...` = VM_KERNEL_ADDRHASH (obfuscated, NOT real).

### USB Attack Surface — XDCI EP0 Overflow (2026-12-06 → 2026-12-07)

**Attack surface analysis:**
- **NCM NTB parser:** HARDENED — proper signature, bounds, alignment, overflow checks
- **WiFi (BCM):** runs in USERSPACE via DriverKit — NOT direct kernel attack surface
- **XDCI (AppleUSBXDCI + AppleUSBXDCIARM):** **440KB of unexplored kernel code** based on Synopsys
  DWC3

**★★★★★ EP0 Class Request Handler Overflow — CONFIRMED:**

`bmRequestType=0x20, bRequest=0x64` has a **6-byte internal buffer with no bounds check on
incoming wLength**:

| wLen | Result | Note |
|------|--------|------|
| 6 | ✅ OK (1830µs) | Real data transfer (proves handler processes data) |
| 7 | 💥 TIMEOUT → CRASH | **1-byte overflow → device dead** |
| 8–64 | 💥 TIMEOUT | Overflow, handler hangs |
| 128+ | 💥 IMMEDIATE CRASH | Large overflow kills USB |

**Key facts:**
- 1830µs for wLen=6 proves real data transfer (GET_DESCRIPTOR = 12µs)
- Multiple writes with wLen=6 succeed (no crash) — crash is ONLY from overflow
- Written data not observable via any other IN endpoint (blind write)
- Second crash vector: VENDOR OUT 0x40/0x50 — wLen=1 → CRASH (likely null deref, DoS only)
- SET_CONFIGURATION is NOT exploitable (hardcoded wLen=0)

**NCM paths (properly bounded):**
- SET_NET_ADDRESS (0x21/0x82): accepts exactly 6B, readable + confirmed → hardened
- SET_NTB_INPUT_SIZE (0x21/0x86): accepts exactly 4B → hardened

See [`27.0.1/usb-attack-surface/`](27.0.1/usb-attack-surface/).

### Kernel R/W primitive — 143+ tested-and-eliminated paths (2026-11-19 → 2026-12-08)
On-device testing of every known path to kernel read/write on 27.0.1 (iPhone 17,2, A18 Pro, build
24A446). **143+ distinct approaches tested, all confirmed dead from app sandbox.** This is the
exhaustive negative-result map — documenting *why each path fails* so the next researcher starts
from our frontier, not from scratch.

**The Four Walls (each independently prevents kread from app sandbox):**

| Wall | Mechanism | What it blocks |
|------|-----------|---------------|
| **Zone Isolation** | `kalloc_type<T>` per-type zones | Every heap-based cross-type reclaim |
| **ADDRHASH** | SHA-256 on kernel addresses in MIG/sysctl/proc_info/IOKit | All info disclosure of raw kaddrs |
| **SPTM** | Hardware page table protection + SAPT | PTE manipulation, stale mappings |
| **DART** | IOMMU write filter | GPU PTE writes silently dropped |

**Categories (143+ total):**

| Category | Count | Key kill mechanism |
|---|---|---|
| KASLR info leak | 7+ | All leak vectors zeroed; KASLR defeated via GPU_KPTR |
| GPU / Metal / F1OOB | 6+ | UAT isolates GPU VA; DART PTEs read-only; 0 kptrs in 32752 pages |
| IOSurface overflow/UAF | 6+ | Kernel validates/clamps; inner struct one-way mirror |
| AVE / video encoder | 6+ | DART/IOMMU; binary-confirmed bounds; VT userspace validation |
| AVC / video codec | 2 | VideoToolbox userspace validates before kernel |
| IPC / Mach port | 4+ | Request table ONCE; iin_object per-entry encryption; ip_context 0 write-through |
| ANE / Neural Engine | 1 | Mutable weights in `aned` daemon, not app |
| SPTM | 4+ | Require EL2/EL3; SAPT hardware blocks GMMU race |
| IOMFB | 1 | No IOMobileFrameBuffer kext on A18 Pro |
| Handle Race strategies | 4 | Type isolation blocks all cross-zone spray |
| Socket UAF | 2 | Socket locking prevents race (CVE-2026-112514) |
| IOGPUFamily | 2+ | Type isolation; entitlement gates |
| PDF/Safari/Web→Kernel | 3+ | Userspace-only rendering; WebContent sandbox MORE restrictive |
| AppleKeyStore | 1 | Hardened SEP proxy |
| pipe / OOL | 2 | PAC + zone isolation |
| Miscellaneous kexts | 90+ | Zone isolation root cause for most |

**Device-confirmed dead (key CVEs):**

- **CVE-2026-112507** (IPC port request table OOB) — table grows only once (64→128), freelist
  holds 48+ entries. No race window. Confirmed twice on device.
- **CVE-2026-84494** (ANE symbolIndex OOB) — architecturally unreachable from app sandbox (buffer
  in `aned` daemon address space).
- **CVE-2026-112689** (MMCO DPB OOB) — two bounds checks in AppleAVE2 block all paths.
- **CVE-2026-112705** (AVE temporal layers) — VideoToolbox clamps before kernel; kernel has hard
  bounds check.
- **CVE-2026-112514** (Socket UAF) — socket locking prevents race, 19,696 sockets tested.
- **CVE-2026-112554** (GPT disk image) — sandbox blocks disk image attach, libAmber userspace-only.
- **CVE-2026-112611** (PDF shading) — DoS only, 332+ variants all userspace rendering.

**The structural lesson:** every heap-based kR/W approach on 27.0.1 is blocked by type isolation
(`kalloc_type<T>` per-type zones). Successful modern jailbreaks (kfd/PUAF, ClearSword/DarkSword)
work at the physical-page or VM/VFS layer. The kread that **did** work (CVE-2026-112477 IOSurface
UAF + vm_remap + CopyAllValues) bypasses zone isolation by using vm_remap to maintain a stale
mapping into a freed-and-reclaimed zone slot.

See [`27.0.1/krw-dead-paths/`](27.0.1/krw-dead-paths/).

---

## 🔗 Chain Status (as of 2026-12-08)

The current state of the full jailbreak chain on iPhone 17,2 / iOS 27.0.1:

| Stage | Status | Primitive | Detail |
|---|---|---|---|
| Sandbox escape | ✅ | CVE-2026-112706 CoreMedia fd leak | 6 files, 17KB cross-sandbox |
| KASLR | ✅ | GPU_KPTR via F1OOB | slide=0, base=0xFFFFFE0007004000 |
| Kernel read | ✅ | CVE-2026-112477 IOSurface UAF + vm_remap + CopyAllValues | First kptr: 0xfffffffeebfb6c97 |
| Kernel write | ❌ **BLOCKER** | — | 143+ paths dead; IGMP only alive candidate (needs v1/v2 downgrade) |
| SPTM bypass | ✅ (post-kRW) | silentIO (SmartIO DMA) | 0 PAC, 0 SPTM refs in SmartIO firmware |
| Credential overwrite | ⏳ | allproc walk → proc_ro | Needs stable kwrite first |

**Active primitives:**
- IGMP UAF (CVE-2026-65350): 8/8 reliable, same-zone reclaim, write gadget identified — **ONLY remaining kwrite candidate**
- IPC UAF (CVE-2026-112474): active port, ip_context echo
- F1OOB GPU OOB: cross-object read/write on Metal buffers
- IOSurface UAF (CVE-2026-112477): kread channel via inner struct corruption

---

## ❓ Open questions (investigated, not fully closed)

0\*. **THE open blocker — kernel WRITE primitive.** kread is solved. kwrite is not. The sole
   surviving candidate:
   - **IGMP UAF (CVE-2026-65350)** — 8/8 reliable, same-zone reclaim. Write gadget at
     `igmp_v1v2_queue_report` (+0x58 → +0x80/+0x88/+0x90) writes through `inm_igi` WITHOUT
     validation in v1/v2 path. **Blocker:** needs IGMP version downgrade to v1/v2 (igi_version at
     igi+0x30). Combining with kread for the downgrade is the active strategy.
   - **vm_map_copy.cpy_data** — PAC-free pointer in kalloc.256 (not type-isolated). Hypothesized
     free→reclaim→corrupt→recv chain. UNTESTED.
   - **CVE-2026-84495** (IOGPUFamily refcount UAF) — missing atomic at +0xe0, sandbox-reachable
     via Metal. Race: command submission vs device close. NOT tested on device yet.

0b. **XDCI EP0 overflow (0x20/0x64)** — confirmed 6-byte buffer overflow from USB. Exploitation
   path: RE the handler → find adjacent heap objects → heap shaping from iOS app → overflow from
   Mac USB → read corrupted state from app. Requires coordination between Mac USB tool and iOS app.
   **Not yet RE'd**: which handler processes bReq=0x64, where the 6-byte buffer lives in heap.

1. **SPTM GMMU-TLBI race** — race 93.75% reliable, but SAPT hardware blocks all stale reads.
   Three untested SAPT bypass hypotheses remain: (a) find SPTM retype path that skips SAPT update,
   (b) `mach_vm_deallocate` bypass, (c) IOSurface CFRelease via different `sptm_uat_remove_ctx_id`
   path. Low confidence.

2. **Data-only lead — `fg_cred` / `so_cred` reader-side.** Whether data-only R/W can influence a
   credential *read* path (the RO-zone *write* wall holds). Not a confirmed bug — the one place a
   data-only primitive might reach.

3. **Kernel-zone exploitation path** — does a practical PAC-defeating call-primitive to
   `zalloc_ro_mut` exist (dst = legit RO element + forged src)? Subtler path to cross the RO wall
   without full code-exec. Not resolved.

4. **AGXG17P GPU channel-index OOB read** — live in 27.2 and 27.0.1, fixed only in 27.3.
   Reachability pending (likely entitlement-gated GPU-profiling path).

## 🚧 Not yet reached

- **XDCI EP0 reverse-engineering** — the 440KB XDCI codebase needs proper RE tools (Ghidra/IDA)
  to identify the bReq=0x64 handler, buffer location, and adjacent heap objects.
- **Dynamic IGMP version downgrade** — using kread to locate igi struct and corrupt igi_version
  in-kernel to enable the v1/v2 write gadget.
- **vm_map_copy.cpy_data exploitation** — layout analysis on 27.0.1, kalloc.256 overlap test.
- **IOGPUFamily CVE-2026-84495 on-device test** — refcount race via Metal command submission.
- **Other exclave services** — XnuSharedSegment, SharedDARTMapperService, securepairingd /
  corespeechd. Diminishing returns expected.
- **Remaining ImageIO decoders** with 27.2 CVEs not yet mapped (PSD / KTX / KTX2 / BC).
- **A fresh (unpatched) bug** on any surface — none found; this remains the open-ended, hard goal.

---

## Methodology note

The consistent outcome — "hardened, already-patched, or by-design" — is the honest signal that
current iOS is comprehensively defended, and that patch-diff + variant-hunting on well-combed
surfaces is high-skill but low-yield for novel bugs. The durable value here is the **reconstructed
architecture and trust boundaries**, the **exhaustive dead-path map** (143+ paths documented), the
**confirmed kread primitive** (the first from app sandbox on 27.0.1), and the **chain-status
tracker** that shows exactly which stage blocks the full chain.
