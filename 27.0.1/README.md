# iOS 27.0.1 (24A446) — iPhone 17,2

The primary build studied in this repo. 27.0.1 is the interesting "current" target: it predates the
media-parser fixes that landed in 27.2, and it is the build the public Chollima/Calif.io jailbreak
demo targets, so its mitigations are worth understanding in detail.

## Contents

| Area | What's there |
|---|---|
| [`sptm/`](sptm/) | Secure Page Table Monitor — architecture, GL1 attack surface, 6 hardening findings (only §2 a real GL1 bug, all patched) |
| [`txm/`](txm/) | Code-Signing Monitor — W^X / code-signing enforcement cold-audit (sound), refactor diff |
| [`exclaves/`](exclaves/) | Secure-Kernel (cL4) world — bundle teardown, pmm (C), micro-kernel + PAN, EXSurface (Swift), ANE deserializer (C++) — all hardened |
| [`kernel-zone/`](kernel-zone/) | `zone_id_require` + `proc_task` layout + the post-R/W trust boundary (RO zones, SPRR, the full chain) |
| [`iokit-fuzzing/`](iokit-fuzzing/) | On-device sandbox IOKit fuzzing, 0 crashes, static dispatch tables |
| [`media-parsers/`](media-parsers/) | Zero-click decode surface map (ImageIO/CMPhoto/MediaToolbox), hardened |
| [`krw-dead-paths/`](krw-dead-paths/) | **143+ tested-and-eliminated paths to kernel R/W** — the exhaustive map of what doesn't work and why |
| [`kread-primitive/`](kread-primitive/) | **★ KREAD ACHIEVED**: CVE-2026-112477 IOSurface UAF + vm_remap + CopyAllValues — first kernel read from app sandbox |
| [`kwrite-research/`](kwrite-research/) | kwrite investigation: inner struct corruption, baseAddr redirect, 4-path audit — all dead |
| [`gpu-primitives/`](gpu-primitives/) | F1OOB cross-object OOB (read+write), GPU_KPTR KASLR defeat (slide=0), DART PTE read-only analysis |
| [`usb-attack-surface/`](usb-attack-surface/) | XDCI EP0 overflow (6-byte buffer, confirmed crash), NCM hardened, USB driver stack map |
| [`sptm-bypass/`](sptm-bypass/) | SmartIO (silentIO) SPTM bypass — 0 PAC in 27,232 instructions, 0 SPTM dispatch. GMMU-TLBI race: SAPT blocks |

Cross-version patch-diffs (the confirmed-patched media/kernel bugs) are in
[`../diffs/`](../diffs/); the honest project map is in [`../STATUS.md`](../STATUS.md).

## Chain status (as of 2026-12-08)

| Stage | Status | Primitive | Area |
|---|---|---|---|
| Sandbox escape | ✅ | CVE-2026-112706 CoreMedia fd leak | — |
| KASLR | ✅ | GPU_KPTR via F1OOB | [`gpu-primitives/`](gpu-primitives/) |
| Kernel read | ✅ | CVE-2026-112477 IOSurface UAF + vm_remap | [`kread-primitive/`](kread-primitive/) |
| Kernel write | ❌ **BLOCKER** | 143+ paths dead; IGMP only alive | [`kwrite-research/`](kwrite-research/) |
| SPTM bypass | ✅ (post-kRW) | silentIO (SmartIO DMA, 0 PAC) | [`sptm-bypass/`](sptm-bypass/) |

## The one-line summary

kread is solved; kwrite is the sole remaining blocker. The durable output is the reconstructed
architecture, the **kernel credential trust chain** (constrained primitive → data-only R/W →
RO-zone/SPRR wall → needs code-exec → PAC+CTRR+SPTM), the **143+ kR/W dead-path map**, the
**confirmed kread** (the first from app sandbox on 27.0.1), and the **Four Walls** taxonomy (zone
isolation, ADDRHASH, SPTM, DART) that explains why each category of paths fails.
