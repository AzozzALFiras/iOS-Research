# 4-Path kwrite Device Test

**Date:** 2026-12-07
**Build:** iOS 27.0.1 (24A446) · iPhone 16 Pro Max (iPhone17,2 / A18 Pro)

---

## Summary

On-device testing of the 4 remaining kwrite candidates after the IOSurface+IPC surface was
eliminated by static analysis. One path survived: IGMP UAF.

---

## Path 1: IGMP UAF (CVE-2026-65350) — ✅ ALIVE

**UAF reliability:** 8/8 cycles survived timer tick after reclaim.

**v3 timer cycle:** completed without crash — fields modified safely.

**Same-zone reclaim:** `IP_ADD_MEMBERSHIP` on different multicast groups fills the freed `in_multi`
slot (216 bytes, type-segregated zone). Reclaim confirmed.

**Write gadget:** `igmp_v1v2_queue_report` at `0xfffffff00af4e390`
- Writes through `inm_igi` (+0x58) WITHOUT validation in the v1/v2 path
- Writes to: `[inm_igi + 0x80]` = mbuf ptr, `[inm_igi + 0x88]` = mbuf ptr,
  `[inm_igi + 0x90]` = count+1

**Blocker:** Needs IGMP version downgrade to v1/v2. The write gadget only fires in the v1/v2
report path; v3 uses a different (validation-guarded) path. `igi_version` lives at `igi+0x30`.
Downgrading requires either: (a) kwrite to the igi struct (circular dependency), (b) network IGMP
query injection (SOCK_RAW blocked from sandbox), or (c) `sysctl` for IGMP version (likely blocked).

**Escalation:** combining kread (IOSurface CopyAllValues) to locate the igi struct, then using
the IGMP UAF itself to corrupt `igi_version`, is the active strategy.

---

## Path 2: pipe buffer — ❌ DEAD

**Setup:** 256 pipe pairs created, buffer size = 65536 bytes (`BIG_PIPE_SIZE`).

**Zone isolation CONFIRMED:** 0 port canaries corrupted.
- Pipe zone = `site.struct pipepair` (type-isolated)
- Port zone = `site.ipc_port_t` (type-isolated)
- No cross-zone reclaim possible between the two

**PAC protection:** Buffer pointer at `pipe+0x10` is PACDA-signed with discriminator `0xab80`.
5+ `AUTDA` checks per `pipe_write` call. Corrupting the buffer pointer triggers a PAC fault →
kernel panic, not controlled write.

---

## Path 3: OOL descriptor — ❌ DEAD

**Setup:** 512 OOL messages sprayed, 8 roundtrips verified.

**Port spray:** 4096 ports, 32/32 context readbacks correct.

**ip_context write/read confirmed:** Value `0xdead4b575254beef` stored and read back — the echo
primitive works, but ip_context is data, not a pointer (see
[`4path-audit.md`](4path-audit.md) Path 3).

**Zone isolation:** 0 cross-port corruption. `ip_context` stays within bounds at +0x78.

**PAC protection:** OOL descriptor pointer is PACDA-signed with discriminator `0x5D4F`. 5 sizes
verified — all PAC-protected. No corruption path that doesn't trigger PAC fault.

**Verdict:** PAC + zone isolation = no corruption path.

---

## Path 4: AppleKeyStore — ❌ DEAD

**Connection:** Opened successfully (handle `0x109a0b`).

**Selector enumeration:** 67+ selectors found, 3 accessible from app sandbox (sel 0, 1, 16).

**TLV fuzzing:** 0 anomalies in extensive test suite.

**Deep analysis:** 0 heap leaks, 0 TOCTOU race hits in 1000 iterations.

**Verdict:** AKS is a hardened SEP proxy. The attack surface lives in the Secure Enclave firmware,
not in the kernel kext. The kernel side is a thin pass-through that validates input format and
forwards to SEP.

---

## Alternative found: vm_map_copy.cpy_data

During the pipe analysis, an alternative was identified:

- `vm_map_copy.cpy_data`: plain pointer, **NO PAC protection**
- Allocation zone: `kalloc.256` (NOT type-isolated — shared kalloc bucket)
- Hypothesized chain: free `vm_map_copy` → reclaim with controlled data → corrupt `cpy_data` →
  `mach_msg_receive` reads from corrupted pointer = kread/kwrite

**Status:** NOT TESTED on device. Requires: `vm_map_copy` layout analysis on 27.0.1, kalloc.256
overlap confirmation, and a reliable free-then-reclaim window.

---

## Annotation

IGMP UAF is the **sole surviving kwrite candidate**. The version downgrade blocker means it cannot
be used standalone — it requires combining with the existing kread primitive to locate and corrupt
the igi struct. The `vm_map_copy.cpy_data` alternative is promising because it bypasses both PAC
and type isolation, but remains untested. See
[`../evidence/igmp-write-gadget.md`](../evidence/igmp-write-gadget.md) for the IGMP gadget details.
