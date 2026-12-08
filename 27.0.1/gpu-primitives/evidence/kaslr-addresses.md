# Evidence: Confirmed Kernel Addresses — iOS 27.0.1 (24A446)

**Build:** 24A446 · **Device:** iPhone 17,2 (A18 Pro, `d94ap`)
**KASLR slide:** 0x0 (confirmed via GPU_KPTR)

All addresses are **unslid** kernel virtual addresses for this build.

---

## KASLR

| Symbol | Address | Segment | Method |
|--------|---------|---------|--------|
| kernel base | `0xFFFFFE0007004000` | `__TEXT` | GPU_KPTR via F1OOB |
| kernel image end | `0xFFFFFE000BB90000` | — | base + image size |
| KASLR slide | `0x0` | — | base - expected base |

## Process management

| Symbol | Address | Segment | Method |
|--------|---------|---------|--------|
| allproc | `0xfffffff00b790280` | `__DATA` | ADRP+LDR in `proc_iterate` |
| zombproc | `0xfffffff00b790288` | `__DATA` | allproc + 8 |
| proc_list_mlock | `0xfffffff00b785f88` | `__DATA` | ADD pattern in `proc_iterate` |
| proc_iterate | `0xfffffff00b0e3080` | `__TEXT_EXEC` | "proc_iterate" string xref |
| kernproc | `0xfffffff007e8b7d0` | `__DATA_CONST` | static analysis |

**proc_iterate** traversal:
- Takes `proc_list_mlock` → iterates allproc list (CBZ at `0xfffffff00b0e3180`)
- Then iterates zombproc list (CBZ at `0xfffffff00b0e328c`)
- Linked list: `LDR X25, [X25, #0x0]` — `p_list.le_next` at offset 0

## Zone infrastructure

| Symbol | Address | Segment |
|--------|---------|---------|
| zalloc_ro_mut | `0xfffffff00ac482b8` | `__TEXT_EXEC` |
| zone_range_pair | `0xfffffff007de5de0` | `__DATA_CONST` |
| zone_metadata_base | `0xfffffff007de5e90` | `__DATA_CONST` |

## proc/task layout

| Field | Offset | Note |
|-------|--------|------|
| p_list.le_next | proc + 0x00 | linked list traversal |
| p_pid | proc + 0x60 | process ID |
| task | proc + 0x768 | confirmed cross-device (0xdca8 − 0xd540 = 0x768) |
| proc element size | 0xe38 | zone allocation |
| proc zone-id | 0x1a | `zone_id_require` |

## SPTM tagged pointer scheme

Confirmed from second device with working jailbreak on same iOS version. Tags are **constant
across devices** (NOT KASLR-dependent).

| Structure | Tag | Address Prefix | Example |
|-----------|-----|----------------|---------|
| proc | 0xE | 0xFE | `0xfefffe241309d540` |
| task | 0xE | 0xFE | `0xfefffe241309dca8` |
| vm_map | 0xA | 0xFA | `0xfafffe1014320fa0` |
| pmap | 0x6 | 0xF6 | `0xf6fffe28dbfb86f0` |

**Address format distinction:**
- Real kernel addresses: `0xf?fffe...` pattern (tagged)
- Our iin_object values: `0xfffffff0...` = VM_KERNEL_ADDRHASH (SHA-256 obfuscated, NOT real)
- Our physmap values: `0xfffffffe...` = physmap virtual addresses (real, usable)

## IOSurface kext

| Symbol | Address | Note |
|--------|---------|------|
| cleanup_surface | `0xfffffff00a34c244` | CVE-2026-112477 race point (14380 bytes) |
| externalMethod | `0xfffffff00a32015c` | 33 selectors (CMP #33 at 0xA320344) |
| sync function | `0xfffffff00a3390a8` | inner struct sync (22-bit bitmask) |
| parse_properties | `0xfffffff00a32E174` | 4946 instructions |

## Networking (IGMP)

| Symbol | Address | Note |
|--------|---------|------|
| igmp_v1v2_queue_report | `0xfffffff00af4e390` | kwrite gadget (+0x58 → +0x80/+0x88/+0x90) |
