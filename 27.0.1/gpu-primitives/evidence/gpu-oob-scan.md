# Evidence: GPU OOB Region Scan — 32,752 Pages

**Build:** 24A446 · **Device:** iPhone 17,2 (A18 Pro)
**Date:** 2026-11-25 → 2026-12-03

---

## Claim

The GPU OOB region accessible via F1OOB contains **zero kernel pointers**. Only IOSurface pixel
data and GPU metadata are visible through the DART mapping.

## Method

GPU compute shader reads 64-bit words at every page boundary from `f1_gpuAddress` to
`f1_gpuAddress + 0x7FFF0000` (32,752 pages × 16 KiB). Each word is checked against:
- Kernel VA range: `0xFFFFFE0007000000`–`0xFFFFFE000FFFFFFF`
- Physmap range: `0xFFFFFFFE00000000`–`0xFFFFFFFF00000000`
- Tagged kernel structs: prefix `0xF?FFFE`

## Results

```
Total pages scanned:    32,752
Non-zero pages:              4
Kernel pointers found:       0
```

### Non-zero page detail

| Offset from f1 | Non-zero words | Content type | Kernel data? |
|----------------|---------------|-------------|-------------|
| +0x18000 | 1 | PTE page — `PTE[26] = 0x100000001` (phys=0x100000000, flags=0x1) | No (DART metadata) |
| +0x30000 | 20 | Unknown GPU metadata | No |
| +0x40000 | 61 | GPU command descriptors — values like `0x0002803c` | No |
| +0x60000 | 11 | Metadata — includes PTE-like value `0x100000001` | No |

### Write test (read-only confirmation)

| Offset | Marker written | Readback | Verdict |
|--------|---------------|----------|---------|
| +0x10000 | 0x4B524541444F4F42 | 0x0 (unchanged) | BLOCKED |
| +0x18008 | PTE modification | original PTE (unchanged) | BLOCKED |
| +0x20000–0x80000 | 0x4B524541444F4F42 | ALL unchanged | BLOCKED |

## Conclusion

The DART mapping grants the GPU **read-only** access to adjacent pages. The only data visible is
GPU-internal metadata (PTEs, descriptors) and other IOSurface pixel buffers. No kernel data
structures (proc, task, vm_map, ipc_port, zone metadata) are present in GPU-accessible memory.

This confirms that F1OOB alone cannot provide kernel memory read — it requires combination with
other primitives that place kernel data into GPU-mapped buffers.
