# `upci(4)` — Userland PCI Driver Plumbing for NetBSD

[![License: BSD-2-Clause](https://img.shields.io/badge/License-BSD_2--Clause-blue.svg)](LICENSE)
[![Target](https://img.shields.io/badge/Target-NetBSD--current-orange.svg)](https://www.netbsd.org/)

`upci(4)` (`/dev/upciN`) is an experimental kernel PCI capability broker for NetBSD-current. It provides safe, exclusive userland access to PCI/PCIe BARs, `bus_dma(9)` memory arenas, and interrupt signaling—enabling userland drivers and `librumpdev_pci` (`pci_user.h`) to run on NetBSD hosts without requiring an IOMMU.

## Motivation

NetBSD already ships `pci_user.h` for running kernel PCI drivers in Rump userland, yet lacks a native NetBSD host backend. Exposing PCI devices directly to user space without careful kernel lifecycle management hits several classic traps:
1. **Mapping lifetime vs. `close(2)`:** `mmap(2)` mappings can outlive file descriptor closure and be inherited across `fork(2)`.
2. **Bus-mastering after crash:** A terminating process stops instantly, while an autonomous PCIe endpoint can continue issuing DMA writes into physical RAM.
3. **MSI-X table exposure:** Mapping a BAR page containing the MSI-X table/PBA allows userland to forge interrupt vectors.

## Architecture Overview

- **`include/dev/pci/upci_io.h`**: Userland/kernel ioctl ABI (`UPCI_IOC_GET_DEVINFO`, `UPCI_IOC_CLAIM`, `UPCI_IOC_DMA_ALLOC`, `UPCI_IOC_DMA_SYNC`, `UPCI_IOC_ATTACH_INTR`, `UPCI_IOC_RESET_DEVICE`).
- **`sys/dev/pci/upcivar.h`**: Kernel softc, unified extent tracking (`UPCI_EXTENT_BAR`, `UPCI_EXTENT_DMA`), and two-phase teardown prototypes (`upci_fast_fence`, `upci_slow_reclaim_worker`).
- **`tests/dev/pci/t_upci_edu.c`**: Standalone & ATF test harness targeting QEMU's educational PCI device (`0x1234:0x11e8`) for MMIO, 28-bit DMA, and crash-triggered revocation verification.

### Key Kernel Guarantees
- **Exclusive Session Lease:** Bound to the claiming process's `struct vmspace *`, with `MAP_INHERIT_NONE` on BAR/DMA mappings.
- **Object-Filtered VM Severance:** Two-phase `vm_map` scan and `uvm_map_protect(..., VM_PROT_NONE, TRUE)` (`set_max=TRUE`) strictly on `upci(4)`-backed mappings.
- **MSI-X 4KB Page Exclusion:** Rejects attachment or excludes MSI-X table/PBA 4KB pages from `mmap(2)` per PCIe Base Spec.
- **Synchronous Cutoff + Async Reclaim:** Clears `PCI_COMMAND_MASTER_ENABLE` immediately on exit/crash, followed by asynchronous `Transactions Pending` drain, FLR/`D3hot` reset, or quarantine if reset is unavailable.

## Building the Test Harness

```sh
cd tests/dev/pci
make
```

## Status

**Milestone M1 complete** — the kernel broker (`sys/dev/pci/upci.c`) is implemented
and verified end-to-end on NetBSD-current (11.99.11, amd64) inside a QEMU VM
against the educational PCI device (`0x1234:0x11e8`), via
`port/apply-to-tree.sh` integration (files.pci registration, char major 368,
UPCI kernel configuration).

Verified live: exclusive vmspace-bound lease, BAR0 MMIO (invert and factorial
engines), coherent DMA arenas bounded to the device's 28-bit `dma_mask` with
verified bus-mastered round-trips, mmap survival over `close(2)`, rival
`open(2)` EBUSY, ~1 ms caller-context Fast Fence (Bus Master cutoff,
object-filtered `VM_PROT_NONE` severance with `set_max=TRUE`, config read-back
barrier, asynchronous reclaim), SIGSEGV guards on revoked BAR/DMA extents,
`mprotect(2)` resurrection denied, Class R3 quarantine (EIO) after session
close or holder crash, and slot power-cycle recovery back to `QUIESCENT`.

`librumpdev_pci` integration, the PCIe reset ladder (Transactions Pending
drain, FLR, D3hot, post-reset restoration) and interrupt delivery via kqueue
remain for the next milestone.
