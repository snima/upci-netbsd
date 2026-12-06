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

Work in progress (ABI headers, kernel softc design, and QEMU `edu` test harness). Kernel implementation (`sys/dev/pci/upci.c`) and `librumpdev_pci` integration are under active development.
