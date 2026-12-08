/*	$NetBSD$	*/

/*-
 * Copyright (c) 2026 NetBSD upci(4) Contributors.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifndef _DEV_PCI_UPCI_IO_H_
#define _DEV_PCI_UPCI_IO_H_

#include <sys/types.h>
#if defined(__NetBSD__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__DragonFly__) || defined(__APPLE__)
#include <sys/ioccom.h>
#else
#include <sys/ioctl.h>
#endif

/*
 * Userland PCI Capability Broker Interface (upci(4))
 * Normative ioctl definitions and data structures for NetBSD.
 */

#define UPCI_MAX_BARS		6
#define UPCI_MAX_MSIX_VECTORS	2048

/*
 * Capability Lease State
 */
enum upci_lease_state {
	UPCI_STATE_QUIESCENT	= 0,	/* Hardware silent, unowned */
	UPCI_STATE_ACTIVE	= 1,	/* Exclusive userland lease granted */
	UPCI_STATE_REVOKING	= 2,	/* Fast Fence/Slow Reclaim ladder running */
	UPCI_STATE_QUARANTINED	= 3,	/* Reset failed; hardware wedged */
	UPCI_STATE_GONE		= 4	/* Physically detached (hot-unplug) */
};

/*
 * Reset Capabilities (Hardware Reset Classes R0 - R3)
 */
enum upci_reset_type {
	UPCI_RESET_NONE		= 0,	/* Class R0: No reset mechanism available */
	UPCI_RESET_D3HOT	= 1,	/* Class R1: D3hot -> D0 PM transition */
	UPCI_RESET_FLR		= 2,	/* Class R2: Function-Level Reset (PCIe §6.6.2) */
	UPCI_RESET_SLOT_POWER	= 3	/* Class R3: Downstream port / slot power cycle */
};

/*
 * BAR Characteristics
 */
#define UPCI_BAR_TYPE_MEM32	0x01
#define UPCI_BAR_TYPE_MEM64	0x02
#define UPCI_BAR_TYPE_IO	0x04
#define UPCI_BAR_PREFETCHABLE	0x08
#define UPCI_BAR_MSIX_OVERLAP	0x10	/* MSI-X table shares 4KB page -> NON-MAPPABLE */

struct upci_bar_info {
	uint32_t	bar_index;	/* BAR index [0..5] */
	uint32_t	bar_type;	/* UPCI_BAR_TYPE_* and flags */
	uint64_t	bar_base;	/* Physical bus address */
	uint64_t	bar_size;	/* Size in bytes */
	uint64_t	mmap_offset;	/* Offset to pass to mmap(2) on upci fd */
	uint32_t	msix_offset;	/* Offset of MSI-X table if within BAR */
	uint32_t	msix_size;	/* Size of MSI-X table */
};

/*
 * Device Information and Identification
 */
struct upci_devinfo {
	uint16_t	pci_vendor;	/* PCI Vendor ID */
	uint16_t	pci_product;	/* PCI Product/Device ID */
	uint16_t	pci_subvendor;	/* Subsystem Vendor ID */
	uint16_t	pci_subproduct;	/* Subsystem Product ID */
	uint8_t		pci_class;	/* Base class code */
	uint8_t		pci_subclass;	/* Subclass code */
	uint8_t		pci_interface;	/* Programming interface */
	uint8_t		pci_revision;	/* Revision ID */

	uint32_t	pci_domain;	/* PCI domain / segment */
	uint8_t		pci_bus;	/* PCI bus number */
	uint8_t		pci_device;	/* PCI device/slot number */
	uint8_t		pci_function;	/* PCI function number */

	uint32_t	lease_state;	/* enum upci_lease_state */
	uint32_t	reset_type;	/* enum upci_reset_type */
	uint32_t	num_msix_vecs;	/* Number of supported MSI-X vectors */

	struct upci_bar_info bars[UPCI_MAX_BARS];
};

/*
 * Capability Lease Claim Parameters
 */
#define UPCI_CLAIM_EXCLUSIVE	0x0001	/* Exclusive lease on PCI function */
#define UPCI_CLAIM_ALLOW_MSI	0x0002	/* Enable MSI interrupt eventfd */
#define UPCI_CLAIM_ALLOW_MSIX	0x0004	/* Enable MSI-X interrupt eventfds */

struct upci_claim_req {
	uint32_t	flags;		/* UPCI_CLAIM_* */
	uint32_t	timeout_ms;	/* Drain timeout τ in milliseconds */
	uint64_t	lease_cookie;	/* Kernel-generated 64-bit lease token */
};

/*
 * DMA Extent Allocation & Pinning
 */
#define UPCI_DMA_COHERENT	0x0001	/* Bus-snoop coherent memory */
#define UPCI_DMA_STREAMING	0x0002	/* Streaming memory (requires explicit sync) */
#define UPCI_DMA_ZERO		0x0004	/* Zero-initialize buffer prior to map */

struct upci_dma_alloc_req {
	uint64_t	size;		/* Allocation size in bytes (page aligned) */
	uint32_t	flags;		/* UPCI_DMA_* */
	uint32_t	dma_handle;	/* Returned unique handle */
	uint64_t	bus_addr;	/* Physical bus address (passed to device) */
	uint64_t	mmap_offset;	/* Offset to pass to mmap(2) on upci fd */
};

struct upci_dma_free_req {
	uint32_t	dma_handle;	/* Handle returned by UPCI_DMA_ALLOC */
	uint32_t	pad;
};

/*
 * DMA Cache Synchronization (bus_dmamap_sync wrapper)
 */
#define UPCI_SYNC_PREREAD	0x01
#define UPCI_SYNC_POSTREAD	0x02
#define UPCI_SYNC_PREWRITE	0x04
#define UPCI_SYNC_POSTWRITE	0x08

struct upci_dma_sync_req {
	uint32_t	dma_handle;	/* DMA extent handle */
	uint32_t	ops;		/* UPCI_SYNC_* flags */
	uint64_t	offset;		/* Byte offset within extent */
	uint64_t	length;		/* Byte length to synchronize */
};

/*
 * Interrupt Vector Routing
 */
struct upci_intr_req {
	uint32_t	vector;		/* MSI/MSI-X vector index (0 for legacy) */
	int		kqueue_fd;	/* kqueue-monitored descriptor for IRQ signaling */
};

/*
 * ioctl Command Encoding
 */
#define UPCI_IOC_GET_DEVINFO	_IOR('U', 1, struct upci_devinfo)
#define UPCI_IOC_CLAIM		_IOWR('U', 2, struct upci_claim_req)
#define UPCI_IOC_RELEASE	_IO('U', 3)
#define UPCI_IOC_DMA_ALLOC	_IOWR('U', 4, struct upci_dma_alloc_req)
#define UPCI_IOC_DMA_FREE	_IOW('U', 5, struct upci_dma_free_req)
#define UPCI_IOC_DMA_SYNC	_IOW('U', 6, struct upci_dma_sync_req)
#define UPCI_IOC_ATTACH_INTR	_IOW('U', 7, struct upci_intr_req)
#define UPCI_IOC_RESET_DEVICE	_IO('U', 8)
#define UPCI_IOC_REVOKE		_IO('U', 9)

#endif /* !_DEV_PCI_UPCI_IO_H_ */
