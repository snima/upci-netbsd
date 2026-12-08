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

#ifndef _DEV_PCI_UPCIVAR_H_
#define _DEV_PCI_UPCIVAR_H_

#include <sys/param.h>
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/bus.h>

#include <dev/pci/pcivar.h>
#include <dev/pci/upci_io.h>

/*
 * Maximum number of VM map ranges the Fast Fence collects in a single
 * scan pass (Phase A) before applying protection (Phase B).
 */
#define UPCI_MAX_EXTENTS	64
#define UPCI_MAX_DMA_SEGS	4

/*
 * Unified Extent Descriptor
 *
 * Tracks every physical resource mapped into the driver process's vmspace.
 * Both PCI BAR mappings and coherent DMA ringbuffers are tracked here
 * to guarantee complete unmapping and TLB shootdown during Fast Fence.
 */
enum upci_extent_type {
	UPCI_EXTENT_BAR		= 1,	/* Device MMIO BAR window */
	UPCI_EXTENT_DMA		= 2	/* Host RAM DMA buffer */
};

struct upci_extent {
	LIST_ENTRY(upci_extent)	entry;
	enum upci_extent_type	type;
	uint32_t		handle;		/* Extent handle */
	vaddr_t			u_vaddr;	/* User Virtual Address in owner vmspace */
	vsize_t			size;		/* Size in bytes (page-aligned) */
	paddr_t			paddr;		/* Physical base address */
	bus_addr_t		bus_addr;	/* Bus-visible address */
	void			*kva;		/* Kernel virtual mapping (if allocated) */
	bus_dmamap_t		dmamap;		/* NetBSD bus_dmamap handle */
	bus_dma_segment_t	segs[UPCI_MAX_DMA_SEGS];
	int			nsegs;
	bool			quarantined;	/* Poisoned; never recycled */
};

LIST_HEAD(upci_extent_list, upci_extent);

/*
 * Interrupt Vector State
 */
struct upci_msix_entry {
	int			vector_idx;
	pci_intr_handle_t	ih;
	void			*intr_cookie;
	void			*knote_ctx;	/* kqueue note used to wake userland */
};

/*
 * Capability Session Lease
 *
 * Bound to the claiming process's vmspace.  Holds a strong reference on
 * the vmspace (uvmspace_addref(9)) and on the device's uvm_device object
 * so the Fast Fence can identify its VM map entries by object identity
 * even after the owning process has exited.
 */
struct upci_lease {
	struct proc		*l_proc;	/* Claiming process */
	struct vmspace		*l_vmspace;	/* Bound vmspace (strong ref) */
	struct uvm_object	*l_uobj;	/* Latched uvm_device object */
	struct timespec		l_fence_time;	/* Fast Fence Stage 1A timestamp */
	int			l_fd_refcnt;	/* Open descriptor count */
};

/*
 * Software State for upci(4) instance
 */
struct upci_softc {
	device_t		sc_dev;
	pci_chipset_tag_t	sc_pc;
	pcitag_t		sc_tag;
	bus_space_tag_t		sc_memt;	/* MMIO bus space tag */
	bus_dma_tag_t		sc_dmat;	/* Bounded DMA tag (device addressing limits) */

	/* Synchronization lock and condition variable */
	kmutex_t		sc_lock;
	kcondvar_t		sc_cv;

	/* Capability lease state machine */
	enum upci_lease_state	sc_state;
	enum upci_reset_type	sc_reset_type;
	unsigned int		sc_drain_timeout_ms;	/* Drain timeout in ms */

	/* Active session lease */
	struct upci_lease	sc_lease;

	/* Unified Extent Map */
	struct upci_extent_list	sc_extents;
	uint32_t		sc_next_handle;

	/* Hardware resource geometry */
	struct upci_devinfo	sc_info;
	int			sc_bar_bsflags[UPCI_MAX_BARS]; /* bus_space mmap flags per BAR */
	int			sc_pcie_cap_off;	/* Offset to PCIe Cap Regs */
	int			sc_msix_cap_off;	/* Offset to MSI-X Cap Regs */

	/* Interrupt vectors */
	struct upci_msix_entry	sc_msix[UPCI_MAX_MSIX_VECTORS];

	/* Teardown workqueue & drain callout */
	struct workqueue	*sc_wq;
	struct work		sc_teardown_work;
	callout_t		sc_drain_callout;
	volatile bool		sc_drain_expired;
};

/*
 * Kernel Internal Function Prototypes
 */

/* Fast Fence: Multi-stage Sandwich Architecture (Stage 1A, 1B, 1C, 1D) */
void	upci_fast_fence(struct upci_softc *sc);

/* Slow Reclaim: Asynchronous workqueue thread (Drain, Reset, Quarantine) */
void	upci_slow_reclaim_worker(struct work *wk, void *arg);

/* Reset dispatchers */
int	upci_hw_flr(struct upci_softc *sc);
int	upci_hw_d3hot(struct upci_softc *sc);
int	upci_hw_slot_power(struct upci_softc *sc);

/* Transactions Pending check (PCIe Device Status register) */
bool	upci_hw_transactions_pending(struct upci_softc *sc);

/* Unified Extent Map management */
int	upci_extent_insert(struct upci_softc *sc, enum upci_extent_type type,
	    vaddr_t va, vsize_t sz, paddr_t pa, bus_addr_t ba,
	    struct upci_extent **out);
void	upci_extent_remove(struct upci_softc *sc, struct upci_extent *ext);

#endif /* !_DEV_PCI_UPCIVAR_H_ */
