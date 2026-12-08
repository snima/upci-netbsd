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

/*
 * upci(4): Userland PCI capability broker.
 *
 * Provides safe, exclusive userland access to PCI/PCIe device MMIO BARs
 * and bounded bus_dma(9) memory arenas through /dev/upciN.  The device
 * follows a strict lifecycle state machine:
 *
 *	QUIESCENT -> ACTIVE -> REVOKING -> QUARANTINED		-> GONE
 *
 * Exiting ACTIVE always runs the Fast Fence in the caller's context
 * (immediate Bus Master cutoff, object-filtered VM severance, posted
 * write ordering barrier, asynchronous handoff) followed by a Slow
 * Reclaim worker that drains, quarantines or resets the hardware and
 * releases session resources.  Conventional PCI endpoints without a
 * verifiable reset mechanism (Class R3) are permanently quarantined
 * after their first session; their DMA memory is poisoned and never
 * returned to the general page pool short of a slot power-cycle.
 */

#include <sys/cdefs.h>
__KERNEL_RCSID(0, "$NetBSD$");

#include <sys/param.h>
#include <sys/types.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/lwp.h>
#include <sys/conf.h>
#include <sys/device.h>
#include <sys/ioctl.h>
#include <sys/kmem.h>
#include <sys/mutex.h>
#include <sys/condvar.h>
#include <sys/queue.h>
#include <sys/workqueue.h>
#include <sys/cprng.h>
#include <sys/module.h>
#include <sys/timevar.h>

#include <uvm/uvm_extern.h>
#include <uvm/uvm_device.h>
#include <uvm/uvm_map.h>
#include <uvm/uvm.h>

#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>
#include <dev/pci/upci_io.h>
#include <dev/pci/upcivar.h>

/*
 * QEMU "edu" educational PCI device.
 */
#define EDU_PCI_VENDOR		0x1234
#define EDU_PCI_PRODUCT		0x11e8

/*
 * Conventional PCI endpoints have no PCIe Transactions Pending bit and
 * no FLR/D3hot reset; after the Fast Fence we conservatively dwell
 * T_DWELL_PCI_MS before quarantining, and never return their DMA arena
 * to the general page pool.
 */
#define UPCI_T_DWELL_PCI_MS	200

#define UPCI_DMA_MAX_SIZE	(1U << 20)	/* 1 MiB per extent */
#define UPCI_DMA_ALIGN		PAGE_SIZE

/*
 * mmap(2) offset encoding on /dev/upciN:
 *
 *	[63:48] magic 0x5550
 *	[47:44] extent type (UPCI_EXTENT_*)
 *	[43:32] handle (BAR index, or DMA extent handle)
 *	[31:0]  byte offset within the extent
 */
#define UPCI_MMAP_MAGIC		(UINT64_C(0x5550))
#define UPCI_MMAP_MAGIC_SHIFT	48
#define UPCI_MMAP_TYPE_SHIFT	44
#define UPCI_MMAP_HANDLE_SHIFT	32

#define UPCI_MMAP_OFFSET(type, handle, off)				\
	((UPCI_MMAP_MAGIC << UPCI_MMAP_MAGIC_SHIFT) |			\
	((uint64_t)(type) << UPCI_MMAP_TYPE_SHIFT) |			\
	((uint64_t)(handle) << UPCI_MMAP_HANDLE_SHIFT) | (off))

#define UPCI_MMAP_DECODE(off, type, handle, ooff) do {			\
	uint64_t __o = (uint64_t)(off);					\
	(type) = (__o >> UPCI_MMAP_TYPE_SHIFT) & 0xf;			\
	(handle) = (__o >> UPCI_MMAP_HANDLE_SHIFT) & 0xfff;		\
	(ooff) = __o & 0xffffffff;					\
} while (0)

#define UPCI_MMAP_IS_OURS(off)					\
	((((uint64_t)(off) >> UPCI_MMAP_MAGIC_SHIFT) & 0xffff) ==	\
	    UPCI_MMAP_MAGIC)

/* Fast Fence Phase A scratch */
struct upci_extent_range {
	vaddr_t		start;
	vaddr_t		end;
};

static int	upci_match(device_t, cfdata_t, void *);
static void	upci_attach(device_t, device_t, void *);
static int	upci_detach(device_t, int);

CFATTACH_DECL_NEW(upci, sizeof(struct upci_softc),
    upci_match, upci_attach, upci_detach, NULL);

/*
 * The cfdriver is generated in ioconf.c when built into a kernel;
 * CFDRIVER_DECL provides it for loadable module builds.
 */
extern struct cfdriver upci_cd;
#ifdef _MODULE
CFDRIVER_DECL(upci, DV_DULL, NULL);
#endif

static dev_type_open(upci_open);
static dev_type_close(upci_close);
static dev_type_ioctl(upci_ioctl);
static dev_type_mmap(upci_mmap);

const struct cdevsw upci_cdevsw = {
	.d_open = upci_open,
	.d_close = upci_close,
	.d_read = noread,
	.d_write = nowrite,
	.d_ioctl = upci_ioctl,
	.d_stop = nostop,
	.d_tty = notty,
	.d_poll = nopoll,
	.d_mmap = upci_mmap,
	.d_kqfilter = nokqfilter,
	.d_discard = nodiscard,
	.d_flag = D_OTHER
};

/* ------------------------------------------------------------------ */
/* Softc lookup                                                        */
/* ------------------------------------------------------------------ */

static struct upci_softc *
upci_softc_lookup(dev_t dev)
{
	device_t dv;

	if (minor(dev) >= 4096)	/* device unit sanity bound */
		return NULL;
	dv = device_lookup(&upci_cd, minor(dev));
	if (dv == NULL)
		return NULL;
	return device_private(dv);
}

/* ------------------------------------------------------------------ */
/* VM map scanning                                                     */
/* ------------------------------------------------------------------ */

/*
 * Collect the virtual address ranges of all vm_map entries backed by
 * uobj.  Returns the number of matching entries; ranges[] holds at
 * most max entries (excess entries are counted but not recorded).
 *
 * Phase A of the two-phase severance sequence: must be called without
 * holding the map lock, and the collected ranges must only be acted on
 * after the lock has been dropped (uvm_map_protect() takes the map
 * lock internally).
 */
static int
upci_collect_uobj_ranges(struct vmspace *vm, struct uvm_object *uobj,
    struct upci_extent_range *ranges, int max)
{
	struct vm_map *map = &vm->vm_map;
	struct vm_map_entry *e;
	int n = 0;

	if (vm == NULL || uobj == NULL)
		return 0;

	vm_map_lock_read(map);
	for (e = map->header.next; e != &map->header; e = e->next) {
		if (UVM_ET_ISOBJ(e) && e->object.uvm_obj == uobj) {
			if (n < max) {
				ranges[n].start = e->start;
				ranges[n].end = e->end;
			}
			n++;
		}
	}
	vm_map_unlock_read(map);

	return n;
}

/*
 * Return true if any vm_map entry backed by uobj covers the uvm offset
 * range [off, off + size).
 */
static bool
upci_offset_mapped(struct upci_softc *sc, uint64_t off, uint64_t size)
{
	struct vmspace *vm = sc->sc_lease.l_vmspace;
	struct uvm_object *uobj = sc->sc_lease.l_uobj;
	struct vm_map *map;
	struct vm_map_entry *e;
	uint64_t lo = off, hi = off + size;
	bool mapped = false;

	if (vm == NULL || uobj == NULL)
		return false;

	map = &vm->vm_map;
	vm_map_lock_read(map);
	if ((map->flags & VM_MAP_DYING) == 0) {
		for (e = map->header.next; e != &map->header; e = e->next) {
			if (!UVM_ET_ISOBJ(e) || e->object.uvm_obj != uobj)
				continue;
			if (e->offset >= hi)
				continue;
			if (e->offset + (e->end - e->start) <= lo)
				continue;
			mapped = true;
			break;
		}
	}
	vm_map_unlock_read(map);

	return mapped;
}

/* ------------------------------------------------------------------ */
/* Extent map                                                          */
/* ------------------------------------------------------------------ */

int
upci_extent_insert(struct upci_softc *sc, enum upci_extent_type type,
    vaddr_t va, vsize_t sz, paddr_t pa, bus_addr_t ba,
    struct upci_extent **out)
{
	struct upci_extent *ext;

	KASSERT(mutex_owned(&sc->sc_lock));

	ext = kmem_zalloc(sizeof(*ext), KM_SLEEP);
	if (__predict_false(ext == NULL))
		return ENOMEM;

	ext->type = type;
	ext->handle = sc->sc_next_handle++;
	if (ext->handle == 0)			/* handle 0 is reserved */
		ext->handle = sc->sc_next_handle++;
	ext->u_vaddr = va;
	ext->size = sz;
	ext->paddr = pa;
	ext->bus_addr = ba;

	LIST_INSERT_HEAD(&sc->sc_extents, ext, entry);

	if (out != NULL)
		*out = ext;
	return 0;
}

void
upci_extent_remove(struct upci_softc *sc, struct upci_extent *ext)
{
	KASSERT(mutex_owned(&sc->sc_lock));
	LIST_REMOVE(ext, entry);
	kmem_free(ext, sizeof(*ext));
}

static struct upci_extent *
upci_extent_find_dma(struct upci_softc *sc, uint32_t handle)
{
	struct upci_extent *ext;

	KASSERT(mutex_owned(&sc->sc_lock));

	LIST_FOREACH(ext, &sc->sc_extents, entry) {
		if (ext->type == UPCI_EXTENT_DMA && ext->handle == handle)
			return ext;
	}
	return NULL;
}

static void
upci_free_dma_extent(struct upci_softc *sc, struct upci_extent *ext)
{
	/* Caller must hold sc_lock and have verified !quarantined. */

	if (ext->kva != NULL)
		bus_dmamem_unmap(sc->sc_dmat, ext->kva, ext->size);
	bus_dmamem_free(sc->sc_dmat, ext->segs, ext->nsegs);

	upci_extent_remove(sc, ext);
}

/* ------------------------------------------------------------------ */
/* Fast Fence                                                          */
/* ------------------------------------------------------------------ */

/*
 * Fast Fence Sandwich, executed in the caller's thread context.
 *
 * Stage 1A: zero-sleep hardware cutoff - clear Bus Mastering and mask
 *           interrupts in config space, timestamp the fence.
 * Stage 1B: object-filtered VM severance - collect the vm_map entries
 *           backed by this device's uvm_device object under a read
 *           lock, drop it, then flip each collected range to
 *           VM_PROT_NONE with set_max=TRUE so even mprotect(2) cannot
 *           resurrect the mapping.
 * Stage 1C: posted-write ordering barrier - a dummy config read forces
 *           all prior posted MMIO stores downstream to the endpoint
 *           and any in-flight endpoint writes upstream past the root
 *           complex ordering boundary.
 * Stage 1D: hand off to the Slow Reclaim workqueue and return.
 */
void
upci_fast_fence(struct upci_softc *sc)
{
	struct upci_extent_range ranges[UPCI_MAX_EXTENTS];
	struct upci_lease *ls = &sc->sc_lease;
	struct vmspace *vm;
	pcitag_t tag = sc->sc_tag;
	pci_chipset_tag_t pc = sc->sc_pc;
	pcireg_t csr;
	int n, i;

	/* Stage 1A: immediate hardware cutoff (no sleepable locks). */
	mutex_enter(&sc->sc_lock);
	if (sc->sc_state != UPCI_STATE_ACTIVE) {
		mutex_exit(&sc->sc_lock);
		return;
	}
	sc->sc_state = UPCI_STATE_REVOKING;

	csr = pci_conf_read(pc, tag, PCI_COMMAND_STATUS_REG);
	csr &= ~PCI_COMMAND_MASTER_ENABLE;
	csr |= PCI_COMMAND_INTERRUPT_DISABLE;
	pci_conf_write(pc, tag, PCI_COMMAND_STATUS_REG, csr);
	getnanouptime(&ls->l_fence_time);
	vm = ls->l_vmspace;
	mutex_exit(&sc->sc_lock);

	/* Stage 1B: object-filtered severance (may sleep on map lock). */
	n = upci_collect_uobj_ranges(vm, ls->l_uobj, ranges, UPCI_MAX_EXTENTS);
	if (n > 0 && vm != NULL) {
		int lim = uimin(n, UPCI_MAX_EXTENTS);

		for (i = 0; i < lim; i++) {
			uvm_map_protect(&vm->vm_map, ranges[i].start,
			    ranges[i].end, VM_PROT_NONE, true);
		}
	}

	/* Stage 1C: ordering barrier via config read-back. */
	(void)pci_conf_read(pc, tag, PCI_ID_REG);

	/* Stage 1D: asynchronous handoff; caller returns immediately. */
	workqueue_enqueue(sc->sc_wq, &sc->sc_teardown_work, NULL);
}

/* ------------------------------------------------------------------ */
/* Slow Reclaim worker                                                 */
/* ------------------------------------------------------------------ */

/*
 * Asynchronous slow quiescence and sanitisation.
 *
 * M1 / Class R3 (conventional PCI, e.g. QEMU edu): there is no
 * Transactions Pending bit and no FLR or D3hot transition to assert.
 * After the conservative conventional-PCI dwell time, DMA arena pages
 * are poisoned with a canary, kept permanently allocated (they must
 * never be recycled to the general page pool short of an
 * administrative slot power-cycle), and the device transitions to
 * QUARANTINED.
 *
 * M2 will extend this with the PCIe ladder for R1/R2 endpoints:
 * Transactions Pending drain polling, FLR / D3hot->D0 reset, the
 * mandatory T_dwell_min >= 100 ms timestamped dwell, and the
 * post-reset configuration restoration set, returning the device to
 * QUIESCENT.
 */
void
upci_slow_reclaim_worker(struct work *wk, void *arg)
{
	struct upci_softc *sc = arg;
	struct upci_lease *ls = &sc->sc_lease;
	struct upci_extent *ext, *tmp;
	struct timespec now, fence_time;
	struct vmspace *vm = NULL;
	struct uvm_object *uobj = NULL;
	int64_t elapsed_ms, dwell_ms = UPCI_T_DWELL_PCI_MS;

	mutex_enter(&sc->sc_lock);
	if (sc->sc_state != UPCI_STATE_REVOKING) {
		mutex_exit(&sc->sc_lock);
		return;
	}
	fence_time = ls->l_fence_time;
	mutex_exit(&sc->sc_lock);

	/* Mandatory timestamped minimum dwell time. */
	getnanouptime(&now);
	elapsed_ms = (int64_t)(now.tv_sec - fence_time.tv_sec) * 1000 +
	    (now.tv_nsec - fence_time.tv_nsec) / 1000000;
	if (elapsed_ms < dwell_ms)
		kpause("upcidwl", false, mstohz((unsigned)(dwell_ms - elapsed_ms)),
		    NULL);

	/* Poison all session DMA extents; keep them allocated forever. */
	mutex_enter(&sc->sc_lock);
	LIST_FOREACH_SAFE(ext, &sc->sc_extents, entry, tmp) {
		if (ext->type == UPCI_EXTENT_DMA && !ext->quarantined) {
			if (ext->kva != NULL)
				memset(ext->kva, 0x5a, ext->size);
			ext->quarantined = true;
		}
	}
	mutex_exit(&sc->sc_lock);

	/*
	 * Release the lease: drop the latched uvm_device object reference
	 * and the strong vmspace reference taken at claim time.
	 */
	mutex_enter(&sc->sc_lock);
	if (ls->l_uobj != NULL) {
		uobj = ls->l_uobj;
		ls->l_uobj = NULL;
	}
	if (ls->l_vmspace != NULL) {
		vm = ls->l_vmspace;
		ls->l_vmspace = NULL;
	}
	ls->l_proc = NULL;
	/* l_fd_refcnt tracks open descriptors; managed by open/close only. */

	/*
	 * Class R3 has no verifiable reset: permanent quarantine.
	 * (R1/R2 recovery is implemented in M2.)
	 */
	sc->sc_state = UPCI_STATE_QUARANTINED;
	cv_broadcast(&sc->sc_cv);
	mutex_exit(&sc->sc_lock);

	if (uobj != NULL)
		uobj->pgops->pgo_detach(uobj);
	if (vm != NULL)
		uvmspace_free(vm);
}

/* ------------------------------------------------------------------ */
/* Hardware reset dispatchers (M2; stubbed in M1)                      */
/* ------------------------------------------------------------------ */

int
upci_hw_flr(struct upci_softc *sc)
{
	/* PCIe Function Level Reset: M2. */
	return ENODEV;
}

int
upci_hw_d3hot(struct upci_softc *sc)
{
	/* D3hot -> D0 power transition: M2. */
	return ENODEV;
}

int
upci_hw_slot_power(struct upci_softc *sc)
{
	/*
	 * A slot power-cycle is an administrative, out-of-band operation
	 * (e.g. drvctl(8), or device_del/device_add on a hypervisor); the
	 * driver cannot perform it itself.
	 */
	return ENODEV;
}

bool
upci_hw_transactions_pending(struct upci_softc *sc)
{
	/* PCIe Device Status bit 5 (Transactions Pending): M2. */
	return false;
}

/* ------------------------------------------------------------------ */
/* Lease lifecycle helpers                                             */
/* ------------------------------------------------------------------ */

static bool
upci_lease_owner_p(struct upci_softc *sc, struct lwp *l)
{

	return l->l_proc == sc->sc_lease.l_proc &&
	    l->l_proc->p_vmspace == sc->sc_lease.l_vmspace;
}

/*
 * Lazy re-evaluation of a stale lease.  Called with sc_lock held.
 * If the lease is ACTIVE but its vmspace has no live mappings of the
 * device object left (or the owner is gone), the Fast Fence is due:
 * state goes REVOKING.  Returns true when a fence was triggered.
 */
static bool
upci_lease_reap(struct upci_softc *sc)
{
	struct upci_lease *ls = &sc->sc_lease;
	struct upci_extent_range ranges[UPCI_MAX_EXTENTS];
	struct proc *p;
	int n;

	KASSERT(mutex_owned(&sc->sc_lock));

	if (sc->sc_state != UPCI_STATE_ACTIVE)
		return false;

	p = ls->l_proc;
	if (p != NULL && (p->p_sflag & PS_WEXIT) != 0)
		goto reap;

	/* Count live mappings without holding the lock while scanning. */
	mutex_exit(&sc->sc_lock);
	n = upci_collect_uobj_ranges(ls->l_vmspace, ls->l_uobj, ranges,
	    UPCI_MAX_EXTENTS);
	mutex_enter(&sc->sc_lock);

	/*
	 * Re-check state: a concurrent fence may have run while the lock
	 * was dropped.
	 */
	if (sc->sc_state != UPCI_STATE_ACTIVE)
		return false;

	if (n == 0) {
		p = ls->l_proc;
		if (p == NULL || p->p_vmspace != ls->l_vmspace)
			goto reap;	/* execve(2) replaced the vmspace */
		if ((p->p_sflag & PS_WEXIT) != 0)
			goto reap;
	}

	return false;

reap:
	mutex_exit(&sc->sc_lock);
	upci_fast_fence(sc);
	mutex_enter(&sc->sc_lock);
	return true;
}

static void
upci_bus_master_enable(struct upci_softc *sc, bool enable)
{
	pci_chipset_tag_t pc = sc->sc_pc;
	pcitag_t tag = sc->sc_tag;
	pcireg_t csr;

	csr = pci_conf_read(pc, tag, PCI_COMMAND_STATUS_REG);
	if (enable)
		csr |= PCI_COMMAND_MASTER_ENABLE;
	else
		csr &= ~PCI_COMMAND_MASTER_ENABLE;
	pci_conf_write(pc, tag, PCI_COMMAND_STATUS_REG, csr);
}

/* ------------------------------------------------------------------ */
/* Autoconf                                                            */
/* ------------------------------------------------------------------ */

static int
upci_match(device_t parent, cfdata_t cf, void *aux)
{
	struct pci_attach_args *pa = aux;

	if (PCI_VENDOR(pa->pa_id) == EDU_PCI_VENDOR &&
	    PCI_PRODUCT(pa->pa_id) == EDU_PCI_PRODUCT)
		return 3;	/* beat the generic pci stub */

	return 0;
}

/*
 * Check the MSI-X capability (if present) against the mappable BARs.
 * Per PCIe Base Spec 7.7.2 the MSI-X Table and PBA must not share a
 * naturally aligned 4KB page with any other usable address space:
 * a BAR page that mixes MSI-X structures and operational registers
 * fails attachment (fail closed); a BAR whose only content is the
 * MSI-X structures is marked non-mappable.
 */
static int
upci_check_msix(struct upci_softc *sc, pcireg_t msix_ctl)
{
	pci_chipset_tag_t pc = sc->sc_pc;
	pcitag_t tag = sc->sc_tag;
	struct upci_devinfo *di = &sc->sc_info;
	pcireg_t tbl, pba;
	uint64_t tbl_off, pba_off;
	uint32_t tbl_bir, pba_bir;
	int i;

	tbl = pci_conf_read(pc, tag, sc->sc_msix_cap_off + PCI_MSIX_TBLOFFSET);
	pba = pci_conf_read(pc, tag, sc->sc_msix_cap_off + PCI_MSIX_PBAOFFSET);
	tbl_off = tbl & PCI_MSIX_TBLOFFSET_MASK;
	tbl_bir = tbl & PCI_MSIX_TBLBIR_MASK;
	pba_off = pba & PCI_MSIX_PBAOFFSET_MASK;
	pba_bir = pba & PCI_MSIX_PBABIR_MASK;

	for (i = 0; i < UPCI_MAX_BARS; i++) {
		struct upci_bar_info *bar = &di->bars[i];
		uint64_t bar_end, page_start, page_end;

		if (bar->bar_size == 0)
			continue;

		if (i == tbl_bir) {
			/*
			 * The MSI-X table must own whole naturally
			 * aligned 4KB pages; anything else sharing
			 * those pages is a spec violation.
			 */
			bar_end = bar->bar_base + bar->bar_size;
			page_start = bar->bar_base + tbl_off;
			page_start &= ~(uint64_t)0xfff;
			page_end = page_start + 0x1000;
			if (bar->bar_base < page_start ||
			    bar_end > page_end) {
				aprint_error_dev(sc->sc_dev,
				    "BAR %d mixes MSI-X table and registers\n",
				    i);
				return ENODEV;
			}
			bar->bar_type |= UPCI_BAR_MSIX_OVERLAP;
			bar->msix_offset = (uint32_t)tbl_off;
			bar->msix_size = 0; /* size derived from vectors */
		}

		if (i == pba_bir && pba_bir != tbl_bir) {
			bar_end = bar->bar_base + bar->bar_size;
			page_start = bar->bar_base + pba_off;
			page_start &= ~(uint64_t)0xfff;
			page_end = page_start + 0x1000;
			if (bar->bar_base < page_start ||
			    bar_end > page_end) {
				aprint_error_dev(sc->sc_dev,
				    "BAR %d mixes MSI-X PBA and registers\n",
				    i);
				return ENODEV;
			}
			bar->bar_type |= UPCI_BAR_MSIX_OVERLAP;
		}
	}

	return 0;
}

static void
upci_attach(device_t parent, device_t self, void *aux)
{
	struct pci_attach_args *pa = aux;
	struct upci_softc *sc = device_private(self);
	struct pci_softc *psc = device_private(parent);
	struct pci_child *pchild;
	struct upci_devinfo *di = &sc->sc_info;
	pci_chipset_tag_t pc = pa->pa_pc;
	pcitag_t tag = pa->pa_tag;
	pcireg_t csr, id, class, subsys, cap;
	bus_addr_t base;
	bus_size_t size;
	int flags;
	int baridx, crange;
	int error;

	sc->sc_dev = self;
	sc->sc_pc = pc;
	sc->sc_tag = tag;
	sc->sc_memt = pa->pa_memt;
	sc->sc_state = UPCI_STATE_QUIESCENT;
	sc->sc_reset_type = UPCI_RESET_NONE;

	mutex_init(&sc->sc_lock, MUTEX_DEFAULT, IPL_NONE);
	cv_init(&sc->sc_cv, "upcirev");
	LIST_INIT(&sc->sc_extents);
	sc->sc_next_handle = 1;

	/*
	 * Bounded DMA arena tag, strictly matching the device's hardware
	 * addressing capability: the QEMU edu device clamps every host
	 * memory address it masters to a 28-bit mask (dma_mask =
	 * (1 << 28) - 1).  Every userland DMA extent is allocated below
	 * that limit, so the device can never reference host memory
	 * outside its addressing window.
	 */
	error = bus_dmatag_subregion(pa->pa_dmat, 0, 0x10000000,
	    &sc->sc_dmat, 0);
	if (error != 0) {
		aprint_error_dev(self, "cannot create bounded DMA tag\n");
		goto fail0;
	}

	/*
	 * Resource geometry comes strictly from the PCI bus core's cached
	 * ranges (populated once at enumeration time); this driver never
	 * re-probes live BARs by writing 0xFFFFFFFF.
	 */
	pchild = &psc->PCI_SC_DEVICESC(pa->pa_device, pa->pa_function);

	id = pa->pa_id;
	class = pa->pa_class;
	di->pci_vendor = PCI_VENDOR(id);
	di->pci_product = PCI_PRODUCT(id);
	di->pci_class = PCI_CLASS(class);
	di->pci_subclass = PCI_SUBCLASS(class);
	di->pci_interface = PCI_INTERFACE(class);
	di->pci_revision = PCI_REVISION(class);
	di->pci_bus = pa->pa_bus;
	di->pci_device = pa->pa_device;
	di->pci_function = pa->pa_function;

	subsys = pci_conf_read(pc, tag, PCI_SUBSYS_ID_REG);
	di->pci_subvendor = PCI_SUBSYS_VENDOR(subsys);
	di->pci_subproduct = PCI_SUBSYS_ID(subsys);

	/* Walk BARs in ascending order, consuming cached MEM entries. */
	crange = 0;
	for (baridx = 0; baridx < UPCI_MAX_BARS; baridx++) {
		struct upci_bar_info *bar = &di->bars[baridx];
		pcireg_t type;
		int reg = PCI_MAPREG_START + 4 * baridx;

		if (reg >= PCI_MAPREG_END)
			break;

		type = pci_mapreg_type(pc, tag, reg);
		if (PCI_MAPREG_TYPE(type) != PCI_MAPREG_TYPE_MEM) {
			if (type != 0) {	/* an I/O BAR */
				bar->bar_type = UPCI_BAR_TYPE_IO;
				bar->bar_index = baridx;
			}
			continue;
		}

		if (crange >= 8 || pchild->c_range[crange].r_size == 0)
			continue;		/* void BAR */

		base = pchild->c_range[crange].r_offset;
		size = pchild->c_range[crange].r_size;
		flags = pchild->c_range[crange].r_flags;
		crange++;

		if (base == 0) {
			/*
			 * Unassigned BAR (e.g. a device hot-added at
			 * runtime, after firmware resource assignment
			 * ran): fail closed rather than expose a
			 * bogus mapping.
			 */
			aprint_error_dev(self,
			    "BAR %d unassigned (hot-added device?); refusing to attach\n",
			    baridx);
			error = ENXIO;
			goto fail1;
		}

		bar->bar_index = baridx;
		bar->bar_base = base;
		bar->bar_size = size;
		bar->bar_type = UPCI_BAR_TYPE_MEM32;
		if (PCI_MAPREG_MEM_TYPE(type) == PCI_MAPREG_MEM_TYPE_64BIT)
			bar->bar_type |= UPCI_BAR_TYPE_MEM64;
		if (PCI_MAPREG_MEM_PREFETCHABLE(type))
			bar->bar_type |= UPCI_BAR_PREFETCHABLE;
		bar->mmap_offset =
		    UPCI_MMAP_OFFSET(UPCI_EXTENT_BAR, baridx, 0);
		sc->sc_bar_bsflags[baridx] = flags;

		/* 64-bit BARs consume the next BAR slot. */
		if (PCI_MAPREG_MEM_TYPE(type) == PCI_MAPREG_MEM_TYPE_64BIT &&
		    baridx + 1 < UPCI_MAX_BARS)
			baridx++;

		aprint_normal_dev(self,
		    "BAR %d %s %s %u bytes at 0x%lx\n", baridx,
		    (bar->bar_type & UPCI_BAR_TYPE_MEM64) ? "mem64" : "mem32",
		    (bar->bar_type & UPCI_BAR_PREFETCHABLE) ?
			"prefetchable" : "",
		    (unsigned)size, (unsigned long)base);
	}

	/*
	 * Reset class determination:
	 *   - PCIe capability => FLR-capable (R2) pending M2 refinement
	 *   - else Power Management capability => D3hot->D0 (R1)
	 *   - else conventional PCI (R3): no verifiable reset; the device
	 *     is single-use and is quarantined after its first session.
	 */
	if (pci_get_capability(pc, tag, PCI_CAP_PCIEXPRESS,
	    &sc->sc_pcie_cap_off, NULL)) {
		sc->sc_reset_type = UPCI_RESET_FLR;
	} else if (pci_get_capability(pc, tag, PCI_CAP_PWRMGMT,
	    NULL, NULL)) {
		sc->sc_reset_type = UPCI_RESET_D3HOT;
	} else {
		sc->sc_reset_type = UPCI_RESET_SLOT_POWER;
	}

	/* MSI-X capability: fail closed on page sharing violations. */
	if (pci_get_capability(pc, tag, PCI_CAP_MSIX, &sc->sc_msix_cap_off,
	    &cap)) {
		di->num_msix_vecs = PCI_MSIX_CTL_TBLSIZE(cap);
		error = upci_check_msix(sc, cap);
		if (error != 0)
			goto fail1;
	}

	di->reset_type = sc->sc_reset_type;
	di->lease_state = sc->sc_state;

	/*
	 * Safe baseline: memory decode on (if any MMIO BAR exists), Bus
	 * Mastering off, interrupts masked, until a session claims the
	 * device.
	 */
	csr = pci_conf_read(pc, tag, PCI_COMMAND_STATUS_REG);
	csr &= ~PCI_COMMAND_MASTER_ENABLE;
	csr |= PCI_COMMAND_INTERRUPT_DISABLE;
	if (di->bars[0].bar_size != 0)
		csr |= PCI_COMMAND_MEM_ENABLE;
	pci_conf_write(pc, tag, PCI_COMMAND_STATUS_REG, csr);

	error = workqueue_create(&sc->sc_wq, "upcirec",
	    upci_slow_reclaim_worker, sc, PRI_BIO, IPL_NONE, 0);
	if (error != 0) {
		aprint_error_dev(self, "cannot create reclaim workqueue\n");
		goto fail1;
	}

	if (!pmf_device_register(self, NULL, NULL))
		aprint_error_dev(self, "couldn't establish power handler\n");

	aprint_normal_dev(self, "QEMU edu educational PCI device\n");
	aprint_normal_dev(self, "reset class R%d, state %s\n",
	    (int)sc->sc_reset_type,
	    sc->sc_reset_type == UPCI_RESET_SLOT_POWER ?
		"single-use (quarantine on session close)" : "reset-capable");

	return;

fail1:
	bus_dmatag_destroy(sc->sc_dmat);
fail0:
	cv_destroy(&sc->sc_cv);
	mutex_destroy(&sc->sc_lock);
	sc->sc_state = UPCI_STATE_GONE;
	return;
}

static int
upci_detach(device_t self, int flags)
{
	struct upci_softc *sc = device_private(self);
	struct upci_extent *ext, *tmp;

	/*
	 * Device detachment is the in-band equivalent of a slot
	 * power-cycle: it is the only path besides a real power-cycle in
	 * which quarantined DMA memory may be released.
	 */
	mutex_enter(&sc->sc_lock);
	if (sc->sc_state == UPCI_STATE_ACTIVE) {
		mutex_exit(&sc->sc_lock);
		upci_fast_fence(sc);
		workqueue_wait(sc->sc_wq, &sc->sc_teardown_work);
		mutex_enter(&sc->sc_lock);
	}
	mutex_exit(&sc->sc_lock);

	LIST_FOREACH_SAFE(ext, &sc->sc_extents, entry, tmp) {
		if (ext->type == UPCI_EXTENT_DMA) {
			if (ext->kva != NULL)
				bus_dmamem_unmap(sc->sc_dmat, ext->kva,
				    ext->size);
			bus_dmamem_free(sc->sc_dmat, ext->segs, ext->nsegs);
		}
		upci_extent_remove(sc, ext);
	}

	if (sc->sc_lease.l_uobj != NULL) {
		sc->sc_lease.l_uobj->pgops->pgo_detach(sc->sc_lease.l_uobj);
		sc->sc_lease.l_uobj = NULL;
	}
	if (sc->sc_lease.l_vmspace != NULL) {
		uvmspace_free(sc->sc_lease.l_vmspace);
		sc->sc_lease.l_vmspace = NULL;
	}

	workqueue_destroy(sc->sc_wq);
	bus_dmatag_destroy(sc->sc_dmat);
	cv_destroy(&sc->sc_cv);
	mutex_destroy(&sc->sc_lock);

	return 0;
}

/* ------------------------------------------------------------------ */
/* Character device entry points                                       */
/* ------------------------------------------------------------------ */

static int
upci_open(dev_t dev, int flag, int mode, struct lwp *l)
{
	struct upci_softc *sc = upci_softc_lookup(dev);

	if (sc == NULL)
		return ENXIO;

	mutex_enter(&sc->sc_lock);

	/* Lazy re-evaluation of a stale ACTIVE lease. */
	(void)upci_lease_reap(sc);

	switch (sc->sc_state) {
	case UPCI_STATE_QUIESCENT:
		sc->sc_lease.l_fd_refcnt++;
		mutex_exit(&sc->sc_lock);
		return 0;
	case UPCI_STATE_ACTIVE:
		/*
		 * A live session holds the lease: only threads of the
		 * owning vmspace may open the device; a competing
		 * session is rejected with EBUSY.
		 */
		if (l->l_proc->p_vmspace != sc->sc_lease.l_vmspace) {
			mutex_exit(&sc->sc_lock);
			return EBUSY;
		}
		sc->sc_lease.l_fd_refcnt++;
		mutex_exit(&sc->sc_lock);
		return 0;
	case UPCI_STATE_REVOKING:
		mutex_exit(&sc->sc_lock);
		return EBUSY;
	case UPCI_STATE_QUARANTINED:
		mutex_exit(&sc->sc_lock);
		return EIO;
	default:	/* UPCI_STATE_GONE */
		mutex_exit(&sc->sc_lock);
		return ENXIO;
	}
}

static int
upci_close(dev_t dev, int flag, int mode, struct lwp *l)
{
	struct upci_softc *sc = upci_softc_lookup(dev);
	struct upci_extent_range ranges[UPCI_MAX_EXTENTS];
	struct proc *p;
	bool fence_now = false;
	int n;

	if (sc == NULL)
		return ENXIO;

	mutex_enter(&sc->sc_lock);
	KASSERT(sc->sc_lease.l_fd_refcnt > 0);
	sc->sc_lease.l_fd_refcnt--;
	if (sc->sc_state != UPCI_STATE_ACTIVE ||
	    sc->sc_lease.l_fd_refcnt > 0) {
		mutex_exit(&sc->sc_lock);
		return 0;
	}

	/*
	 * The last descriptor of the session closed.  If the owning
	 * process is exiting, the Fast Fence is due unconditionally;
	 * otherwise mappings may lawfully outlive the descriptor, and
	 * the fence only runs once they are gone (lazy re-evaluation on
	 * the next open/claim/probe covers the final munmap case).
	 */
	p = sc->sc_lease.l_proc;
	if (p != NULL && ((p->p_sflag & PS_WEXIT) != 0 ||
	    p->p_vmspace != sc->sc_lease.l_vmspace)) {
		fence_now = true;
		mutex_exit(&sc->sc_lock);
	} else {
		mutex_exit(&sc->sc_lock);
		n = upci_collect_uobj_ranges(sc->sc_lease.l_vmspace,
		    sc->sc_lease.l_uobj, ranges, UPCI_MAX_EXTENTS);
		if (n == 0)
			fence_now = true;
	}

	if (fence_now)
		upci_fast_fence(sc);

	return 0;
}

static int
upci_ioctl(dev_t dev, u_long cmd, void *data, int flag, struct lwp *l)
{
	struct upci_softc *sc = upci_softc_lookup(dev);
	int error;

	if (sc == NULL)
		return ENXIO;

	error = 0;

	switch (cmd) {
	case UPCI_IOC_GET_DEVINFO: {
		struct upci_devinfo *di = data;

		mutex_enter(&sc->sc_lock);
		(void)upci_lease_reap(sc);
		sc->sc_info.lease_state = sc->sc_state;
		*di = sc->sc_info;
		mutex_exit(&sc->sc_lock);
		break;
	}

	case UPCI_IOC_CLAIM: {
		struct upci_claim_req *req = data;
		struct upci_devinfo *di0 = &sc->sc_info;
		off_t latch_off;
		struct uvm_object *uobj;

		mutex_enter(&sc->sc_lock);
		if (sc->sc_state != UPCI_STATE_QUIESCENT) {
			error = (sc->sc_state == UPCI_STATE_REVOKING) ?
			    EBUSY : (sc->sc_state == UPCI_STATE_QUARANTINED) ?
			    EIO : ENXIO;
			mutex_exit(&sc->sc_lock);
			break;
		}
		if ((req->flags & UPCI_CLAIM_EXCLUSIVE) == 0) {
			mutex_exit(&sc->sc_lock);
			error = EINVAL;
			break;
		}
		if (req->timeout_ms != 0)
			sc->sc_drain_timeout_ms = req->timeout_ms;

		sc->sc_state = UPCI_STATE_ACTIVE;
		sc->sc_lease.l_proc = l->l_proc;
		sc->sc_lease.l_vmspace = l->l_proc->p_vmspace;
		uvmspace_addref(sc->sc_lease.l_vmspace);
		mutex_exit(&sc->sc_lock);

		/*
		 * Latch the per-device uvm_device object so the Fast Fence
		 * can later identify this session's VM map entries by object
		 * identity.  This must run while the lease is ACTIVE (the
		 * mmap access check only accepts valid encoded extents of
		 * the owner's vmspace), and must pass an offset that decodes
		 * to a real extent page: use page 0 of BAR 0.
		 */
		KASSERT(di0->bars[0].bar_size >= PAGE_SIZE);  /* attach-time invariant */
		latch_off = (off_t)UPCI_MMAP_OFFSET(UPCI_EXTENT_BAR, 0, 0);
		uobj = udv_attach(dev, VM_PROT_READ | VM_PROT_WRITE,
		    latch_off, PAGE_SIZE);
		if (uobj == NULL) {
			aprint_error_dev(sc->sc_dev,
			    "claim: cannot latch device VM object\n");
			upci_fast_fence(sc);
			error = EINVAL;
			break;
		}

		mutex_enter(&sc->sc_lock);
		sc->sc_lease.l_uobj = uobj;
		sc->sc_lease.l_fence_time.tv_sec = 0;
		sc->sc_lease.l_fence_time.tv_nsec = 0;
		req->lease_cookie = cprng_strong64();
		upci_bus_master_enable(sc, true);
		mutex_exit(&sc->sc_lock);
		break;
	}

	case UPCI_IOC_RELEASE:
	case UPCI_IOC_REVOKE:
		mutex_enter(&sc->sc_lock);
		if (sc->sc_state != UPCI_STATE_ACTIVE) {
			mutex_exit(&sc->sc_lock);
			error = EINVAL;
			break;
		}
		mutex_exit(&sc->sc_lock);
		upci_fast_fence(sc);
		break;

	case UPCI_IOC_DMA_ALLOC: {
		struct upci_dma_alloc_req *req = data;
		struct upci_extent *ext;
		bus_dma_segment_t segs[UPCI_MAX_DMA_SEGS];
		int nsegs = 0;
		void *kva = NULL;
		bus_size_t size;
		uint32_t handle;

		mutex_enter(&sc->sc_lock);
		if (sc->sc_state != UPCI_STATE_ACTIVE ||
		    !upci_lease_owner_p(sc, l)) {
			mutex_exit(&sc->sc_lock);
			error = EPERM;
			break;
		}
		size = (bus_size_t)req->size;
		if (size == 0 || (size & PAGE_MASK) != 0 ||
		    size > UPCI_DMA_MAX_SIZE) {
			mutex_exit(&sc->sc_lock);
			error = EINVAL;
			break;
		}
		if ((req->flags & UPCI_DMA_STREAMING) != 0) {
			/* M1 exposes coherent memory only. */
			mutex_exit(&sc->sc_lock);
			error = EINVAL;
			break;
		}
		mutex_exit(&sc->sc_lock);

		error = bus_dmamem_alloc(sc->sc_dmat, size, UPCI_DMA_ALIGN, 0,
		    segs, UPCI_MAX_DMA_SEGS, &nsegs, BUS_DMA_WAITOK);
		if (error != 0)
			break;
		error = bus_dmamem_map(sc->sc_dmat, segs, nsegs, size, &kva,
		    BUS_DMA_WAITOK);
		if (error != 0) {
			bus_dmamem_free(sc->sc_dmat, segs, nsegs);
			break;
		}

		if ((req->flags & UPCI_DMA_ZERO) != 0)
			memset(kva, 0, size);

		mutex_enter(&sc->sc_lock);
		if (sc->sc_state != UPCI_STATE_ACTIVE ||
		    !upci_lease_owner_p(sc, l)) {
			mutex_exit(&sc->sc_lock);
			bus_dmamem_unmap(sc->sc_dmat, kva, size);
			bus_dmamem_free(sc->sc_dmat, segs, nsegs);
			error = EPERM;
			break;
		}
		error = upci_extent_insert(sc, UPCI_EXTENT_DMA, 0, size, 0,
		    segs[0].ds_addr, &ext);
		if (error != 0) {
			mutex_exit(&sc->sc_lock);
			bus_dmamem_unmap(sc->sc_dmat, kva, size);
			bus_dmamem_free(sc->sc_dmat, segs, nsegs);
			break;
		}
		memcpy(ext->segs, segs, sizeof(segs));
		ext->nsegs = nsegs;
		ext->kva = kva;
		handle = ext->handle;
		mutex_exit(&sc->sc_lock);

		req->dma_handle = handle;
		req->bus_addr = ext->bus_addr;
		req->mmap_offset =
		    UPCI_MMAP_OFFSET(UPCI_EXTENT_DMA, handle, 0);
		break;
	}

	case UPCI_IOC_DMA_FREE: {
		struct upci_dma_free_req *req = data;
		struct upci_extent *ext;

		mutex_enter(&sc->sc_lock);
		if (sc->sc_state != UPCI_STATE_ACTIVE ||
		    !upci_lease_owner_p(sc, l)) {
			mutex_exit(&sc->sc_lock);
			error = EPERM;
			break;
		}
		ext = upci_extent_find_dma(sc, req->dma_handle);
		if (ext == NULL) {
			mutex_exit(&sc->sc_lock);
			error = ENOENT;
			break;
		}
		if (ext->quarantined) {
			mutex_exit(&sc->sc_lock);
			error = EPERM;
			break;
		}
		if (upci_offset_mapped(sc,
		    UPCI_MMAP_OFFSET(UPCI_EXTENT_DMA, req->dma_handle, 0),
		    ext->size)) {
			/* Mapping still lives; extents outlive close(2). */
			mutex_exit(&sc->sc_lock);
			error = EBUSY;
			break;
		}
		upci_free_dma_extent(sc, ext);
		mutex_exit(&sc->sc_lock);
		break;
	}

	case UPCI_IOC_DMA_SYNC: {
		struct upci_dma_sync_req *req = data;
		struct upci_extent *ext;
		int ops = 0;

		if ((req->ops & UPCI_SYNC_PREREAD) != 0)
			ops |= BUS_DMASYNC_PREREAD;
		if ((req->ops & UPCI_SYNC_POSTREAD) != 0)
			ops |= BUS_DMASYNC_POSTREAD;
		if ((req->ops & UPCI_SYNC_PREWRITE) != 0)
			ops |= BUS_DMASYNC_PREWRITE;
		if ((req->ops & UPCI_SYNC_POSTWRITE) != 0)
			ops |= BUS_DMASYNC_POSTWRITE;

		mutex_enter(&sc->sc_lock);
		if (sc->sc_state != UPCI_STATE_ACTIVE ||
		    !upci_lease_owner_p(sc, l)) {
			mutex_exit(&sc->sc_lock);
			error = EPERM;
			break;
		}
		ext = upci_extent_find_dma(sc, req->dma_handle);
		if (ext == NULL || ext->quarantined ||
		    req->offset + req->length > ext->size) {
			mutex_exit(&sc->sc_lock);
			error = EINVAL;
			break;
		}
		/*
		 * M1 arenas are bus-snoop coherent (BUS_DMA_COHERENT on
		 * x86); explicit cache maintenance is not required, the
		 * operation is recorded for the streaming arenas of M2.
		 */
		mutex_exit(&sc->sc_lock);
		break;
	}

	case UPCI_IOC_ATTACH_INTR:
		/* Interrupt delivery via kqueue: M2. */
		error = ENODEV;
		break;

	case UPCI_IOC_RESET_DEVICE:
		/* Reset ladder (FLR / D3hot): M2; R3 has no in-band reset. */
		error = ENOTSUP;
		break;

	default:
		error = ENOTTY;
		break;
	}

	return error;
}

/*
 * mmap(2) backend for BAR MMIO windows and DMA arenas.
 *
 * Runs inside udv_fault() in the faulting thread's context, under the
 * cdevsw lock: it must not sleep.  Besides translating offsets it
 * enforces two safety properties:
 *
 *   - owner exclusivity: only the claiming process's vmspace can fault
 *     pages in; inherited entries (fork(2)/SCM_RIGHTS) and post-execve
 *     stubs all get -1 (=> EIO => SIGSEGV);
 *   - lease validity: once the Fast Fence has run (state != ACTIVE),
 *     every access - including stale faults on still-present entries -
 *     is denied.
 */
static paddr_t
upci_mmap(dev_t dev, off_t off, int prot)
{
	struct upci_softc *sc = upci_softc_lookup(dev);
	struct upci_devinfo *di;
	uint32_t type, handle, ooff;
	paddr_t pa;

	if (sc == NULL || !UPCI_MMAP_IS_OURS(off))
		return (paddr_t)-1;

	if (sc->sc_state != UPCI_STATE_ACTIVE)
		return (paddr_t)-1;
	if (curlwp->l_proc == NULL ||
	    !upci_lease_owner_p(sc, curlwp))
		return (paddr_t)-1;

	UPCI_MMAP_DECODE(off, type, handle, ooff);
	di = &sc->sc_info;

	switch (type) {
	case UPCI_EXTENT_BAR:
		if (handle >= UPCI_MAX_BARS)
			return (paddr_t)-1;
		if ((di->bars[handle].bar_type & UPCI_BAR_MSIX_OVERLAP) != 0)
			return (paddr_t)-1;
		if (di->bars[handle].bar_size == 0 ||
		    ooff >= di->bars[handle].bar_size)
			return (paddr_t)-1;
		if ((prot & VM_PROT_EXECUTE) != 0)
			return (paddr_t)-1;
		/* Cached bus_space flags carry PREFETCHABLE/LINEAR. */
		pa = bus_space_mmap(sc->sc_memt, di->bars[handle].bar_base,
		    ooff, prot, sc->sc_bar_bsflags[handle]);
		return pa;

	case UPCI_EXTENT_DMA: {
		struct upci_extent *ext;

		mutex_enter(&sc->sc_lock);
		ext = upci_extent_find_dma(sc, handle);
		if (ext == NULL || ext->quarantined ||
		    ooff >= ext->size) {
			mutex_exit(&sc->sc_lock);
			return (paddr_t)-1;
		}
		mutex_exit(&sc->sc_lock);

		/* d_mmap runs under the cdevsw lock: do not sleep here. */
		pa = bus_dmamem_mmap(sc->sc_dmat, ext->segs, ext->nsegs,
		    ooff, prot, 0);
		return pa;
	}

	default:
		return (paddr_t)-1;
	}
}
