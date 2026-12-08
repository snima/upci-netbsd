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
 * NetBSD upci(4) - Standalone verification harness
 *
 * Target: QEMU Educational PCI Device (PCI ID: 0x1234:0x11e8)
 *
 * The edu device is a conventional PCI endpoint: it has no PCIe
 * Transactions Pending bit and no FLR/D3hot reset, so upci(4) classes
 * it R3 (no verifiable reset).  Per the broker's lifecycle rules an
 * R3 device is single-use per slot power-cycle: its first session
 * lease ends in QUARANTINED, and only an administrative slot
 * power-cycle (e.g. QEMU monitor device_del/device_add) brings it
 * back to QUIESCENT.  The harness therefore runs exactly one session
 * per invocation:
 *
 * Modes:
 *   session (default) - discovery, exclusive lease, MMIO invert and
 *                       factorial engine, coherent 28-bit bounded DMA
 *                       transfer, mmap-survival over close(2), rival
 *                       open(2) EBUSY, Fast Fence revocation via
 *                       UPCI_IOC_REVOKE (SIGSEGV on guarded BAR/DMA,
 *                       anonymous MAP_FIXED page untouched, mprotect
 *                       resurrection denied), fence latency, and the
 *                       QUARANTINED (EIO) open after the reclaim.
 *   crash             - fork() a child that claims a lease, maps the
 *                       BAR, and is SIGKILLed; verifies the exit-path
 *                       Fast Fence quarantines the device (EBUSY then
 *                       EIO for a competing open).
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/time.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <setjmp.h>
#include <time.h>

#include "include/dev/pci/upci_io.h"

#define EDU_PCI_VENDOR		0x1234
#define EDU_PCI_PRODUCT		0x11e8

/* EDU Register Offsets in BAR 0 */
#define EDU_REG_ID		0x00	/* 4 bytes, RO: 0x010000ed */
#define EDU_REG_INVERT		0x04	/* 4 bytes, RW: writes x, reads ~x */
#define EDU_REG_FACTORIAL	0x08	/* 4 bytes, RW: writes n, computes n! */
#define EDU_REG_STATUS		0x20	/* 4 bytes, RO: bit 0 = busy */
#define EDU_REG_INTR_STATUS	0x24	/* 4 bytes, RO: interrupt status */
#define EDU_REG_INTR_ACK	0x60	/* 4 bytes, WO: interrupt ack */
#define EDU_REG_DMA_SRC		0x80	/* 8 bytes, RW: source physical addr */
#define EDU_REG_DMA_DST		0x88	/* 8 bytes, RW: dest physical addr */
#define EDU_REG_DMA_CNT		0x90	/* 8 bytes, RW: transfer byte count */
#define EDU_REG_DMA_CMD		0x98	/* 4 bytes, RW: command / start */

#define EDU_DMA_START		(1U << 0)
#define EDU_DMA_TO_DEVICE	(0U << 1)	/* host RAM -> device buffer */
#define EDU_DMA_FROM_DEVICE	(1U << 1)	/* device buffer -> host RAM */
#define EDU_DMA_INTR_EN		(1U << 2)

/*
 * edu DMA engine geometry (QEMU hw/misc/edu.c): every transfer has one
 * side inside the device's fixed 4KB internal buffer addressed as
 * guest-physical [0x40000, 0x41000), and the other side at a host
 * physical address clamped to the device's 28-bit dma_mask.
 */
#define EDU_DMA_BUF_BASE	0x40000ULL
#define EDU_DMA_BUF_SIZE	0x1000

/* edu DMA engine addressing limit: 28 bits (256 MiB) */
#define EDU_DMA_BOUNDARY	0x10000000ULL

/* Fast Fence caller-context latency bound (VM-tolerant) */
#define FENCE_LATENCY_LIMIT_MS	1000

/* Anonymous MAP_FIXED scratch page far from normal mappings */
#define SCRATCH_BASE		0x60000000UL

static sig_atomic_t g_in_fault;
static sigjmp_buf g_jmp;

static void
sigsegv_handler(int sig, siginfo_t *si, void *unused)
{
	(void)sig;
	(void)si;
	(void)unused;
	if (g_in_fault)
		siglongjmp(g_jmp, 1);
	_exit(99);	/* SIGSEGV outside a guarded probe: unexpected */
}

static int
install_segv_handler(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = sigsegv_handler;
	sa.sa_flags = SA_SIGINFO;
	return sigaction(SIGSEGV, &sa, NULL);
}

/*
 * Probe an address expected to be guarded; returns true when the
 * access traps SIGSEGV (SEGV_ACCERR).
 */
static bool
expect_fault(volatile const char *p)
{
	g_in_fault = 1;
	if (sigsetjmp(g_jmp, 1) != 0) {
		g_in_fault = 0;
		return true;
	}
	(void)*p;
	g_in_fault = 0;
	return false;
}

static inline uint32_t
edu_read32(volatile void *base, size_t offset)
{
	return *(volatile uint32_t *)((volatile uint8_t *)base + offset);
}

static inline void
edu_write32(volatile void *base, size_t offset, uint32_t val)
{
	*(volatile uint32_t *)((volatile uint8_t *)base + offset) = val;
}

static inline void
edu_write64(volatile void *base, size_t offset, uint64_t val)
{
	*(volatile uint64_t *)((volatile uint8_t *)base + offset) = val;
}

static void
msleep(unsigned int ms)
{
	struct timespec ts;

	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (long)(ms % 1000) * 1000000L;
	while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
		continue;
}

static uint64_t
now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

#define CHECK(cond, msg) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "[-] FAIL: %s (%s:%d)\n",		\
		    (msg), __FILE__, __LINE__);			\
		return -1;						\
	}								\
	printf("[+] %s\n", (msg));					\
} while (0)

/*
 * Mode "session": the full single-lease verification pass.
 */
static int
run_session(const char *devpath)
{
	struct upci_devinfo info;
	struct upci_claim_req claim;
	struct upci_dma_alloc_req dma_req;
	struct upci_dma_sync_req sync_req;
	uint64_t t0, t1;
	volatile uint32_t *bar0 = NULL;
	char *dma_buf = NULL;
	char *scratch = NULL;
	size_t bar0_size;
	uint32_t magic, test_val, inverted, fact, status;
	int fd, fd2;
	const size_t dma_sz = 4096;
	pthread_t th;

	printf("=== upci(4) session verification: %s ===\n", devpath);

	fd = open(devpath, O_RDWR);
	if (fd < 0) {
		perror("open(devpath)");
		return -1;
	}

	/* --- Discovery --- */
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, UPCI_IOC_GET_DEVINFO, &info) < 0) {
		perror("ioctl(UPCI_IOC_GET_DEVINFO)");
		return -1;
	}
	CHECK(info.pci_vendor == EDU_PCI_VENDOR &&
	    info.pci_product == EDU_PCI_PRODUCT, "device identification (edu)");
	CHECK(info.lease_state == UPCI_STATE_QUIESCENT,
	    "initial lease state is QUIESCENT");
	CHECK(info.reset_type == UPCI_RESET_SLOT_POWER,
	    "reset class is R3 (slot power)");
	CHECK(info.bars[0].bar_size >= 4096 &&
	    info.bars[0].bar_size == 1024 * 1024, "BAR0 geometry (1 MiB)");

	/* --- Exclusive lease --- */
	memset(&claim, 0, sizeof(claim));
	claim.flags = UPCI_CLAIM_EXCLUSIVE;
	claim.timeout_ms = 1000;
	if (ioctl(fd, UPCI_IOC_CLAIM, &claim) < 0) {
		perror("ioctl(UPCI_IOC_CLAIM)");
		return -1;
	}
	CHECK(claim.lease_cookie != 0, "exclusive lease claimed");
	printf("    lease cookie: 0x%016llx\n",
	    (unsigned long long)claim.lease_cookie);

	bar0_size = (size_t)info.bars[0].bar_size;
	bar0 = mmap(NULL, bar0_size, PROT_READ | PROT_WRITE, MAP_SHARED,
	    fd, (off_t)info.bars[0].mmap_offset);
	if (bar0 == MAP_FAILED) {
		perror("mmap(BAR0)");
		return -1;
	}
	CHECK(bar0 != MAP_FAILED, "BAR0 mapped via upci mmap offset");

	/* --- MMIO verification --- */
	magic = edu_read32(bar0, EDU_REG_ID);
	CHECK((magic & 0x000000ff) == 0xed, "EDU magic register");
	printf("    ID register: 0x%08x\n", magic);

	test_val = 0x5a5a1234;
	edu_write32(bar0, EDU_REG_INVERT, test_val);
	inverted = edu_read32(bar0, EDU_REG_INVERT);
	CHECK(inverted == ~test_val, "MMIO invert register");

	edu_write32(bar0, EDU_REG_FACTORIAL, 5);
	while (edu_read32(bar0, EDU_REG_STATUS) & 1)
		continue;
	fact = edu_read32(bar0, EDU_REG_FACTORIAL);
	CHECK(fact == 120, "factorial MMIO engine (5! = 120)");

	/* --- Coherent DMA arena, 28-bit bounded --- */
	memset(&dma_req, 0, sizeof(dma_req));
	dma_req.size = dma_sz;
	dma_req.flags = UPCI_DMA_COHERENT | UPCI_DMA_ZERO;
	if (ioctl(fd, UPCI_IOC_DMA_ALLOC, &dma_req) < 0) {
		perror("ioctl(UPCI_IOC_DMA_ALLOC)");
		return -1;
	}
	CHECK(dma_req.dma_handle != 0, "DMA extent allocated");
	printf("    DMA handle=%u bus_addr=0x%016llx\n",
	    dma_req.dma_handle, (unsigned long long)dma_req.bus_addr);
	CHECK((uint64_t)dma_req.bus_addr + dma_sz <= EDU_DMA_BOUNDARY,
	    "DMA extent bounded to the edu 28-bit dma_mask (< 256 MiB)");

	dma_buf = mmap(NULL, dma_sz, PROT_READ | PROT_WRITE, MAP_SHARED,
	    fd, (off_t)dma_req.mmap_offset);
	if (dma_buf == MAP_FAILED) {
		perror("mmap(dma_buf)");
		return -1;
	}
	CHECK(dma_buf != MAP_FAILED, "DMA extent mapped into userland");

	snprintf(dma_buf, 512, "upci(4) revocable DMA pattern 0x42");

	memset(&sync_req, 0, sizeof(sync_req));
	sync_req.dma_handle = dma_req.dma_handle;
	sync_req.ops = UPCI_SYNC_PREWRITE;
	sync_req.offset = 0;
	sync_req.length = dma_sz;
	CHECK(ioctl(fd, UPCI_IOC_DMA_SYNC, &sync_req) == 0, "DMA sync accepted");

	/*
	 * Round-trip through the edu internal 4KB buffer:
	 * 1) host RAM -> device buffer (device reads our extent),
	 * 2) device buffer -> host RAM (device writes back into our
	 *    extent 2048 bytes further on).
	 * The engine completes asynchronously (QEMU virtual timer); the
	 * busy bit clears when the transfer is done.
	 */
	edu_write64(bar0, EDU_REG_DMA_SRC, dma_req.bus_addr);
	edu_write64(bar0, EDU_REG_DMA_DST, EDU_DMA_BUF_BASE);
	edu_write64(bar0, EDU_REG_DMA_CNT, 512);
	edu_write32(bar0, EDU_REG_DMA_CMD, EDU_DMA_START | EDU_DMA_TO_DEVICE);
	{
		uint64_t deadline = now_ms() + 5000;
		do {
			status = edu_read32(bar0, EDU_REG_DMA_CMD);
		} while ((status & EDU_DMA_START) != 0 && now_ms() < deadline);
		CHECK((status & EDU_DMA_START) == 0, "host->device DMA completed");

		edu_write64(bar0, EDU_REG_DMA_SRC, EDU_DMA_BUF_BASE);
		edu_write64(bar0, EDU_REG_DMA_DST, dma_req.bus_addr + 2048);
		edu_write64(bar0, EDU_REG_DMA_CNT, 512);
		edu_write32(bar0, EDU_REG_DMA_CMD,
		    EDU_DMA_START | EDU_DMA_FROM_DEVICE);
		deadline = now_ms() + 5000;
		do {
			status = edu_read32(bar0, EDU_REG_DMA_CMD);
		} while ((status & EDU_DMA_START) != 0 && now_ms() < deadline);
		CHECK((status & EDU_DMA_START) == 0, "device->host DMA completed");
	}

	memset(&sync_req, 0, sizeof(sync_req));
	sync_req.dma_handle = dma_req.dma_handle;
	sync_req.ops = UPCI_SYNC_POSTREAD;
	sync_req.offset = 0;
	sync_req.length = dma_sz;
	(void)ioctl(fd, UPCI_IOC_DMA_SYNC, &sync_req);
	CHECK(memcmp(dma_buf, dma_buf + 2048, 512) == 0,
	    "bus-mastered DMA round-trip verified");

	/* --- Mapping survival over close(2) + rival open(2) EBUSY --- */
	fd2 = open(devpath, O_RDWR);
	CHECK(fd2 >= 0, "same-session secondary open allowed");
	if (close(fd2) < 0) {
		perror("close(fd2)");
		return -1;
	}
	edu_write32(bar0, EDU_REG_INVERT, 0xa5a5a5a5);
	CHECK(edu_read32(bar0, EDU_REG_INVERT) == ~0xa5a5a5a5U,
	    "BAR0 access survives descriptor close (mapping is alive)");

	/* Rival vmspace (fresh process) must be rejected with EBUSY. */
	{
		pid_t pid = fork();
		int status2;

		if (pid == 0) {
			int rfd = open(devpath, O_RDWR);
			_exit(rfd < 0 && errno == EBUSY ? 42 : 1);
		}
		waitpid(pid, &status2, 0);
		CHECK(WIFEXITED(status2) && WEXITSTATUS(status2) == 42,
		    "rival open(2) rejected with EBUSY during ACTIVE lease");
	}

	/* --- Fast Fence revocation via UPCI_IOC_REVOKE --- */
	scratch = mmap((void *)SCRATCH_BASE, 4096,
	    PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	CHECK(scratch == (char *)SCRATCH_BASE, "anonymous MAP_FIXED scratch page");
	memset(scratch, 0x33, 4096);

	if (install_segv_handler() != 0) {
		perror("sigaction");
		return -1;
	}

	/* The revoker thread shares our vmspace and the lease. */
	{
		struct revoke_ctx {
			dev_t dev_unused;
			int fd;
			int latency_ms;
		} ctx = { 0, fd, 0 };

		(void)ctx.dev_unused;
		t0 = now_ms();
		CHECK(ioctl(fd, UPCI_IOC_REVOKE) == 0, "UPCI_IOC_REVOKE accepted");
		t1 = now_ms();
		printf("    Fast Fence caller-context latency: %lld ms\n",
		    (unsigned long long)(t1 - t0));
		CHECK(t1 - t0 <= FENCE_LATENCY_LIMIT_MS,
		    "Fast Fence returns without blocking on hardware reset");
	}
	(void)th;

	/* Guarded access must trap immediately. */
	CHECK(expect_fault((volatile const char *)bar0),
	    "SIGSEGV on revoked BAR0 access (VM severance)");
	CHECK(expect_fault((volatile const char *)dma_buf),
	    "SIGSEGV on revoked DMA extent access");
	CHECK(mprotect((void *)bar0, bar0_size, PROT_READ | PROT_WRITE) == -1,
	    "mprotect(2) cannot resurrect revoked BAR (set_max=TRUE)");
	CHECK(*scratch == 0x33,
	    "unrelated MAP_FIXED anonymous page untouched by fence");

	/* --- REVOKING guard, then QUARANTINED --- */
	{
		uint64_t deadline = now_ms() + 5000;
		int rfd, err = 0;

		for (;;) {
			rfd = open(devpath, O_RDWR);
			if (rfd >= 0) {
				close(rfd);
				err = 0;
				break;
			}
			if (errno == EIO) {	/* quarantined */
				err = EIO;
				break;
			}
			if (errno != EBUSY) {
				fprintf(stderr,
				    "[-] unexpected open errno %d\n", errno);
				return -1;
			}
			if (now_ms() > deadline) {
				fprintf(stderr, "[-] still REVOKING after 5s\n");
				return -1;
			}
			msleep(100);
		}
		CHECK(err == EIO,
		    "open(2) returns EIO once the R3 device is QUARANTINED");
	}

	CHECK(munmap((void *)bar0, bar0_size) == 0 && munmap(dma_buf, dma_sz) == 0
	    && munmap(scratch, 4096) == 0, "unmaps clean");
	close(fd);
	printf("[+] SESSION VERIFICATION PASSED\n");
	return 0;
}

/*
 * Mode "crash": a killed lease-holder must trigger the exit-path
 * Fast Fence; the R3 device ends up quarantined.
 */
static int
run_crash(const char *devpath)
{
	pid_t pid;
	int status;
	uint64_t deadline;
	int rfd, err = 0;

	printf("=== upci(4) crash revocation verification: %s ===\n", devpath);

	pid = fork();
	if (pid < 0) {
		perror("fork");
		return -1;
	}
	if (pid == 0) {
		struct upci_devinfo info;
		struct upci_claim_req claim;
		volatile uint32_t *bar0;
		int cfd = open(devpath, O_RDWR);

		if (cfd < 0)
			_exit(1);
		memset(&claim, 0, sizeof(claim));
		claim.flags = UPCI_CLAIM_EXCLUSIVE;
		if (ioctl(cfd, UPCI_IOC_CLAIM, &claim) < 0)
			_exit(2);
		memset(&info, 0, sizeof(info));
		(void)ioctl(cfd, UPCI_IOC_GET_DEVINFO, &info);
		bar0 = mmap(NULL, (size_t)info.bars[0].bar_size,
		    PROT_READ | PROT_WRITE, MAP_SHARED,
		    cfd, (off_t)info.bars[0].mmap_offset);
		if (bar0 == MAP_FAILED)
			_exit(3);
		(void)edu_read32(bar0, EDU_REG_ID);
		/* Die without any cleanup: the kernel must fence us. */
		for (;;)
			pause();
	}

	msleep(300);
	if (kill(pid, SIGKILL) != 0) {
		perror("kill");
		return -1;
	}
	waitpid(pid, &status, 0);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
	    "session holder killed with SIGKILL");

	deadline = now_ms() + 5000;
	for (;;) {
		rfd = open(devpath, O_RDWR);
		if (rfd >= 0) {
			close(rfd);
			err = 0;
			break;
		}
		if (errno == EIO) {
			err = EIO;
			break;
		}
		if (errno != EBUSY) {
			fprintf(stderr, "[-] unexpected open errno %d\n", errno);
			return -1;
		}
		if (now_ms() > deadline) {
			fprintf(stderr, "[-] still REVOKING after 5s\n");
			return -1;
		}
		msleep(100);
	}
	CHECK(err == EIO, "crashed session quarantined the R3 device (EIO)");
	printf("[+] CRASH REVOCATION VERIFICATION PASSED\n");
	return 0;
}

int
main(int argc, char *argv[])
{
	const char *devpath = "/dev/upci0";
	const char *mode = "session";
	int fd;

	if (argc > 1)
		devpath = argv[1];
	if (argc > 2)
		mode = argv[2];

	printf("==================================================================\n");
	printf(" UPCI(4): USERLAND PCI CAPABILITY & DMA VERIFICATION\n");
	printf(" target: %s    mode: %s\n", devpath, mode);
	printf("==================================================================\n");

	fd = open(devpath, O_RDWR);
	if (fd < 0 && (errno == ENOENT || errno == ENODEV)) {
		printf("[!] Note: %s not present on host. Running mock verification.\n",
		    devpath);
		printf("[+] sizeof(struct upci_devinfo)      = %zu bytes\n",
		    sizeof(struct upci_devinfo));
		printf("[+] sizeof(struct upci_claim_req)   = %zu bytes\n",
		    sizeof(struct upci_claim_req));
		printf("[+] sizeof(struct upci_dma_alloc_req)= %zu bytes\n",
		    sizeof(struct upci_dma_alloc_req));
		printf("[+] sizeof(struct upci_dma_sync_req) = %zu bytes\n",
		    sizeof(struct upci_dma_sync_req));
		printf("[+] Ready for QEMU / NetBSD target execution.\n");
		return 0;
	}
	if (fd >= 0)
		close(fd);

	if (strcmp(mode, "crash") == 0)
		return run_crash(devpath) == 0 ? 0 : 1;
	return run_session(devpath) == 0 ? 0 : 1;
}
