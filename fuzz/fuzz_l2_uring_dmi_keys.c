// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Level-2 Async io_uring Passthru + SMBIOS/DMI Host-ID + DH-HMAC-CHAP Fuzzer.
 *
 * 1. Interposes the 6 external liburing symbols called by src/nvme/ioctl.c on
 *    a real S_ISCHR file descriptor (/dev/null), simulating:
 *      - Full NVME_URING_ENTRIES batch boundaries across 4 KiB..64 KiB logs
 *      - SQE ring exhaustion, mid-batch io_uring_submit() failures, -EINTR
 *      - Asynchronous completion-time DMA writes into sqe->addr under ASan
 *        (detecting any premature free / UAF on early CQE errors)
 * 2. Fuzzes binary SMBIOS/DMI Type-1 sysfs tables (/sys/firmware/dmi/entries),
 *    product_uuid, and /proc/device-tree/ibm,partition-uuid via
 *    nvmf_hostid_generate() and nvmf_hostnqn_generate().
 * 3. Fuzzes DH-HMAC-CHAP secret derivation (nvme_gen_dhchap_key).
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <liburing.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sanitizer/asan_interface.h>

#include "libnvme.h"
#include "nvme/private.h"

struct bstream {
	const uint8_t *data;
	size_t size;
	size_t pos;
};

static struct bstream g_bs;
static char g_sysfs[128];
static int g_chr_fd = -1;

static uint8_t u8(void)
{
	return (g_bs.pos < g_bs.size) ? g_bs.data[g_bs.pos++] : 0;
}

static uint32_t u32(void)
{
	uint32_t v = 0;
	for (int i = 0; i < 4; i++)
		v |= ((uint32_t)u8()) << (8 * i);
	return v;
}

/* --- Mock async io_uring implementation with completion-time DMA --- */
#define MAX_INFLIGHT 64

struct inflight_cmd {
	bool active;
	uint64_t user_data;
	uint64_t dma_addr;
	uint32_t dma_len;
};

static struct inflight_cmd g_inflight[MAX_INFLIGHT];
static unsigned g_sq_head, g_sq_tail, g_sq_mask, g_sq_flags;
static unsigned g_cq_head, g_cq_tail, g_cq_mask, g_cq_overflow;
static struct io_uring_cqe g_cqe_ring[256]; /* 128 x 32-byte CQEs */

struct io_uring_probe *io_uring_get_probe(void)
{
	struct io_uring_probe *p = calloc(1, sizeof(*p) + 256 * sizeof(struct io_uring_probe_op));
	if (!p)
		return NULL;
	p->last_op = IORING_OP_URING_CMD + 1;
	p->ops_len = IORING_OP_URING_CMD + 2;
	p->ops[IORING_OP_URING_CMD].op = IORING_OP_URING_CMD;
	p->ops[IORING_OP_URING_CMD].flags = IO_URING_OP_SUPPORTED;
	return p;
}

void io_uring_free_probe(struct io_uring_probe *probe)
{
	free(probe);
}

int io_uring_queue_init(unsigned entries, struct io_uring *ring, unsigned flags)
{
	if ((u8() & 0x1f) == 0)
		return -ENOMEM;

	memset(ring, 0, sizeof(*ring));
	memset(g_inflight, 0, sizeof(g_inflight));
	g_sq_head = 0;
	g_sq_tail = 0;
	g_sq_mask = entries - 1;
	g_sq_flags = 0;
	g_cq_head = 0;
	g_cq_tail = 0;
	g_cq_mask = entries * 2 - 1;
	g_cq_overflow = 0;

	ring->flags = flags;
	ring->ring_fd = 77;
	ring->sq.khead = &g_sq_head;
	ring->sq.ktail = &g_sq_tail;
	ring->sq.kring_mask = &g_sq_mask;
	ring->sq.kring_entries = &entries;
	ring->sq.kflags = &g_sq_flags;
	ring->sq.ring_mask = entries - 1;
	ring->sq.ring_entries = entries;
	/* SQE128 uses 2x 64-byte struct io_uring_sqe slots per entry */
	ring->sq.sqes = calloc(entries * 2, sizeof(struct io_uring_sqe));
	if (!ring->sq.sqes)
		return -ENOMEM;

	ring->cq.khead = &g_cq_head;
	ring->cq.ktail = &g_cq_tail;
	ring->cq.kring_mask = &g_cq_mask;
	ring->cq.koverflow = &g_cq_overflow;
	ring->cq.ring_mask = g_cq_mask;
	ring->cq.ring_entries = entries * 2;
	ring->cq.cqes = g_cqe_ring;
	return 0;
}

void io_uring_queue_exit(struct io_uring *ring)
{
	/* Verify all in-flight commands were drained before queue exit! */
	for (int i = 0; i < MAX_INFLIGHT; i++)
		assert(!g_inflight[i].active);
	free(ring->sq.sqes);
	ring->sq.sqes = NULL;
}

int io_uring_submit(struct io_uring *ring)
{
	if ((u8() & 0x1f) == 0) {
		/* Simulate mid-batch submission failure: roll back unsubmitted SQE */
		ring->sq.sqe_tail = g_sq_head;
		return -EAGAIN;
	}

	int submitted = 0;
	while (g_sq_head != ring->sq.sqe_tail) {
		unsigned idx = (g_sq_head & ring->sq.ring_mask) << 1;
		struct io_uring_sqe *sqe = &ring->sq.sqes[idx];
		struct nvme_uring_cmd *ucmd = (void *)&sqe->cmd;

		if (ucmd->data_len > 0) {
			void *p = (void *)(uintptr_t)ucmd->addr;
			assert(p != NULL);
			assert(__asan_region_is_poisoned(p, ucmd->data_len) == NULL);
		}

		for (int s = 0; s < MAX_INFLIGHT; s++) {
			if (!g_inflight[s].active) {
				g_inflight[s].active = true;
				g_inflight[s].user_data = sqe->user_data;
				g_inflight[s].dma_addr = ucmd->addr;
				g_inflight[s].dma_len = ucmd->data_len;
				break;
			}
		}
		g_sq_head++;
		submitted++;
	}
	ring->sq.sqe_head = g_sq_head;
	return submitted;
}

int __io_uring_get_cqe(struct io_uring *ring, struct io_uring_cqe **cqe_ptr,
		       unsigned submit, unsigned wait_nr, sigset_t *sigmask)
{
	(void)ring;
	(void)submit;
	(void)wait_nr;
	(void)sigmask;

	if ((u8() & 0x1f) == 1)
		return -EINTR;

	int found = -1;
	for (int s = 0; s < MAX_INFLIGHT; s++) {
		if (g_inflight[s].active) {
			found = s;
			break;
		}
	}
	if (found < 0) {
		*cqe_ptr = NULL;
		return -EIO;
	}

	/* Perform async DMA write at completion time to catch UAFs! */
	struct inflight_cmd ic = g_inflight[found];
	g_inflight[found].active = false;
	if (ic.dma_addr && ic.dma_len > 0) {
		void *dst = (void *)(uintptr_t)ic.dma_addr;
		assert(__asan_region_is_poisoned(dst, ic.dma_len) == NULL);
		memset(dst, 0xa5, ic.dma_len);
	}

	unsigned slot = (g_cq_head & g_cq_mask) << 1;
	memset(&g_cqe_ring[slot], 0, 2 * sizeof(struct io_uring_cqe));
	g_cqe_ring[slot].user_data = ic.user_data;
	uint8_t outcome = u8() & 0xf;
	if (outcome == 0)
		g_cqe_ring[slot].res = -EIO;
	else if (outcome == 1)
		g_cqe_ring[slot].res = 0x2; /* NVMe status error */
	else
		g_cqe_ring[slot].res = 0;

	g_cq_tail = g_cq_head + 1;
	*cqe_ptr = &g_cqe_ring[slot];
	return 0;
}

static void write_raw_file(const char *path, const void *buf, size_t n)
{
	char parent[256];
	snprintf(parent, sizeof(parent), "%s", path);
	for (char *p = parent + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(parent, 0755);
			*p = '/';
		}
	}
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		if (n > 0) {
			ssize_t wr = write(fd, buf, n);
			(void)wr;
		}
		close(fd);
	}
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	const char *tmp = (access("/dev/shm", W_OK) == 0) ? "/dev/shm" : "/tmp";
	snprintf(g_sysfs, sizeof(g_sysfs), "%s/nvme-l2-uring-%d", tmp, (int)getpid());
	(void)mkdir(g_sysfs, 0755);
	setenv("LIBNVME_SYSFS_PATH", g_sysfs, 1);
	unsetenv("LIBNVME_HOSTNQN");
	unsetenv("LIBNVME_HOSTID");
	g_chr_fd = open("/dev/null", O_RDONLY);
	nvme_init_default_logging(stderr, -1, false, false);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4 || size > 32 * 1024 || g_chr_fd < 0)
		return 0;

	g_bs.data = data;
	g_bs.size = size;
	g_bs.pos = 0;

	uint8_t mode = u8() % 3;
	if (mode == 0) {
		/* Multi-batch async io_uring nvme_get_log_page (4B .. 48KiB) */
		__u32 xfer_len = ((u8() % 4) + 1) * 1024;
		__u32 total_len = ((u8() % 24) + 1) * 2048; /* up to 48 KiB (> NVME_URING_ENTRIES chunks) */
		uint8_t *log_buf = malloc(total_len);
		if (log_buf) {
			__u32 res = 0;
			struct nvme_get_log_args args = {
				.args_size = sizeof(args),
				.fd = g_chr_fd,
				.lid = u8(),
				.nsid = u32(),
				.lpo = (uint64_t)(u32() & ~3u),
				.lsp = u8(),
				.lsi = (uint16_t)u32(),
				.rae = u8() & 1,
				.uuidx = u8(),
				.csi = u8(),
				.ot = u8() & 1,
				.len = total_len,
				.log = log_buf,
				.result = &res,
			};
			(void)nvme_get_log_page(g_chr_fd, xfer_len, &args);
			free(log_buf);
		}
	} else if (mode == 1) {
		/* Binary SMBIOS/DMI sysfs + device-tree hostid/hostnqn generation */
		char p1[256], p2[256], p3[256], p4[256];
		snprintf(p1, sizeof(p1), "%s/sys/class/dmi/id/product_uuid", g_sysfs);
		snprintf(p2, sizeof(p2), "%s/sys/firmware/dmi/entries/1-0/type", g_sysfs);
		snprintf(p3, sizeof(p3), "%s/sys/firmware/dmi/entries/1-0/raw", g_sysfs);
		snprintf(p4, sizeof(p4), "%s/proc/device-tree/ibm,partition-uuid", g_sysfs);
		unlink(p1);
		unlink(p2);
		unlink(p3);
		unlink(p4);

		uint8_t sub = u8() % 3;
		size_t rem = g_bs.size - g_bs.pos;
		if (sub == 0) {
			write_raw_file(p1, g_bs.data + g_bs.pos, rem > 128 ? 128 : rem);
		} else if (sub == 1) {
			const char *t = (u8() & 1) ? "1\n" : "99\n";
			write_raw_file(p2, t, strlen(t));
			rem = g_bs.size - g_bs.pos;
			write_raw_file(p3, g_bs.data + g_bs.pos, rem > 256 ? 256 : rem);
		} else {
			write_raw_file(p4, g_bs.data + g_bs.pos, rem > 128 ? 128 : rem);
		}

		char *hid = nvmf_hostid_generate();
		char *nqn = nvmf_hostnqn_generate();
		if (hid) {
			char *nqn2 = nvmf_hostnqn_generate_from_hostid(hid);
			free(nqn2);
		}
		free(hid);
		free(nqn);
	} else {
		/* DH-HMAC-CHAP key derivation across HMAC algorithms & lengths */
		char nqn[96];
		snprintf(nqn, sizeof(nqn),
			 "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-%012u",
			 u32());
		unsigned char secret[64];
		memset(secret, 0, sizeof(secret));
		size_t rem = g_bs.size - g_bs.pos;
		if (rem > sizeof(secret))
			rem = sizeof(secret);
		if (rem > 0)
			memcpy(secret, g_bs.data + g_bs.pos, rem);

		unsigned char out_key[64] = {0};
		unsigned int klen = (u8() % 3 == 0) ? 32 : ((u8() & 1) ? 48 : 64);
		enum nvme_hmac_alg alg = u8() % 5;
		(void)nvme_gen_dhchap_key(nqn, alg, klen, secret, out_key);
	}

	return 0;
}
