// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Weak-symbol ioctl responder libFuzzer harness for libnvme with ASan
 * outbound DMA region poisoning checks.
 */

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>

#include "libnvme.h"
#include "nvme/private.h"

struct ioctl_fuzz_stream {
	const uint8_t *data;
	size_t size;
	size_t pos;
};

static struct ioctl_fuzz_stream g_io;

static uint8_t io_u8(void)
{
	return (g_io.pos < g_io.size) ? g_io.data[g_io.pos++] : 0;
}

static uint32_t io_u32(void)
{
	uint32_t v = 0;
	for (int i = 0; i < 4; i++)
		v |= ((uint32_t)io_u8()) << (8 * i);
	return v;
}

static void check_dma_buffer(uint64_t addr, uint32_t len)
{
	if (!len)
		return;
	void *p = (void *)(uintptr_t)addr;
	assert(p != NULL);
	void *bad = __asan_region_is_poisoned(p, len);
	assert(bad == NULL);
}

int nvme_submit_passthru(int fd, unsigned long ioctl_cmd,
			 struct nvme_passthru_cmd *cmd, __u32 *result)
{
	(void)fd;
	(void)ioctl_cmd;

	check_dma_buffer(cmd->addr, cmd->data_len);
	check_dma_buffer(cmd->metadata, cmd->metadata_len);

	if (g_io.pos >= g_io.size) {
		errno = EIO;
		return -1;
	}

	uint8_t status_mode = io_u8();
	if ((status_mode & 0x1f) == 0) {
		errno = EINVAL;
		return -1;
	}

	cmd->result = io_u32();
	if (result)
		*result = cmd->result;

	if (cmd->addr && cmd->data_len > 0) {
		if (cmd->data_len > (16u << 20)) {
			errno = ENOMEM;
			return -1;
		}
		void *dst = (void *)(uintptr_t)cmd->addr;
		memset(dst, 0, cmd->data_len);
		size_t avail = g_io.size - g_io.pos;
		size_t n = cmd->data_len < avail ? cmd->data_len : avail;
		if (n > 0) {
			memcpy(dst, g_io.data + g_io.pos, n);
			g_io.pos += n;
		}
	}

	return (status_mode & 0x0f) == 1 ? (int)(io_u8()) : 0;
}

int nvme_submit_passthru64(int fd, unsigned long ioctl_cmd,
			   struct nvme_passthru_cmd64 *cmd, __u64 *result)
{
	(void)fd;
	(void)ioctl_cmd;

	check_dma_buffer(cmd->addr, cmd->data_len);
	check_dma_buffer(cmd->metadata, cmd->metadata_len);

	if (g_io.pos >= g_io.size) {
		errno = EIO;
		return -1;
	}

	cmd->result = ((uint64_t)io_u32() << 32) | io_u32();
	if (result)
		*result = cmd->result;

	if (cmd->addr && cmd->data_len > 0) {
		if (cmd->data_len > (16u << 20)) {
			errno = ENOMEM;
			return -1;
		}
		void *dst = (void *)(uintptr_t)cmd->addr;
		memset(dst, 0, cmd->data_len);
		size_t avail = g_io.size - g_io.pos;
		size_t n = cmd->data_len < avail ? cmd->data_len : avail;
		if (n > 0) {
			memcpy(dst, g_io.data + g_io.pos, n);
			g_io.pos += n;
		}
	}

	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4 || size > 64 * 1024)
		return 0;

	static bool log_silenced = false;
	if (!log_silenced) {
		nvme_init_default_logging(stderr, -1, false, false);
		log_silenced = true;
	}

	g_io.data = data;
	g_io.size = size;
	g_io.pos = 0;

	uint8_t op = io_u8();
	const int fake_fd = 42;

	switch (op % 8) {
	case 0: {
		__u32 len = 1024;
		struct nvme_ana_log *ana = __nvme_alloc(len);
		if (ana) {
			(void)nvme_get_ana_log_atomic(fake_fd, (op & 0x40) != 0,
						      false, 3, ana, &len);
			free(ana);
		}
		break;
	}
	case 1: {
		struct nvme_lba_status_log *lbas = NULL;
		if (nvme_get_lba_status_log(fake_fd, false, &lbas) == 0 && lbas)
			free(lbas);
		break;
	}
	case 2: {
		enum nvme_telemetry_da max_da = 0;
		size_t max_tx = 0;
		(void)nvme_get_telemetry_max(fake_fd, &max_da, &max_tx);

		struct nvme_telemetry_log *tlog = NULL;
		size_t tsize = 0;
		enum nvme_telemetry_da req_da = (op % 4) + 1;
		size_t tx_arg = (op & 0x20) ? max_tx : 4096;
		if (nvme_get_telemetry_log(fake_fd, false, (op & 0x80) != 0,
					   true, tx_arg, req_da, &tlog, &tsize) == 0)
			free(tlog);
		break;
	}
	case 3: {
		int blksize = 0;
		(void)nvme_get_logical_block_size(fake_fd, 1, &blksize);

		struct nvme_id_uuid_list uuid_list;
		if (nvme_get_uuid_list(fake_fd, &uuid_list) == 0) {
			unsigned char target_uuid[NVME_UUID_LEN] = {1};
			(void)nvme_uuid_find(&uuid_list, target_uuid);
		}
		break;
	}
	case 4: {
		nvme_root_t r = nvme_create_root(NULL, -1);
		if (r) {
			nvme_ctrl_t c = nvme_create_ctrl(
				r, NVME_DISC_SUBSYS_NAME, "tcp", "127.0.0.1",
				NULL, NULL, "8009");
			if (c) {
				c->fd = fake_fd;
				struct nvme_get_discovery_args dargs = {
					.c = c,
					.args_size = sizeof(dargs),
					.max_retries = 2,
					.timeout = 1000,
					.lsp = NVMF_LOG_DISC_LSP_NONE,
				};
				struct nvmf_discovery_log *dlog =
					nvmf_get_discovery_wargs(&dargs);
				free(dlog);
				c->fd = -1;
				nvme_free_ctrl(c);
			}
			nvme_free_tree(r);
		}
		break;
	}
	case 5: {
		uint8_t buf[512] = {0};
		struct nvme_io_args args = {
			.args_size = sizeof(args),
			.fd = fake_fd,
			.nsid = 1,
			.slba = io_u32(),
			.nlb = 0,
			.data = buf,
			.data_len = sizeof(buf),
			.pif = io_u8() % 4,
			.sts = io_u8(),
			.reftag_u64 = ((uint64_t)io_u32() << 32) | io_u32(),
			.storage_tag = ((uint64_t)io_u32() << 32) | io_u32(),
		};
		(void)nvme_read(&args);
		break;
	}
	case 6: {
		bool changed = false;
		(void)nvme_set_etdas(fake_fd, &changed);
		(void)nvme_clear_etdas(fake_fd, &changed);
		size_t analen = 0;
		(void)nvme_get_ana_log_len(fake_fd, &analen);
		break;
	}
	default: {
		uint8_t lbuf[512] = {0};
		__u32 xfer_len = (io_u8() % 5) * 64; /* includes 0 */
		__u32 dlen = (io_u8() % 9) * 64;     /* includes 0..512 */
		struct nvme_get_log_args largs = {
			.args_size = sizeof(largs),
			.fd = fake_fd,
			.lid = io_u8(),
			.len = dlen,
			.log = dlen ? lbuf : NULL,
		};
		(void)nvme_get_log_page(fake_fd, xfer_len, &largs);
		(void)nvme_fw_download_seq(fake_fd, dlen, xfer_len, io_u32() & ~3u, lbuf);
		break;
	}
	}

	return 0;
}
