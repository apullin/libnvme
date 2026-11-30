// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Comprehensive libFuzzer + ASan outbound-DMA-poisoning harness covering the
 * full breadth of src/nvme/ioctl.c, src/nvme/ioctl.h, and src/nvme/fabrics.c:
 *   - All Set/Get Features helpers (40+ wrappers)
 *   - All Get Log helpers with exact-sized heap allocations (catching any
 *     sizeof/length mismatch via __asan_region_is_poisoned)
 *   - I/O + Protection Information (16B/32B/64B Guard, variable STS 0..255)
 *   - Copy, DSM, Reservations, Directives, ZNS, FDP, I/O Mgmt, Live Migration
 *   - Fabrics connect state machine via mock nvmf_dev + DIM registration
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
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

extern const char *nvmf_dev;

static char g_nvmf_path[128];
static char g_sysfs_dir[128];

struct bstream {
	const uint8_t *data;
	size_t size;
	size_t pos;
};

static struct bstream g_bs;

static uint8_t u8(void)
{
	return (g_bs.pos < g_bs.size) ? g_bs.data[g_bs.pos++] : 0;
}

static uint16_t u16(void)
{
	uint16_t lo = u8();
	return (uint16_t)(lo | ((uint16_t)u8() << 8));
}

static uint32_t u32(void)
{
	uint32_t lo = u16();
	return lo | ((uint32_t)u16() << 16);
}

static uint64_t u64(void)
{
	uint64_t lo = u32();
	return lo | ((uint64_t)u32() << 32);
}

static void fill(void *dst, size_t n)
{
	memset(dst, 0, n);
	if (g_bs.pos >= g_bs.size)
		return;
	size_t avail = g_bs.size - g_bs.pos;
	size_t c = n < avail ? n : avail;
	memcpy(dst, g_bs.data + g_bs.pos, c);
	g_bs.pos += c;
}

static void check_dma_region(uint64_t addr, uint32_t len)
{
	if (!len)
		return;
	void *p = (void *)(uintptr_t)addr;
	assert(p != NULL);
	assert(__asan_region_is_poisoned(p, len) == NULL);
}

int nvme_submit_passthru(int fd, unsigned long ioctl_cmd,
			 struct nvme_passthru_cmd *cmd, __u32 *result)
{
	(void)fd;
	(void)ioctl_cmd;

	check_dma_region(cmd->addr, cmd->data_len);
	check_dma_region(cmd->metadata, cmd->metadata_len);

	if ((u8() & 0x1f) == 0) {
		errno = EINVAL;
		return -1;
	}

	cmd->result = u32();
	if (result)
		*result = cmd->result;

	if (cmd->addr && cmd->data_len > 0) {
		if (cmd->data_len > (4u << 20)) {
			errno = ENOMEM;
			return -1;
		}
		void *dst = (void *)(uintptr_t)cmd->addr;
		fill(dst, cmd->data_len);
	}
	return 0;
}

int nvme_submit_passthru64(int fd, unsigned long ioctl_cmd,
			   struct nvme_passthru_cmd64 *cmd, __u64 *result)
{
	(void)fd;
	(void)ioctl_cmd;

	check_dma_region(cmd->addr, cmd->data_len);
	check_dma_region(cmd->metadata, cmd->metadata_len);

	if ((u8() & 0x1f) == 0) {
		errno = EINVAL;
		return -1;
	}

	cmd->result = u64();
	if (result)
		*result = cmd->result;

	if (cmd->addr && cmd->data_len > 0) {
		if (cmd->data_len > (4u << 20)) {
			errno = ENOMEM;
			return -1;
		}
		void *dst = (void *)(uintptr_t)cmd->addr;
		fill(dst, cmd->data_len);
	}
	return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	const char *tmp = (access("/dev/shm", W_OK) == 0) ? "/dev/shm" : "/tmp";
	snprintf(g_nvmf_path, sizeof(g_nvmf_path), "%s/nvmf-dev-%d", tmp, (int)getpid());
	snprintf(g_sysfs_dir, sizeof(g_sysfs_dir), "%s/nvmf-sysfs-%d", tmp, (int)getpid());
	(void)mkdir(g_sysfs_dir, 0755);
	setenv("LIBNVME_SYSFS_PATH", g_sysfs_dir, 1);
	nvmf_dev = g_nvmf_path;
	nvme_init_default_logging(stderr, -1, false, false);
	return 0;
}

#define EXACT_LOG_CALL(T, call_expr) do { \
	T *_p = malloc(sizeof(*_p)); \
	if (_p) { \
		memset(_p, 0, sizeof(*_p)); \
		(void)(call_expr); \
		free(_p); \
	} \
} while (0)

static void fuzz_features(int fd)
{
	__u32 res = 0;
	bool save = u8() & 1;
	enum nvme_get_features_sel sel = u8() & 7;
	__u32 nsid = u32();

	switch (u8() % 28) {
	case 0:
		(void)nvme_set_features_arbitration(fd, u8(), u8(), u8(), u8(), save, &res);
		(void)nvme_get_features_arbitration(fd, sel, &res);
		break;
	case 1:
		(void)nvme_set_features_power_mgmt(fd, u8(), u8(), save, &res);
		(void)nvme_get_features_power_mgmt(fd, sel, &res);
		break;
	case 2: {
		struct nvme_lba_range_type *lrt = calloc(1, sizeof(*lrt));
		if (lrt) {
			(void)nvme_set_features_lba_range(fd, nsid, u8(), save, lrt, &res);
			(void)nvme_get_features_lba_range(fd, sel, lrt, &res);
			(void)nvme_get_features_lba_range2(fd, sel, nsid, lrt, &res);
			free(lrt);
		}
		break;
	}
	case 3:
		(void)nvme_set_features_temp_thresh(fd, u16(), u8(), u8(), save, &res);
		(void)nvme_set_features_temp_thresh2(fd, u16(), u8(), u8(), u8(), save, &res);
		(void)nvme_get_features_temp_thresh(fd, sel, &res);
		(void)nvme_get_features_temp_thresh2(fd, sel, u8(), u8(), &res);
		break;
	case 4:
		(void)nvme_set_features_err_recovery(fd, nsid, u16(), u8() & 1, save, &res);
		(void)nvme_get_features_err_recovery(fd, sel, &res);
		(void)nvme_get_features_err_recovery2(fd, sel, nsid, &res);
		break;
	case 5:
		(void)nvme_set_features_volatile_wc(fd, u8() & 1, save, &res);
		(void)nvme_get_features_volatile_wc(fd, sel, &res);
		(void)nvme_get_features_num_queues(fd, sel, &res);
		break;
	case 6:
		(void)nvme_set_features_irq_coalesce(fd, u8(), u8(), save, &res);
		(void)nvme_get_features_irq_coalesce(fd, sel, &res);
		break;
	case 7:
		(void)nvme_set_features_irq_config(fd, u16(), u8() & 1, save, &res);
		(void)nvme_get_features_irq_config(fd, sel, u16(), &res);
		break;
	case 8:
		(void)nvme_set_features_write_atomic(fd, u8() & 1, save, &res);
		(void)nvme_get_features_write_atomic(fd, sel, &res);
		(void)nvme_set_features_async_event(fd, u32(), save, &res);
		(void)nvme_get_features_async_event(fd, sel, &res);
		break;
	case 9: {
		struct nvme_feat_auto_pst *apst = calloc(1, sizeof(*apst));
		if (apst) {
			(void)nvme_set_features_auto_pst(fd, u8() & 1, save, apst, &res);
			(void)nvme_get_features_auto_pst(fd, sel, apst, &res);
			free(apst);
		}
		break;
	}
	case 10: {
		struct nvme_timestamp ts = {0};
		(void)nvme_set_features_timestamp(fd, save, u64());
		(void)nvme_get_features_timestamp(fd, sel, &ts);
		break;
	}
	case 11: {
		struct nvme_host_mem_buf_attrs attrs = {0};
		(void)nvme_get_features_host_mem_buf(fd, sel, &res);
		(void)nvme_get_features_host_mem_buf2(fd, sel, &attrs, &res);
		(void)nvme_get_features_kato(fd, sel, &res);
		break;
	}
	case 12:
		(void)nvme_set_features_hctm(fd, u16(), u16(), save, &res);
		(void)nvme_get_features_hctm(fd, sel, &res);
		(void)nvme_set_features_nopsc(fd, u8() & 1, save, &res);
		(void)nvme_get_features_nopsc(fd, sel, &res);
		break;
	case 13:
		(void)nvme_set_features_rrl(fd, u8(), u16(), save, &res);
		(void)nvme_get_features_rrl(fd, sel, &res);
		break;
	case 14: {
		struct nvme_plm_config *plm = calloc(1, sizeof(*plm));
		if (plm) {
			(void)nvme_set_features_plm_config(fd, u8() & 1, u16(), save, plm, &res);
			(void)nvme_get_features_plm_config(fd, sel, u16(), plm, &res);
			free(plm);
		}
		(void)nvme_set_features_plm_window(fd, u8(), u16(), save, &res);
		(void)nvme_get_features_plm_window(fd, sel, u16(), &res);
		break;
	}
	case 15:
		(void)nvme_set_features_lba_sts_interval(fd, u16(), u16(), save, &res);
		(void)nvme_get_features_lba_sts_interval(fd, sel, &res);
		break;
	case 16: {
		struct nvme_feat_host_behavior *hb = calloc(1, sizeof(*hb));
		if (hb) {
			(void)nvme_set_features_host_behavior(fd, save, hb);
			(void)nvme_get_features_host_behavior(fd, sel, hb, &res);
			free(hb);
		}
		break;
	}
	case 17:
		(void)nvme_set_features_sanitize(fd, u8() & 1, save, &res);
		(void)nvme_get_features_sanitize(fd, sel, &res);
		break;
	case 18:
		(void)nvme_set_features_endurance_evt_cfg(fd, u16(), u8(), save, &res);
		(void)nvme_get_features_endurance_event_cfg(fd, sel, u16(), &res);
		break;
	case 19:
		(void)nvme_set_features_sw_progress(fd, u8(), save, &res);
		(void)nvme_get_features_sw_progress(fd, sel, &res);
		break;
	case 20: {
		__u8 hid[16] = {0};
		bool exhid = u8() & 1;
		(void)nvme_set_features_host_id(fd, exhid, save, hid);
		(void)nvme_get_features_host_id(fd, sel, exhid, exhid ? 16 : 8, hid);
		break;
	}
	case 21:
		(void)nvme_set_features_resv_mask(fd, u32(), save, &res);
		(void)nvme_set_features_resv_mask2(fd, nsid, u32(), save, &res);
		(void)nvme_get_features_resv_mask(fd, sel, &res);
		(void)nvme_get_features_resv_mask2(fd, sel, nsid, &res);
		break;
	case 22:
		(void)nvme_set_features_resv_persist(fd, u8() & 1, save, &res);
		(void)nvme_set_features_resv_persist2(fd, nsid, u8() & 1, save, &res);
		(void)nvme_get_features_resv_persist(fd, sel, &res);
		(void)nvme_get_features_resv_persist2(fd, sel, nsid, &res);
		break;
	case 23:
		(void)nvme_set_features_write_protect(fd, u8(), save, &res);
		(void)nvme_set_features_write_protect2(fd, nsid, u8(), save, &res);
		(void)nvme_get_features_write_protect(fd, nsid, sel, &res);
		break;
	case 24:
		(void)nvme_set_features_iocs_profile(fd, u16(), save);
		(void)nvme_get_features_iocs_profile(fd, sel, &res);
		break;
	case 25: {
		struct nvme_lm_ctrl_data_queue_fid_data cdq_data = {0};
		(void)nvme_lm_set_features_ctrl_data_queue(fd, u16(), u32(), u32(), u8() & 1, &res);
		(void)nvme_lm_get_features_ctrl_data_queue(fd, u16(), &cdq_data, &res);
		break;
	}
	default:
		break;
	}
}

static void fuzz_exact_logs(int fd)
{
	bool rae = u8() & 1;
	__u32 nsid = u32();
	__u16 id16 = u16();

	switch (u8() % 18) {
	case 0:
		EXACT_LOG_CALL(struct nvme_supported_log_pages,
			       nvme_get_log_supported_log_pages(fd, rae, _p));
		break;
	case 1:
		EXACT_LOG_CALL(struct nvme_smart_log,
			       nvme_get_log_smart(fd, nsid, rae, _p));
		break;
	case 2:
		EXACT_LOG_CALL(struct nvme_firmware_slot,
			       nvme_get_log_fw_slot(fd, rae, _p));
		break;
	case 3:
		EXACT_LOG_CALL(struct nvme_ns_list,
			       nvme_get_log_changed_ns_list(fd, rae, _p));
		break;
	case 4:
		EXACT_LOG_CALL(struct nvme_cmd_effects_log,
			       nvme_get_log_cmd_effects(fd, u8(), _p));
		break;
	case 5:
		EXACT_LOG_CALL(struct nvme_self_test_log,
			       nvme_get_log_device_self_test(fd, _p));
		break;
	case 6:
		EXACT_LOG_CALL(struct nvme_telemetry_log,
			       nvme_get_log_create_telemetry_host_mcda(fd, u8(), _p));
		break;
	case 7:
		EXACT_LOG_CALL(struct nvme_endurance_group_log,
			       nvme_get_log_endurance_group(fd, id16, _p));
		break;
	case 8:
		EXACT_LOG_CALL(struct nvme_nvmset_predictable_lat_log,
			       nvme_get_log_predictable_lat_nvmset(fd, id16, _p));
		break;
	case 9:
		EXACT_LOG_CALL(struct nvme_fid_supported_effects_log,
			       nvme_get_log_fid_supported_effects(fd, rae, _p));
		break;
	case 10:
		EXACT_LOG_CALL(struct nvme_mi_cmd_supported_effects_log,
			       nvme_get_log_mi_cmd_supported_effects(fd, rae, _p));
		break;
	case 11:
		EXACT_LOG_CALL(struct nvme_media_unit_stat_log,
			       nvme_get_log_media_unit_stat(fd, id16, _p));
		break;
	case 12:
		EXACT_LOG_CALL(struct nvme_supported_cap_config_list_log,
			       nvme_get_log_support_cap_config_list(fd, id16, _p));
		break;
	case 13:
		EXACT_LOG_CALL(struct nvme_resv_notification_log,
			       nvme_get_log_reservation(fd, rae, _p));
		break;
	case 14:
		EXACT_LOG_CALL(struct nvme_sanitize_log_page,
			       nvme_get_log_sanitize(fd, rae, _p));
		break;
	case 15:
		EXACT_LOG_CALL(struct nvme_zns_changed_zone_log,
			       nvme_get_log_zns_changed_zones(fd, nsid, rae, _p));
		break;
	case 16:
		EXACT_LOG_CALL(struct nvme_lockdown_log,
			       nvme_get_log_lockdown(fd, u8(), _p));
		break;
	default: {
		unsigned int nr = (u8() % 8) + 1;
		struct nvme_error_log_page *elp = calloc(nr, sizeof(*elp));
		if (elp) {
			(void)nvme_get_log_error(fd, nr, rae, elp);
			free(elp);
		}
		break;
	}
	}
}

static void fuzz_io_zns_lm_misc(int fd)
{
	uint8_t buf[1024] = {0};
	uint8_t meta[64] = {0};
	__u32 res = 0;
	__u64 res64 = 0;

	switch (u8() % 16) {
	case 0: { /* Full nvme_io_args across v1/v2, all PIFs & STS 0..255 */
		struct nvme_io_args args = {0};
		fill(&args, sizeof(args));
		const size_t sz_v1 = sizeof_args(struct nvme_io_args, dsm, __u64);
		const size_t sz_v2 = sizeof_args(struct nvme_io_args, pif, __u64);
		args.args_size = (u8() & 1) ? (int)sz_v1 : (int)sz_v2;
		args.fd = fd;
		args.data = buf;
		args.data_len = sizeof(buf);
		args.metadata = (u8() & 1) ? meta : NULL;
		args.metadata_len = args.metadata ? sizeof(meta) : 0;
		args.result = &res;
		switch (u8() % 6) {
		case 0: (void)nvme_read(&args); break;
		case 1: (void)nvme_write(&args); break;
		case 2: (void)nvme_compare(&args); break;
		case 3: args.data = NULL; args.data_len = 0; (void)nvme_write_zeros(&args); break;
		case 4: args.data = NULL; args.data_len = 0; (void)nvme_write_uncorrectable(&args); break;
		default: args.data = NULL; args.data_len = 0; (void)nvme_verify(&args); break;
		}
		break;
	}
	case 1: { /* Copy v1 & v2 (all descriptor formats 0..3) */
		struct nvme_copy_args args = {0};
		fill(&args, sizeof(args));
		const size_t sz_v1 = sizeof_args(struct nvme_copy_args, format, __u64);
		const size_t sz_v2 = sizeof_args(struct nvme_copy_args, ilbrt_u64, __u64);
		args.args_size = (u8() & 1) ? (int)sz_v1 : (int)sz_v2;
		args.fd = fd;
		args.nr = (u8() % 4); /* includes 0 to test EINVAL + 1..3 */
		args.copy = (void *)buf;
		args.result = &res;
		(void)nvme_copy(&args);
		break;
	}
	case 2: { /* DSM */
		struct nvme_dsm_range dr[2] = {0};
		struct nvme_dsm_args args = {0};
		fill(&args, sizeof(args));
		args.args_size = sizeof(args);
		args.fd = fd;
		args.nr_ranges = (u8() % 2) + 1;
		args.dsm = dr;
		args.result = &res;
		(void)nvme_dsm(&args);
		break;
	}
	case 3: { /* Reservations */
		struct nvme_resv_acquire_args acq = {0};
		fill(&acq, sizeof(acq));
		acq.args_size = sizeof(acq);
		acq.fd = fd;
		acq.iekey = u8() & 1;
		acq.result = &res;
		(void)nvme_resv_acquire(&acq);

		struct nvme_resv_register_args reg = {0};
		fill(&reg, sizeof(reg));
		reg.args_size = sizeof(reg);
		reg.fd = fd;
		reg.iekey = u8() & 1;
		reg.result = &res;
		(void)nvme_resv_register(&reg);

		struct nvme_resv_release_args rel = {0};
		fill(&rel, sizeof(rel));
		rel.args_size = sizeof(rel);
		rel.fd = fd;
		rel.iekey = u8() & 1;
		rel.result = &res;
		(void)nvme_resv_release(&rel);

		struct nvme_resv_report_args rep = {0};
		fill(&rep, sizeof(rep));
		rep.args_size = sizeof(rep);
		rep.fd = fd;
		rep.eds = u8() & 1;
		rep.report = (void *)buf;
		rep.len = ((u8() % 16) + 1) * 64;
		rep.result = &res;
		(void)nvme_resv_report(&rep);
		break;
	}
	case 4: { /* ZNS */
		struct nvme_zns_append_args app = {0};
		fill(&app, sizeof(app));
		const size_t sz_v1 = sizeof_args(struct nvme_zns_append_args, lbatm, __u64);
		const size_t sz_v2 = sizeof_args(struct nvme_zns_append_args, ilbrt_u64, __u64);
		app.args_size = (u8() & 1) ? (int)sz_v1 : (int)sz_v2;
		app.fd = fd;
		app.data = buf;
		app.data_len = sizeof(buf);
		app.metadata = NULL;
		app.metadata_len = 0;
		app.result = &res64;
		(void)nvme_zns_append(&app);

		struct nvme_zns_mgmt_send_args zs = {0};
		fill(&zs, sizeof(zs));
		zs.args_size = sizeof(zs);
		zs.fd = fd;
		zs.select_all = u8() & 1;
		zs.data = buf;
		zs.data_len = (u8() % 16) * 64;
		zs.result = &res;
		(void)nvme_zns_mgmt_send(&zs);

		struct nvme_zns_mgmt_recv_args zr = {0};
		fill(&zr, sizeof(zr));
		zr.args_size = sizeof(zr);
		zr.fd = fd;
		zr.zras_feat = u8() & 1;
		zr.data = (void *)buf;
		zr.data_len = ((u8() % 16) + 1) * 64;
		zr.result = &res;
		(void)nvme_zns_mgmt_recv(&zr);
		break;
	}
	case 5: { /* Live Migration CDQ / Track / Migration Send & Recv */
		struct nvme_lm_cdq_args cdq = {0};
		fill(&cdq, sizeof(cdq));
		const size_t sz_v1 = sizeof_args(struct nvme_lm_cdq_args, sz_u8, __u64);
		const size_t sz_v2 = sizeof_args(struct nvme_lm_cdq_args, sz, __u64);
		cdq.args_size = (u8() & 1) ? (int)sz_v1 : (int)sz_v2;
		cdq.fd = fd;
		cdq.sz_u8 = u8();
		cdq.sz = (u8() & 0xf) == 0 ? 0x50000000u : (uint32_t)u8();
		cdq.data = buf;
		cdq.result = &res;
		cdq.cdqid = u16();
		(void)nvme_lm_cdq(&cdq);

		struct nvme_lm_track_send_args trk = {0};
		fill(&trk, sizeof(trk));
		trk.args_size = sizeof(trk);
		trk.fd = fd;
		trk.result = &res;
		(void)nvme_lm_track_send(&trk);

		struct nvme_lm_migration_send_args ms = {0};
		fill(&ms, sizeof(ms));
		ms.args_size = sizeof(ms);
		ms.fd = fd;
		ms.dudmq = u8() & 1;
		ms.data = (void *)buf;
		ms.numd = sizeof(buf) >> 2;
		ms.result = &res;
		(void)nvme_lm_migration_send(&ms);

		struct nvme_lm_migration_recv_args mr = {0};
		fill(&mr, sizeof(mr));
		mr.args_size = sizeof(mr);
		mr.fd = fd;
		mr.data = (void *)buf;
		mr.numd = (sizeof(buf) >> 2) - 1;
		mr.result = &res;
		(void)nvme_lm_migration_recv(&mr);
		break;
	}
	case 6: { /* Directives & Streams */
		struct nvme_directive_send_args ds = {0};
		fill(&ds, sizeof(ds));
		ds.args_size = sizeof(ds);
		ds.fd = fd;
		ds.data = buf;
		ds.data_len = (u8() % 16) * 4;
		ds.result = &res;
		(void)nvme_directive_send(&ds);

		struct nvme_directive_recv_args dr = {0};
		fill(&dr, sizeof(dr));
		dr.args_size = sizeof(dr);
		dr.fd = fd;
		dr.data = buf;
		dr.data_len = (u8() % 16) * 4;
		dr.result = &res;
		(void)nvme_directive_recv(&dr);
		break;
	}
	case 7: { /* FDP & I/O Mgmt */
		__u16 pids[8] = {0};
		fill(pids, sizeof(pids));
		(void)nvme_fdp_reclaim_unit_handle_status(fd, u32(), sizeof(buf), buf);
		(void)nvme_fdp_reclaim_unit_handle_update(fd, u32(), (u8() % 8) + 1, pids);
		break;
	}
	case 8: { /* Capacity, Lockdown, Property, Self-Test, Virtual Mgmt */
		struct nvme_capacity_mgmt_args cm = {0};
		fill(&cm, sizeof(cm));
		cm.args_size = sizeof(cm);
		cm.fd = fd;
		cm.result = &res;
		(void)nvme_capacity_mgmt(&cm);

		struct nvme_lockdown_args ld = {0};
		fill(&ld, sizeof(ld));
		ld.args_size = sizeof(ld);
		ld.fd = fd;
		ld.result = &res;
		(void)nvme_lockdown(&ld);

		__u64 prop_val = 0;
		struct nvme_get_property_args gp = {
			.args_size = sizeof(gp),
			.fd = fd,
			.offset = u32(),
			.value = &prop_val,
		};
		(void)nvme_get_property(&gp);

		struct nvme_set_property_args sp = {
			.args_size = sizeof(sp),
			.fd = fd,
			.offset = u32(),
			.value = u64(),
			.result = &res,
		};
		(void)nvme_set_property(&sp);

		struct nvme_dev_self_test_args st = {0};
		fill(&st, sizeof(st));
		st.args_size = sizeof(st);
		st.fd = fd;
		st.result = &res;
		(void)nvme_dev_self_test(&st);

		struct nvme_virtual_mgmt_args vm = {0};
		fill(&vm, sizeof(vm));
		vm.args_size = sizeof(vm);
		vm.fd = fd;
		vm.result = &res;
		(void)nvme_virtual_mgmt(&vm);
		break;
	}
	default: { /* Fabrics connect_disc_entry + add_ctrl + DIM registration */
		int mfd = open(g_nvmf_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (mfd >= 0) {
			static const char opts[] =
				"instance=%d,cntlid=%d,transport=%s,traddr=%s,"
				"trsvcid=%s,nqn=%s,queue_size=%d,nr_io_queues=%d,"
				"reconnect_delay=%d,ctrl_loss_tmo=%d,keep_alive_tmo=%d,"
				"hostnqn=%s,hostid=%s,host_traddr=%s,host_iface=%s,"
				"duplicate_connect,disable_sqflow,hdr_digest,data_digest,"
				"tls,concat,discovery\n";
			ssize_t wr = write(mfd, opts, sizeof(opts) - 1);
			(void)wr;
			close(mfd);
		}

		nvme_root_t r = nvme_create_root(NULL, -1);
		if (!r)
			break;
		nvme_host_t h = nvme_lookup_host(
			r, "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
			"11111111-2222-3333-4444-555555555555");
		if (h) {
			if (u8() & 1) {
				size_t slen = (u8() & 1) ? (size_t)u8() : ((size_t)u16() + 200u);
				char *sym = malloc(slen + 1);
				if (sym) {
					memset(sym, 'A', slen);
					sym[slen] = '\0';
					nvme_host_set_hostsymname(h, sym);
					free(sym);
				}
			}
			struct nvmf_disc_log_entry e = {0};
			fill(&e, sizeof(e));
			struct nvme_fabrics_config cfg;
			nvmf_default_config(&cfg);
			bool disc = false;
			nvme_ctrl_t dc = nvmf_connect_disc_entry(
				h, &e, (u8() & 1) ? &cfg : NULL, &disc);
			if (dc)
				nvme_free_ctrl(dc);

			nvme_subsystem_t s = nvme_lookup_subsystem(h, "subsys0", NVME_DISC_SUBSYS_NAME);
			if (s) {
				nvme_ctrl_t c = nvme_lookup_ctrl(
					s, "tcp", "127.0.0.1", NULL, NULL, "8009", NULL);
				if (c) {
					c->fd = fd;
					(void)nvmf_register_ctrl(c, u8() & 3, &res);
					c->fd = -1;
				}
			}
		}
		nvme_free_tree(r);
		break;
	}
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4 || size > 64 * 1024)
		return 0;

	g_bs.data = data;
	g_bs.size = size;
	g_bs.pos = 0;

	const int fake_fd = 99;
	switch (u8() % 3) {
	case 0:
		fuzz_features(fake_fd);
		break;
	case 1:
		fuzz_exact_logs(fake_fd);
		break;
	default:
		fuzz_io_zns_lm_misc(fake_fd);
		break;
	}
	return 0;
}
