// SPDX-License-Identifier: LGPL-2.1-or-later
// WRAP: -Wl,--wrap=ioctl
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#include <ccan/endian/endian.h>
#include <libnvme.h>
#include <libnvme-mi.h>
#include "nvme/filters.h"
#include "nvme/private.h"

/* Programmable mock ioctl() for deterministic ioctl.c / ioctl.h / linux.c coverage */
static int g_ioctl_mode;
static int g_ioctl_call;

int __wrap_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	void *arg;

	(void)fd;
	va_start(ap, req);
	arg = va_arg(ap, void *);
	va_end(ap);

	g_ioctl_call++;

	if (req == NVME_IOCTL_ID) {
		if (g_ioctl_mode == 1) {
			errno = ENOTTY;
			return -1;
		}
		errno = 0;
		return 1;
	}
	if (req == NVME_IOCTL_SUBSYS_RESET ||
	    req == NVME_IOCTL_RESET ||
	    req == NVME_IOCTL_RESCAN)
		return g_ioctl_mode == 1 ? -1 : 0;

	if (g_ioctl_mode == 1) {
		errno = EIO;
		return -1;
	}
	if (g_ioctl_mode == 2)
		return NVME_SC_INVALID_FIELD;

	if ((req == NVME_IOCTL_ADMIN_CMD || req == NVME_IOCTL_IO_CMD) && arg) {
		struct nvme_passthru_cmd *cmd = arg;

		if (cmd->addr && cmd->data_len)
			memset((void *)(uintptr_t)cmd->addr, 0, cmd->data_len);
		cmd->result = 1;
	} else if ((req == NVME_IOCTL_ADMIN64_CMD || req == NVME_IOCTL_IO64_CMD) && arg) {
		struct nvme_passthru_cmd64 *cmd = arg;

		if (cmd->addr && cmd->data_len) {
			memset((void *)(uintptr_t)cmd->addr, 0, cmd->data_len);
			if (cmd->opcode == nvme_admin_get_log_page &&
			    (cmd->cdw10 & 0xff) == NVME_LOG_LID_TELEMETRY_HOST &&
			    cmd->data_len >= sizeof(struct nvme_telemetry_log)) {
				struct nvme_telemetry_log *tl =
					(void *)(uintptr_t)cmd->addr;
				tl->dalb1 = cpu_to_le16(1);
				tl->dalb2 = cpu_to_le16(2);
				tl->dalb3 = cpu_to_le16(3);
				tl->dalb4 = cpu_to_le32(4);
			}
			if (cmd->opcode == nvme_admin_identify &&
			    (cmd->cdw10 & 0xff) == NVME_IDENTIFY_CNS_CTRL &&
			    cmd->data_len >= sizeof(struct nvme_id_ctrl)) {
				struct nvme_id_ctrl *id =
					(void *)(uintptr_t)cmd->addr;
				id->lpa = 0x8;
				id->mdts = (g_ioctl_mode == 3) ? 25 : 2;
			}
		}
		cmd->result = 1;
	}
	return 0;
}

static void sweep_log_sysfs_filters(void)
{
	int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
	FILE *fp = fopen("/dev/null", "we");
	nvme_root_t r = nvme_create_root(fp, LOG_DEBUG);
	bool pid = false, ts = false;
	struct dirent d;

	nvme_init_logging(NULL, LOG_DEBUG, true, true);
	nvme_init_logging(r, LOG_DEBUG, true, true);
	(void)nvme_get_logging_level(NULL, &pid, &ts);
	(void)nvme_get_logging_level(r, &pid, &ts);
	(void)nvme_get_logging_level(r, NULL, NULL);

	if (devnull >= 0)
		r->log.fd = devnull;
	__nvme_msg(r, LOG_DEBUG, "cov_fn", "hello %d\n", 1);
	__nvme_msg(r, LOG_DEBUG, NULL, "hello %d\n", 2);
	nvme_init_logging(r, LOG_DEBUG, false, true);
	__nvme_msg(r, LOG_DEBUG, "cov_fn", "ts only\n");
	nvme_init_logging(r, LOG_DEBUG, true, false);
	__nvme_msg(r, LOG_DEBUG, "cov_fn", "pid only\n");

	nvme_set_root(NULL);
	nvme_set_root(r);
	nvme_set_debug(true);
	(void)nvme_get_debug();
	nvme_set_debug(false);
	(void)nvme_get_debug();

	/* filters.c dot & non-matching & NULL scandir rejection */
	memset(&d, 0, sizeof(d));
	strcpy(d.d_name, ".");
	(void)nvme_namespace_filter(&d);
	(void)nvme_paths_filter(&d);
	(void)nvme_ctrls_filter(&d);
	(void)nvme_subsys_filter(&d);
	strcpy(d.d_name, "bogus");
	(void)nvme_ctrls_filter(&d);
	(void)nvme_subsys_filter(&d);
	{
		struct dirent **ents = NULL;
		(void)nvme_scan_subsystem_namespaces(NULL, &ents);
	}

	nvme_free_tree(r);
	if (fp)
		fclose(fp);
	if (devnull >= 0)
		close(devnull);
}

static void sweep_types_and_util(void)
{
	__u8 u8a = 0, u8b = 0, u8c = 0, u8d = 0;
	__u16 u16a = 0, u16b = 0;
	bool b1 = false, b2 = false, b3 = false, b4 = false;
	bool b5 = false, b6 = false, b7 = false;
	char buf[256];
	struct sockaddr_in sa4 = { .sin_family = AF_INET };
	struct ifaddrs ifa2 = { .ifa_name = "eth0", .ifa_addr = (struct sockaddr *)&sa4 };
	struct ifaddrs ifa1 = { .ifa_next = &ifa2, .ifa_name = "lo", .ifa_addr = (struct sockaddr *)&sa4 };
	void *p;

	/* types.h inline helpers */
	(void)nvme_is_64bit_reg(NVME_REG_CAP);
	(void)nvme_is_64bit_reg(NVME_REG_ASQ);
	(void)nvme_is_64bit_reg(NVME_REG_ACQ);
	(void)nvme_is_64bit_reg(NVME_REG_BPMBL);
	(void)nvme_is_64bit_reg(NVME_REG_CMBMSC);
	(void)nvme_is_64bit_reg(NVME_REG_VS);

	(void)nvme_cmb_size(0x00100200U);
	(void)nvme_cmb_size(0xffffffffU);
	(void)nvme_pmr_size(0x00001002U);
	(void)nvme_pmr_size(0xffffffffU);
	(void)nvme_pmr_throughput(0x00001002U);
	(void)nvme_pmr_throughput(0xffffffffU);
	(void)nvme_psd_power_scale(0xc0);
	(void)nvme_status_code_type(0x0201);
	(void)nvme_status_code(0x0201);
	(void)nvme_status_get_type(0x100001);
	(void)nvme_status_get_value(0x100001);
	(void)nvme_status_equals(-1, NVME_STATUS_TYPE_NVME, 0);
	(void)nvme_status_equals(0, NVME_STATUS_TYPE_NVME, 0);
	(void)nvme_status_equals(1, NVME_STATUS_TYPE_NVME, 0);

	/* util.h inline feature decoders (both 0 and all-ones under UBSan) */
	for (int k = 0; k < 2; k++) {
		__u32 v = k ? 0xffffffffU : 0U;

		nvme_feature_decode_arbitration(v, &u8a, &u8b, &u8c, &u8d);
		nvme_feature_decode_power_mgmt(v, &u8a, &u8b);
		nvme_feature_decode_lba_range(v, &u8a);
		nvme_feature_decode_temp_threshold(v, &u16a, &u8a, &u8b, &u8c);
		nvme_feature_decode_error_recovery(v, &u16a, &b1);
		nvme_feature_decode_volatile_write_cache(v, &b1);
		nvme_feature_decode_number_of_queues(v, &u16a, &u16b);
		nvme_feature_decode_interrupt_coalescing(v, &u8a, &u8b);
		nvme_feature_decode_interrupt_config(v, &u16a, &b1);
		nvme_feature_decode_write_atomicity(v, &b1);
		nvme_feature_decode_async_event_config(v, &u8a, &b1, &b2, &b3, &b4, &b5, &b6, &b7);
		nvme_feature_decode_auto_power_state(v, &b1);
		nvme_feature_decode_host_memory_buffer(v, &b1);
		nvme_feature_decode_host_thermal_mgmt(v, &u16a, &u16b);
		nvme_feature_decode_non_op_power_config(v, &b1);
		nvme_feature_decode_read_recovery_level_config(v, &u8a);
		nvme_feature_decode_predictable_latency_mode_config(v, &b1);
		nvme_feature_decode_predictable_latency_mode_window(v, &u8a);
		nvme_feature_decode_lba_status_attributes(v, &u16a, &u16b);
		nvme_feature_decode_sanitize_config(v, &b1);
		nvme_feature_decode_endurance_group_event_config(v, &u16a, &u8a);
		nvme_feature_decode_perf_characteristics(v, &u8a, &b1);
		nvme_feature_decode_software_progress_marker(v, &u8a);
		nvme_feature_decode_host_identifier(v, &b1);
		nvme_feature_decode_reservation_notification(v, &b1, &b2, &b3);
		nvme_feature_decode_reservation_persistance(v, &b1);
		nvme_feature_decode_namespace_write_protect(v, &u8a);
	}
	nvme_id_ns_flbas_to_lbaf_inuse(0xff, &u8a);
	(void)nvmf_exat_len(7);
	(void)nvmf_exat_size(7);

	/* util.c full status/errno/entity/uuid/iface/alloc sweep */
	for (int st = -1; st <= 0x7ff; st++) {
		(void)nvme_status_to_errno(st, false);
		(void)nvme_status_to_errno(st, true);
	}
	errno = EPERM;
	(void)nvme_status_to_string(-1, false);
	(void)get_entity_name(buf, 0);
	(void)get_entity_name(buf, sizeof(buf));
	(void)get_entity_version(buf, 0);
	(void)get_entity_version(buf, 1);
	(void)get_entity_version(buf, sizeof(buf));
	(void)nvme_uuid_find(NULL, NULL);

	sa4.sin_addr.s_addr = htonl(0x7f000001U);
	(void)nvme_iface_primary_addr_matches(&ifa1, "eth0", "127.0.0.1");

	p = __nvme_alloc(0);
	free(p);
	(void)__nvme_alloc(SIZE_MAX);
}

static void sweep_ioctl_and_helpers(void)
{
	unsigned char *buf = calloc(1, 16384);
	__u32 nsid = 0, res = 0;
	__u64 res64 = 0;
	__u16 pids[2] = { 1, 2 };
	int mfd = memfd_create("not_chr", MFD_CLOEXEC);
	int chrfd = open("/dev/null", O_RDONLY | O_CLOEXEC);

	g_ioctl_mode = 0;
	(void)nvme_subsystem_reset(-1);
	if (mfd >= 0) {
		(void)nvme_subsystem_reset(mfd);
		close(mfd);
	}
	if (chrfd >= 0) {
		(void)nvme_subsystem_reset(chrfd);
		(void)nvme_ctrl_reset(chrfd);
		(void)nvme_ns_rescan(chrfd);
		close(chrfd);
	}
	(void)nvme_get_nsid(0, &nsid);
	g_ioctl_mode = 1;
	(void)nvme_get_nsid(0, &nsid);
	g_ioctl_mode = 0;

	(void)nvme_admin_passthru(0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
				  64, buf, 0, NULL, 0, &res);
	(void)nvme_admin_passthru64(0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
				    64, buf, 0, NULL, 0, &res64);
	(void)nvme_io_passthru(0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
			       64, buf, 0, NULL, 0, &res);
	(void)nvme_io_passthru64(0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
				 64, buf, 0, NULL, 0, &res64);

	/* Sweep args_size = 0 ABI guards across ioctl.c */
#define CALL_BAD_SIZE(type, fn) do { type a = { .args_size = 0 }; (void)fn(&a); } while (0)
	CALL_BAD_SIZE(struct nvme_identify_args, nvme_identify);
	CALL_BAD_SIZE(struct nvme_get_log_args, nvme_get_log);
	CALL_BAD_SIZE(struct nvme_set_features_args, nvme_set_features);
	CALL_BAD_SIZE(struct nvme_get_features_args, nvme_get_features);
	CALL_BAD_SIZE(struct nvme_format_nvm_args, nvme_format_nvm);
	CALL_BAD_SIZE(struct nvme_ns_mgmt_args, nvme_ns_mgmt);
	CALL_BAD_SIZE(struct nvme_ns_attach_args, nvme_ns_attach);
	CALL_BAD_SIZE(struct nvme_fw_download_args, nvme_fw_download);
	CALL_BAD_SIZE(struct nvme_fw_commit_args, nvme_fw_commit);
	CALL_BAD_SIZE(struct nvme_security_send_args, nvme_security_send);
	CALL_BAD_SIZE(struct nvme_security_receive_args, nvme_security_receive);
	CALL_BAD_SIZE(struct nvme_get_lba_status_args, nvme_get_lba_status);
	CALL_BAD_SIZE(struct nvme_directive_send_args, nvme_directive_send);
	CALL_BAD_SIZE(struct nvme_directive_recv_args, nvme_directive_recv);
	CALL_BAD_SIZE(struct nvme_capacity_mgmt_args, nvme_capacity_mgmt);
	CALL_BAD_SIZE(struct nvme_lockdown_args, nvme_lockdown);
	CALL_BAD_SIZE(struct nvme_sanitize_nvm_args, nvme_sanitize_nvm);
	CALL_BAD_SIZE(struct nvme_dev_self_test_args, nvme_dev_self_test);
	CALL_BAD_SIZE(struct nvme_virtual_mgmt_args, nvme_virtual_mgmt);
	CALL_BAD_SIZE(struct nvme_get_property_args, nvme_get_property);
	CALL_BAD_SIZE(struct nvme_set_property_args, nvme_set_property);
	{
		struct nvme_io_args ioa0 = { .args_size = 0 };
		(void)nvme_io(&ioa0, 0);
	}
	CALL_BAD_SIZE(struct nvme_dsm_args, nvme_dsm);
	CALL_BAD_SIZE(struct nvme_copy_args, nvme_copy);
	CALL_BAD_SIZE(struct nvme_resv_acquire_args, nvme_resv_acquire);
	CALL_BAD_SIZE(struct nvme_resv_register_args, nvme_resv_register);
	CALL_BAD_SIZE(struct nvme_resv_release_args, nvme_resv_release);
	CALL_BAD_SIZE(struct nvme_resv_report_args, nvme_resv_report);
	CALL_BAD_SIZE(struct nvme_io_mgmt_recv_args, nvme_io_mgmt_recv);
	CALL_BAD_SIZE(struct nvme_io_mgmt_send_args, nvme_io_mgmt_send);
	CALL_BAD_SIZE(struct nvme_zns_mgmt_send_args, nvme_zns_mgmt_send);
	CALL_BAD_SIZE(struct nvme_zns_mgmt_recv_args, nvme_zns_mgmt_recv);
	CALL_BAD_SIZE(struct nvme_zns_append_args, nvme_zns_append);
	CALL_BAD_SIZE(struct nvme_dim_args, nvme_dim_send);
	CALL_BAD_SIZE(struct nvme_lm_cdq_args, nvme_lm_cdq);
	CALL_BAD_SIZE(struct nvme_lm_track_send_args, nvme_lm_track_send);
	CALL_BAD_SIZE(struct nvme_lm_migration_send_args, nvme_lm_migration_send);
	CALL_BAD_SIZE(struct nvme_lm_migration_recv_args, nvme_lm_migration_recv);
#undef CALL_BAD_SIZE

	/* Sweep all static inline wrappers in ioctl.h */
	(void)nvme_identify_ctrl(0, (void *)buf);
	(void)nvme_identify_ns(0, 1, (void *)buf);
	(void)nvme_identify_allocated_ns(0, 1, (void *)buf);
	(void)nvme_identify_active_ns_list(0, 0, (void *)buf);
	(void)nvme_identify_allocated_ns_list(0, 0, (void *)buf);
	(void)nvme_identify_ctrl_list(0, 0, (void *)buf);
	(void)nvme_identify_nsid_ctrl_list(0, 1, 0, (void *)buf);
	(void)nvme_identify_ns_descs(0, 1, (void *)buf);
	(void)nvme_identify_nvmset_list(0, 0, (void *)buf);
	(void)nvme_identify_primary_ctrl(0, 0, (void *)buf);
	(void)nvme_identify_secondary_ctrl_list(0, 0, (void *)buf);
	(void)nvme_identify_ns_granularity(0, (void *)buf);
	(void)nvme_identify_uuid(0, (void *)buf);
	(void)nvme_identify_ns_csi(0, 1, 0, NVME_CSI_NVM, buf);
	(void)nvme_identify_ctrl_csi(0, NVME_CSI_NVM, buf);
	(void)nvme_identify_active_ns_list_csi(0, 0, NVME_CSI_NVM, (void *)buf);
	(void)nvme_identify_allocated_ns_list_csi(0, 0, NVME_CSI_NVM, (void *)buf);
	(void)nvme_identify_independent_identify_ns(0, 1, (void *)buf);
	(void)nvme_identify_ns_csi_user_data_format(0, 0, 0, NVME_CSI_NVM, buf);
	(void)nvme_identify_iocs_ns_csi_user_data_format(0, 0, 0, NVME_CSI_NVM, buf);
	(void)nvme_nvm_identify_ctrl(0, (void *)buf);
	(void)nvme_identify_domain_list(0, 0, (void *)buf);
	(void)nvme_identify_endurance_group_list(0, 0, (void *)buf);
	(void)nvme_identify_iocs(0, 0, (void *)buf);
	(void)nvme_zns_identify_ns(0, 1, (void *)buf);
	(void)nvme_zns_identify_ctrl(0, (void *)buf);

	(void)nvme_get_log_simple(0, NVME_LOG_LID_ERROR, 64, buf);
	(void)nvme_get_log_supported_log_pages(0, false, (void *)buf);
	(void)nvme_get_log_error(0, 1, false, (void *)buf);
	(void)nvme_get_log_smart(0, 1, false, (void *)buf);
	(void)nvme_get_log_fw_slot(0, false, (void *)buf);
	(void)nvme_get_log_changed_ns_list(0, false, (void *)buf);
	(void)nvme_get_log_cmd_effects(0, NVME_CSI_NVM, (void *)buf);
	(void)nvme_get_log_device_self_test(0, (void *)buf);
	(void)nvme_get_log_create_telemetry_host(0, (void *)buf);
	(void)nvme_get_log_telemetry_host(0, 0, 512, buf);
	(void)nvme_get_log_telemetry_ctrl(0, false, 0, 512, buf);
	(void)nvme_get_log_endurance_group(0, 0, (void *)buf);
	(void)nvme_get_log_predictable_lat_nvmset(0, 0, (void *)buf);
	(void)nvme_get_log_predictable_lat_event(0, false, 0, 512, buf);
	(void)nvme_get_log_fdp_configurations(0, 0, 0, 512, buf);
	(void)nvme_get_log_reclaim_unit_handle_usage(0, 0, 0, 512, buf);
	(void)nvme_get_log_fdp_stats(0, 0, 0, 512, buf);
	(void)nvme_get_log_fdp_events(0, 0, true, 0, 512, buf);
	(void)nvme_get_log_ana_groups(0, false, 512, (void *)buf);
	(void)nvme_get_log_lba_status(0, false, 0, 512, buf);
	(void)nvme_get_log_endurance_grp_evt(0, false, 0, 512, buf);
	(void)nvme_get_log_fid_supported_effects(0, false, (void *)buf);
	(void)nvme_get_log_mi_cmd_supported_effects(0, false, (void *)buf);
	(void)nvme_get_log_boot_partition(0, false, 0, 512, (void *)buf);
	(void)nvme_get_log_rotational_media_info(0, 0, 512, (void *)buf);
	(void)nvme_get_log_dispersed_ns_participating_nss(0, 1, 512, (void *)buf);
	(void)nvme_get_log_mgmt_addr_list(0, 512, (void *)buf);
	(void)nvme_get_log_phy_rx_eom(0, 0, 0, 512, (void *)buf);
	(void)nvme_get_log_reachability_groups(0, false, false, 512, (void *)buf);
	(void)nvme_get_log_reachability_associations(0, false, false, 512, (void *)buf);
	(void)nvme_get_log_changed_alloc_ns_list(0, false, 512, (void *)buf);
	(void)nvme_get_log_discovery(0, false, 0, 512, buf);
	(void)nvme_get_log_host_discover(0, false, false, 512, (void *)buf);
	(void)nvme_get_log_ave_discover(0, false, 512, (void *)buf);
	(void)nvme_get_log_pull_model_ddc_req(0, false, 512, (void *)buf);
	(void)nvme_get_log_media_unit_stat(0, 0, (void *)buf);
	(void)nvme_get_log_support_cap_config_list(0, 0, (void *)buf);
	(void)nvme_get_log_reservation(0, false, (void *)buf);
	(void)nvme_get_log_sanitize(0, false, (void *)buf);
	(void)nvme_get_log_zns_changed_zones(0, 1, false, (void *)buf);
	(void)nvme_get_log_persistent_event(0, NVME_PEVENT_LOG_READ, 512, buf);
	(void)nvme_get_log_lockdown(0, 0, (void *)buf);

	(void)nvme_set_features_simple(0, NVME_FEAT_FID_ARBITRATION, 0, 0, false, &res);
	(void)nvme_get_features_simple(0, NVME_FEAT_FID_ARBITRATION, 0, &res);
	(void)nvme_ns_mgmt_create(0, (void *)buf, &nsid, 0, NVME_CSI_NVM, (void *)buf);
	(void)nvme_ns_mgmt_delete(0, 1);
	(void)nvme_ns_attach_ctrls(0, 1, (void *)buf);
	(void)nvme_ns_detach_ctrls(0, 1, (void *)buf);
	(void)nvme_directive_send_stream_release_identifier(0, 1, 1);
	(void)nvme_directive_send_stream_release_resource(0, 1);
	(void)nvme_directive_recv_identify_parameters(0, 1, (void *)buf);
	(void)nvme_directive_recv_stream_parameters(0, 1, (void *)buf);
	(void)nvme_directive_recv_stream_status(0, 1, 1, (void *)buf);
	(void)nvme_directive_recv_stream_status(0, 1, NVME_STREAM_ID_MAX + 1, (void *)buf);
	(void)nvme_directive_recv_stream_allocate(0, 1, 1, &res);
	(void)nvme_flush(0, 1);
	{
		struct nvme_io_args ioa = {
			.args_size = sizeof(ioa), .fd = 0, .nsid = 1,
			.nlb = 0, .data_len = 512, .data = buf,
		};
		(void)nvme_read(&ioa);
		(void)nvme_write(&ioa);
		(void)nvme_compare(&ioa);
		(void)nvme_write_zeros(&ioa);
		(void)nvme_write_uncorrectable(&ioa);
		(void)nvme_verify(&ioa);
	}
	(void)nvme_fdp_reclaim_unit_handle_status(0, 1, 64, buf);
	(void)nvme_fdp_reclaim_unit_handle_update(0, 1, 0, pids);
	(void)nvme_fdp_reclaim_unit_handle_update(0, 1, 2, pids);
	(void)nvme_zns_report_zones(0, 1, 0, NVME_ZNS_ZRAS_REPORT_ALL,
				    false, false, 512, buf, 0, &res);

	/* linux.c telemetry DA_1..DA_4 + MDTS clamp + new_host_telemetry */
	for (enum nvme_telemetry_da da = NVME_TELEMETRY_DA_1;
	     da <= NVME_TELEMETRY_DA_4; da++) {
		struct nvme_telemetry_log *tlog = NULL;
		size_t tsz = 0;

		g_ioctl_mode = (da == NVME_TELEMETRY_DA_4) ? 3 : 0;
		if (nvme_get_new_host_telemetry(0, &tlog, da, &tsz) == 0)
			free(tlog);
	}
	g_ioctl_mode = 0;
	free(buf);
}

static int g_mi_mode;
static int mock_mi_submit(struct nvme_mi_ep *ep, struct nvme_mi_req *req,
			  struct nvme_mi_resp *resp)
{
	(void)ep;
	(void)req;
	if (g_mi_mode == 1) {
		errno = ETIMEDOUT;
		return -1;
	}
	if (resp->hdr && resp->hdr_len >= sizeof(struct nvme_mi_msg_hdr)) {
		memset(resp->hdr, 0, resp->hdr_len);
		resp->hdr->type = NVME_MI_MSGTYPE_NVME;
		resp->hdr->nmp = req && req->hdr
			? ((req->hdr->nmp & 0x7f) | (NVME_MI_ROR_RSP << 7))
			: ((NVME_MI_MT_ADMIN << 3) | (NVME_MI_ROR_RSP << 7));
	}
	if (resp->data && resp->data_len)
		memset(resp->data, 0, resp->data_len);
	return 0;
}

static int mock_mi_check_timeout(struct nvme_mi_ep *ep, unsigned int timeout)
{
	(void)ep;
	(void)timeout;
	return 0;
}

static int mock_mi_aem_fd(struct nvme_mi_ep *ep)
{
	(void)ep;
	return 42;
}

static const struct nvme_mi_transport mock_mi_transport = {
	.name = "mock-cov",
	.mic_enabled = false,
	.submit = mock_mi_submit,
	.check_timeout = mock_mi_check_timeout,
	.aem_fd = mock_mi_aem_fd,
};

static void sweep_mi_and_helpers(void)
{
	FILE *fp = fopen("/dev/null", "we");
	nvme_root_t r = nvme_mi_create_root(fp, LOG_DEBUG);
	nvme_mi_ep_t ep = nvme_mi_init_ep(r);
	nvme_mi_ctrl_t ctrl;
	unsigned char *buf = calloc(1, 16384);
	__u32 res = 0, nsid = 1;
	__u16 mtu = 64;
	enum nvme_mi_config_smbus_freq freq = NVME_MI_CONFIG_SMBUS_FREQ_100kHz;
	unsigned int nentries = 4;

	ep->transport = &mock_mi_transport;
	ep->quirks = NVME_QUIRK_MIN_INTER_COMMAND_TIME;
	ep->inter_command_us = 1;
	(void)nvme_mi_ep_set_timeout(ep, 100);
	ctrl = nvme_mi_init_ctrl(ep, 7);

	(void)nvme_mi_ctrl_id(ctrl);
	(void)nvme_mi_aem_get_fd(ep);
	errno = EIO;
	(void)nvme_mi_status_to_string(-1);
	(void)nvme_mi_status_to_string((NVME_STATUS_TYPE_MI << 20) | 1);

	/* Sweep all mi.h inline helpers */
	g_mi_mode = 0;
	(void)nvme_mi_mi_controller_health_status_poll_all(ep, false, (void *)buf, &nentries);
	(void)nvme_mi_mi_config_get_smbus_freq(ep, 0, &freq);
	(void)nvme_mi_mi_config_set_smbus_freq(ep, 0, freq);
	(void)nvme_mi_mi_config_set_health_status_change(ep, 0);
	(void)nvme_mi_mi_config_get_mctp_mtu(ep, 0, &mtu);
	(void)nvme_mi_mi_config_set_mctp_mtu(ep, 0, 64);

	(void)nvme_mi_admin_identify_ctrl(ctrl, (void *)buf);
	(void)nvme_mi_admin_identify_ns(ctrl, 1, (void *)buf);
	(void)nvme_mi_admin_identify_ns_descs(ctrl, 1, (void *)buf);
	(void)nvme_mi_admin_identify_allocated_ns(ctrl, 1, (void *)buf);
	(void)nvme_mi_admin_identify_ctrl_list(ctrl, 0, (void *)buf);
	(void)nvme_mi_admin_identify_nsid_ctrl_list(ctrl, 1, 0, (void *)buf);
	(void)nvme_mi_admin_identify_allocated_ns_list(ctrl, 0, (void *)buf);
	(void)nvme_mi_admin_identify_active_ns_list(ctrl, 0, (void *)buf);
	(void)nvme_mi_admin_identify_primary_ctrl(ctrl, 0, (void *)buf);
	(void)nvme_mi_admin_identify_secondary_ctrl_list(ctrl, 0, (void *)buf);

	(void)nvme_mi_admin_get_log_simple(ctrl, NVME_LOG_LID_ERROR, 64, buf);
	(void)nvme_mi_admin_get_log_supported_log_pages(ctrl, false, (void *)buf);
	(void)nvme_mi_admin_get_log_error(ctrl, 1, false, (void *)buf);
	(void)nvme_mi_admin_get_log_smart(ctrl, 1, false, (void *)buf);
	(void)nvme_mi_admin_get_log_fw_slot(ctrl, false, (void *)buf);
	(void)nvme_mi_admin_get_log_changed_ns_list(ctrl, false, (void *)buf);
	(void)nvme_mi_admin_get_log_cmd_effects(ctrl, NVME_CSI_NVM, (void *)buf);
	(void)nvme_mi_admin_get_log_device_self_test(ctrl, (void *)buf);
	(void)nvme_mi_admin_get_log_create_telemetry_host(ctrl, (void *)buf);
	(void)nvme_mi_admin_get_log_telemetry_host(ctrl, 0, 512, buf);
	(void)nvme_mi_admin_get_log_telemetry_ctrl(ctrl, false, 0, 512, buf);
	(void)nvme_mi_admin_get_log_endurance_group(ctrl, 0, (void *)buf);
	(void)nvme_mi_admin_get_log_predictable_lat_nvmset(ctrl, 0, (void *)buf);
	(void)nvme_mi_admin_get_log_predictable_lat_event(ctrl, false, 0, 512, buf);
	(void)nvme_mi_admin_get_log_ana_groups(ctrl, false, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_lba_status(ctrl, false, 0, 512, buf);
	(void)nvme_mi_admin_get_log_endurance_grp_evt(ctrl, false, 0, 512, buf);
	(void)nvme_mi_admin_get_log_fid_supported_effects(ctrl, false, (void *)buf);
	(void)nvme_mi_admin_get_log_mi_cmd_supported_effects(ctrl, false, (void *)buf);
	(void)nvme_mi_admin_get_log_boot_partition(ctrl, false, 0, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_rotational_media_info(ctrl, 0, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_dispersed_ns_participating_nss(ctrl, 1, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_mgmt_addr_list(ctrl, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_phy_rx_eom(ctrl, 0, 0, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_reachability_groups(ctrl, false, false, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_reachability_associations(ctrl, false, false, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_changed_alloc_ns_list(ctrl, false, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_discovery(ctrl, false, 0, 512, buf);
	(void)nvme_mi_admin_get_log_host_discover(ctrl, false, false, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_ave_discover(ctrl, false, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_pull_model_ddc_req(ctrl, false, 512, (void *)buf);
	(void)nvme_mi_admin_get_log_media_unit_stat(ctrl, 0, (void *)buf);
	(void)nvme_mi_admin_get_log_support_cap_config_list(ctrl, 0, (void *)buf);
	(void)nvme_mi_admin_get_log_reservation(ctrl, false, (void *)buf);
	(void)nvme_mi_admin_get_log_sanitize(ctrl, false, (void *)buf);
	(void)nvme_mi_admin_get_log_zns_changed_zones(ctrl, 1, false, (void *)buf);
	(void)nvme_mi_admin_get_log_persistent_event(ctrl, NVME_PEVENT_LOG_READ, 512, buf);
	(void)nvme_mi_admin_get_log_lockdown(ctrl, 0, (void *)buf);

	(void)nvme_mi_admin_get_features_simple(ctrl, NVME_FEAT_FID_ARBITRATION, 0, &res);
	(void)nvme_mi_admin_get_features_arbitration(ctrl, NVME_GET_FEATURES_SEL_CURRENT, &res);
	(void)nvme_mi_admin_get_features_power_mgmt(ctrl, NVME_GET_FEATURES_SEL_CURRENT, &res);
	(void)nvme_mi_admin_ns_mgmt_create(ctrl, (void *)buf, NVME_CSI_NVM, &nsid, (void *)buf);
	(void)nvme_mi_admin_ns_mgmt_delete(ctrl, 1);
	(void)nvme_mi_admin_ns_attach_ctrls(ctrl, 1, (void *)buf);
	(void)nvme_mi_admin_ns_detach_ctrls(ctrl, 1, (void *)buf);
	{
		size_t occ_sz = 64;
		(void)nvme_mi_aem_ack(ep, (void *)buf, &occ_sz);
	}

	/* Sweep args_size = 0 & transport error paths in mi.c */
	ep->quirks |= NVME_QUIRK_CSI_1_NOT_SUPPORTED;
	(void)nvme_mi_admin_get_log_cmd_effects(ctrl, NVME_CSI_ZNS, (void *)buf);
	{
		struct nvme_identify_args ia = { .args_size = 0 };
		struct nvme_get_log_args la = { .args_size = 0 };
		struct nvme_get_features_args gfa = { .args_size = 0 };
		struct nvme_set_features_args sfa = { .args_size = 0 };
		struct nvme_format_nvm_args fna = { .args_size = 0 };
		struct nvme_sanitize_nvm_args sna = { .args_size = 0 };
		struct nvme_ns_mgmt_args nma = { .args_size = 0 };
		struct nvme_ns_attach_args naa = { .args_size = 0 };
		struct nvme_fw_download_args fda = { .args_size = 0 };
		struct nvme_fw_commit_args fca = { .args_size = 0 };
		struct nvme_security_send_args ssa = { .args_size = 0 };
		struct nvme_security_receive_args sra = { .args_size = 0 };

		(void)nvme_mi_admin_identify_partial(ctrl, &ia, 0, 64);
		(void)nvme_mi_admin_get_log(ctrl, &la);
		(void)nvme_mi_admin_get_features(ctrl, &gfa);
		(void)nvme_mi_admin_set_features(ctrl, &sfa);
		(void)nvme_mi_admin_format_nvm(ctrl, &fna);
		(void)nvme_mi_admin_sanitize_nvm(ctrl, &sna);
		(void)nvme_mi_admin_ns_mgmt(ctrl, &nma);
		(void)nvme_mi_admin_ns_attach(ctrl, &naa);
		(void)nvme_mi_admin_fw_download(ctrl, &fda);
		(void)nvme_mi_admin_fw_commit(ctrl, &fca);
		(void)nvme_mi_admin_security_send(ctrl, &ssa);
		(void)nvme_mi_admin_security_recv(ctrl, &sra);
	}
	g_mi_mode = 1;
	(void)nvme_mi_admin_identify_ctrl(ctrl, (void *)buf);
	(void)nvme_mi_admin_get_features_arbitration(ctrl, NVME_GET_FEATURES_SEL_CURRENT, &res);

	free(buf);
	nvme_mi_free_root(r);
	if (fp)
		fclose(fp);
}

static void mkdir_p(const char *path)
{
	char buf[512];

	snprintf(buf, sizeof(buf), "%s", path);
	for (char *p = buf + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(buf, 0755);
			*p = '/';
		}
	}
	(void)mkdir(buf, 0755);
}

static void write_attr(const char *dir, const char *name, const char *val)
{
	char path[512], parent[512];
	char *slash;
	int fd;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	snprintf(parent, sizeof(parent), "%s", path);
	slash = strrchr(parent, '/');
	if (slash) {
		*slash = '\0';
		mkdir_p(parent);
	}
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd >= 0) {
		(void)write(fd, val, strlen(val));
		close(fd);
	}
}

static void sweep_tree_json_fabrics_linux(void)
{
	char tmp[] = "/tmp/nvme-cov-sysfs-XXXXXX";
	char p1[512], p2[512], jcfg[512];
	FILE *fp = fopen("/dev/null", "we");
	nvme_root_t r;
	nvme_host_t h;
	nvme_subsystem_t s;
	nvme_ctrl_t c;
	nvme_ns_t n;
	nvme_path_t path;
	unsigned char uuid[NVME_UUID_LEN];
	unsigned char rawkey[48] = { 1, 2, 3, 4 };
	char *kstr;

	if (!mkdtemp(tmp))
		return;
	setenv("LIBNVME_SYSFS_PATH", tmp, 1);

	(void)nvme_ns_sysfs_dir();
	(void)nvme_ns_sysfs_dir();
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme-subsystem", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme-generic", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/block", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/bus/pci/slots/1", tmp);
	mkdir_p(p1);
	write_attr(p1, "address", "0000:01:00\n");

	snprintf(p1, sizeof(p1), "%s/sys/devices/pci0000:00/0000:01:00.0/nvme-subsys0", tmp);
	mkdir_p(p1);
	write_attr(p1, "subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\n");
	write_attr(p1, "subsystype", "nvm\n");
	write_attr(p1, "iopolicy", "numa\n");
	write_attr(p1, "model", "CovModel\n");
	write_attr(p1, "serial", "CovSerial\n");
	write_attr(p1, "firmware_rev", "1.0\n");

	snprintf(p2, sizeof(p2), "%s/sys/devices/pci0000:00/0000:01:00.0/nvme0", tmp);
	mkdir_p(p2);
	write_attr(p2, "transport", "tcp\n");
	write_attr(p2, "subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\n");
	write_attr(p2, "address", "traddr=127.0.0.1,trsvcid=4420,src_addr=127.0.0.1\n");
	write_attr(p2, "state", "live\n");
	write_attr(p2, "cntlid", "1\n");
	write_attr(p2, "firmware_rev", "1.0\n");
	write_attr(p2, "model", "CtrlModel\n");
	write_attr(p2, "numa_node", "0\n");
	write_attr(p2, "queue_count", "4\n");
	write_attr(p2, "serial", "CtrlSerial\n");
	write_attr(p2, "sqsize", "128\n");
	write_attr(p2, "cntrltype", "io\n");
	write_attr(p2, "dctype", "ddc\n");
	write_attr(p2, "dhchap_ctrl_secret", "none\n");
	write_attr(p2, "tls_keyring", ".nvme\n");
	write_attr(p2, "tls_key", "01020304\n");
	write_attr(p2, "tls_configured_key", "05060708\n");

	{
		char sl[512];
		snprintf(sl, sizeof(sl), "%s/nvme0", p1);
		(void)symlink(p2, sl);
		snprintf(sl, sizeof(sl), "%s/subsystem", p2);
		(void)symlink(p1, sl);
		snprintf(sl, sizeof(sl), "%s/device", p2);
		(void)symlink("..", sl);
		snprintf(sl, sizeof(sl), "%s/sys/class/nvme-subsystem/nvme-subsys0", tmp);
		(void)symlink(p1, sl);
		snprintf(sl, sizeof(sl), "%s/sys/class/nvme/nvme0", tmp);
		(void)symlink(p2, sl);
	}

	snprintf(p1, sizeof(p1), "%s/sys/devices/pci0000:00/0000:01:00.0/nvme-subsys0/nvme0n1", tmp);
	mkdir_p(p1);
	write_attr(p1, "nsid", "1\n");
	write_attr(p1, "size", "8192\n");
	write_attr(p1, "nuse", "4096\n");
	write_attr(p1, "csi", "0\n");
	write_attr(p1, "metadata_bytes", "0\n");
	write_attr(p1, "eui", "0102030405060708\n");
	write_attr(p1, "nguid", "01020304-0506-0708-090a-0b0c0d0e0f10\n");
	write_attr(p1, "wwid", "uuid.11111111-2222-3333-4444-555555555555\n");
	write_attr(p1, "queue/logical_block_size", "512\n");
	{
		char sl[512];
		snprintf(sl, sizeof(sl), "%s/sys/block/nvme0n1", tmp);
		(void)symlink(p1, sl);
		snprintf(sl, sizeof(sl), "%s/subsystem", p1);
		snprintf(p2, sizeof(p2), "%s/sys/devices/pci0000:00/0000:01:00.0/nvme-subsys0", tmp);
		(void)symlink(p2, sl);
	}

	snprintf(p1, sizeof(p1), "%s/sys/devices/pci0000:00/0000:01:00.0/nvme0/nvme0c0n1", tmp);
	mkdir_p(p1);
	write_attr(p1, "nsid", "1\n");
	write_attr(p1, "ana_state", "optimized\n");
	write_attr(p1, "ana_grpid", "1\n");
	write_attr(p1, "size", "8192\n");
	write_attr(p1, "queue/logical_block_size", "512\n");
	write_attr(p1, "queue_depth", "32\n");

	r = nvme_create_root(fp, LOG_DEBUG);
	(void)nvme_scan_topology(r, NULL, NULL);

	nvme_for_each_host(r, h) {
		(void)nvme_host_get_root(h);
		(void)nvme_host_is_pdc_enabled(h, false);
		nvme_host_set_pdc_enabled(h, true);
		(void)nvme_host_is_pdc_enabled(h, false);

		nvme_for_each_subsystem(h, s) {
			char *sattr = nvme_get_subsys_attr(s, "iopolicy");

			free(sattr);
			nvme_subsystem_set_application(s, "cov-app");
			(void)nvme_subsystem_get_type(s);
			(void)nvme_subsystem_get_iopolicy(s);
			(void)nvme_subsystem_get_model(s);
			(void)nvme_subsystem_get_serial(s);
			(void)nvme_subsystem_get_fw_rev(s);
			(void)nvme_subsystem_get_host(s);
			(void)nvme_subsystem_lookup_namespace(s, 1);
			(void)nvme_subsystem_lookup_namespace(s, 99);

			nvme_subsystem_for_each_ctrl(s, c) {
				nvme_ctrl_set_dhchap_host_key(c, "DHHC-1:01:aaaa:");
				nvme_ctrl_set_dhchap_key(c, "DHHC-1:01:bbbb:");
				nvme_ctrl_set_keyring(c, ".nvme");
				nvme_ctrl_set_tls_key_identity(c, "NVMe0R01 id");
				nvme_ctrl_set_tls_key(c, "NVMeTLSkey-1:01:cccc:");
				nvme_ctrl_set_persistent(c, true);
				nvme_ctrl_set_discovery_ctrl(c, true);
				(void)nvme_ctrl_get_subsystem(c);
				(void)nvme_ctrl_get_phy_slot(c);
				(void)nvme_ctrl_get_firmware(c);
				(void)nvme_ctrl_get_model(c);
				(void)nvme_ctrl_get_numa_node(c);
				(void)nvme_ctrl_get_queue_count(c);
				(void)nvme_ctrl_get_serial(c);
				(void)nvme_ctrl_get_sqsize(c);
				(void)nvme_ctrl_get_cntlid(c);
				(void)nvme_ctrl_is_unique_discovery_ctrl(c);
				(void)nvmf_is_registration_supported(c);
				(void)nvmf_is_registration_supported(NULL);
			}

			nvme_subsystem_for_each_ns(s, n) {
				unsigned char idbuf[4096];
				char *nattr = nvme_get_ns_attr(n, "size");

				free(nattr);
				n->fd = 0;
				(void)nvme_ns_get_subsystem(n);
				(void)nvme_ns_get_ctrl(n);
				(void)nvme_ns_get_sysfs_dir(n);
				(void)nvme_ns_get_generic_name(n);
				(void)nvme_ns_get_model(n);
				(void)nvme_ns_get_serial(n);
				(void)nvme_ns_get_firmware(n);
				(void)nvme_ns_get_meta_size(n);
				(void)nvme_ns_get_lba_count(n);
				(void)nvme_ns_get_lba_util(n);
				(void)nvme_ns_get_csi(n);
				(void)nvme_ns_get_eui64(n);
				(void)nvme_ns_get_nguid(n);
				nvme_ns_get_uuid(n, uuid);
				(void)nvme_ns_identify(n, (void *)idbuf);
				(void)nvme_ns_identify_descs(n, (void *)idbuf);
				(void)nvme_ns_flush(n);
				n->fd = -1;

				nvme_namespace_for_each_path(n, path)
					(void)nvme_path_get_ns(path);
			}
		}
	}

	/* Exercise JSON config read/update/dump with rich fields */
	snprintf(jcfg, sizeof(jcfg), "%s/config.json", tmp);
	{
		int jfd = open(jcfg, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		const char *js =
			"[{\"hostnqn\":\"nqn.2014-08.org.nvmexpress:uuid:99999999-2222-3333-4444-555555555555\","
			"\"persistent_discovery_ctrl\":true,"
			"\"subsystems\":[{\"nqn\":\"nqn.2014-08.org.nvmexpress:uuid:88888888-2222-3333-4444-555555555555\","
			"\"application\":\"app1\","
			"\"ports\":[{\"transport\":\"tcp\",\"traddr\":\"127.0.0.1\",\"trsvcid\":\"4420\","
			"\"host_traddr\":\"127.0.0.1\",\"host_iface\":\"lo\","
			"\"ctrl_loss_tmo\":120,\"tos\":4,"
			"\"dhchap_key\":\"DHHC-1:01:aa:\",\"dhchap_ctrl_key\":\"DHHC-1:01:bb:\","
			"\"tls_key_identity\":\"id1\"}]}]}]";
		if (jfd >= 0) {
			(void)write(jfd, js, strlen(js));
			close(jfd);
		}
		(void)nvme_read_config(r, jcfg);
		r->modified = true;
		(void)nvme_update_config(r);
		jfd = open(jcfg, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		if (jfd >= 0) {
			(void)nvme_dump_tree(r);
			close(jfd);
		}
	}

	/* Exercise nvme_scan_namespace, skip_namespaces, release_fds, free_host */
	{
		nvme_ns_t sn = nvme_scan_namespace("nvme0n1");

		if (sn)
			nvme_free_ns(sn);
	}
	nvme_root_skip_namespaces(r);
	nvme_for_each_host(r, h) {
		nvme_for_each_subsystem(h, s)
			nvme_subsystem_release_fds(s);
		nvme_host_release_fds(h);
	}
	nvme_root_release_fds(r);
	{
		nvme_host_t h2 = nvme_lookup_host(r, "nqn.2014-08.org.nvmexpress:uuid:77777777-2222-3333-4444-555555555555", NULL);

		if (h2)
			nvme_free_host(h2);
	}
	nvme_free_tree(r);

	/* linux.c key / PSK / DHCHAP error branches */
	(void)nvme_insert_tls_key(NULL, "psk", "nqn.h", "nqn.s", NVME_HMAC_ALG_SHA2_256, rawkey, 32);
	(void)nvme_export_tls_key_versioned(1, NVME_HMAC_ALG_SHA2_256, rawkey, 16);
	(void)nvme_export_tls_key_versioned(1, NVME_HMAC_ALG_SHA2_384, rawkey, 32);
	(void)nvme_export_tls_key_versioned(1, 99, rawkey, 32);
	kstr = nvme_export_tls_key_versioned(1, NVME_HMAC_ALG_SHA2_256, rawkey, 32);
	if (kstr) {
		unsigned char ver = 0, hmac = 0;
		size_t klen = 0;
		unsigned char *dec;

		kstr[strlen(kstr) - 2] ^= 1; /* force CRC mismatch */
		dec = nvme_import_tls_key_versioned(kstr, &ver, &hmac, &klen);
		free(dec);
		free(kstr);
	}
	{
		unsigned char ver = 0, hmac = 0;
		size_t klen = 0;

		(void)nvme_import_tls_key_versioned(NULL, &ver, &hmac, &klen);
		(void)nvme_import_tls_key_versioned("NVMeTLSkey-2:01:aaaa:", &ver, &hmac, &klen);
		(void)nvme_import_tls_key_versioned("NVMeTLSkey-1:01:aaaa", &ver, &hmac, &klen);
		(void)nvme_import_tls_key_versioned("NVMeTLSkey-1:01:short:", &ver, &hmac, &klen);
		(void)nvme_import_tls_key_versioned("NVMeTLSkey-1:02:short:", &ver, &hmac, &klen);
		(void)nvme_import_tls_key_versioned("NVMeTLSkey-1:99:short:", &ver, &hmac, &klen);
	}
	nvme_free_uri(NULL);
	(void)nvme_parse_uri(NULL);

	if (fp)
		fclose(fp);
}

int main(int argc, char **argv, char **envp)
{
	/* Re-exec once in a child with constructor env vars enabled to cover
	 * ioctl.c nvme_force_4k() and mi.c nvme_mi_probe_enabled_default() */
	if (!getenv("COV_SUBPROC")) {
		pid_t pid = fork();

		if (pid == 0) {
			setenv("COV_SUBPROC", "1", 1);
			setenv("LIBNVME_FORCE_4K", "1", 1);
			setenv("LIBNVME_MI_PROBE_ENABLED", "0", 1);
			execve(argv[0], argv, environ ? environ : envp);
			_exit(1);
		} else if (pid > 0) {
			int status = 0;
			(void)waitpid(pid, &status, 0);
		}
	} else {
		unsigned char b[8192] = { 0 };
		unsetenv("LIBNVME_SYSFS_PATH");
		(void)nvme_ns_sysfs_dir();
		(void)nvme_get_log_simple(0, NVME_LOG_LID_ERROR, sizeof(b), b);
		return 0;
	}

	sweep_log_sysfs_filters();
	sweep_types_and_util();
	sweep_ioctl_and_helpers();
	sweep_mi_and_helpers();
	sweep_tree_json_fabrics_linux();
	return 0;
}
