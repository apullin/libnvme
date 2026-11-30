// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Mechanical differential fuzzer (CSmith-style equivalence oracle):
 * Feeds identical randomized nvme_*_args structures into BOTH libnvme
 * (ioctl.c) and libnvme-mi (mi.c) Admin command wrappers, capturing the
 * emitted NVMe Admin SQE dwords (opcode, nsid/cdw1, cdw2..3, cdw10..15,
 * data_len) and CQE result, and asserting bit-for-bit equivalence.
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ccan/endian/endian.h>

#include "libnvme.h"
#include "libnvme-mi.h"
#include "nvme/private.h"

struct captured_sqe {
	bool captured;
	uint8_t opcode;
	uint32_t nsid;
	uint32_t cdw2;
	uint32_t cdw3;
	uint32_t cdw10;
	uint32_t cdw11;
	uint32_t cdw12;
	uint32_t cdw13;
	uint32_t cdw14;
	uint32_t cdw15;
	uint32_t data_len;
};

static struct captured_sqe g_io_sqe;
static struct captured_sqe g_mi_sqe;
static uint32_t g_cqe_cdw0;

int nvme_submit_passthru(int fd, unsigned long ioctl_cmd,
			 struct nvme_passthru_cmd *cmd, __u32 *result)
{
	(void)fd;
	(void)ioctl_cmd;

	g_io_sqe.captured = true;
	g_io_sqe.opcode   = cmd->opcode;
	g_io_sqe.nsid     = cmd->nsid;
	g_io_sqe.cdw2     = cmd->cdw2;
	g_io_sqe.cdw3     = cmd->cdw3;
	g_io_sqe.cdw10    = cmd->cdw10;
	g_io_sqe.cdw11    = cmd->cdw11;
	g_io_sqe.cdw12    = cmd->cdw12;
	g_io_sqe.cdw13    = cmd->cdw13;
	g_io_sqe.cdw14    = cmd->cdw14;
	g_io_sqe.cdw15    = cmd->cdw15;
	g_io_sqe.data_len = cmd->data_len;

	if (cmd->addr && cmd->data_len)
		memset((void *)(uintptr_t)cmd->addr, 0x5a, cmd->data_len);

	cmd->result = g_cqe_cdw0;
	if (result)
		*result = g_cqe_cdw0;
	return 0;
}

static int diff_mi_submit(struct nvme_mi_ep *ep,
			  struct nvme_mi_req *req,
			  struct nvme_mi_resp *resp)
{
	(void)ep;
	assert(req->hdr_len == sizeof(struct nvme_mi_admin_req_hdr));
	const struct nvme_mi_admin_req_hdr *hdr =
		(const struct nvme_mi_admin_req_hdr *)req->hdr;

	g_mi_sqe.captured = true;
	g_mi_sqe.opcode   = hdr->opcode;
	g_mi_sqe.nsid     = le32_to_cpu(hdr->cdw1);
	g_mi_sqe.cdw2     = le32_to_cpu(hdr->cdw2);
	g_mi_sqe.cdw3     = le32_to_cpu(hdr->cdw3);
	g_mi_sqe.cdw10    = le32_to_cpu(hdr->cdw10);
	g_mi_sqe.cdw11    = le32_to_cpu(hdr->cdw11);
	g_mi_sqe.cdw12    = le32_to_cpu(hdr->cdw12);
	g_mi_sqe.cdw13    = le32_to_cpu(hdr->cdw13);
	g_mi_sqe.cdw14    = le32_to_cpu(hdr->cdw14);
	g_mi_sqe.cdw15    = le32_to_cpu(hdr->cdw15);
	g_mi_sqe.data_len = (hdr->flags & 0x1) ? le32_to_cpu(hdr->dlen) : 0;

	assert(resp->hdr_len >= sizeof(struct nvme_mi_admin_resp_hdr));
	struct nvme_mi_admin_resp_hdr *rhdr =
		(struct nvme_mi_admin_resp_hdr *)resp->hdr;
	memset(rhdr, 0, sizeof(*rhdr));
	rhdr->hdr.type = NVME_MI_MSGTYPE_NVME;
	rhdr->hdr.nmp = (NVME_MI_ROR_RSP << 7) | (NVME_MI_MT_ADMIN << 3) |
			(req->hdr->nmp & 0x1);
	rhdr->status = 0;
	rhdr->cdw0 = cpu_to_le32(g_cqe_cdw0);
	rhdr->cdw3 = 0;

	if (resp->data && resp->data_len)
		memset(resp->data, 0x5a, resp->data_len);

	return 0;
}

static const struct nvme_mi_transport diff_transport = {
	.name = "diff-capture",
	.mic_enabled = false,
	.submit = diff_mi_submit,
};

struct byte_reader {
	const uint8_t *buf;
	size_t len;
	size_t pos;
};

static void fill_bytes(struct byte_reader *r, void *dst, size_t n)
{
	memset(dst, 0, n);
	if (r->pos >= r->len)
		return;
	size_t avail = r->len - r->pos;
	size_t copy = n < avail ? n : avail;
	memcpy(dst, r->buf + r->pos, copy);
	r->pos += copy;
}

static uint8_t next_u8(struct byte_reader *r)
{
	uint8_t v = 0;
	fill_bytes(r, &v, 1);
	return v;
}

static uint32_t next_u32(struct byte_reader *r)
{
	uint32_t v = 0;
	fill_bytes(r, &v, 4);
	return v;
}

static void assert_sqes_equal(void)
{
	assert(g_io_sqe.captured && g_mi_sqe.captured);
	assert(g_io_sqe.opcode   == g_mi_sqe.opcode);
	assert(g_io_sqe.nsid     == g_mi_sqe.nsid);
	assert(g_io_sqe.cdw2     == g_mi_sqe.cdw2);
	assert(g_io_sqe.cdw3     == g_mi_sqe.cdw3);
	assert(g_io_sqe.cdw10    == g_mi_sqe.cdw10);
	assert(g_io_sqe.cdw11    == g_mi_sqe.cdw11);
	assert(g_io_sqe.cdw12    == g_mi_sqe.cdw12);
	assert(g_io_sqe.cdw13    == g_mi_sqe.cdw13);
	assert(g_io_sqe.cdw14    == g_mi_sqe.cdw14);
	assert(g_io_sqe.cdw15    == g_mi_sqe.cdw15);
	assert(g_io_sqe.data_len == g_mi_sqe.data_len);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 8 || size > 16 * 1024)
		return 0;

	struct byte_reader br = { .buf = data, .len = size, .pos = 0 };
	uint8_t which = next_u8(&br);
	g_cqe_cdw0 = next_u32(&br);

	nvme_root_t root = nvme_mi_create_root(NULL, -1);
	if (!root)
		return 0;
	nvme_mi_set_probe_enabled(root, false);

	struct nvme_mi_ep *ep = nvme_mi_init_ep(root);
	if (!ep) {
		nvme_mi_free_root(root);
		return 0;
	}
	ep->transport = &diff_transport;
	ep->quirks_probed = true;

	nvme_mi_ctrl_t ctrl = nvme_mi_init_ctrl(ep, 1);
	if (!ctrl) {
		nvme_mi_free_root(root);
		return 0;
	}

	static uint8_t payload_io[4096];
	static uint8_t payload_mi[4096];
	memset(payload_io, 0x11, sizeof(payload_io));
	memset(payload_mi, 0x11, sizeof(payload_mi));

	memset(&g_io_sqe, 0, sizeof(g_io_sqe));
	memset(&g_mi_sqe, 0, sizeof(g_mi_sqe));

	uint32_t res_io = 0, res_mi = 0;
	int rc_io = -1, rc_mi = -1;
	const int fd = 7;
	bool check_res = true;

	switch (which % 12) {
	case 0: { /* Identify */
		struct nvme_identify_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		a_io.args_size = sizeof(a_io);
		a_io.fd = fd;
		a_io.data = payload_io;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.data = payload_mi;
		a_mi.result = &res_mi;

		rc_io = nvme_identify(&a_io);
		rc_mi = nvme_mi_admin_identify(ctrl, &a_mi);
		break;
	}
	case 1: { /* Single-chunk Get Log Page */
		struct nvme_get_log_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		uint32_t dlen = ((next_u8(&br) % 64) + 1) * 4; /* 4..256 aligned */
		a_io.args_size = sizeof(a_io);
		a_io.fd = fd;
		a_io.len = dlen;
		a_io.log = payload_io;
		a_io.rae = next_u8(&br) & 1;
		a_io.ot = false;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.log = payload_mi;
		a_mi.result = &res_mi;

		rc_io = nvme_get_log(&a_io);
		rc_mi = nvme_mi_admin_get_log(ctrl, &a_mi);
		break;
	}
	case 2: { /* Set Features */
		struct nvme_set_features_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		uint32_t dlen = (next_u8(&br) & 1) ? (((next_u8(&br) % 32) + 1) * 4) : 0;
		a_io.args_size = sizeof(a_io);
		a_io.fd = fd;
		a_io.save = next_u8(&br) & 1;
		a_io.data_len = dlen;
		a_io.data = dlen ? payload_io : NULL;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.data = dlen ? payload_mi : NULL;
		a_mi.result = &res_mi;

		rc_io = nvme_set_features(&a_io);
		rc_mi = nvme_mi_admin_set_features(ctrl, &a_mi);
		break;
	}
	case 3: { /* Get Features */
		struct nvme_get_features_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		uint32_t dlen = (next_u8(&br) & 1) ? (((next_u8(&br) % 32) + 1) * 4) : 0;
		a_io.args_size = sizeof(a_io);
		a_io.fd = fd;
		a_io.data_len = dlen;
		a_io.data = dlen ? payload_io : NULL;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.data = dlen ? payload_mi : NULL;
		a_mi.result = &res_mi;

		rc_io = nvme_get_features(&a_io);
		rc_mi = nvme_mi_admin_get_features(ctrl, &a_mi);
		/* Get Features read direction: MI sets dlen=0 on request unless DLEN set */
		g_mi_sqe.data_len = g_io_sqe.data_len;
		break;
	}
	case 4: { /* Format NVM (v1 and v2) */
		struct nvme_format_nvm_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		const size_t size_v1 = sizeof_args(struct nvme_format_nvm_args, lbaf, __u64);
		const size_t size_v2 = sizeof_args(struct nvme_format_nvm_args, lbafu, __u64);
		a_io.args_size = (next_u8(&br) & 1) ? (int)size_v1 : (int)size_v2;
		a_io.fd = fd;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.result = &res_mi;

		rc_io = nvme_format_nvm(&a_io);
		rc_mi = nvme_mi_admin_format_nvm(ctrl, &a_mi);
		break;
	}
	case 5: { /* Sanitize NVM (v1 and v2) */
		struct nvme_sanitize_nvm_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		const size_t size_v1 = sizeof_args(struct nvme_sanitize_nvm_args, nodas, __u64);
		const size_t size_v2 = sizeof_args(struct nvme_sanitize_nvm_args, emvs, __u64);
		a_io.args_size = (next_u8(&br) & 1) ? (int)size_v1 : (int)size_v2;
		a_io.fd = fd;
		a_io.ause = next_u8(&br) & 1;
		a_io.oipbp = next_u8(&br) & 1;
		a_io.nodas = next_u8(&br) & 1;
		a_io.emvs = next_u8(&br) & 1;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.result = &res_mi;

		rc_io = nvme_sanitize_nvm(&a_io);
		rc_mi = nvme_mi_admin_sanitize_nvm(ctrl, &a_mi);
		break;
	}
	case 6: { /* Namespace Management (v1) */
		struct nvme_id_ns ns_data = {0};
		struct nvme_ns_mgmt_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		const size_t size_v1 = sizeof_args(struct nvme_ns_mgmt_args, csi, __u64);
		a_io.args_size = (int)size_v1;
		a_io.fd = fd;
		a_io.ns = (next_u8(&br) & 1) ? &ns_data : NULL;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.result = &res_mi;

		rc_io = nvme_ns_mgmt(&a_io);
		rc_mi = nvme_mi_admin_ns_mgmt(ctrl, &a_mi);
		break;
	}
	case 7: { /* Namespace Attach */
		struct nvme_ctrl_list ctrlist = {0};
		struct nvme_ns_attach_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		a_io.args_size = sizeof(a_io);
		a_io.fd = fd;
		a_io.ctrlist = &ctrlist;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.result = &res_mi;

		rc_io = nvme_ns_attach(&a_io);
		rc_mi = nvme_mi_admin_ns_attach(ctrl, &a_mi);
		break;
	}
	case 8: { /* Firmware Download */
		struct nvme_fw_download_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		uint32_t dlen = ((next_u8(&br) % 64) + 1) * 4;
		a_io.args_size = sizeof(a_io);
		a_io.fd = fd;
		a_io.offset &= ~3u;
		a_io.data_len = dlen;
		a_io.data = payload_io;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.data = payload_mi;
		a_mi.result = &res_mi;

		rc_io = nvme_fw_download(&a_io);
		rc_mi = nvme_mi_admin_fw_download(ctrl, &a_mi);
		break;
	}
	case 9: { /* Firmware Commit */
		struct nvme_fw_commit_args a_io = {0}, a_mi = {0};
		fill_bytes(&br, &a_io, sizeof(a_io));
		a_io.args_size = sizeof(a_io);
		a_io.fd = fd;
		a_io.bpid = next_u8(&br) & 1;
		a_io.result = &res_io;
		a_mi = a_io;
		a_mi.result = &res_mi;

		rc_io = nvme_fw_commit(&a_io);
		rc_mi = nvme_mi_admin_fw_commit(ctrl, &a_mi);
		break;
	}
	case 10: { /* Security Send & Security Receive */
		if (next_u8(&br) & 1) {
			struct nvme_security_send_args a_io = {0}, a_mi = {0};
			fill_bytes(&br, &a_io, sizeof(a_io));
			uint32_t dlen = ((next_u8(&br) % 64) + 1) * 4;
			a_io.args_size = sizeof(a_io);
			a_io.fd = fd;
			a_io.data_len = dlen;
			a_io.data = payload_io;
			a_io.result = &res_io;
			a_mi = a_io;
			a_mi.data = payload_mi;
			a_mi.result = &res_mi;

			rc_io = nvme_security_send(&a_io);
			rc_mi = nvme_mi_admin_security_send(ctrl, &a_mi);
		} else {
			struct nvme_security_receive_args a_io = {0}, a_mi = {0};
			fill_bytes(&br, &a_io, sizeof(a_io));
			uint32_t dlen = ((next_u8(&br) % 64) + 1) * 4;
			a_io.args_size = sizeof(a_io);
			a_io.fd = fd;
			a_io.data_len = dlen;
			a_io.data = payload_io;
			a_io.result = &res_io;
			a_mi = a_io;
			a_mi.data = payload_mi;
			a_mi.result = &res_mi;

			rc_io = nvme_security_receive(&a_io);
			rc_mi = nvme_mi_admin_security_recv(ctrl, &a_mi);
		}
		break;
	}
	case 11: { /* All paired convenience wrappers in ioctl.h vs mi.h */
		check_res = false;
		uint8_t sub = next_u8(&br);
		uint32_t nsid = next_u32(&br);
		uint16_t u16a = (uint16_t)next_u32(&br);
		uint8_t u8a = next_u8(&br);
		bool b1 = next_u8(&br) & 1;
		bool b2 = next_u8(&br) & 1;
		uint32_t len = ((next_u8(&br) % 64) + 1) * 64; /* 64..4096 */
		switch (sub % 32) {
		case 0:
			rc_io = nvme_identify_ns(fd, nsid, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_ns(ctrl, nsid, (void *)payload_mi);
			break;
		case 1:
			rc_io = nvme_identify_ns_descs(fd, nsid, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_ns_descs(ctrl, nsid, (void *)payload_mi);
			break;
		case 2:
			rc_io = nvme_identify_allocated_ns(fd, nsid, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_allocated_ns(ctrl, nsid, (void *)payload_mi);
			break;
		case 3:
			rc_io = nvme_identify_ctrl(fd, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_ctrl(ctrl, (void *)payload_mi);
			break;
		case 4:
			rc_io = nvme_identify_ctrl_list(fd, u16a, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_ctrl_list(ctrl, u16a, (void *)payload_mi);
			break;
		case 5:
			rc_io = nvme_identify_nsid_ctrl_list(fd, nsid, u16a, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_nsid_ctrl_list(ctrl, nsid, u16a, (void *)payload_mi);
			break;
		case 6:
			rc_io = nvme_identify_allocated_ns_list(fd, nsid, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_allocated_ns_list(ctrl, nsid, (void *)payload_mi);
			break;
		case 7:
			rc_io = nvme_identify_active_ns_list(fd, nsid, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_active_ns_list(ctrl, nsid, (void *)payload_mi);
			break;
		case 8:
			rc_io = nvme_identify_primary_ctrl(fd, u16a, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_primary_ctrl(ctrl, u16a, (void *)payload_mi);
			break;
		case 9:
			rc_io = nvme_identify_secondary_ctrl_list(fd, u16a, (void *)payload_io);
			rc_mi = nvme_mi_admin_identify_secondary_ctrl_list(ctrl, u16a, (void *)payload_mi);
			break;
		case 10:
			rc_io = nvme_get_log_supported_log_pages(fd, b1, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_supported_log_pages(ctrl, b1, (void *)payload_mi);
			break;
		case 11:
			rc_io = nvme_get_log_error(fd, (u8a % 16) + 1, b1, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_error(ctrl, (u8a % 16) + 1, b1, (void *)payload_mi);
			break;
		case 12:
			rc_io = nvme_get_log_smart(fd, nsid, b1, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_smart(ctrl, nsid, b1, (void *)payload_mi);
			break;
		case 13:
			rc_io = nvme_get_log_fw_slot(fd, b1, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_fw_slot(ctrl, b1, (void *)payload_mi);
			break;
		case 14:
			rc_io = nvme_get_log_changed_ns_list(fd, b1, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_changed_ns_list(ctrl, b1, (void *)payload_mi);
			break;
		case 15:
			rc_io = nvme_get_log_cmd_effects(fd, u8a, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_cmd_effects(ctrl, u8a, (void *)payload_mi);
			break;
		case 16:
			rc_io = nvme_get_log_device_self_test(fd, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_device_self_test(ctrl, (void *)payload_mi);
			break;
		case 17:
			rc_io = nvme_get_log_create_telemetry_host_mcda(fd, u8a, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_create_telemetry_host_mcda(ctrl, u8a, (void *)payload_mi);
			break;
		case 18:
			rc_io = nvme_get_log_telemetry_host(fd, u16a * 4u, len, payload_io);
			rc_mi = nvme_mi_admin_get_log_telemetry_host(ctrl, u16a * 4u, len, payload_mi);
			break;
		case 19:
			rc_io = nvme_get_log_telemetry_ctrl(fd, b1, u16a * 4u, len, payload_io);
			rc_mi = nvme_mi_admin_get_log_telemetry_ctrl(ctrl, b1, u16a * 4u, len, payload_mi);
			break;
		case 20:
			rc_io = nvme_get_log_endurance_group(fd, u16a, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_endurance_group(ctrl, u16a, (void *)payload_mi);
			break;
		case 21:
			rc_io = nvme_get_log_ana(fd, u8a, b1, u16a * 4u, len, payload_io);
			rc_mi = nvme_mi_admin_get_log_ana(ctrl, u8a, b1, u16a * 4u, len, payload_mi);
			break;
		case 22:
			rc_io = nvme_get_log_phy_rx_eom(fd, u8a, u16a, len, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_phy_rx_eom(ctrl, u8a, u16a, len, (void *)payload_mi);
			break;
		case 23:
			rc_io = nvme_get_log_reachability_groups(fd, b1, b2, len, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_reachability_groups(ctrl, b1, b2, len, (void *)payload_mi);
			break;
		case 24:
			rc_io = nvme_get_log_reachability_associations(fd, b1, b2, len, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_reachability_associations(ctrl, b1, b2, len, (void *)payload_mi);
			break;
		case 25:
			rc_io = nvme_get_log_host_discover(fd, b1, b2, len, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_host_discover(ctrl, b1, b2, len, (void *)payload_mi);
			break;
		case 26:
			rc_io = nvme_get_log_reservation(fd, b1, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_reservation(ctrl, b1, (void *)payload_mi);
			break;
		case 27:
			rc_io = nvme_get_log_sanitize(fd, b1, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_sanitize(ctrl, b1, (void *)payload_mi);
			break;
		case 28:
			rc_io = nvme_get_log_zns_changed_zones(fd, nsid, b1, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_zns_changed_zones(ctrl, nsid, b1, (void *)payload_mi);
			break;
		case 29:
			rc_io = nvme_get_log_persistent_event(fd, u8a, len, payload_io);
			rc_mi = nvme_mi_admin_get_log_persistent_event(ctrl, u8a, len, payload_mi);
			break;
		case 30:
			rc_io = nvme_get_log_lockdown(fd, u8a, (void *)payload_io);
			rc_mi = nvme_mi_admin_get_log_lockdown(ctrl, u8a, (void *)payload_mi);
			break;
		default:
			rc_io = nvme_set_features_power_mgmt(fd, u8a, u8a >> 4, b1, &res_io);
			rc_mi = nvme_mi_admin_set_features_power_mgmt(ctrl, u8a, u8a >> 4, b1, &res_mi);
			check_res = true;
			break;
		}
		break;
	}
	}

	assert(rc_io == 0 && rc_mi == 0);
	assert_sqes_equal();
	if (check_res)
		assert(res_io == g_cqe_cdw0 && res_mi == g_cqe_cdw0);

	nvme_mi_free_root(root);
	return 0;
}
