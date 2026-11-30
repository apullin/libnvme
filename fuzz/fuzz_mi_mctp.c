// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Structure-aware / MIC-fixing libFuzzer harness for libnvme-mi over MCTP.
 * Uses __nvme_mi_mctp_set_ops() to simulate an untrusted MCTP endpoint whose
 * responses have valid NVMe-MI CRC32C MICs (~nvme_mi_crc32_update), allowing
 * the fuzzer to penetrate deep into MI/Admin/AEM/MPR state machines.
 */

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <ccan/endian/endian.h>

#if HAVE_LINUX_MCTP_H
#include <linux/mctp.h>
#else
#include "nvme/mi-mctp-compat.h"
#endif

#include "libnvme-mi.h"
#include "nvme/private.h"

#define MOCK_EID 8

struct fuzz_stream {
	const uint8_t *data;
	size_t size;
	size_t pos;
	uint8_t last_req_nmp;
	int cmd_sd;
	int aem_sd;
};

static struct fuzz_stream g_stream;

static uint8_t consume_u8(struct fuzz_stream *s)
{
	if (s->pos >= s->size)
		return 0;
	return s->data[s->pos++];
}

static uint16_t consume_u16(struct fuzz_stream *s)
{
	uint16_t lo = consume_u8(s);
	uint16_t hi = consume_u8(s);
	return (uint16_t)(lo | (hi << 8));
}

static int mock_msg_socket(void)
{
	g_stream.cmd_sd = dup(STDERR_FILENO);
	return g_stream.cmd_sd;
}

static int mock_aem_socket(__u8 eid, unsigned int network)
{
	(void)eid;
	(void)network;
	g_stream.aem_sd = dup(STDERR_FILENO);
	return g_stream.aem_sd;
}

static ssize_t mock_sendmsg(int sd, const struct msghdr *msg, int flags)
{
	(void)sd;
	(void)flags;
	ssize_t total = 0;

	if (msg->msg_iovlen > 0 && msg->msg_iov[0].iov_len >= 1) {
		const uint8_t *hdr_after_type = msg->msg_iov[0].iov_base;
		g_stream.last_req_nmp = hdr_after_type[0];
	}
	for (size_t i = 0; i < msg->msg_iovlen; i++)
		total += (ssize_t)msg->msg_iov[i].iov_len;

	return total;
}

static ssize_t mock_recvmsg(int sd, struct msghdr *msg, int flags)
{
	if (flags & MSG_TRUNC)
		return 0;

	if (g_stream.pos >= g_stream.size) {
		errno = EAGAIN;
		return -1;
	}

	uint8_t mode = consume_u8(&g_stream);
	uint16_t payload_len = consume_u16(&g_stream) % 4120;
	size_t rem = g_stream.size - g_stream.pos;
	if (payload_len > rem)
		payload_len = (uint16_t)rem;

	uint8_t wire[4200];
	memset(wire, 0, sizeof(wire));
	wire[0] = (NVME_MI_MSGTYPE_NVME | 0x80);

	size_t body_len = payload_len;
	if ((mode & 0x10) == 0 && body_len < 7)
		body_len = 7;

	if (payload_len > 0) {
		memcpy(wire + 1, g_stream.data + g_stream.pos, payload_len);
		g_stream.pos += payload_len;
	}

	if (sd == g_stream.aem_sd) {
		if ((mode & 3) != 0)
			wire[1] = (NVME_MI_MT_AE << 3);
	} else {
		if ((mode & 3) != 0)
			wire[1] = (wire[1] & ~0x81u) | (NVME_MI_ROR_RSP << 7) |
				  (g_stream.last_req_nmp & 0x1u);
	}

	size_t msg_without_mic = 1 + body_len;
	if ((mode & 7) != 0) {
		__u32 crc = ~nvme_mi_crc32_update(0xffffffffu, wire, msg_without_mic);
		__le32 mic_le = cpu_to_le32(crc);
		memcpy(wire + msg_without_mic, &mic_le, sizeof(mic_le));
	}
	size_t total_wire = msg_without_mic + 4;

	if (msg->msg_name && msg->msg_namelen >= sizeof(struct sockaddr_mctp)) {
		struct sockaddr_mctp *src = msg->msg_name;
		memset(src, 0, sizeof(*src));
		src->smctp_family = AF_MCTP;
		src->smctp_addr.s_addr = MOCK_EID;
		msg->msg_namelen = sizeof(*src);
	}

	size_t to_copy = total_wire - 1;
	size_t copied = 0;
	for (size_t i = 0; i < msg->msg_iovlen && copied < to_copy; i++) {
		size_t chunk = msg->msg_iov[i].iov_len;
		if (chunk > to_copy - copied)
			chunk = to_copy - copied;
		memcpy(msg->msg_iov[i].iov_base, wire + 1 + copied, chunk);
		copied += chunk;
	}

	return (ssize_t)to_copy;
}

static int mock_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	(void)timeout;
	if (g_stream.pos >= g_stream.size)
		return 0;
	for (nfds_t i = 0; i < nfds; i++)
		fds[i].revents = POLLIN;
	return (int)nfds;
}

static int mock_ioctl_tag(int sd, unsigned long req, struct mctp_ioc_tag_ctl *ctl)
{
	(void)sd;
	(void)req;
	(void)ctl;
	return -1;
}

static enum nvme_mi_aem_handler_next_action fuzz_aem_cb(
	nvme_mi_ep_t ep, size_t num_events, void *userdata)
{
	(void)num_events;
	(void)userdata;
	for (;;) {
		struct nvme_mi_event *ev = nvme_mi_aem_get_next_event(ep);
		if (!ev)
			break;
		if (ev->spec_info && ev->spec_info_len > 0) {
			volatile uint8_t x = ((const uint8_t *)ev->spec_info)[0];
			(void)x;
		}
		if (ev->vend_spec_info && ev->vend_spec_info_len > 0) {
			volatile uint8_t y = ((const uint8_t *)ev->vend_spec_info)[0];
			(void)y;
		}
	}
	return NVME_MI_AEM_HNA_ACK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4 || size > 64 * 1024)
		return 0;

	static const struct __mi_mctp_socket_ops fuzz_ops = {
		.msg_socket = mock_msg_socket,
		.aem_socket = mock_aem_socket,
		.sendmsg = mock_sendmsg,
		.recvmsg = mock_recvmsg,
		.poll = mock_poll,
		.ioctl_tag = mock_ioctl_tag,
	};
	__nvme_mi_mctp_set_ops(&fuzz_ops);

	g_stream.data = data;
	g_stream.size = size;
	g_stream.pos = 0;
	g_stream.last_req_nmp = 0;
	g_stream.cmd_sd = -1;
	g_stream.aem_sd = -1;

	uint8_t op_selector = consume_u8(&g_stream);

	nvme_root_t root = nvme_mi_create_root(NULL, -1);
	if (!root)
		return 0;
	nvme_mi_set_probe_enabled(root, (op_selector & 0x80) != 0);

	nvme_mi_ep_t ep = nvme_mi_open_mctp(root, 1, MOCK_EID);
	if (!ep) {
		nvme_mi_free_root(root);
		return 0;
	}
	nvme_mi_ep_set_mprt_max(ep, 1);
	nvme_mi_ep_set_timeout(ep, 1);

	switch (op_selector & 0x7) {
	case 0:
		(void)nvme_mi_scan_ep(ep, true);
		break;
	case 1: {
		struct nvme_mi_nvm_ss_health_status sshs;
		(void)nvme_mi_mi_subsystem_health_status_poll(ep, false, &sshs);
		break;
	}
	case 2: {
		struct nvme_mi_ctrl_health_status chs[8];
		unsigned int count = 8;
		(void)nvme_mi_mi_controller_health_status_poll(ep, 0, false, 0, 0, chs, &count);
		break;
	}
	case 3: {
		struct nvme_mi_aem_config cfg;
		memset(&cfg, 0, sizeof(cfg));
		cfg.aem_handler = fuzz_aem_cb;
		for (int i = 0; i < 16; i++)
			cfg.enabled_map.enabled[i] = true;
		if (nvme_mi_aem_enable(ep, &cfg, NULL) == 0) {
			(void)nvme_mi_aem_process(ep, NULL);
			(void)nvme_mi_aem_disable(ep);
		}
		break;
	}
	case 4: {
		struct nvme_mi_aem_enabled_map map;
		(void)nvme_mi_aem_get_enabled(ep, &map);
		break;
	}
	case 5: {
		char *desc = nvme_mi_endpoint_desc(ep);
		free(desc);
		struct nvme_mi_read_nvm_ss_info ssi;
		(void)nvme_mi_mi_read_mi_data_subsys(ep, &ssi);
		struct nvme_mi_read_port_info pi;
		(void)nvme_mi_mi_read_mi_data_port(ep, 0, &pi);
		struct nvme_mi_read_ctrl_info ci;
		(void)nvme_mi_mi_read_mi_data_ctrl(ep, 0, &ci);
		break;
	}
	default: {
		nvme_mi_ctrl_t ctrl = nvme_mi_init_ctrl(ep, 1);
		if (ctrl) {
			__u32 ana_len = 512;
			struct nvme_ana_log *ana = calloc(1, ana_len);
			if (ana) {
				(void)nvme_mi_admin_get_ana_log_atomic(
					ctrl, false, false, 2, ana, &ana_len);
				free(ana);
			}
			struct nvme_id_ctrl id;
			(void)nvme_mi_admin_identify_ctrl(ctrl, &id);
			nvme_mi_close_ctrl(ctrl);
		}
		break;
	}
	}

	nvme_mi_free_root(root);
	return 0;
}
