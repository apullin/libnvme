// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Coverage-gap closing fuzzer targeting all functions identified at 0%
 * coverage by llvm-cov across linux.c (TLS compat/keyring), util.c (status,
 * feature lengths, iface matching, range initializers), mi.c (admin_xfer,
 * admin_passthru, mi_xfer, control, config), and tree.c (nvme_bytes_to_lba).
 */

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <keyutils.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libnvme.h"
#include "libnvme-mi.h"
#include "nvme/private.h"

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

static void bs_cstr(char *dst, size_t max_len)
{
	size_t n = u8() % max_len;
	for (size_t i = 0; i < n; i++) {
		uint8_t c = u8();
		dst[i] = (c >= 0x20 && c <= 0x7e) ? (char)c : 'a';
	}
	dst[n] = '\0';
}

/* Mock keyutils syscalls so keyring/TLS insertion, scan, read, revoke run in-process */
key_serial_t find_key_by_type_and_desc(const char *type, const char *desc,
				       key_serial_t destringid)
{
	(void)type;
	(void)desc;
	(void)destringid;
	return (u8() & 7) ? 12345 : -1;
}

long keyctl_search(key_serial_t ringid, const char *type,
		   const char *description, key_serial_t destringid)
{
	(void)ringid;
	(void)type;
	(void)description;
	(void)destringid;
	return (u8() & 3) ? 67890 : -1;
}

long keyctl_link(key_serial_t id, key_serial_t ringid)
{
	(void)id;
	(void)ringid;
	return (u8() & 0xf) ? 0 : -1;
}

long keyctl_revoke(key_serial_t id)
{
	(void)id;
	return (u8() & 0xf) ? 0 : -1;
}

key_serial_t add_key(const char *type, const char *description,
		     const void *payload, size_t plen, key_serial_t ringid)
{
	(void)type;
	(void)description;
	(void)ringid;
	if (payload && plen > 0) {
		volatile uint8_t b = ((const uint8_t *)payload)[0] ^
				     ((const uint8_t *)payload)[plen - 1];
		(void)b;
	}
	return (u8() & 7) ? 22222 : -1;
}

int keyctl_describe_alloc(key_serial_t id, char **buffer)
{
	(void)id;
	if ((u8() & 3) == 0)
		return -1;
	char tmp[160];
	if (u8() & 1) {
		snprintf(tmp, sizeof(tmp),
			 "psk;0;0;3f010000;NVMe%d%c%02d nqn.host nqn.sub",
			 u8() % 3, (u8() & 1) ? 'R' : 'G', u8() % 4);
	} else {
		bs_cstr(tmp, sizeof(tmp));
	}
	*buffer = strdup(tmp);
	return *buffer ? (int)strlen(*buffer) : -1;
}

int keyctl_read_alloc(key_serial_t id, void **buffer)
{
	(void)id;
	if ((u8() & 3) == 0)
		return -1;
	int n = (u8() % 64) + 1;
	*buffer = calloc(1, (size_t)n);
	return *buffer ? n : -1;
}

int recursive_key_scan(key_serial_t parent, recursive_key_scanner_t func, void *data)
{
	int count = u8() % 4;
	int total = 0;
	for (int i = 0; i < count; i++) {
		char desc[160];
		if (u8() & 1) {
			snprintf(desc, sizeof(desc),
				 "psk;1000;1000;3f010000;NVMe1R0%d host subsys",
				 (u8() % 2) + 1);
		} else {
			bs_cstr(desc, sizeof(desc));
		}
		total += func(parent, 100 + i, desc, (int)strlen(desc), data);
	}
	return total;
}

/* Mock passthru + MI transport */
int nvme_submit_passthru(int fd, unsigned long ioctl_cmd,
			 struct nvme_passthru_cmd *cmd, __u32 *result)
{
	(void)fd;
	(void)ioctl_cmd;
	if (cmd->addr && cmd->data_len)
		memset((void *)(uintptr_t)cmd->addr, 0, cmd->data_len);
	if (result)
		*result = 0;
	return 0;
}

static int mock_mi_submit(struct nvme_mi_ep *ep,
			  struct nvme_mi_req *req,
			  struct nvme_mi_resp *resp)
{
	(void)ep;
	if ((u8() & 0xf) == 0) {
		errno = EIO;
		return -1;
	}
	if (resp->hdr && resp->hdr_len >= sizeof(struct nvme_mi_msg_resp)) {
		memset(resp->hdr, 0, resp->hdr_len);
		resp->hdr->type = NVME_MI_MSGTYPE_NVME;
		resp->hdr->nmp = (NVME_MI_ROR_RSP << 7) | (req->hdr->nmp & 0x7f);
	}
	if (resp->data && resp->data_len > 0)
		memset(resp->data, 0x42, resp->data_len);
	return 0;
}

static const struct nvme_mi_transport cov_mi_transport = {
	.name = "cov-mi",
	.mic_enabled = false,
	.submit = mock_mi_submit,
};

static void scan_keys_cb(long keyring, long key,
			 char *desc, int desc_len, void *data)
{
	(void)keyring;
	(void)key;
	(void)data;
	if (desc && desc_len > 0) {
		volatile char c = desc[0] ^ desc[desc_len - 1];
		(void)c;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4 || size > 16 * 1024)
		return 0;

	g_bs.data = data;
	g_bs.size = size;
	g_bs.pos = 0;

	uint8_t group = u8() % 4;
	if (group == 0) {
		/* TLS key identity (standard & compat) + keyring helpers */
		char hnqn[280], snqn[280];
		bs_cstr(hnqn, sizeof(hnqn));
		bs_cstr(snqn, sizeof(snqn));
		int ver = (u8() & 3) ? (u8() & 1) : (int)(int8_t)u8();
		int hmac = (u8() & 3) ? (u8() % 3) : (int)(int8_t)u8();
		int klen = (u8() % 3 == 0) ? 32 : ((u8() & 1) ? 48 : (int)(int8_t)u8());
		unsigned char kbuf[128] = {0};
		int alloc_klen = (klen > 0 && klen <= 128) ? klen : 32;
		for (int i = 0; i < alloc_klen; i++)
			kbuf[i] = u8();

		unsigned char *kptr = (u8() & 0xf) ? kbuf : NULL;
		char *id1 = nvme_generate_tls_key_identity(
			(u8() & 0xf) ? hnqn : NULL,
			(u8() & 0xf) ? snqn : NULL,
			ver, hmac, kptr, klen);
		free(id1);

		char *id2 = nvme_generate_tls_key_identity_compat(
			(u8() & 0xf) ? hnqn : NULL,
			(u8() & 0xf) ? snqn : NULL,
			ver, hmac, kptr, klen);
		free(id2);

		(void)nvme_insert_tls_key_versioned(".nvme", "psk", hnqn, snqn, ver, hmac, kptr, klen);
		(void)nvme_insert_tls_key_compat(".nvme", "psk", hnqn, snqn, ver, hmac, kptr, klen);
		(void)nvme_scan_tls_keys(".nvme", scan_keys_cb, NULL);
		char *desc = nvme_describe_key_serial(123);
		free(desc);
		int rlen = 0;
		unsigned char *rk = nvme_read_key(123, 456, (u8() & 7) ? &rlen : NULL);
		free(rk);
		(void)nvme_revoke_tls_key(".nvme", "psk", "NVMe0R01 h s");

		char *exp = nvme_export_tls_key(kptr, alloc_klen);
		if (exp) {
			int imp_len = 0;
			unsigned int imp_hmac = 0;
			unsigned char *imp = nvme_import_tls_key(exp, &imp_len, &imp_hmac);
			free(imp);
			free(exp);
		}
	} else if (group == 1) {
		/* util.c: status/errno/feature-length/iface/range helpers */
		__u16 st = u16();
		bool fab = u8() & 1;
		(void)nvme_status_to_errno(st, fab);
		(void)nvme_status_to_string(st, fab);
		(void)nvme_errno_to_string((int)u16());
		(void)nvme_get_version(u8() % 4);

		__u32 flen = 0;
		(void)nvme_get_feature_length(u8(), u32(), &flen);
		(void)nvme_get_feature_length2(u8(), u32(), u8() & 3, &flen);
		(void)nvme_get_directive_receive_length(u8(), u8(), &flen);

		struct nvme_copy_range cr[2] = {0};
		struct nvme_copy_range_f1 cr1[2] = {0};
		struct nvme_copy_range_f2 cr2[2] = {0};
		struct nvme_copy_range_f3 cr3[2] = {0};
		__u32 snsids[2] = { 1, 2 };
		__u16 sopts[2] = { 0, 1 };
		__u16 nlbs[2] = { u16(), u16() };
		__u64 slbas[2] = { u32(), u32() };
		__u32 ilbrts[2] = { u32(), u32() };
		__u64 ilbrts64[2] = { u32(), u32() };
		__u32 elbatms[2] = { u16(), u16() };
		__u32 elbats[2] = { u16(), u16() };
		nvme_init_copy_range(cr, nlbs, slbas, ilbrts, elbatms, elbats, 2);
		nvme_init_copy_range_f1(cr1, nlbs, slbas, ilbrts64, elbatms, elbats, 2);
		nvme_init_copy_range_f2(cr2, snsids, nlbs, slbas, sopts, ilbrts, elbatms, elbats, 2);
		nvme_init_copy_range_f3(cr3, snsids, nlbs, slbas, sopts, ilbrts64, elbatms, elbats, 2);

		struct nvme_dsm_range dsm[2] = {0};
		__u32 ctxs[2] = { u32(), u32() };
		__u32 llbas[2] = { u32(), u32() };
		nvme_init_dsm_range(dsm, ctxs, llbas, slbas, 2);

		struct nvme_ctrl_list clist = {0};
		__u16 cids[2] = { u16(), u16() };
		nvme_init_ctrl_list(&clist, 2, cids);
		(void)nvme_namespace_attach_ctrls(99, 1, 2, cids);
		(void)nvme_namespace_detach_ctrls(99, 1, 2, cids);

		struct nvme_id_uuid_list uuid_list = {0};
		unsigned char target_uuid[NVME_UUID_LEN] = {0};
		for (int i = 0; i < NVME_UUID_LEN; i++) {
			uuid_list.entry[0].uuid[i] = u8();
			target_uuid[i] = u8();
		}
		(void)nvme_uuid_find(&uuid_list, target_uuid);
		(void)nvme_uuid_find(&uuid_list, uuid_list.entry[0].uuid);

		(void)nvmf_adrfam_str(u8());
		(void)nvmf_subtype_str(u8());
		(void)nvmf_eflags_str(u16());
		(void)nvmf_prtype_str(u8());
		(void)nvmf_qptype_str(u8());
		(void)nvmf_cms_str(u8());

		struct nvme_telemetry_log *tlog = NULL;
		size_t tsz = 0;
		if (nvme_get_ctrl_telemetry(99, false, &tlog, (u8() % 4) + 1, &tsz) == 0)
			free(tlog);
		tlog = NULL;
		if (nvme_get_host_telemetry(99, &tlog, (u8() % 4) + 1, &tsz) == 0)
			free(tlog);

		/* Fake ifaddrs list for nvme_iface_matching_addr / primary_addr_matches */
		struct sockaddr_in sin = { .sin_family = AF_INET };
		sin.sin_addr.s_addr = htonl(0x7f000001u);
		struct ifaddrs ifa = {
			.ifa_next = NULL,
			.ifa_name = "lo0",
			.ifa_addr = (struct sockaddr *)&sin,
		};
		char addr_s[64];
		bs_cstr(addr_s, sizeof(addr_s));
		(void)nvme_iface_matching_addr(&ifa, (u8() & 1) ? "127.0.0.1" : addr_s);
		(void)nvme_iface_primary_addr_matches(&ifa, "lo0", (u8() & 1) ? "127.0.0.1" : addr_s);
	} else if (group == 2) {
		/* mi.c: admin_xfer, admin_passthru, mi_xfer, control, config, status */
		nvme_root_t mr = nvme_mi_create_root(NULL, -1);
		if (mr) {
			nvme_mi_set_probe_enabled(mr, false);
			struct nvme_mi_ep *ep = nvme_mi_init_ep(mr);
			if (ep) {
				ep->transport = &cov_mi_transport;
				ep->quirks_probed = true;
				(void)nvme_mi_set_csi(ep, u8());
				__u16 cpsr = 0;
				(void)nvme_mi_control(ep, u8(), u16(), &cpsr);
				__u32 cfg_val = 0;
				(void)nvme_mi_mi_config_get(ep, u32(), u32(), &cfg_val);
				(void)nvme_mi_mi_config_set(ep, u32(), u32());
				(void)nvme_mi_status_to_string(u16());

				nvme_mi_ctrl_t ctrl = nvme_mi_init_ctrl(ep, u16());
				if (ctrl) {
					uint8_t req_buf[sizeof(struct nvme_mi_admin_req_hdr) + 64] = {0};
					uint8_t resp_buf[sizeof(struct nvme_mi_admin_resp_hdr) + 64] = {0};
					size_t req_sz = (u8() % 5) * 4;
					size_t resp_sz = (u8() % 5) * 4;
					off_t roff = (off_t)(int8_t)u8() * 4;
					(void)nvme_mi_admin_xfer(
						ctrl, (void *)req_buf, req_sz,
						(void *)resp_buf, roff, &resp_sz);

					uint8_t pdata[128] = {0};
					__u32 pres = 0;
					__u32 pdlen = (u8() % 9) * 16;
					(void)nvme_mi_admin_admin_passthru(
						ctrl, u8(), u8(), u16(), u32(),
						u32(), u32(), u32(), u32(), u32(),
						u32(), u32(), u32(), pdlen,
						(u8() & 3) ? pdata : NULL,
						0, NULL, u8(), &pres);
					nvme_mi_close_ctrl(ctrl);
				}
			}
			nvme_mi_free_root(mr);
		}
	} else {
		/* tree.c: nvme_bytes_to_lba via nvme_ns_read/write/verify/zeros */
		struct nvme_ns ns = {0};
		ns.fd = 99;
		ns.nsid = 1;
		ns.lba_shift = (u8() % 13) + 9; /* 512B .. 2MiB */
		ns.lba_size = 1 << ns.lba_shift;
		uint8_t iobuf[4096] = {0};
		off_t off = (off_t)(int16_t)u16() * 512;
		size_t cnt = (size_t)u16() * 512;
		if (cnt <= sizeof(iobuf)) {
			(void)nvme_ns_read(&ns, iobuf, off, cnt);
			(void)nvme_ns_write(&ns, iobuf, off, cnt);
			(void)nvme_ns_compare(&ns, iobuf, off, cnt);
		}
		(void)nvme_ns_verify(&ns, off, cnt);
		(void)nvme_ns_write_zeros(&ns, off, cnt);
		(void)nvme_ns_write_uncorrectable(&ns, off, cnt);
	}
	return 0;
}
