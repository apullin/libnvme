// SPDX-License-Identifier: LGPL-2.1-or-later
// WRAP: -Wl,--wrap=json_object_to_fd,--wrap=fseek,--wrap=fread,--wrap=getifaddrs,--wrap=io_uring_get_probe,--wrap=ioctl
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <json.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#include <ccan/endian/endian.h>
#include <libnvme.h>
#include <libnvme-mi.h>
#include "nvme/private.h"

extern int __real_json_object_to_fd(int fd, struct json_object *obj, int flags);
extern int __real_fseek(FILE *stream, long offset, int whence);
extern size_t __real_fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
extern int __real_getifaddrs(struct ifaddrs **ifap);
extern int __real_ioctl(int fd, unsigned long req, ...);

static int g_json_write_fail;
static int g_fseek_fail;
static int g_fread_short;
static int g_ifaddrs_fail;

void *__wrap_io_uring_get_probe(void)
{
	return NULL;
}

int __wrap_json_object_to_fd(int fd, struct json_object *obj, int flags)
{
	if (g_json_write_fail)
		return -1;
	return __real_json_object_to_fd(fd, obj, flags);
}

int __wrap_fseek(FILE *stream, long offset, int whence)
{
	if (g_fseek_fail) {
		errno = ESPIPE;
		return -1;
	}
	return __real_fseek(stream, offset, whence);
}

size_t __wrap_fread(void *ptr, size_t size, size_t nmemb, FILE *stream)
{
	if (g_fread_short && nmemb > 1)
		return 1;
	return __real_fread(ptr, size, nmemb, stream);
}

int __wrap_getifaddrs(struct ifaddrs **ifap)
{
	if (g_ifaddrs_fail) {
		errno = ENOMEM;
		return -1;
	}
	return __real_getifaddrs(ifap);
}

int __wrap_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	void *arg;

	(void)fd;
	va_start(ap, req);
	arg = va_arg(ap, void *);
	va_end(ap);

	if ((req == NVME_IOCTL_ADMIN_CMD || req == NVME_IOCTL_ADMIN64_CMD) && arg) {
		struct nvme_passthru_cmd64 *c64 = arg;
		struct nvme_passthru_cmd *c32 = arg;
		bool is64 = (req == NVME_IOCTL_ADMIN64_CMD);
		void *buf = (void *)(uintptr_t)(is64 ? c64->addr : c32->addr);
		__u32 len = is64 ? c64->data_len : c32->data_len;

		if (buf && len)
			memset(buf, 0, len);
		return 0;
	}
	return 0;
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

static void put_attr(const char *dir, const char *name, const char *val)
{
	char path[512], parent[512], *slash;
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

/* MI mock supporting nvme_mi_control, MIN_INTER_COMMAND_TIME, and AEM duplicate gen */
static int g_mi_logic_mode;
static uint8_t g_aem_gen = 5;

static int logic_mi_submit(struct nvme_mi_ep *ep, struct nvme_mi_req *req,
			   struct nvme_mi_resp *resp)
{
	(void)ep;
	if (resp->hdr && resp->hdr_len >= sizeof(struct nvme_mi_msg_hdr)) {
		memset(resp->hdr, 0, resp->hdr_len);
		resp->hdr->type = NVME_MI_MSGTYPE_NVME;
		resp->hdr->nmp = req && req->hdr
			? ((req->hdr->nmp & 0x7f) | (NVME_MI_ROR_RSP << 7))
			: ((NVME_MI_MT_MI << 3) | (NVME_MI_ROR_RSP << 7));
	}
	if (resp->data && resp->data_len)
		memset(resp->data, 0, resp->data_len);

	if (g_mi_logic_mode == 1) { /* short control_resp */
		resp->hdr_len = sizeof(struct nvme_mi_msg_hdr);
		return 0;
	}
	if (g_mi_logic_mode == 2) { /* non-zero control_resp->status */
		if (resp->hdr_len >= sizeof(struct nvme_mi_control_resp)) {
			struct nvme_mi_control_resp *cr = (void *)resp->hdr;
			cr->status = 2;
		}
		return 0;
	}
	if (g_mi_logic_mode == 3) { /* AEM config_get supported list */
		if (resp->data && resp->data_len >= sizeof(struct nvme_mi_aem_supported_list)) {
			struct nvme_mi_aem_supported_list *sl = resp->data;
			sl->hdr.numaes = 1;
			sl->hdr.aeslver = 0;
			sl->hdr.aest = cpu_to_le16(sizeof(*sl) + sizeof(struct nvme_mi_aem_supported_item));
			sl->hdr.aeslhl = sizeof(sl->hdr);
			if (resp->data_len >= sizeof(*sl) + sizeof(struct nvme_mi_aem_supported_item)) {
				struct nvme_mi_aem_supported_item *it =
					(void *)((uint8_t *)resp->data + sizeof(*sl));
				it->aesl = sizeof(*it);
				it->aesi = cpu_to_le16(1); /* event 0 enabled */
			}
			resp->data_len = sizeof(*sl) + sizeof(struct nvme_mi_aem_supported_item);
		}
		return 0;
	}
	return 0;
}

static int logic_aem_fd(struct nvme_mi_ep *ep)
{
	(void)ep;
	return 55;
}

static int logic_aem_purge(struct nvme_mi_ep *ep)
{
	(void)ep;
	return 0;
}

static int logic_aem_read(struct nvme_mi_ep *ep, struct nvme_mi_resp *resp)
{
	(void)ep;
	if (resp->hdr && resp->hdr_len >= sizeof(struct nvme_mi_msg_hdr)) {
		memset(resp->hdr, 0, resp->hdr_len);
		resp->hdr->type = NVME_MI_MSGTYPE_NVME;
		resp->hdr->nmp = (NVME_MI_MT_AE << 3); /* ROR=0 request from endpoint */
	}
	if (resp->data && resp->data_len >= sizeof(struct nvme_mi_aem_occ_list_hdr) + sizeof(struct nvme_mi_aem_occ_data)) {
		struct nvme_mi_aem_occ_list_hdr *oh = resp->data;
		struct nvme_mi_aem_occ_data *od = (void *)(oh + 1);
		uint32_t tot = sizeof(*oh) + sizeof(*od);

		memset(resp->data, 0, tot);
		oh->numaeo = 1;
		oh->aelver = 0;
		oh->aeolhl = sizeof(*oh);
		oh->aemti = (uint8_t)(g_aem_gen << 3); /* same generation on 2nd call -> duplicate! */
		nvme_mi_aem_aeolli_set_aeoltl(oh, tot);
		od->aelhlen = sizeof(*od);
		resp->data_len = tot;
	}
	return 0;
}

static const struct nvme_mi_transport logic_mi_tr = {
	.name = "logic-mi",
	.mic_enabled = false,
	.submit = logic_mi_submit,
	.aem_fd = logic_aem_fd,
	.aem_read = logic_aem_read,
	.aem_purge = logic_aem_purge,
};

static enum nvme_mi_aem_handler_next_action logic_aem_cb(nvme_mi_ep_t ep,
							 size_t num_events,
							 void *userdata)
{
	(void)ep;
	(void)num_events;
	(void)userdata;
	(void)nvme_mi_aem_get_next_event(ep);
	return NVME_MI_AEM_HNA_NONE;
}

static void sweep_mi_logic(void)
{
	FILE *fp = fopen("/dev/null", "we");
	nvme_root_t mr = nvme_mi_create_root(fp, LOG_DEBUG);
	nvme_mi_ep_t ep = nvme_mi_init_ep(mr);
	__u16 cpsr = 0;
	struct nvme_mi_aem_config acfg = {
		.aem_handler = logic_aem_cb, .aemd = 1, .aerd = 1,
	};

	ep->transport = &logic_mi_tr;
	ep->quirks = NVME_QUIRK_MIN_INTER_COMMAND_TIME;
	ep->inter_command_us = 2000;

	/* Two consecutive commands trigger record_resp_time + insert_delay */
	g_mi_logic_mode = 0;
	(void)nvme_mi_control(ep, nvme_mi_control_opcode_pause, 0, &cpsr);
	(void)nvme_mi_control(ep, nvme_mi_control_opcode_resume, 0, &cpsr);

	g_mi_logic_mode = 1;
	(void)nvme_mi_control(ep, nvme_mi_control_opcode_pause, 0, &cpsr);
	g_mi_logic_mode = 2;
	(void)nvme_mi_control(ep, nvme_mi_control_opcode_pause, 0, &cpsr);

	/* Enable AEM + get_fd + process twice with identical generation number */
	acfg.enabled_map.enabled[0] = true;
	g_mi_logic_mode = 3;
	if (nvme_mi_aem_enable(ep, &acfg, NULL) == 0) {
		(void)nvme_mi_aem_get_fd(ep);
		g_mi_logic_mode = 0;
		(void)nvme_mi_aem_process(ep, NULL);
		(void)nvme_mi_aem_process(ep, NULL); /* duplicate generation number! */
		(void)nvme_mi_aem_disable(ep);
	}

	nvme_mi_free_root(mr);
	if (fp)
		fclose(fp);
}

static void sweep_nbft_logic(const char *tmp)
{
	struct nbft_info *nbft = NULL;
	char p[512];
	FILE *in = fopen("test/nbft/tables/NBFT-static-ipv4", "rb");

	/* fseek failure & short fread on real NBFT file */
	g_fseek_fail = 1;
	(void)nvme_nbft_read(&nbft, "test/nbft/tables/NBFT-static-ipv4");
	g_fseek_fail = 0;

	g_fread_short = 1;
	(void)nvme_nbft_read(&nbft, "test/nbft/tables/NBFT-static-ipv4");
	g_fread_short = 0;

	/* Patch a real valid NBFT table in memory to add 2 out-of-order security
	 * descriptors + unknown HFI trtype ("invalid") + 0-length heap obj */
	if (in) {
		unsigned char buf[2048];
		size_t n;

		memset(buf, 0, sizeof(buf));
		n = __real_fread(buf, 1, 1500, in);
		fclose(in);
		if (n >= sizeof(struct nbft_header) + sizeof(struct nbft_control)) {
			struct nbft_header *hdr = (void *)buf;
			struct nbft_control *ctl = (void *)(buf + sizeof(*hdr));
			uint32_t sec_off = (uint32_t)n;
			struct nbft_security *s0 = (void *)(buf + sec_off);
			struct nbft_security *s1 = s0 + 1;
			uint32_t new_len = sec_off + 2 * (uint32_t)sizeof(*s0);
			uint8_t sum = 0;
			int fd;

			hdr->length = cpu_to_le32(new_len);
			ctl->seco = cpu_to_le32(sec_off);
			ctl->secl = cpu_to_le16(sizeof(*s0));
			ctl->num_sec = 2;
			s0->structure_id = NBFT_DESC_SECURITY;
			s0->index = 2;
			s0->flags = NBFT_SECURITY_VALID;
			s1->structure_id = NBFT_DESC_SECURITY;
			s1->index = 1;
			s1->flags = NBFT_SECURITY_VALID;

			if (le32_to_cpu(ctl->hfio) + sizeof(struct nbft_hfi) <= sec_off) {
				struct nbft_hfi *hfi = (void *)(buf + le32_to_cpu(ctl->hfio));
				hfi->trtype = 99; /* default: "invalid" */
			}
			if (le32_to_cpu(ctl->ssnso) + sizeof(struct nbft_ssns) <= sec_off) {
				struct nbft_ssns *ss = (void *)(buf + le32_to_cpu(ctl->ssnso));
				ss->security_desc_index = 1; /* matches s1 after skipping s0! */
			}

			hdr->checksum = 0;
			for (size_t i = 0; i < new_len; i++)
				sum = (uint8_t)(sum + buf[i]);
			hdr->checksum = (uint8_t)(0 - sum);

			snprintf(p, sizeof(p), "%s/patched.nbft", tmp);
			fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
			if (fd >= 0) {
				(void)write(fd, buf, new_len);
				close(fd);
			}
			if (nvme_nbft_read(&nbft, p) == 0)
				nvme_nbft_free(nbft);
		}
	}
}

static void sweep_tree_fabrics_json_logic(const char *tmp)
{
	char p1[512], p2[512], sl[512], jcfg[512];
	FILE *fp = fopen("/dev/null", "we");
	int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
	nvme_root_t r;
	nvme_host_t h;
	nvme_subsystem_t s;
	nvme_ctrl_t c;
	nvme_ns_t n;

	/* Valid /proc/device-tree/ibm,partition-uuid (36 chars + \n = 37 == NVME_UUID_LEN_STRING!) */
	snprintf(p1, sizeof(p1), "%s/proc/device-tree", tmp);
	mkdir_p(p1);
	put_attr(p1, "ibm,partition-uuid", "11111111-2222-3333-4444-555555555555\n");
	free(nvmf_hostid_generate());

	/* Comma in hostnqn file/env replacement */
	setenv("NVMF_HOSTNQN", "nqn.2014-08.org.nvmexpress:uuid,11111111-2222-3333-4444-555555555555", 1);
	free(nvmf_hostnqn_from_file());
	unsetenv("NVMF_HOSTNQN");

	/* Build sysfs with tls_mode="tls" on nvme0 and tls_mode="concat" on nvme1 + delete_controller */
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme-subsystem", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/block", tmp);
	mkdir_p(p1);

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0", tmp);
	mkdir_p(p1);
	put_attr(p1, "subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\n");

	for (int i = 0; i < 2; i++) {
		char cname[16];
		snprintf(cname, sizeof(cname), "nvme%d", i);
		snprintf(p2, sizeof(p2), "%s/sys/devices/%s", tmp, cname);
		mkdir_p(p2);
		put_attr(p2, "transport", "tcp\n");
		put_attr(p2, "address", "traddr=127.0.0.1,trsvcid=4420,host_iface=lo\n");
		put_attr(p2, "tls_mode", i == 0 ? "tls\n" : "concat\n");
		put_attr(p2, "delete_controller", "");
		snprintf(sl, sizeof(sl), "%s/%s", p1, cname);
		(void)symlink(p2, sl);
		snprintf(sl, sizeof(sl), "%s/subsystem", p2);
		(void)symlink(p1, sl);
		snprintf(sl, sizeof(sl), "%s/sys/class/nvme/%s", tmp, cname);
		(void)symlink(p2, sl);
	}
	snprintf(sl, sizeof(sl), "%s/sys/class/nvme-subsystem/nvme-subsys0", tmp);
	(void)symlink(p1, sl);

	snprintf(p2, sizeof(p2), "%s/sys/devices/nvme-subsys0/nvme0n1", tmp);
	mkdir_p(p2);
	put_attr(p2, "nsid", "1\n");
	put_attr(p2, "size", "8\n");
	put_attr(p2, "csi", "0\n");
	put_attr(p2, "nuse", "4\n");
	put_attr(p2, "metadata_bytes", "0\n");
	put_attr(p2, "queue/logical_block_size", "512\n");
	snprintf(sl, sizeof(sl), "%s/sys/block/nvme0n1", tmp);
	(void)symlink(p2, sl);

	r = nvme_create_root(fp, LOG_DEBUG);
	(void)nvme_scan_topology(r, NULL, NULL);

	/* Exercise hostid_from_hostnqn without uuid:, streq0(NULL, NULL), getifaddrs fail, disconnect & release_fd */
	{
		char *hid = NULL, *hnqn = NULL;
		(void)nvme_host_get_ids(r, "nqn.2014-08.com.example:nouuid", NULL, &hnqn, &hid);
		free(hid);
		free(hnqn);
	}

	nvme_for_each_host(r, h) {
		nvme_for_each_subsystem(h, s) {
			g_ifaddrs_fail = 1;
			(void)nvme_lookup_ctrl(s, "tcp", "127.0.0.1", NULL, NULL, NULL, NULL);
			g_ifaddrs_fail = 0;

			nvme_subsystem_for_each_ns(s, n) {
				n->fd = dup(STDERR_FILENO);
				nvme_ns_release_fd(n);
			}
			nvme_subsystem_for_each_ctrl(s, c) {
				if (nvme_ctrl_get_name(c) &&
				    !strcmp(nvme_ctrl_get_name(c), "nvme1")) {
					(void)nvmf_is_registration_supported(c); /* dctype == NULL */
					c->fd = dup(STDERR_FILENO);
					(void)nvme_disconnect_ctrl(c);
					break;
				}
			}
		}
	}

	/* JSON write error handling (lines 484-489 & 765-769) + host_iface dump (line 522) */
	snprintf(jcfg, sizeof(jcfg), "%s/fail.json", tmp);
	free(r->config_file);
	r->config_file = strdup(jcfg);
	r->modified = true;
	if (devnull >= 0) {
		int saved = dup(STDOUT_FILENO);
		dup2(devnull, STDOUT_FILENO);
		(void)nvme_dump_tree(r); /* hits ctrl host_iface line 522 */
		g_json_write_fail = 1;
		(void)nvme_update_config(r);
		(void)nvme_dump_tree(r);
		g_json_write_fail = 0;
		if (saved >= 0) {
			dup2(saved, STDOUT_FILENO);
			close(saved);
		}
	}

	nvme_free_tree(r);
	if (devnull >= 0)
		close(devnull);
	if (fp)
		fclose(fp);
}

int main(int argc, char **argv, char **envp)
{
	char tmp[] = "/tmp/nvme-cov-logic-XXXXXX";

	/* Subprocess to test short ibm,partition-uuid -> -ENXIO before static path cache */
	if (!getenv("COV_LOGIC_SUB")) {
		pid_t pid = fork();
		if (pid == 0) {
			setenv("COV_LOGIC_SUB", "1", 1);
			execve(argv[0], argv, environ ? environ : envp);
			_exit(1);
		} else if (pid > 0) {
			int st = 0;
			(void)waitpid(pid, &st, 0);
		}
	} else {
		if (mkdtemp(tmp)) {
			char d[512];
			setenv("LIBNVME_SYSFS_PATH", tmp, 1);
			snprintf(d, sizeof(d), "%s/proc/device-tree", tmp);
			mkdir_p(d);
			put_attr(d, "ibm,partition-uuid", "short\n");
			free(nvmf_hostid_generate());
		}
		return 0;
	}

	if (!mkdtemp(tmp))
		return 0;
	setenv("LIBNVME_SYSFS_PATH", tmp, 1);

	sweep_mi_logic();
	sweep_nbft_logic(tmp);
	sweep_tree_fabrics_json_logic(tmp);
	return 0;
}
