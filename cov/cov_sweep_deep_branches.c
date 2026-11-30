// SPDX-License-Identifier: LGPL-2.1-or-later
// WRAP: -Wl,--wrap=ioctl,--wrap=json_object_new_object,--wrap=json_object_new_array,--wrap=getaddrinfo,--wrap=getnameinfo,--wrap=io_uring_get_probe
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <json.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#include <ccan/endian/endian.h>
#include <libnvme.h>
#include <libnvme-mi.h>
#include "nvme/private.h"

extern struct json_object *__real_json_object_new_object(void);
extern struct json_object *__real_json_object_new_array(void);
extern int __real_getaddrinfo(const char *node, const char *service,
			      const struct addrinfo *hints,
			      struct addrinfo **res);
extern int __real_getnameinfo(const struct sockaddr *addr, socklen_t addrlen,
			      char *host, socklen_t hostlen,
			      char *serv, socklen_t servlen, int flags);

static int g_json_fail_at;
static int g_json_idx;

void *__wrap_io_uring_get_probe(void)
{
	return NULL;
}

struct json_object *__wrap_json_object_new_object(void)
{
	if (g_json_fail_at > 0 && ++g_json_idx == g_json_fail_at)
		return NULL;
	return __real_json_object_new_object();
}

struct json_object *__wrap_json_object_new_array(void)
{
	if (g_json_fail_at > 0 && ++g_json_idx == g_json_fail_at)
		return NULL;
	return __real_json_object_new_array();
}

static int g_dns_mode;
int __wrap_getaddrinfo(const char *node, const char *service,
		       const struct addrinfo *hints, struct addrinfo **res)
{
	if (g_dns_mode == 1) {
		int rc = __real_getaddrinfo("127.0.0.1", service, hints, res);
		if (rc == 0 && *res)
			(*res)->ai_family = AF_UNIX;
		return rc;
	}
	if (g_dns_mode == 2)
		return __real_getaddrinfo("127.0.0.1", service, hints, res);
	return __real_getaddrinfo(node, service, hints, res);
}

int __wrap_getnameinfo(const struct sockaddr *addr, socklen_t addrlen,
		       char *host, socklen_t hostlen,
		       char *serv, socklen_t servlen, int flags)
{
	if (g_dns_mode == 2)
		return EAI_FAIL;
	return __real_getnameinfo(addr, addrlen, host, hostlen, serv, servlen, flags);
}

/* Programmable ANA / Telemetry / Identify mock ioctl */
static int g_ioctl_scenario;
static int g_ioctl_seq;

int __wrap_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	void *arg;

	(void)fd;
	va_start(ap, req);
	arg = va_arg(ap, void *);
	va_end(ap);

	g_ioctl_seq++;
	if ((req == NVME_IOCTL_ADMIN_CMD || req == NVME_IOCTL_ADMIN64_CMD) && arg) {
		struct nvme_passthru_cmd64 *c64 = arg;
		struct nvme_passthru_cmd *c32 = arg;
		bool is64 = (req == NVME_IOCTL_ADMIN64_CMD);
		void *buf = (void *)(uintptr_t)(is64 ? c64->addr : c32->addr);
		__u32 len = is64 ? c64->data_len : c32->data_len;
		__u8 opc = is64 ? c64->opcode : c32->opcode;
		__u32 cdw10 = is64 ? c64->cdw10 : c32->cdw10;
		__u32 cdw12 = is64 ? c64->cdw12 : c32->cdw12;

		if (buf && len)
			memset(buf, 0, len);

		if (opc == nvme_admin_get_log_page &&
		    (cdw10 & 0xff) == NVME_LOG_LID_ANA) {
			/* Multi-chunk ANA atomic error & chgcnt-retry scenarios */
			if (g_ioctl_scenario == 1) {
				/* Fail on second chunk while reading group descriptors */
				if (cdw12 >= 4096) {
					errno = ENOSPC;
					return -1;
				}
				if (cdw12 == 0 && len >= sizeof(struct nvme_ana_log)) {
					struct nvme_ana_log *al = buf;
					al->chgcnt = cpu_to_le64(1);
					al->ngrps = cpu_to_le16(130);
				}
			} else if (g_ioctl_scenario == 2) {
				/* 1 group with 1024 NSIDs -> fail on second chunk of NSIDs */
				if (cdw12 >= 4096) {
					errno = EIO;
					return -1;
				}
				if (cdw12 == 0 && len >= sizeof(struct nvme_ana_log) + sizeof(struct nvme_ana_group_desc)) {
					struct nvme_ana_log *al = buf;
					struct nvme_ana_group_desc gd = { 0 };
					al->chgcnt = cpu_to_le64(1);
					al->ngrps = cpu_to_le16(1);
					gd.grpid = cpu_to_le32(1);
					gd.nnsids = cpu_to_le32(1030);
					memcpy((__u8 *)buf + sizeof(*al), &gd, sizeof(gd));
				}
			} else if (g_ioctl_scenario == 3) {
				/* Fail on final header re-read */
				if (g_ioctl_seq >= 2) {
					errno = EIO;
					return -1;
				}
				if (len >= sizeof(struct nvme_ana_log)) {
					struct nvme_ana_log *al = buf;
					al->chgcnt = cpu_to_le64(1);
					al->ngrps = cpu_to_le16(0);
				}
			}
		}

		if (opc == nvme_admin_get_log_page &&
		    ((cdw10 & 0xff) == NVME_LOG_LID_TELEMETRY_HOST ||
		     (cdw10 & 0xff) == NVME_LOG_LID_TELEMETRY_CTRL)) {
			if (g_ioctl_scenario == 10 && len >= sizeof(struct nvme_telemetry_log)) {
				struct nvme_telemetry_log *tl = buf;
				tl->ctrlavail = 1;
				tl->dalb1 = cpu_to_le16(1);
				tl->dalb2 = cpu_to_le16(2);
				tl->dalb3 = cpu_to_le16(3);
				tl->dalb4 = cpu_to_le32(0x01000000U); /* trigger dalb overflow */
			}
		}
	}
	return 0;
}

static void sweep_ana_lm_telemetry_dns(void)
{
	unsigned char *abuf = calloc(1, 8192);
	struct nvme_lm_migration_recv_args lmr = {
		.args_size = sizeof(lmr),
		.sel = NVME_LM_SEL_GET_CONTROLLER_STATE,
		.numd = UINT32_MAX,
	};

	(void)nvme_lm_migration_recv(&lmr);

	for (int sc = 1; sc <= 3; sc++) {
		__u32 alen = 4608;
		g_ioctl_scenario = sc;
		g_ioctl_seq = 0;
		(void)nvme_get_ana_log_atomic(0, false, false, 2, (void *)abuf, &alen);
	}

	/* Telemetry DA_1..DA_4 with create=false, invalid DA=99, and dalb overflow */
	g_ioctl_scenario = 10;
	for (int da = NVME_TELEMETRY_DA_1; da <= 5; da++) {
		struct nvme_telemetry_log *tl = NULL;
		size_t sz = 0;

		if (nvme_get_telemetry_log(0, (da == NVME_TELEMETRY_DA_1), true, false, 4096, da, &tl, &sz) == 0)
			free(tl);
	}
	g_ioctl_scenario = 0;

	/* util.c hostname2traddr error branches via nvme_create_ctrl */
	{
		FILE *fp = fopen("/dev/null", "we");
		nvme_root_t r = nvme_create_root(fp, LOG_DEBUG);

		for (int dm = 1; dm <= 2; dm++) {
			nvme_ctrl_t c;
			g_dns_mode = dm;
			c = nvme_create_ctrl(r, "nqn.2014-08.org.nvmexpress.discovery",
					     "tcp", "localhost", "localhost", "4420", NULL);
			if (c)
				nvme_free_ctrl(c);
		}
		g_dns_mode = 0;
		nvme_free_tree(r);
		if (fp)
			fclose(fp);
	}

	free(abuf);
}

/* Deep MI branch sweep */
static int g_mi_sc;
static int g_mi_call;

static int deep_mi_submit(struct nvme_mi_ep *ep, struct nvme_mi_req *req,
			  struct nvme_mi_resp *resp)
{
	(void)ep;
	g_mi_call++;

	if (resp->hdr && resp->hdr_len >= sizeof(struct nvme_mi_msg_hdr)) {
		memset(resp->hdr, 0, resp->hdr_len);
		resp->hdr->type = NVME_MI_MSGTYPE_NVME;
		resp->hdr->nmp = req && req->hdr
			? ((req->hdr->nmp & 0x7f) | (NVME_MI_ROR_RSP << 7))
			: ((NVME_MI_MT_ADMIN << 3) | (NVME_MI_ROR_RSP << 7));
	}
	if (resp->data && resp->data_len)
		memset(resp->data, 0, resp->data_len);

	if (g_mi_sc == 1) { /* short hdr_len */
		resp->hdr_len = 2;
		return 0;
	}
	if (g_mi_sc == 2) { /* wrong message type */
		resp->hdr->type = 0x77;
		return 0;
	}
	if (g_mi_sc == 3) { /* scan_ep with n_ctrl > NVME_ID_CTRL_LIST_MAX */
		if (resp->data && resp->data_len >= 2) {
			__le16 n = cpu_to_le16(NVME_ID_CTRL_LIST_MAX + 5);
			memcpy(resp->data, &n, 2);
		}
		return 0;
	}
	if (g_mi_sc == 4) { /* short data_len on identify */
		resp->data_len = 16;
		return 0;
	}
	if (g_mi_sc == 5) { /* ANA atomic chgcnt perpetually changing -> EAGAIN */
		if (resp->data && resp->data_len >= sizeof(struct nvme_ana_log)) {
			struct nvme_ana_log *al = resp->data;
			al->chgcnt = cpu_to_le64((uint64_t)g_mi_call);
			al->ngrps = 0;
		}
		return 0;
	}
	if (g_mi_sc == 6) { /* ANA atomic ENOSPC + unchanged chgcnt -> saved_errno */
		if (g_mi_call == 2) {
			errno = ENOSPC;
			return -1;
		}
		if (resp->data && resp->data_len >= sizeof(struct nvme_ana_log)) {
			struct nvme_ana_log *al = resp->data;
			al->chgcnt = cpu_to_le64(7);
			al->ngrps = cpu_to_le16(130);
		}
		return 0;
	}
	if (g_mi_sc == 7) { /* PCIe non-zero status */
		if (resp->hdr_len >= sizeof(struct nvme_mi_pcie_resp_hdr)) {
			struct nvme_mi_pcie_resp_hdr *pr = (void *)resp->hdr;
			pr->status = 3;
		}
		return 0;
	}
	return 0;
}

static int deep_mi_timeout_err(struct nvme_mi_ep *ep, unsigned int t)
{
	(void)ep;
	(void)t;
	return (g_mi_sc == 9) ? -1 : 0;
}

static const struct nvme_mi_transport deep_mi_tr = {
	.name = "deep-mi",
	.mic_enabled = false,
	.submit = deep_mi_submit,
	.check_timeout = deep_mi_timeout_err,
};

static void sweep_mi_deep_branches(void)
{
	FILE *fp = fopen("/dev/null", "we");
	nvme_root_t r = nvme_mi_create_root(fp, LOG_DEBUG);
	nvme_mi_ep_t ep = nvme_mi_init_ep(r);
	nvme_mi_ctrl_t ctrl;
	unsigned char *buf = calloc(1, 8192);

	ep->transport = &deep_mi_tr;
	ctrl = nvme_mi_init_ctrl(ep, 1);

	g_mi_sc = 9;
	(void)nvme_mi_ep_set_timeout(ep, 50);

	for (int sc = 1; sc <= 4; sc++) {
		g_mi_sc = sc;
		(void)nvme_mi_scan_ep(ep, true);
		(void)nvme_mi_admin_identify_ctrl(ctrl, (void *)buf);
	}

	/* Identify partial offset > 0 and offset overflow */
	g_mi_sc = 0;
	{
		struct nvme_identify_args ia = {
			.args_size = sizeof(ia), .data = buf, .cns = NVME_IDENTIFY_CNS_CTRL,
		};
		(void)nvme_mi_admin_identify_partial(ctrl, &ia, 64, 64);
		(void)nvme_mi_admin_identify_partial(ctrl, &ia, 4096, 64);
	}

	/* Get log edge cases: ot > max_xfer_size, ANA retries=0, short len, chgcnt EAGAIN & ENOSPC */
	{
		struct nvme_get_log_args la = {
			.args_size = sizeof(la), .log = buf, .len = 8192, .ot = true,
		};
		__u32 alen = 4;

		(void)nvme_mi_admin_get_log(ctrl, &la);
		(void)nvme_mi_admin_get_ana_log_atomic(ctrl, false, false, 0, (void *)buf, &alen);
		(void)nvme_mi_admin_get_ana_log_atomic(ctrl, false, false, 2, (void *)buf, &alen);

		alen = 4608;
		g_mi_sc = 5;
		g_mi_call = 0;
		(void)nvme_mi_admin_get_ana_log_atomic(ctrl, false, false, 2, (void *)buf, &alen);

		alen = 4608;
		g_mi_sc = 6;
		g_mi_call = 0;
		(void)nvme_mi_admin_get_ana_log_atomic(ctrl, false, false, 2, (void *)buf, &alen);
	}

	/* Set/Get features > 4096 data_len */
	{
		struct nvme_get_features_args gfa = { .args_size = sizeof(gfa), .data_len = 8192, .data = buf };
		struct nvme_set_features_args sfa = { .args_size = sizeof(sfa), .data_len = 8192, .data = buf };
		(void)nvme_mi_admin_get_features(ctrl, &gfa);
		(void)nvme_mi_admin_set_features(ctrl, &sfa);
	}

	/* PCIe xfer oversize & non-zero status */
	{
		struct nvme_mi_pcie_req_hdr preq = { 0 };
		struct nvme_mi_pcie_resp_hdr presp = { 0 };
		size_t rsz = 8192;

		g_mi_sc = 0;
		(void)nvme_mi_pcie_xfer(ep, &preq, 0, &presp, &rsz);
		rsz = 0;
		g_mi_sc = 7;
		(void)nvme_mi_pcie_xfer(ep, &preq, 0, &presp, &rsz);
	}

	/* AEM invalid inputs before enable */
	(void)nvme_mi_aem_get_next_event(ep);
	(void)nvme_mi_aem_disable(ep);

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

static void sweep_json_tree_fabrics_crypto(void)
{
	char tmp[] = "/tmp/nvme-cov-deep-XXXXXX";
	char p1[512], p2[512], sl[512], jcfg[512];
	FILE *fp = fopen("/dev/null", "we");
	int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
	nvme_root_t r;

	if (!mkdtemp(tmp))
		return;
	setenv("LIBNVME_SYSFS_PATH", tmp, 1);

	/* Pre-6.8 namespace WITHOUT csi file + 256B LBA (< 512) + discovery subsystem */
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme-subsystem", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/block", tmp);
	mkdir_p(p1);

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0", tmp);
	mkdir_p(p1);
	put_attr(p1, "subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\n");
	put_attr(p1, "subsystype", "discovery\n");
	snprintf(p2, sizeof(p2), "%s/sys/devices/nvme0", tmp);
	mkdir_p(p2);
	put_attr(p2, "transport", "tcp\n");
	put_attr(p2, "address", "traddr=fe80::1%lo,trsvcid=4420\n");
	put_attr(p2, "tls_configured_key", "0102\n");
	snprintf(sl, sizeof(sl), "%s/nvme0", p1);
	(void)symlink(p2, sl);
	snprintf(sl, sizeof(sl), "%s/subsystem", p2);
	(void)symlink(p1, sl);
	snprintf(sl, sizeof(sl), "%s/sys/class/nvme-subsystem/nvme-subsys0", tmp);
	(void)symlink(p1, sl);
	snprintf(sl, sizeof(sl), "%s/sys/class/nvme/nvme0", tmp);
	(void)symlink(p2, sl);

	/* Controller-attached namespace & path + pre-6.8 namespace without csi */
	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0/nvme0n1", tmp);
	mkdir_p(p1);
	put_attr(p1, "nsid", "1\n");
	put_attr(p1, "size", "64\n");
	put_attr(p1, "queue/logical_block_size", "256\n");
	snprintf(sl, sizeof(sl), "%s/sys/block/nvme0n1", tmp);
	(void)symlink(p1, sl);

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme0/nvme0n2", tmp);
	mkdir_p(p1);
	put_attr(p1, "nsid", "2\n");
	put_attr(p1, "size", "64\n");
	put_attr(p1, "queue/logical_block_size", "512\n");

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme0/nvme0c0n1", tmp);
	mkdir_p(p1);
	put_attr(p1, "nsid", "1\n");
	put_attr(p1, "ana_state", "optimized\n");
	put_attr(p1, "queue/logical_block_size", "512\n");

	r = nvme_create_root(fp, LOG_DEBUG);
	(void)nvme_scan_topology(NULL, NULL, NULL);
	r->create_only = true;
	(void)nvme_scan_topology(r, NULL, NULL);
	r->create_only = false;
	/* Mismatched hostid vs hostnqn UUID warning */
	{
		char *hid = NULL, *hnqn = NULL;
		(void)nvme_host_get_ids(r,
			"nqn.2014-08.org.nvmexpress:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			"11111111-2222-3333-4444-555555555555", &hnqn, &hid);
		free(hid);
		free(hnqn);
	}
	(void)nvme_scan_topology(r, NULL, NULL);
	{
		nvme_ns_t ng = nvme_scan_namespace("ng0n1");
		if (ng)
			nvme_free_ns(ng);
	}

	/* Sweep json_object_new_object / json_object_new_array OOM across json.c */
	snprintf(jcfg, sizeof(jcfg), "%s/out.json", tmp);
	(void)nvme_read_config(r, "/tmp/nonexistent-json-cov.json");
	put_attr(tmp, "bad.json", "{broken_json");
	{
		char badp[512];
		snprintf(badp, sizeof(badp), "%s/bad.json", tmp);
		(void)nvme_read_config(r, badp);
	}
	put_attr(tmp, "edge.json", "[{\"hostnqn\":\"nqn.h\",\"subsystems\":[{}]}]");
	{
		char edgep[512];
		snprintf(edgep, sizeof(edgep), "%s/edge.json", tmp);
		(void)nvme_read_config(r, edgep);
	}
	free(r->config_file);
	r->config_file = strdup(jcfg);
	r->modified = true;
	for (int k = 1; k <= 20; k++) {
		g_json_fail_at = k;
		g_json_idx = 0;
		(void)nvme_update_config(r);

		g_json_fail_at = k;
		g_json_idx = 0;
		if (devnull >= 0) {
			int saved = dup(STDOUT_FILENO);
			dup2(devnull, STDOUT_FILENO);
			(void)nvme_dump_tree(r);
			if (saved >= 0) {
				dup2(saved, STDOUT_FILENO);
				close(saved);
			}
		}
	}
	g_json_fail_at = 0;

	/* fabrics.c edge cases: update_config(NULL), tls+concat, dim error paths, empty env */
	nvmf_update_config(NULL, NULL);
	{
		nvme_host_t h = nvme_default_host(r);
		nvme_ctrl_t c = nvme_create_ctrl(r, NVME_DISC_SUBSYS_NAME, "rdma",
						 "127.0.0.1", NULL, "4420", NULL);
		struct nvme_fabrics_config cfg;

		nvmf_default_config(&cfg);
		cfg.tls = true;
		cfg.concat = true;
		(void)nvmf_add_ctrl(h, c, &cfg);
		(void)nvmf_register_ctrl(c, NVMF_DIM_TAS_REGISTER, NULL);
		nvme_free_ctrl(c);
		(void)nvmf_register_ctrl(NULL, NVMF_DIM_TAS_REGISTER, NULL);
	}
	setenv("NVMF_HOSTNQN", "", 1);
	setenv("NVMF_HOSTID", "", 1);
	free(nvmf_hostnqn_from_file());
	free(nvmf_hostid_from_file());
	unsetenv("NVMF_HOSTNQN");
	unsetenv("NVMF_HOSTID");

	/* linux.c crypto edge cases: invalid hmac, oversize key_len, nvme_import_tls_key */
	{
		unsigned char big[70000] = { 1, 2, 3 };
		unsigned char out[64];
		int kl = 0;
		unsigned int hm = 0;
		char *ek = nvme_export_tls_key_versioned(1, NVME_HMAC_ALG_SHA2_256, big, 32);

		if (ek) {
			unsigned char *pk = nvme_import_tls_key(ek, &kl, &hm);
			free(pk);
			free(ek);
		}
		(void)nvme_import_tls_key("bad", &kl, &hm);
		(void)nvme_gen_dhchap_key("nqn.h", 99, 32, big, out);
		(void)nvme_insert_tls_key_versioned(".nvme", "psk", "nqn.h", "nqn.s",
						    1, 99, big, 32);
		(void)nvme_insert_tls_key_compat(".nvme", "psk", "nqn.h", "nqn.s",
						 1, 99, big, 32);
		(void)nvme_insert_tls_key_versioned(".nvme", "psk", "nqn.h", "nqn.s",
						    1, NVME_HMAC_ALG_SHA2_256, big, 70000);
		(void)nvme_insert_tls_key_versioned(".nvme", "psk", "nqn.h", "nqn.s",
						    2, NVME_HMAC_ALG_SHA2_256, big, 32);
	}

	nvme_free_tree(r);
	if (devnull >= 0)
		close(devnull);
	if (fp)
		fclose(fp);
}

int main(int argc, char **argv, char **envp)
{
	/* Exercise remaining LIBNVME_FORCE_4K=true/enable and LIBNVME_MI_PROBE_ENABLED=false/disable branches */
	if (!getenv("COV_DEEP_SUB")) {
		static const char *const f4k[] = { "true", "enable" };
		static const char *const mip[] = { "false", "disable" };

		for (int i = 0; i < 2; i++) {
			pid_t pid = fork();
			if (pid == 0) {
				setenv("COV_DEEP_SUB", "1", 1);
				setenv("LIBNVME_FORCE_4K", f4k[i], 1);
				setenv("LIBNVME_MI_PROBE_ENABLED", mip[i], 1);
				execve(argv[0], argv, environ ? environ : envp);
				_exit(1);
			} else if (pid > 0) {
				int st = 0;
				(void)waitpid(pid, &st, 0);
			}
		}
	} else {
		return 0;
	}

	sweep_ana_lm_telemetry_dns();
	sweep_mi_deep_branches();
	sweep_json_tree_fabrics_crypto();
	return 0;
}
