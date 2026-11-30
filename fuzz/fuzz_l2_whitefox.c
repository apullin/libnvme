// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * WhiteFox Branch-Guided + SQLite-Style Deterministic OOM Fault-Injection Fuzzer.
 *
 * Solves multi-variable path preconditions extracted by whitefox_uncovered.py:
 *   1. Fabrics TLS PSK import (__nvme_import_keys_from_config) + JSON fc merge +
 *      application lookup_context() + IPv6 %scope + full nvmf_dev -> nvme_init_ctrl()
 *   2. Legacy (< Linux 6.8, no sysfs 'csi' attr) namespace Identify fallback
 *      (nvme_ns_init -> nvme_ns_identify -> flbas/lbaf[0..63]) + nvme_default_host()
 *   3. NVMe-MI quirk probe (VID=0x144d, MN="MZUL2512HCJQ" -> __nvme_mi_format_mn,
 *      nvme_mi_record_resp_time, nvme_mi_insert_delay) + force_rescan + mi/pcie_xfer
 *   4. Deterministic fail-at-Nth-allocation OOM fault injection (--wrap=malloc/
 *      calloc/realloc/strdup/strndup/asprintf) across NBFT, JSON, URI, Fabrics,
 *      and Sysfs topology parsers under ASan + LSan!
 */

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <keyutils.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <ccan/endian/endian.h>

#include "libnvme.h"
#include "libnvme-mi.h"
#include "nvme/private.h"

extern const char *nvmf_dev;

/* --- Deterministic OOM Fault Injection Wrappers (--wrap=...) --- */
void *__real_malloc(size_t size);
void *__real_calloc(size_t nmemb, size_t size);
void *__real_realloc(void *ptr, size_t size);
char *__real_strdup(const char *s);
char *__real_strndup(const char *s, size_t n);

static bool g_oom_active = false;
static int g_oom_countdown = 0;

static bool should_fail_alloc(void)
{
	if (!g_oom_active)
		return false;
	if (g_oom_countdown <= 0) {
		errno = ENOMEM;
		return true;
	}
	g_oom_countdown--;
	if (g_oom_countdown == 0) {
		errno = ENOMEM;
		return true;
	}
	return false;
}

void *__wrap_malloc(size_t size)
{
	if (should_fail_alloc())
		return NULL;
	return __real_malloc(size);
}

void *__wrap_calloc(size_t nmemb, size_t size)
{
	if (should_fail_alloc())
		return NULL;
	return __real_calloc(nmemb, size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
	if (should_fail_alloc())
		return NULL;
	return __real_realloc(ptr, size);
}

char *__wrap_strdup(const char *s)
{
	if (should_fail_alloc())
		return NULL;
	return __real_strdup(s);
}

char *__wrap_strndup(const char *s, size_t n)
{
	if (should_fail_alloc())
		return NULL;
	return __real_strndup(s, n);
}

int __wrap_asprintf(char **strp, const char *fmt, ...)
{
	if (should_fail_alloc()) {
		*strp = NULL;
		return -1;
	}
	va_list ap;
	va_start(ap, fmt);
	int r = vasprintf(strp, fmt, ap);
	va_end(ap);
	return r;
}

/* --- Input Byte Stream --- */
struct bstream {
	const uint8_t *data;
	size_t size;
	size_t pos;
};

static struct bstream g_bs;
static char g_sysfs[128];
static char g_nvmf[128];

static uint8_t u8(void)
{
	return (g_bs.pos < g_bs.size) ? g_bs.data[g_bs.pos++] : 0;
}

static uint16_t u16(void)
{
	uint16_t lo = u8();
	return (uint16_t)(lo | ((uint16_t)u8() << 8));
}

/* --- Mock keyutils + nvme_open + passthru --- */
key_serial_t find_key_by_type_and_desc(const char *type, const char *desc,
				       key_serial_t destringid)
{
	(void)type;
	(void)desc;
	(void)destringid;
	if ((u8() & 7) == 0) {
		errno = ENOKEY;
		return -1;
	}
	return 1111;
}

long keyctl_search(key_serial_t ringid, const char *type,
		   const char *description, key_serial_t destringid)
{
	(void)ringid;
	(void)type;
	(void)description;
	(void)destringid;
	if ((u8() & 3) == 0) {
		errno = ENOKEY;
		return -1;
	}
	return 2222;
}

long keyctl_link(key_serial_t id, key_serial_t ringid)
{
	(void)id;
	(void)ringid;
	if ((u8() & 7) == 0) {
		errno = EACCES;
		return -1;
	}
	return 0;
}

long keyctl_revoke(key_serial_t id)
{
	(void)id;
	return 0;
}

key_serial_t add_key(const char *type, const char *description,
		     const void *payload, size_t plen, key_serial_t ringid)
{
	(void)type;
	(void)description;
	(void)payload;
	(void)plen;
	(void)ringid;
	if ((u8() & 7) == 0) {
		errno = EDQUOT;
		return -1;
	}
	return 3333;
}

int nvme_submit_passthru(int fd, unsigned long ioctl_cmd,
			 struct nvme_passthru_cmd *cmd, __u32 *result)
{
	(void)fd;
	(void)ioctl_cmd;
	if (cmd->addr && cmd->data_len) {
		memset((void *)(uintptr_t)cmd->addr, 0, cmd->data_len);
		if (cmd->opcode == nvme_admin_identify &&
		    cmd->data_len >= sizeof(struct nvme_id_ns)) {
			struct nvme_id_ns *id = (void *)(uintptr_t)cmd->addr;
			id->nsze = cpu_to_le64(4096);
			id->nuse = cpu_to_le64(1024);
			id->flbas = u8();
			uint8_t idx = ((id->flbas >> 5) << 4) | (id->flbas & 0xf);
			id->lbaf[idx & 63].ds = 9;
			id->lbaf[idx & 63].ms = cpu_to_le16(u8() & 1 ? 8 : 0);
		}
	}
	if (result)
		*result = 0;
	return 0;
}

static void mkdir_p(const char *path)
{
	char tmp[320];
	snprintf(tmp, sizeof(tmp), "%s", path);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, 0755);
			*p = '/';
		}
	}
	(void)mkdir(tmp, 0755);
}

static void write_attr(const char *dir, const char *name, const char *val)
{
	char path[384], parent[384];
	snprintf(path, sizeof(path), "%s/%s", dir, name);
	snprintf(parent, sizeof(parent), "%s", path);
	char *sl = strrchr(parent, '/');
	if (sl) {
		*sl = '\0';
		mkdir_p(parent);
	}
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		ssize_t wr = write(fd, val, strlen(val));
		(void)wr;
		close(fd);
	}
}

static void rm_rf_children(const char *dir)
{
	DIR *d = opendir(dir);
	if (!d)
		return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		char full[512];
		snprintf(full, sizeof(full), "%s/%s", dir, de->d_name);
		struct stat st = {0};
		if (lstat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
			rm_rf_children(full);
			(void)rmdir(full);
		} else {
			(void)unlink(full);
		}
	}
	closedir(d);
}

/* WhiteFox MI transport synthesizing VID=0x144d MN="MZUL2512HCJQ" quirk match */
static int wf_mi_submit(struct nvme_mi_ep *ep,
			struct nvme_mi_req *req,
			struct nvme_mi_resp *resp)
{
	(void)ep;
	if (resp->hdr && resp->hdr_len >= sizeof(struct nvme_mi_msg_resp)) {
		memset(resp->hdr, 0, resp->hdr_len);
		resp->hdr->type = NVME_MI_MSGTYPE_NVME;
		resp->hdr->nmp = (NVME_MI_ROR_RSP << 7) | (req->hdr->nmp & 0x7f);
	}
	if (resp->data && resp->data_len > 0) {
		memset(resp->data, 0, resp->data_len);
		if (resp->data_len >= offsetof(struct nvme_id_ctrl, rab)) {
			struct nvme_id_ctrl *id = resp->data;
			if (u8() & 3) {
				id->vid = cpu_to_le16(0x144d);
				memset(id->mn, ' ', sizeof(id->mn));
				memcpy(id->mn, "MZUL2512HCJQ", 12);
			} else {
				id->vid = cpu_to_le16(u16());
			}
		}
	}
	return 0;
}

static const struct nvme_mi_transport wf_mi_transport = {
	.name = "whitefox-mi",
	.mic_enabled = false,
	.submit = wf_mi_submit,
};

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	const char *tmp = (access("/dev/shm", W_OK) == 0) ? "/dev/shm" : "/tmp";
	snprintf(g_sysfs, sizeof(g_sysfs), "%s/wf-sysfs-%d", tmp, (int)getpid());
	snprintf(g_nvmf, sizeof(g_nvmf), "%s/wf-nvmf-%d", tmp, (int)getpid());
	mkdir_p(g_sysfs);
	setenv("LIBNVME_SYSFS_PATH", g_sysfs, 1);
	nvmf_dev = g_nvmf;
	nvme_init_default_logging(stderr, -1, false, false);
	return 0;
}

static void run_whitefox_scenarios(const uint8_t *raw, size_t raw_sz, uint8_t which)
{
	switch (which % 5) {
	case 0: {
		/* WhiteFox Scenario 1: Fabrics TLS PSK + JSON fc + lookup_context + nvme_init_ctrl */
		rm_rf_children(g_sysfs);
		char sdir[256], cdir[256], slink[300], csublink[300];
		snprintf(sdir, sizeof(sdir), "%s/sys/class/nvme-subsystem/nvme-subsys0", g_sysfs);
		snprintf(cdir, sizeof(cdir), "%s/sys/class/nvme/nvme0", g_sysfs);
		mkdir_p(sdir);
		mkdir_p(cdir);
		write_attr(sdir, "subsysnqn", "nqn.2026-01.org.nvmexpress:wf-subsys");
		write_attr(sdir, "subsystype", (u8() & 1) ? "discovery" : "nvm");
		snprintf(slink, sizeof(slink), "%s/nvme0", sdir);
		(void)symlink(cdir, slink);
		snprintf(csublink, sizeof(csublink), "%s/subsystem", cdir);
		(void)symlink(sdir, csublink);
		write_attr(cdir, "transport", "tcp");
		write_attr(cdir, "state", "live");
		write_attr(cdir, "address", "traddr=127.0.0.1,trsvcid=4420,src_addr=127.0.0.1");
		write_attr(cdir, "subsysnqn", "nqn.2026-01.org.nvmexpress:wf-subsys");

		/* Pre-pad nvmf_dev with supported options + trailing instance=0,cntlid=1 so
		 * O_RDWR write(argstr) followed by read() reads "instance=0,cntlid=1"! */
		char pad[2048];
		memset(pad, ' ', sizeof(pad));
		static const char hdr[] =
			"instance=%d,cntlid=%d,transport=%s,traddr=%s,trsvcid=%s,nqn=%s,"
			"hostnqn=%s,hostid=%s,host_traddr=%s,host_iface=%s,keyring=%d,tls_key=%d,"
			"dhchap_secret=%s,dhchap_ctrl_secret=%s,nr_io_queues=%d,tls,concat,discovery\n";
		memcpy(pad, hdr, sizeof(hdr) - 1);
		static const char tail[] = "\ninstance=0,cntlid=1\n";
		size_t off_tail = 300 + (u8() % 400);
		memcpy(pad + off_tail, tail, sizeof(tail));
		int mfd = open(g_nvmf, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (mfd >= 0) {
			ssize_t wr = write(mfd, pad, off_tail + sizeof(tail) - 1);
			(void)wr;
			close(mfd);
		}

		unsigned char raw_key[32];
		for (int i = 0; i < 32; i++)
			raw_key[i] = (uint8_t)(i + 1);
		g_oom_active = false; /* generate valid seed PSK before arming OOM */
		char *psk_str = nvme_export_tls_key_versioned(
			1, (u8() & 1) ? NVME_HMAC_ALG_NONE : NVME_HMAC_ALG_SHA2_256,
			raw_key, sizeof(raw_key));
		g_oom_active = (g_oom_countdown > 0);

		nvme_root_t r = nvme_create_root(NULL, -1);
		if (r) {
			if (u8() & 1)
				nvme_root_set_application(r, "wf-app");
			nvme_host_t h = nvme_lookup_host(
				r, "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
				"11111111-2222-3333-4444-555555555555");
			if (h) {
				nvme_host_set_hostsymname(h, "keep-my-symname");
				nvme_host_t def_h = nvme_default_host(r);
				if (def_h == h && !g_oom_active) {
					/* WhiteFox oracle: nvme_default_host MUST NOT wipe hostsymname! */
					const char *sn = nvme_host_get_hostsymname(h);
					assert(sn && strcmp(sn, "keep-my-symname") == 0);
				}

				nvme_subsystem_t s = nvme_lookup_subsystem(
					h, "nvme-subsys0", "nqn.2026-01.org.nvmexpress:wf-subsys");
				if (s) {
					if (u8() & 1)
						nvme_subsystem_set_application(s, (u8() & 1) ? "wf-app" : "other-app");
					nvme_ctrl_t fc = nvme_lookup_ctrl(
						s, "tcp", "127.0.0.1", NULL, NULL, "4420", NULL);
					if (fc && psk_str) {
						nvme_ctrl_set_tls_key(fc, psk_str);
						nvme_ctrl_set_keyring(fc, ".nvme");
						nvme_ctrl_set_dhchap_host_key(fc, "DHHC-1:00:aaaa:");
						nvme_ctrl_set_dhchap_key(fc, "DHHC-1:00:bbbb:");
						if (u8() & 1)
							nvme_ctrl_set_tls_key_identity(fc, "NVMe1R01 h s");
					}
				}

				nvme_ctrl_t c = nvme_create_ctrl(
					r, (u8() & 1) ? NVME_DISC_SUBSYS_NAME : "nqn.2026-01.org.nvmexpress:wf-subsys",
					"tcp", (u8() & 7) ? "127.0.0.1" : "fe80::1%lo",
					NULL, NULL, "4420");
				if (c) {
					if (u8() & 1)
						nvme_ctrl_set_discovery_ctrl(c, true);
					struct nvme_fabrics_config cfg;
					nvmf_default_config(&cfg);
					cfg.tls = (u8() & 1) != 0;
					cfg.keyring = (u8() & 1) ? 1111 : 0;
					if (nvmf_add_ctrl(h, c, &cfg) == 0) {
						/* Double nvme_init_ctrl must not corrupt s->ctrls list! */
						(void)nvme_init_ctrl(h, c, 0);
						(void)nvmf_connect_ctrl(c);
					} else {
						nvme_free_ctrl(c);
					}
				}
			}
			nvme_free_tree(r);
		}
		free(psk_str);
		break;
	}
	case 1: {
		/* WhiteFox Scenario 2: Topology scan + JSON config read/update under OOM */
		rm_rf_children(g_sysfs);
		char sdir[256], cdir[256], ndir[280], slink[300];
		snprintf(sdir, sizeof(sdir), "%s/sys/class/nvme-subsystem/nvme-subsys0", g_sysfs);
		snprintf(cdir, sizeof(cdir), "%s/sys/class/nvme/nvme0", g_sysfs);
		snprintf(ndir, sizeof(ndir), "%s/nvme0n1", cdir);
		mkdir_p(sdir);
		mkdir_p(ndir);
		write_attr(sdir, "subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:22222222-3333-4444-5555-666666666666");
		write_attr(sdir, "model", "WFModel");
		snprintf(slink, sizeof(slink), "%s/nvme0", sdir);
		(void)symlink(cdir, slink);
		write_attr(cdir, "transport", "pcie");
		write_attr(cdir, "address", "0000:00:04.0");
		write_attr(ndir, "nsid", "1");
		write_attr(ndir, "size", "8192");
		write_attr(ndir, "queue/logical_block_size", "512");
		write_attr(ndir, "eui", "0011223344556677");
		if (u8() & 1) {
			/* Include csi */
			write_attr(ndir, "csi", "0");
			write_attr(ndir, "nuse", "1024");
			write_attr(ndir, "metadata_bytes", "0");
		}

		/*PCI slots dir to exercise nvme_ctrl_lookup_phy_slot */
		char slotdir[280];
		snprintf(slotdir, sizeof(slotdir), "%s/sys/bus/pci/slots/slot-7", g_sysfs);
		mkdir_p(slotdir);
		write_attr(slotdir, "address", "0000:00:04");

		nvme_root_t r = nvme_create_root(NULL, -1);
		if (r) {
			if (nvme_scan_topology(r, NULL, NULL) == 0) {
				int jfd = memfd_create("wf_json", MFD_CLOEXEC);
				if (jfd >= 0) {
					char jpath[64];
					snprintf(jpath, sizeof(jpath), "/proc/self/fd/%d", jfd);
					(void)json_update_config(r, jpath);
					lseek(jfd, 0, SEEK_SET);
					(void)json_read_config(r, jpath);
					close(jfd);
				}
			}
			nvme_free_tree(r);
		}
		break;
	}
	case 2: {
		/* WhiteFox Scenario 3: NVMe-MI Samsung quirk probe + insert_delay + mi/pcie_xfer */
		nvme_root_t mr = nvme_mi_create_root(NULL, -1);
		if (mr) {
			nvme_mi_set_probe_enabled(mr, true);
			struct nvme_mi_ep *ep = nvme_mi_init_ep(mr);
			if (ep) {
				ep->transport = &wf_mi_transport;
				/* Override inter_command_us after probe so fuzzing stays fast! */
				nvme_mi_ep_probe(ep);
				if (ep->inter_command_us > 5)
					ep->inter_command_us = 1;

				struct {
					struct nvme_mi_mi_req_hdr hdr;
					uint8_t payload[8];
				} mreq = {0};
				struct {
					struct nvme_mi_mi_resp_hdr hdr;
					uint8_t payload[16];
				} mresp = {0};
				size_t rsz = sizeof(mresp.payload);
				(void)nvme_mi_mi_xfer(ep, &mreq.hdr, 4, &mresp.hdr, &rsz);

				/* Second call immediately hits nvme_mi_insert_delay! */
				rsz = sizeof(mresp.payload);
				(void)nvme_mi_mi_xfer(ep, &mreq.hdr, 0, &mresp.hdr, &rsz);

				/* Double scan_ep exercises force_rescan teardown of scanned ctrls */
				(void)nvme_mi_scan_ep(ep, false);
				(void)nvme_mi_scan_ep(ep, (u8() & 1) != 0);

				struct {
					struct nvme_mi_pcie_req_hdr hdr;
					uint8_t payload[8];
				} preq = {0};
				struct {
					struct nvme_mi_pcie_resp_hdr hdr;
					uint8_t payload[16];
				} presp = {0};
				size_t prsz = sizeof(presp.payload);
				(void)nvme_mi_pcie_xfer(ep, &preq.hdr, 4, &presp.hdr, &prsz);
			}
			nvme_mi_free_root(mr);
		}
		break;
	}
	case 3: {
		/* WhiteFox Scenario 4: NBFT parser under deterministic OOM fault injection */
		int fd = memfd_create("wf_nbft", MFD_CLOEXEC);
		if (fd >= 0) {
			ssize_t wr = write(fd, raw, raw_sz);
			(void)wr;
			char p[64];
			snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
			struct nbft_info *nbft = NULL;
			if (nvme_nbft_read(&nbft, p) == 0 && nbft)
				nvme_nbft_free(nbft);
			close(fd);
		}
		break;
	}
	default: {
		/* WhiteFox Scenario 5: URI + JSON parser under deterministic OOM fault injection */
		char *s = __real_malloc(raw_sz + 1);
		if (s) {
			memcpy(s, raw, raw_sz);
			s[raw_sz] = '\0';
			struct nvme_fabrics_uri *u = nvme_parse_uri(s);
			if (u)
				nvme_free_uri(u);
			free(s);
		}
		int fd = memfd_create("wf_jraw", MFD_CLOEXEC);
		if (fd >= 0) {
			ssize_t wr = write(fd, raw, raw_sz);
			(void)wr;
			char p[64];
			snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
			nvme_root_t r = nvme_create_root(NULL, -1);
			if (r) {
				(void)nvme_read_config(r, p);
				nvme_free_tree(r);
			}
			close(fd);
		}
		break;
	}
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4 || size > 16 * 1024)
		return 0;

	g_bs.data = data;
	g_bs.size = size;
	g_bs.pos = 0;

	uint8_t mode = u8();
	uint8_t oom_step = u8();

	if (mode & 1) {
		g_oom_countdown = (oom_step % 40) + 1;
		g_oom_active = true;
	} else {
		g_oom_countdown = 0;
		g_oom_active = false;
	}

	run_whitefox_scenarios(data + g_bs.pos, size - g_bs.pos, mode >> 1);

	g_oom_active = false;
	g_oom_countdown = 0;
	return 0;
}
