// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Mechanical Hopper-style API call-sequence + synthetic sysfs fuzzer for
 * tree.c / sysfs.c / filters.c / json.c / fabrics.c.
 *
 * Mutates an in-RAM (/dev/shm or /tmp) mock sysfs hierarchy and executes
 * fuzzed sequences of topology scans, rescans, filters, lookups, config
 * merges/updates, JSON dumps, and partial object teardowns under ASan + LSan.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "libnvme.h"
#include "nvme/private.h"

static char g_sysfs_base[128];

static void rm_children(const char *dir)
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
		struct stat st = { 0 };
		if (lstat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
			rm_children(full);
			(void)rmdir(full);
		} else {
			(void)unlink(full);
		}
	}
	closedir(d);
}

static void reset_sysfs_tree(void)
{
	rm_children(g_sysfs_base);
}

static void mkdir_p(const char *path)
{
	char tmp[512];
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
	char path[512];
	snprintf(path, sizeof(path), "%s/%s", dir, name);
	char parent[512];
	snprintf(parent, sizeof(parent), "%s", path);
	char *slash = strrchr(parent, '/');
	if (slash) {
		*slash = '\0';
		mkdir_p(parent);
	}
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		if (val) {
			ssize_t wr = write(fd, val, strlen(val));
			(void)wr;
		}
		close(fd);
	}
}

struct bstream {
	const uint8_t *data;
	size_t size;
	size_t pos;
};

static uint8_t bs_u8(struct bstream *b)
{
	return (b->pos < b->size) ? b->data[b->pos++] : 0;
}

static void bs_str(struct bstream *b, char *out, size_t max_len)
{
	size_t n = bs_u8(b) % (max_len > 20 ? 20 : max_len);
	for (size_t i = 0; i < n; i++) {
		uint8_t c = bs_u8(b);
		if (c >= 0x21 && c <= 0x7e)
			out[i] = (char)c;
		else
			out[i] = "0123456789abcdef"[c & 0xf];
	}
	out[n] = '\0';
}

/* Fallback passthru responder in case older-kernel Identify fallback triggers */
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

static uint8_t g_filter_mask;

static bool fuzz_scan_filter(nvme_subsystem_t s, nvme_ctrl_t c,
			     nvme_ns_t ns, void *f_args)
{
	(void)f_args;
	if (c)
		return (g_filter_mask & 1) != 0;
	if (ns)
		return (g_filter_mask & 2) != 0;
	if (s)
		return (g_filter_mask & 4) != 0;
	return true;
}

static void populate_mock_sysfs(struct bstream *b)
{
	char subsys_root[256], ctrl_root[256], block_root[256], slots_root[256];
	snprintf(subsys_root, sizeof(subsys_root), "%s/sys/class/nvme-subsystem", g_sysfs_base);
	snprintf(ctrl_root, sizeof(ctrl_root), "%s/sys/class/nvme", g_sysfs_base);
	snprintf(block_root, sizeof(block_root), "%s/sys/block", g_sysfs_base);
	snprintf(slots_root, sizeof(slots_root), "%s/sys/bus/pci/slots", g_sysfs_base);

	mkdir_p(subsys_root);
	mkdir_p(ctrl_root);
	mkdir_p(block_root);
	mkdir_p(slots_root);

	int n_subsys = (bs_u8(b) % 2) + 1;
	for (int si = 0; si < n_subsys; si++) {
		char sdir[320], nqn[96];
		snprintf(sdir, sizeof(sdir), "%s/nvme-subsys%d", subsys_root, si);
		mkdir_p(sdir);

		if (bs_u8(b) & 1)
			snprintf(nqn, sizeof(nqn), "nqn.2014-08.org.nvmexpress:subsys%d", si);
		else
			bs_str(b, nqn, sizeof(nqn));
		write_attr(sdir, "subsysnqn", nqn);
		write_attr(sdir, "model", "FuzzModel");
		write_attr(sdir, "serial", "FuzzSerial");
		write_attr(sdir, "firmware_rev", "1.0");
		write_attr(sdir, "iopolicy", (bs_u8(b) & 1) ? "numa" : "round-robin");

		/* Multipath subsystem namespace */
		if (bs_u8(b) & 1) {
			char nsdir[360], mpath_dir[400];
			snprintf(nsdir, sizeof(nsdir), "%s/nvme%dn1", sdir, si);
			mkdir_p(nsdir);
			write_attr(nsdir, "nsid", "1");
			write_attr(nsdir, "size", "2048");
			static const char *const lbs_vals[] = { "0", "256", "512", "4096", "bad" };
			write_attr(nsdir, "queue/logical_block_size", lbs_vals[bs_u8(b) % 5]);
			write_attr(nsdir, "csi", "0");
			write_attr(nsdir, "nuse", "1024");
			write_attr(nsdir, "metadata_bytes", "0");
			char wwid[64];
			bs_str(b, wwid, sizeof(wwid));
			write_attr(nsdir, "wwid", wwid);

			if (bs_u8(b) & 1) {
				snprintf(mpath_dir, sizeof(mpath_dir), "%s/multipath/nvme%dc0n1", nsdir, si);
				mkdir_p(mpath_dir);
			}
		}

		/* Controllers linked under subsystem */
		int n_ctrls = (bs_u8(b) % 2) + 1;
		for (int ci = 0; ci < n_ctrls; ci++) {
			int global_c = si * 2 + ci;
			char cdir[320], subsys_clink[360];
			snprintf(cdir, sizeof(cdir), "%s/nvme%d", ctrl_root, global_c);
			mkdir_p(cdir);
			snprintf(subsys_clink, sizeof(subsys_clink), "%s/nvme%d", sdir, global_c);
			int sl = symlink(cdir, subsys_clink);
			(void)sl;

			static const char *const transports[] = { "tcp", "rdma", "fc", "loop", "pcie" };
			const char *tr = transports[bs_u8(b) % 5];
			write_attr(cdir, "transport", tr);
			write_attr(cdir, "subsysnqn", nqn);
			write_attr(cdir, "state", "live");
			write_attr(cdir, "hostnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555");
			write_attr(cdir, "hostid", "11111111-2222-3333-4444-555555555555");

			char addr[128];
			if (bs_u8(b) & 1)
				snprintf(addr, sizeof(addr), "traddr=127.0.0.1,trsvcid=4420,src_addr=127.0.0.1");
			else
				bs_str(b, addr, sizeof(addr));
			write_attr(cdir, "address", addr);

			if (bs_u8(b) & 1) {
				char pdir[360];
				snprintf(pdir, sizeof(pdir), "%s/nvme%dc%dn1", cdir, si, global_c);
				mkdir_p(pdir);
				write_attr(pdir, "ana_state", "optimized");
				write_attr(pdir, "queue_depth", "32");
			} else {
				char cnsdir[360];
				snprintf(cnsdir, sizeof(cnsdir), "%s/nvme%dn1", cdir, global_c);
				mkdir_p(cnsdir);
				char attr_buf[64];
				write_attr(cnsdir, "nsid", "1");
				write_attr(cnsdir, "size", "4096");
				if (bs_u8(b) & 1) {
					write_attr(cnsdir, "queue/logical_block_size", "512");
				} else {
					bs_str(b, attr_buf, sizeof(attr_buf));
					write_attr(cnsdir, "queue/logical_block_size", attr_buf);
				}
				if (bs_u8(b) & 1) {
					bs_str(b, attr_buf, sizeof(attr_buf));
					write_attr(cnsdir, "eui", attr_buf);
				}
				if (bs_u8(b) & 1) {
					bs_str(b, attr_buf, sizeof(attr_buf));
					write_attr(cnsdir, "nguid", attr_buf);
				}
				if (bs_u8(b) & 1) {
					bs_str(b, attr_buf, sizeof(attr_buf));
					write_attr(cnsdir, "wwid", attr_buf);
				}
				write_attr(cnsdir, "csi", "0");
				write_attr(cnsdir, "nuse", "512");
				write_attr(cnsdir, "metadata_bytes", "0");
			}
		}
	}

	/* Optional PCI slot entry */
	char slot0[320];
	snprintf(slot0, sizeof(slot0), "%s/1", slots_root);
	mkdir_p(slot0);
	write_attr(slot0, "address", "0000:01:00");
}

static void cleanup_sysfs_base(void)
{
	if (!g_sysfs_base[0])
		return;
	reset_sysfs_tree();
	(void)rmdir(g_sysfs_base);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	const char *base_tmp = (access("/dev/shm", W_OK) == 0) ? "/dev/shm" : "/tmp";
	snprintf(g_sysfs_base, sizeof(g_sysfs_base), "%s/libnvme-fuzz-sysfs-%d",
		 base_tmp, (int)getpid());
	mkdir_p(g_sysfs_base);
	atexit(cleanup_sysfs_base);
	setenv("LIBNVME_SYSFS_PATH", g_sysfs_base, 1);

	/* Prime sysfs.c static directory caches */
	(void)nvme_subsys_sysfs_dir();
	(void)nvme_ctrl_sysfs_dir();
	(void)nvme_ns_sysfs_dir();
	(void)nvme_slots_sysfs_dir();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 8 || size > 16 * 1024)
		return 0;

	static FILE *sink_fp = NULL;
	if (!sink_fp) {
		sink_fp = fopen("/dev/null", "w");
		nvme_init_default_logging(sink_fp, -1, false, false);
	}

	reset_sysfs_tree();
	struct bstream bs = { .data = data, .size = size, .pos = 0 };
	populate_mock_sysfs(&bs);

	nvme_root_t r = nvme_create_root(sink_fp, -1);
	if (!r)
		return 0;

	/* Execute mechanical bytecode sequence of up to 16 API calls */
	for (int step = 0; step < 16 && bs.pos < bs.size; step++) {
		uint8_t op = bs_u8(&bs);
		switch (op % 10) {
		case 0:
			(void)nvme_scan_topology(r, NULL, NULL);
			break;
		case 1:
			g_filter_mask = bs_u8(&bs);
			(void)nvme_scan_topology(r, fuzz_scan_filter, NULL);
			break;
		case 2:
			nvme_refresh_topology(r);
			break;
		case 3: {
			nvme_host_t h = nvme_first_host(r);
			if (h) {
				nvme_subsystem_t s = nvme_first_subsystem(h);
				if (s) {
					nvme_ctrl_t c = nvme_subsystem_first_ctrl(s);
					if (c)
						nvme_rescan_ctrl(c);
				}
			}
			break;
		}
		case 4: {
			nvme_host_t h = nvme_lookup_host(r, "nqn.2014-08.org.nvmexpress:fuzzhost", "01234567-89ab-cdef-0123-456789abcdef");
			if (h) {
				nvme_subsystem_t s = nvme_lookup_subsystem(h, NULL, "nqn.2014-08.org.nvmexpress:fuzzsub");
				if (s) {
					nvme_ctrl_t c = nvme_lookup_ctrl(s, "tcp", "127.0.0.1", "127.0.0.2", "lo", "4420", NULL);
					if (c) {
						struct nvme_fabrics_config cfg;
						nvmf_default_config(&cfg);
						char htr[32], hif[32];
						bs_str(&bs, htr, sizeof(htr));
						bs_str(&bs, hif, sizeof(hif));
						cfg.host_traddr = htr[0] ? htr : NULL;
						cfg.host_iface = hif[0] ? hif : NULL;
						cfg.ctrl_loss_tmo = (int)bs_u8(&bs);
						nvmf_update_config(c, &cfg);
						(void)nvme_ctrl_get_state(c);
						(void)nvme_disconnect_ctrl(c);
					}
				}
			}
			break;
		}
		case 5:
			(void)json_dump_tree(r);
			break;
		case 6: {
			int mfd = memfd_create("cfg_out", MFD_CLOEXEC);
			if (mfd >= 0) {
				char p[64];
				snprintf(p, sizeof(p), "/proc/self/fd/%d", mfd);
				(void)json_update_config(r, p);
				close(mfd);
			}
			break;
		}
		case 7: {
			/* Partial free of a controller */
			nvme_host_t h = nvme_first_host(r);
			nvme_subsystem_t s = h ? nvme_first_subsystem(h) : NULL;
			nvme_ctrl_t c = s ? nvme_subsystem_first_ctrl(s) : NULL;
			if (c)
				nvme_free_ctrl(c);
			break;
		}
		case 8: {
			/* Partial free of a namespace */
			nvme_host_t h = nvme_first_host(r);
			nvme_subsystem_t s = h ? nvme_first_subsystem(h) : NULL;
			nvme_ns_t n = s ? nvme_subsystem_first_ns(s) : NULL;
			if (n)
				nvme_free_ns(n);
			break;
		}
		case 9: {
			/* Partial free of a subsystem */
			nvme_host_t h = nvme_first_host(r);
			nvme_subsystem_t s = h ? nvme_first_subsystem(h) : NULL;
			if (s)
				nvme_free_subsystem(s);
			break;
		}
		}
	}

	nvme_free_tree(r);
	return 0;
}
