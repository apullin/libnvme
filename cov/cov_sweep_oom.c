// SPDX-License-Identifier: LGPL-2.1-or-later
// WRAP: -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup,--wrap=strndup,--wrap=asprintf,--wrap=vasprintf,--wrap=posix_memalign
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <libnvme.h>
#include <libnvme-mi.h>
#include "nvme/private.h"

extern void *__real_malloc(size_t sz);
extern void *__real_calloc(size_t n, size_t sz);
extern void *__real_realloc(void *p, size_t sz);
extern char *__real_strdup(const char *s);
extern char *__real_strndup(const char *s, size_t n);
extern int __real_posix_memalign(void **memptr, size_t alignment, size_t size);

static int g_fail_at;
static int g_alloc_idx;

static bool should_fail(void)
{
	if (g_fail_at <= 0)
		return false;
	if (++g_alloc_idx == g_fail_at) {
		errno = ENOMEM;
		return true;
	}
	return false;
}

void *__wrap_malloc(size_t sz) { return should_fail() ? NULL : __real_malloc(sz); }
void *__wrap_calloc(size_t n, size_t sz) { return should_fail() ? NULL : __real_calloc(n, sz); }
void *__wrap_realloc(void *p, size_t sz) { return should_fail() ? NULL : __real_realloc(p, sz); }
char *__wrap_strdup(const char *s) { return should_fail() ? NULL : __real_strdup(s); }
char *__wrap_strndup(const char *s, size_t n) { return should_fail() ? NULL : __real_strndup(s, n); }

int __wrap_posix_memalign(void **memptr, size_t alignment, size_t size)
{
	if (should_fail())
		return ENOMEM;
	return __real_posix_memalign(memptr, alignment, size);
}

int __wrap_vasprintf(char **strp, const char *fmt, va_list ap)
{
	va_list ap2;
	int len;
	char *buf;

	if (should_fail()) {
		*strp = NULL;
		return -1;
	}
	va_copy(ap2, ap);
	len = vsnprintf(NULL, 0, fmt, ap2);
	va_end(ap2);
	if (len < 0) {
		*strp = NULL;
		return -1;
	}
	buf = __real_malloc((size_t)len + 1);
	if (!buf) {
		*strp = NULL;
		return -1;
	}
	vsnprintf(buf, (size_t)len + 1, fmt, ap);
	*strp = buf;
	return len;
}

int __wrap_asprintf(char **strp, const char *fmt, ...)
{
	va_list ap;
	int ret;

	va_start(ap, fmt);
	ret = __wrap_vasprintf(strp, fmt, ap);
	va_end(ap);
	return ret;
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

static void mk_attr(const char *dir, const char *name, const char *val)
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

int main(void)
{
	char tmp[] = "/tmp/nvme-cov-oom-XXXXXX";
	char jcfg[512], p1[512], p2[512], sl[512];
	FILE *fp = fopen("/dev/null", "we");
	int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
	unsigned char key[32] = { 1, 2, 3, 4 }, out[64];

	if (!mkdtemp(tmp))
		return 0;
	setenv("LIBNVME_SYSFS_PATH", tmp, 1);

	snprintf(p1, sizeof(p1), "%s/sys/class/nvme", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme-subsystem", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/block", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0", tmp);
	mkdir_p(p1);
	mk_attr(p1, "subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\n");
	snprintf(p2, sizeof(p2), "%s/sys/devices/nvme0", tmp);
	mkdir_p(p2);
	mk_attr(p2, "transport", "tcp\n");
	mk_attr(p2, "address", "traddr=127.0.0.1,trsvcid=4420\n");
	snprintf(sl, sizeof(sl), "%s/nvme0", p1);
	(void)symlink(p2, sl);
	snprintf(sl, sizeof(sl), "%s/subsystem", p2);
	(void)symlink(p1, sl);
	snprintf(sl, sizeof(sl), "%s/sys/class/nvme-subsystem/nvme-subsys0", tmp);
	(void)symlink(p1, sl);
	snprintf(sl, sizeof(sl), "%s/sys/class/nvme/nvme0", tmp);
	(void)symlink(p2, sl);

	snprintf(p2, sizeof(p2), "%s/sys/devices/nvme-subsys0/nvme0n1", tmp);
	mkdir_p(p2);
	mk_attr(p2, "nsid", "1\n");
	mk_attr(p2, "size", "8\n");
	mk_attr(p2, "csi", "0\n");
	mk_attr(p2, "nuse", "4\n");
	mk_attr(p2, "metadata_bytes", "0\n");
	mk_attr(p2, "queue/logical_block_size", "512\n");
	snprintf(sl, sizeof(sl), "%s/sys/block/nvme0n1", tmp);
	(void)symlink(p2, sl);

	snprintf(p2, sizeof(p2), "%s/sys/devices/nvme0/nvme0c0n1", tmp);
	mkdir_p(p2);
	mk_attr(p2, "nsid", "1\n");
	mk_attr(p2, "ana_state", "optimized\n");
	mk_attr(p2, "queue/logical_block_size", "512\n");

	snprintf(jcfg, sizeof(jcfg), "%s/cfg.json", tmp);
	{
		const char *js =
			"[{\"hostnqn\":\"nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\","
			"\"subsystems\":[{\"nqn\":\"nqn.2014-08.org.nvmexpress:uuid:22222222-2222-3333-4444-555555555555\","
			"\"ports\":[{\"transport\":\"tcp\",\"traddr\":\"127.0.0.1\",\"trsvcid\":\"4420\"}]}]}]";
		mk_attr(tmp, "cfg.json", js);
	}

	/* 1. OOM sweep over log.c & util.c */
	for (int k = 1; k <= 4; k++) {
		g_fail_at = k;
		g_alloc_idx = 0;
		__nvme_msg(NULL, LOG_ERR, "oom_fn", "msg %d\n", k);
	}
	g_fail_at = 1;
	g_alloc_idx = 0;
	free(__nvme_alloc(4096));

	/* 2. OOM sweep over NBFT parser */
	for (int k = 1; k <= 45; k++) {
		struct nbft_info *nbft = NULL;

		g_fail_at = k;
		g_alloc_idx = 0;
		if (nvme_nbft_read(&nbft, "test/nbft/tables/NBFT-Dell.PowerEdge.R660-fw1.5.5-mpath+discovery") == 0) {
			g_fail_at = 0;
			nvme_nbft_free(nbft);
		}
	}

	/* 3. OOM sweep over tree + json read/update/dump */
	for (int k = 1; k <= 60; k++) {
		nvme_root_t r;

		g_fail_at = 0;
		r = nvme_create_root(fp, LOG_ERR);
		if (!r)
			continue;
		(void)nvme_scan_topology(r, NULL, NULL);
		(void)nvme_read_config(r, jcfg);
		r->modified = true;

		g_fail_at = k;
		g_alloc_idx = 0;
		(void)nvme_update_config(r);

		g_fail_at = k;
		g_alloc_idx = 0;
		if (devnull >= 0) {
			int saved = dup(STDOUT_FILENO);
			dup2(devnull, STDOUT_FILENO);
			(void)nvme_dump_tree(r);
			if (saved >= 0) {
				dup2(saved, STDOUT_FILENO);
				close(saved);
			}
		}

		g_fail_at = 0;
		nvme_free_tree(r);
	}
	for (int k = 1; k <= 45; k++) {
		nvme_root_t r;

		g_fail_at = k;
		g_alloc_idx = 0;
		r = nvme_create_root(fp, LOG_ERR);
		if (r) {
			(void)nvme_scan_topology(r, NULL, NULL);
			g_fail_at = 0;
			nvme_free_tree(r);
		}
	}

	/* 4. OOM sweep over linux.c crypto / key derivation */
	for (int k = 1; k <= 30; k++) {
		char *ek;

		g_fail_at = k;
		g_alloc_idx = 0;
		(void)nvme_gen_dhchap_key("nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
					  NVME_HMAC_ALG_SHA2_256, 32, key, out);

		g_fail_at = k;
		g_alloc_idx = 0;
		ek = nvme_export_tls_key_versioned(1, NVME_HMAC_ALG_SHA2_256, key, 32);
		g_fail_at = 0;
		free(ek);

		g_fail_at = k;
		g_alloc_idx = 0;
		(void)nvme_insert_tls_key_versioned(".nvme", "psk", "nqn.h", "nqn.s",
						    1, NVME_HMAC_ALG_SHA2_256, key, 32);

		g_fail_at = k;
		g_alloc_idx = 0;
		(void)nvme_insert_tls_key_compat(".nvme", "psk", "nqn.h", "nqn.s",
						 1, NVME_HMAC_ALG_SHA2_256, key, 32);
	}

	/* 5. OOM sweep over mi-mctp open / scan */
	for (int k = 1; k <= 10; k++) {
		nvme_root_t mr;
		nvme_mi_ep_t ep;

		g_fail_at = k;
		g_alloc_idx = 0;
		mr = nvme_mi_scan_mctp();
		g_fail_at = 0;
		if (mr)
			nvme_mi_free_root(mr);

		mr = nvme_mi_create_root(fp, LOG_ERR);
		if (mr) {
			g_fail_at = k;
			g_alloc_idx = 0;
			ep = nvme_mi_open_mctp(mr, 1, 8);
			g_fail_at = 0;
			if (ep)
				nvme_mi_close(ep);
			nvme_mi_free_root(mr);
		}
	}

	g_fail_at = 0;
	if (devnull >= 0)
		close(devnull);
	if (fp)
		fclose(fp);
	return 0;
}
