// SPDX-License-Identifier: LGPL-2.1-or-later
// WRAP: -Wl,--wrap=EVP_PKEY_CTX_new_id,--wrap=EVP_PKEY_derive_init,--wrap=EVP_PKEY_CTX_set_hkdf_md,--wrap=EVP_PKEY_CTX_set1_hkdf_key,--wrap=EVP_PKEY_CTX_add1_hkdf_info,--wrap=EVP_PKEY_derive,--wrap=OSSL_LIB_CTX_new,--wrap=EVP_MAC_fetch,--wrap=EVP_MAC_CTX_new,--wrap=EVP_MAC_init,--wrap=EVP_MAC_update,--wrap=EVP_MAC_final,--wrap=inet_ntop,--wrap=keyctl_search,--wrap=add_key
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <keyutils.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <ccan/endian/endian.h>
#include <libnvme.h>
#include <libnvme-mi.h>
#include "nvme/private.h"

extern int nvme_mi_submit(nvme_mi_ep_t ep, struct nvme_mi_req *req,
			  struct nvme_mi_resp *resp);

/* Real OpenSSL & libc symbols */
extern EVP_PKEY_CTX *__real_EVP_PKEY_CTX_new_id(int id, ENGINE *e);
extern int __real_EVP_PKEY_derive_init(EVP_PKEY_CTX *ctx);
extern int __real_EVP_PKEY_CTX_set_hkdf_md(EVP_PKEY_CTX *ctx, const EVP_MD *md);
extern int __real_EVP_PKEY_CTX_set1_hkdf_key(EVP_PKEY_CTX *ctx, const unsigned char *key, int keylen);
extern int __real_EVP_PKEY_CTX_add1_hkdf_info(EVP_PKEY_CTX *ctx, const unsigned char *info, int infolen);
extern int __real_EVP_PKEY_derive(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *keylen);
extern OSSL_LIB_CTX *__real_OSSL_LIB_CTX_new(void);
extern EVP_MAC *__real_EVP_MAC_fetch(OSSL_LIB_CTX *libctx, const char *algorithm, const char *properties);
extern EVP_MAC_CTX *__real_EVP_MAC_CTX_new(EVP_MAC *mac);
extern int __real_EVP_MAC_init(EVP_MAC_CTX *ctx, const unsigned char *key, size_t keylen, const OSSL_PARAM params[]);
extern int __real_EVP_MAC_update(EVP_MAC_CTX *ctx, const unsigned char *data, size_t datalen);
extern int __real_EVP_MAC_final(EVP_MAC_CTX *ctx, unsigned char *out, size_t *outl, size_t outsize);
extern const char *__real_inet_ntop(int af, const void *src, char *dst, socklen_t size);

static int g_ossl_fail_at;
static int g_ossl_idx;
static bool ossl_fail(void)
{
	return (g_ossl_fail_at > 0 && ++g_ossl_idx == g_ossl_fail_at);
}

EVP_PKEY_CTX *__wrap_EVP_PKEY_CTX_new_id(int id, ENGINE *e)
{ return ossl_fail() ? NULL : __real_EVP_PKEY_CTX_new_id(id, e); }
int __wrap_EVP_PKEY_derive_init(EVP_PKEY_CTX *ctx)
{ return ossl_fail() ? 0 : __real_EVP_PKEY_derive_init(ctx); }
int __wrap_EVP_PKEY_CTX_set_hkdf_md(EVP_PKEY_CTX *ctx, const EVP_MD *md)
{ return ossl_fail() ? 0 : __real_EVP_PKEY_CTX_set_hkdf_md(ctx, md); }
int __wrap_EVP_PKEY_CTX_set1_hkdf_key(EVP_PKEY_CTX *ctx, const unsigned char *key, int keylen)
{ return ossl_fail() ? 0 : __real_EVP_PKEY_CTX_set1_hkdf_key(ctx, key, keylen); }
int __wrap_EVP_PKEY_CTX_add1_hkdf_info(EVP_PKEY_CTX *ctx, const unsigned char *info, int infolen)
{ return ossl_fail() ? 0 : __real_EVP_PKEY_CTX_add1_hkdf_info(ctx, info, infolen); }
int __wrap_EVP_PKEY_derive(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *keylen)
{ return ossl_fail() ? 0 : __real_EVP_PKEY_derive(ctx, key, keylen); }
OSSL_LIB_CTX *__wrap_OSSL_LIB_CTX_new(void)
{ return ossl_fail() ? NULL : __real_OSSL_LIB_CTX_new(); }
EVP_MAC *__wrap_EVP_MAC_fetch(OSSL_LIB_CTX *libctx, const char *algorithm, const char *properties)
{ return ossl_fail() ? NULL : __real_EVP_MAC_fetch(libctx, algorithm, properties); }
EVP_MAC_CTX *__wrap_EVP_MAC_CTX_new(EVP_MAC *mac)
{ return ossl_fail() ? NULL : __real_EVP_MAC_CTX_new(mac); }
int __wrap_EVP_MAC_init(EVP_MAC_CTX *ctx, const unsigned char *key, size_t keylen, const OSSL_PARAM params[])
{ return ossl_fail() ? 0 : __real_EVP_MAC_init(ctx, key, keylen, params); }
int __wrap_EVP_MAC_update(EVP_MAC_CTX *ctx, const unsigned char *data, size_t datalen)
{ return ossl_fail() ? 0 : __real_EVP_MAC_update(ctx, data, datalen); }
int __wrap_EVP_MAC_final(EVP_MAC_CTX *ctx, unsigned char *out, size_t *outl, size_t outsize)
{ return ossl_fail() ? 0 : __real_EVP_MAC_final(ctx, out, outl, outsize); }

static int g_ntop_fail;
const char *__wrap_inet_ntop(int af, const void *src, char *dst, socklen_t size)
{
	if (g_ntop_fail) {
		errno = ENOSPC;
		return NULL;
	}
	return __real_inet_ntop(af, src, dst, size);
}

long __wrap_keyctl_search(key_serial_t ringid, const char *type,
			  const char *description, key_serial_t destringid)
{
	(void)ringid;
	(void)type;
	(void)description;
	(void)destringid;
	return 12345;
}

key_serial_t __wrap_add_key(const char *type, const char *description,
			    const void *payload, size_t plen,
			    key_serial_t ringid)
{
	(void)type;
	(void)description;
	(void)payload;
	(void)plen;
	(void)ringid;
	return 67890;
}

static void sweep_openssl_fault_injection(void)
{
	unsigned char key[48] = { 1, 2, 3, 4 };
	unsigned char out[64];

	for (int k = 1; k <= 32; k++) {
		g_ossl_fail_at = k;
		g_ossl_idx = 0;
		(void)nvme_gen_dhchap_key("nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
					  NVME_HMAC_ALG_SHA2_256, 32, key, out);

		g_ossl_fail_at = k;
		g_ossl_idx = 0;
		(void)nvme_insert_tls_key_versioned(".nvme", "psk",
			"nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
			"nqn.2014-08.org.nvmexpress:uuid:22222222-2222-3333-4444-555555555555",
			0, NVME_HMAC_ALG_SHA2_256, key, 32);

		g_ossl_fail_at = k;
		g_ossl_idx = 0;
		(void)nvme_insert_tls_key_versioned(".nvme", "psk",
			"nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
			"nqn.2014-08.org.nvmexpress:uuid:22222222-2222-3333-4444-555555555555",
			1, NVME_HMAC_ALG_SHA2_384, key, 48);

		g_ossl_fail_at = k;
		g_ossl_idx = 0;
		(void)nvme_insert_tls_key_compat(".nvme", "psk",
			"nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
			"nqn.2014-08.org.nvmexpress:uuid:22222222-2222-3333-4444-555555555555",
			1, NVME_HMAC_ALG_SHA2_256, key, 32);

		g_ossl_fail_at = k;
		g_ossl_idx = 0;
		free(nvme_generate_tls_key_identity(
			"nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
			"nqn.2014-08.org.nvmexpress:uuid:22222222-2222-3333-4444-555555555555",
			1, NVME_HMAC_ALG_SHA2_256, key, 32));

		g_ossl_fail_at = k;
		g_ossl_idx = 0;
		free(nvme_generate_tls_key_identity_compat(
			"nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
			"nqn.2014-08.org.nvmexpress:uuid:22222222-2222-3333-4444-555555555555",
			1, NVME_HMAC_ALG_SHA2_256, key, 32));
	}
	g_ossl_fail_at = 0;

	/* Success + invalid hmac/version/size paths with mocked keyring */
	(void)nvme_insert_tls_key_versioned(".nvme", "psk", "nqn.h", "nqn.s",
					    0, NVME_HMAC_ALG_SHA2_256, key, 32);
	(void)nvme_insert_tls_key_versioned(".nvme", "psk", "nqn.h", "nqn.s",
					    1, NVME_HMAC_ALG_SHA2_256, key, 32);
	(void)nvme_insert_tls_key_compat(".nvme", "psk", "nqn.h", "nqn.s",
					 0, NVME_HMAC_ALG_SHA2_256, key, 32);
	(void)nvme_insert_tls_key_compat(".nvme", "psk", "nqn.h", "nqn.s",
					 1, NVME_HMAC_ALG_SHA2_256, key, 32);
	(void)nvme_insert_tls_key_versioned(".nvme", "psk", "nqn.h", "nqn.s",
					    1, 99, key, 32);
	(void)nvme_insert_tls_key_compat(".nvme", "psk", "nqn.h", "nqn.s",
					 1, 99, key, 32);
	(void)nvme_insert_tls_key_versioned(".nvme", "psk", "nqn.h", "nqn.s",
					    2, NVME_HMAC_ALG_SHA2_256, key, 32);
	(void)nvme_insert_tls_key_compat(".nvme", "psk", "nqn.h", "nqn.s",
					 2, NVME_HMAC_ALG_SHA2_256, key, 32);

	/* Also cover NONE hmac length errors in export/import */
	(void)nvme_export_tls_key_versioned(1, NVME_HMAC_ALG_NONE, key, 16);
	(void)nvme_import_tls_key_versioned("NVMeTLSkey-1:00:short:", NULL, NULL, NULL);
	/* Invalid base64 characters in 65-char key + valid base64 wrong decoded length */
	(void)nvme_import_tls_key_versioned(
		"NVMeTLSkey-1:01:@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@:", NULL, NULL, NULL);
	(void)nvme_import_tls_key_versioned(
		"NVMeTLSkey-1:01:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA====:", NULL, NULL, NULL);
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

static void sweep_nbft_and_mi_edges(const char *tmp)
{
	struct nbft_info *nbft = NULL;
	char nbft_file[512];

	(void)nvme_nbft_read(NULL, "x");
	(void)nvme_nbft_read(&nbft, NULL);

	/* Synthesize a valid-checksum NBFT with security profile + unknown HFI trtype */
	{
		unsigned char raw[640];
		struct nbft_header *hdr = (void *)raw;
		struct nbft_control *ctl = (void *)(raw + 64);
		struct nbft_host *hst = (void *)(raw + 128);
		struct nbft_hfi *hfi = (void *)(raw + 192);
		struct nbft_security *sec = (void *)(raw + 256);
		struct nbft_ssns *ssns = (void *)(raw + 320);
		uint8_t sum = 0;
		int fd;

		memset(raw, 0, sizeof(raw));
		memcpy(hdr->signature, "NBFT", 4);
		hdr->length = cpu_to_le32(sizeof(raw));
		hdr->major_revision = 1;
		hdr->minor_revision = 0;
		hdr->heap_offset = cpu_to_le32(480);
		hdr->heap_length = cpu_to_le32(120);

		ctl->structure_id = NBFT_DESC_CONTROL;
		ctl->major_revision = 1;
		ctl->flags = NBFT_CONTROL_VALID;
		ctl->hdesc.offset = cpu_to_le32(128);
		ctl->hdesc.length = cpu_to_le16(sizeof(*hst));
		ctl->hfio = cpu_to_le32(192);
		ctl->hfil = cpu_to_le16(sizeof(*hfi));
		ctl->num_hfi = 1;
		ctl->seco = cpu_to_le32(256);
		ctl->secl = cpu_to_le16(sizeof(*sec));
		ctl->num_sec = 1;
		ctl->ssnso = cpu_to_le32(320);
		ctl->ssnsl = cpu_to_le16(sizeof(*ssns));
		ctl->num_ssns = 1;

		hst->structure_id = NBFT_DESC_HOST;
		hst->flags = NBFT_HOST_VALID;
		hst->host_nqn_obj.offset = cpu_to_le32(490);
		hst->host_nqn_obj.length = cpu_to_le16(10);
		memcpy(raw + 490, "nqn.nbft.h", 10);

		hfi->structure_id = NBFT_DESC_HFI;
		hfi->index = 1;
		hfi->flags = NBFT_HFI_VALID;
		hfi->trtype = 99; /* triggers default: "invalid" */

		sec->structure_id = NBFT_DESC_SECURITY;
		sec->index = 1;
		sec->flags = NBFT_SECURITY_VALID;

		ssns->structure_id = NBFT_DESC_SSNS;
		ssns->index = cpu_to_le16(1);
		ssns->flags = cpu_to_le16(NBFT_SSNS_VALID);
		ssns->trtype = NBFT_TRTYPE_TCP;
		ssns->primary_hfi_desc_index = 1;
		ssns->security_desc_index = 1;
		ssns->subsys_traddr_obj.offset = cpu_to_le32(510);
		ssns->subsys_traddr_obj.length = cpu_to_le16(16);
		ssns->subsys_trsvcid_obj.offset = cpu_to_le32(530);
		ssns->subsys_trsvcid_obj.length = cpu_to_le16(4);
		memcpy(raw + 530, "4420", 4);
		ssns->subsys_ns_nqn_obj.offset = cpu_to_le32(540);
		ssns->subsys_ns_nqn_obj.length = cpu_to_le16(10);
		memcpy(raw + 540, "nqn.nbft.s", 10);

		for (size_t i = 0; i < sizeof(raw); i++)
			sum = (uint8_t)(sum + raw[i]);
		hdr->checksum = (uint8_t)(0 - sum);

		snprintf(nbft_file, sizeof(nbft_file), "%s/synth.nbft", tmp);
		fd = open(nbft_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		if (fd >= 0) {
			(void)write(fd, raw, sizeof(raw));
			close(fd);
		}
		if (nvme_nbft_read(&nbft, nbft_file) == 0)
			nvme_nbft_free(nbft);
	}

	/* MI nvme_mi_submit header validation & MCTP wrong-transport guards */
	{
		FILE *fp = fopen("/dev/null", "we");
		nvme_root_t mr = nvme_mi_create_root(fp, LOG_DEBUG);
		nvme_mi_ep_t ep = nvme_mi_init_ep(mr);
		struct nvme_mi_msg_hdr rhdr = { 0 }, shdr = { 0 };
		struct nvme_mi_req req = { .hdr = &rhdr, .hdr_len = 2 };
		struct nvme_mi_resp resp = { .hdr = &shdr, .hdr_len = sizeof(shdr) };

		(void)nvme_mi_submit(ep, &req, &resp);
		req.hdr_len = 5;
		(void)nvme_mi_submit(ep, &req, &resp);
		req.hdr_len = sizeof(rhdr);
		resp.hdr_len = 2;
		(void)nvme_mi_submit(ep, &req, &resp);
		resp.hdr_len = 5;
		(void)nvme_mi_submit(ep, &req, &resp);

		nvme_mi_free_root(mr);
		if (fp)
			fclose(fp);
	}
}

static void sweep_tree_fabrics_dmi_edges(const char *tmp)
{
	char p1[512], p2[512], sl[512];
	FILE *fp = fopen("/dev/null", "we");
	nvme_root_t r;
	nvme_host_t h;

	/* DMI entries with invalid type, empty raw, and valid type-1 UUID + bad sysfs ints */
	snprintf(p1, sizeof(p1), "%s/sys/firmware/dmi/entries/1-0", tmp);
	mkdir_p(p1);
	put_attr(p1, "type", "not_int\n");
	snprintf(p1, sizeof(p1), "%s/sys/firmware/dmi/entries/1-1", tmp);
	mkdir_p(p1);
	put_attr(p1, "type", "1\n");
	put_attr(p1, "raw", ""); /* empty raw */

	snprintf(p1, sizeof(p1), "%s/sys/class/nvme", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/class/nvme-subsystem", tmp);
	mkdir_p(p1);
	snprintf(p1, sizeof(p1), "%s/sys/block", tmp);
	mkdir_p(p1);

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0", tmp);
	mkdir_p(p1);
	put_attr(p1, "subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\n");
	snprintf(p2, sizeof(p2), "%s/sys/devices/nvme0", tmp);
	mkdir_p(p2);
	put_attr(p2, "transport", "tcp\n");
	put_attr(p2, "address", "traddr=127.0.0.1,trsvcid=4420,host_iface=lo\n");
	put_attr(p2, "dhchap_ctrl_secret", "DHHC-1:01:aaaa:\n");
	put_attr(p2, "tls_key", "0102\n");
	snprintf(sl, sizeof(sl), "%s/nvme0", p1);
	(void)symlink(p2, sl);
	snprintf(sl, sizeof(sl), "%s/subsystem", p2);
	(void)symlink(p1, sl);
	snprintf(sl, sizeof(sl), "%s/sys/class/nvme-subsystem/nvme-subsys0", tmp);
	(void)symlink(p1, sl);
	snprintf(sl, sizeof(sl), "%s/sys/class/nvme/nvme0", tmp);
	(void)symlink(p2, sl);

	/* Bad sysfs numeric attributes on nvme0n1 .. nvme0n4 to cover strto* error branches */
	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0/nvme0n1", tmp);
	mkdir_p(p1);
	put_attr(p1, "nsid", "notnum\n");
	put_attr(p1, "size", "8\n");
	put_attr(p1, "queue/logical_block_size", "512\n");

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0/nvme0n2", tmp);
	mkdir_p(p1);
	put_attr(p1, "nsid", "99999999999999999999999999999\n");
	put_attr(p1, "size", "8\n");
	put_attr(p1, "queue/logical_block_size", "512\n");

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0/nvme0n3", tmp);
	mkdir_p(p1);
	put_attr(p1, "nsid", "1\n");
	put_attr(p1, "size", "notnum\n");
	put_attr(p1, "queue/logical_block_size", "512\n");

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0/nvme0n4", tmp);
	mkdir_p(p1);
	put_attr(p1, "nsid", "1\n");
	put_attr(p1, "size", "8\n");
	put_attr(p1, "queue/logical_block_size", "notnum\n");

	snprintf(p1, sizeof(p1), "%s/sys/devices/nvme-subsys0/nvme0n5", tmp);
	mkdir_p(p1);
	put_attr(p1, "nsid", "1\n");
	put_attr(p1, "size", "8\n");
	put_attr(p1, "queue/logical_block_size", "512\n");
	put_attr(p1, "csi", "999\n");
	put_attr(p1, "nuse", "4\n");
	put_attr(p1, "metadata_bytes", "0\n");

	r = nvme_create_root(fp, LOG_DEBUG);
	(void)nvme_scan_topology(r, NULL, NULL);
	h = nvme_default_host(r);

	/* util.c inet_ntop failure in hostname2traddr */
	g_ntop_fail = 1;
	{
		nvme_ctrl_t c = nvme_create_ctrl(r, NVME_DISC_SUBSYS_NAME, "tcp",
						 "localhost", "localhost", "4420", NULL);
		if (c)
			nvme_free_ctrl(c);
	}
	g_ntop_fail = 0;

	/* tree.c / fabrics.c edge cases */
	(void)nvme_create_ctrl(r, NULL, "tcp", "127.0.0.1", NULL, "4420", NULL);
	(void)nvme_create_ctrl(r, NVME_DISC_SUBSYS_NAME, NULL, "127.0.0.1", NULL, "4420", NULL);
	(void)nvme_lookup_subsystem(h, "sub0", NULL);
	{
		nvme_subsystem_t ds = nvme_lookup_subsystem(h, "disc0", NVME_DISC_SUBSYS_NAME);
		nvme_ctrl_t c = nvme_create_ctrl(r, NVME_DISC_SUBSYS_NAME, "tcp",
						 "::1", NULL, "4420", "lo");
		if (c && ds) {
			struct nvme_fabrics_config cfg;
			nvmf_default_config(&cfg);
			cfg.queue_size = 64;
			cfg.nr_io_queues = 2;
			cfg.reconnect_delay = 5;
			cfg.ctrl_loss_tmo = -2;
			cfg.tls_configured_key = 123;
			(void)nvmf_add_ctrl(h, c, &cfg);

			/* Exercise nvmf_dim error guards */
			(void)nvmf_register_ctrl(c, NVMF_DIM_TAS_REGISTER, NULL);
			c->s = ds;
			(void)nvmf_register_ctrl(c, NVMF_DIM_TAS_REGISTER, NULL);
			c->s = NULL;

			/* Short src_addr buffer in nvme_ctrl_get_src_addr */
			c->address = strdup("traddr=127.0.0.1,src_addr=127.0.0.1");
			{
				char tiny[4];
				(void)nvme_ctrl_get_src_addr(c, tiny, sizeof(tiny));
			}
			nvme_free_ctrl(c);
		}
	}

	/* JSON write failure on read-only fd (/dev/null opened O_RDONLY -> dup to stdout) */
	{
		int rofd = open("/dev/null", O_RDONLY | O_CLOEXEC);
		if (rofd >= 0) {
			int saved = dup(STDOUT_FILENO);
			dup2(rofd, STDOUT_FILENO);
			(void)nvme_dump_tree(r);
			if (saved >= 0) {
				dup2(saved, STDOUT_FILENO);
				close(saved);
			}
			close(rofd);
		}
	}

	nvme_free_tree(r);
	if (fp)
		fclose(fp);
}

int main(void)
{
	char tmp[] = "/tmp/nvme-cov-final-XXXXXX";

	if (!mkdtemp(tmp))
		return 0;
	setenv("LIBNVME_SYSFS_PATH", tmp, 1);

	sweep_openssl_fault_injection();
	sweep_nbft_and_mi_edges(tmp);
	sweep_tree_fabrics_dmi_edges(tmp);
	return 0;
}
