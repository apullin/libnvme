// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * In-process libFuzzer + differential round-trip harness for:
 *  - URI parser (nvme_parse_uri / nvme_free_uri)
 *  - TLS PSK import/export & HKDF key derivation
 *  - JSON config parser & serializer WITH CSmith-style idempotence oracle:
 *      json_read_config(input) -> dump J1 -> json_read_config(J1) -> dump J2
 *      assert(J1 == J2)
 *  - UUID, base64, and key-value string utilities
 */

#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include "libnvme.h"
#include "nvme/private.h"
#include "nvme/base64.h"

static void touch_str(const char *s)
{
	if (!s)
		return;
	volatile size_t n = strlen(s);
	(void)n;
}

static void fuzz_uri_and_strings(const char *cstr, size_t len)
{
	struct nvme_fabrics_uri *uri = nvme_parse_uri(cstr);
	if (uri) {
		touch_str(uri->scheme);
		touch_str(uri->protocol);
		touch_str(uri->userinfo);
		touch_str(uri->host);
		touch_str(uri->query);
		touch_str(uri->fragment);
		for (char **seg = uri->path_segments; seg && *seg; seg++)
			touch_str(*seg);
		nvme_free_uri(uri);
	}

	unsigned char uuid[NVME_UUID_LEN];
	if (nvme_uuid_from_string(cstr, uuid) == 0) {
		char uuid_out[NVME_UUID_LEN_STRING];
		nvme_uuid_to_string(uuid, uuid_out);
	}

	char *dup_s = strdup(cstr);
	if (dup_s) {
		char *stripped = kv_strip(dup_s);
		if (stripped)
			(void)kv_keymatch(stripped, "NAME");
		free(dup_s);
	}

	if (len > 0 && len <= 1024) {
		unsigned char *decoded = malloc(len);
		if (decoded) {
			(void)base64_decode(cstr, (int)len, decoded);
			free(decoded);
		}
	}
}

static void fuzz_tls_psk(const char *cstr, const uint8_t *data, size_t size)
{
	unsigned char version = 0, hmac = 0;
	size_t key_len = 0;

	unsigned char *psk = nvme_import_tls_key_versioned(cstr, &version, &hmac, &key_len);
	if (psk) {
		char *reexported = nvme_export_tls_key_versioned(version, hmac, psk, key_len);
		if (reexported) {
			unsigned char v2 = 0, h2 = 0;
			size_t klen2 = 0;
			unsigned char *psk2 = nvme_import_tls_key_versioned(
				reexported, &v2, &h2, &klen2);
			assert(psk2 != NULL);
			assert(v2 == version);
			assert(h2 == hmac);
			assert(klen2 == key_len);
			assert(memcmp(psk, psk2, key_len) == 0);
			free(psk2);
			free(reexported);
		}
		free(psk);
	}

	if (size >= 52) {
		unsigned char raw_hmac = data[0] % 3;
		size_t klen = (data[1] & 1) ? 48 : 32;
		if (raw_hmac == NVME_HMAC_ALG_SHA2_256)
			klen = 32;
		else if (raw_hmac == NVME_HMAC_ALG_SHA2_384)
			klen = 48;

		char *exported = nvme_export_tls_key_versioned(1, raw_hmac, data + 2, klen);
		if (exported) {
			unsigned char iv = 0, ih = 0;
			size_t ilen = 0;
			unsigned char *imp = nvme_import_tls_key_versioned(
				exported, &iv, &ih, &ilen);
			assert(imp != NULL);
			assert(ilen == klen);
			assert(memcmp(imp, data + 2, klen) == 0);
			free(imp);
			free(exported);
		}

		int ver = (data[1] >> 1) & 1;
		char *id = nvme_generate_tls_key_identity(
			"nqn.2014-08.org.nvmexpress:uuid:01234567-89ab-cdef-0123-456789abcdef",
			cstr, ver, raw_hmac, (unsigned char *)(data + 2), (int)klen);
		free(id);
	}
}

static char *read_all_fd(int fd, size_t *out_len)
{
	off_t sz = lseek(fd, 0, SEEK_END);
	if (sz < 0)
		return NULL;
	lseek(fd, 0, SEEK_SET);
	char *buf = malloc((size_t)sz + 1);
	if (!buf)
		return NULL;
	ssize_t n = (sz > 0) ? read(fd, buf, (size_t)sz) : 0;
	if (n < 0) {
		free(buf);
		return NULL;
	}
	buf[n] = '\0';
	*out_len = (size_t)n;
	return buf;
}

static void fuzz_json(const uint8_t *data, size_t size, FILE *sink_fp)
{
	int fd = memfd_create("json_in", MFD_CLOEXEC);
	if (fd < 0)
		return;

	if (size > 0 && write(fd, data, size) != (ssize_t)size) {
		close(fd);
		return;
	}

	char path_in[64];
	snprintf(path_in, sizeof(path_in), "/proc/self/fd/%d", fd);

	nvme_root_t r1 = nvme_create_root(sink_fp, -1);
	if (r1) {
		if (json_read_config(r1, path_in) == 0) {
			(void)json_dump_tree(r1);

			int fd_j1 = memfd_create("json_j1", MFD_CLOEXEC);
			int fd_j2 = memfd_create("json_j2", MFD_CLOEXEC);
			if (fd_j1 >= 0 && fd_j2 >= 0) {
				char path_j1[64], path_j2[64];
				snprintf(path_j1, sizeof(path_j1), "/proc/self/fd/%d", fd_j1);
				snprintf(path_j2, sizeof(path_j2), "/proc/self/fd/%d", fd_j2);

				if (json_update_config(r1, path_j1) == 0) {
					nvme_root_t r2 = nvme_create_root(sink_fp, -1);
					if (r2) {
						if (json_read_config(r2, path_j1) == 0 &&
						    json_update_config(r2, path_j2) == 0) {
							size_t l1 = 0, l2 = 0;
							char *s1 = read_all_fd(fd_j1, &l1);
							char *s2 = read_all_fd(fd_j2, &l2);
							if (s1 && s2) {
								/* Canonical config round-trip oracle */
								assert(l1 == l2);
								assert(memcmp(s1, s2, l1) == 0);
							}
							free(s1);
							free(s2);
						}
						nvme_free_tree(r2);
					}
				}
			}
			if (fd_j1 >= 0)
				close(fd_j1);
			if (fd_j2 >= 0)
				close(fd_j2);
		}
		nvme_free_tree(r1);
	}

	close(fd);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size > 64 * 1024)
		return 0;

	static FILE *sink_fp = NULL;
	if (!sink_fp) {
		sink_fp = fopen("/dev/null", "w");
		nvme_init_default_logging(sink_fp, -1, false, false);
	}

	char *cstr = malloc(size + 1);
	if (!cstr)
		return 0;
	if (size > 0)
		memcpy(cstr, data, size);
	cstr[size] = '\0';

	fuzz_uri_and_strings(cstr, size);
	fuzz_tls_psk(cstr, data, size);
	fuzz_json(data, size, sink_fp);

	free(cstr);
	return 0;
}
