// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Structure-aware / checksum-fixing libFuzzer harness for ACPI NBFT parser.
 * Uses memfd + /proc/self/fd/<fd> for zero-disk-IO in-memory fuzzing.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include "libnvme.h"
#include "nvme/private.h"

static void touch_cstr(const char *s)
{
	if (!s)
		return;
	volatile size_t n = strlen(s);
	(void)n;
}

static void inspect_parsed_nbft(const struct nbft_info *nbft)
{
	if (!nbft)
		return;

	touch_cstr(nbft->filename);
	touch_cstr(nbft->host.nqn);
	if (nbft->host.id) {
		volatile uint8_t b = nbft->host.id[0] ^ nbft->host.id[15];
		(void)b;
	}

	for (struct nbft_info_hfi **h = nbft->hfi_list; h && *h; h++) {
		touch_cstr((*h)->transport);
		touch_cstr((*h)->tcp_info.ipaddr);
		touch_cstr((*h)->tcp_info.gateway_ipaddr);
		touch_cstr((*h)->tcp_info.host_name);
	}

	for (struct nbft_info_discovery **d = nbft->discovery_list; d && *d; d++) {
		touch_cstr((*d)->uri);
		touch_cstr((*d)->nqn);
	}

	for (struct nbft_info_subsystem_ns **s = nbft->subsystem_ns_list; s && *s; s++) {
		touch_cstr((*s)->transport);
		touch_cstr((*s)->traddr);
		touch_cstr((*s)->trsvcid);
		touch_cstr((*s)->subsys_nqn);
		touch_cstr((*s)->dhcp_root_path_string);
		for (int i = 0; i < (*s)->num_hfis; i++) {
			if ((*s)->hfis && (*s)->hfis[i])
				touch_cstr((*s)->hfis[i]->transport);
		}
	}
}

static void run_nbft_bytes(const uint8_t *buf, size_t size)
{
	int fd = memfd_create("nbft_fuzz", MFD_CLOEXEC);
	if (fd < 0)
		return;

	if (size > 0 && write(fd, buf, size) != (ssize_t)size) {
		close(fd);
		return;
	}

	char path[64];
	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);

	struct nbft_info *nbft = NULL;
	if (nvme_nbft_read(&nbft, path) == 0 && nbft) {
		inspect_parsed_nbft(nbft);
		nvme_nbft_free(nbft);
	}

	close(fd);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size > 256 * 1024)
		return 0;

	static bool log_silenced = false;
	if (!log_silenced) {
		nvme_init_default_logging(stderr, -1, false, false);
		log_silenced = true;
	}

	/* Pass 1: raw bytes */
	run_nbft_bytes(data, size);

	/*
	 * Pass 2: validity-gate repair (CSmith/NNSmith style).
	 * Repair signature, revision, and 8-bit ACPI checksum so mutations
	 * reliably reach deep descriptor and heap-object parsing logic.
	 */
	if (size >= sizeof(struct nbft_header) + sizeof(struct nbft_control)) {
		uint8_t *patched = malloc(size);
		if (!patched)
			return 0;
		memcpy(patched, data, size);

		struct nbft_header *hdr = (struct nbft_header *)patched;
		memcpy(hdr->signature, NBFT_HEADER_SIG, 4);
		hdr->major_revision = 1;
		hdr->minor_revision = 0;
		hdr->checksum = 0;

		uint8_t sum = 0;
		for (size_t i = 0; i < size; i++)
			sum = (uint8_t)(sum + patched[i]);
		hdr->checksum = (uint8_t)(0u - sum);

		run_nbft_bytes(patched, size);
		free(patched);
	}

	return 0;
}
