// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Level-2 Structure-Aware NBFT AST Synthesizer & Custom Mutator Fuzzer.
 *
 * Implements LLVMFuzzerCustomMutator to construct rich multi-descriptor
 * ACPI NBFT tables (Header + Control + Host + N*HFI/TCP + M*Security +
 * K*Discovery + P*SSNS/ExtInfo + Heap strings) with cross-referenced
 * descriptor indices, mutates both structural fields and raw offsets/lengths,
 * repairs the 8-bit ACPI checksum, and verifies nvme_nbft_read().
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <ccan/endian/endian.h>

#include "libnvme.h"
#include "nvme/nbft.h"

size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize);

struct heap_builder {
	uint8_t *buf;
	size_t cap;
	size_t base_off;
	size_t cur;
};

static struct nbft_heap_obj hb_alloc_bytes(struct heap_builder *hb,
					   const void *src, size_t len,
					   bool nul_term)
{
	struct nbft_heap_obj ref = {0, 0};
	size_t need = len + (nul_term ? 1 : 0);
	if (hb->cur + need > hb->cap)
		return ref;
	if (len > 0)
		memcpy(hb->buf + hb->cur, src, len);
	if (nul_term)
		hb->buf[hb->cur + len] = '\0';
	ref.offset = cpu_to_le32((uint32_t)hb->cur);
	ref.length = cpu_to_le16((uint16_t)len);
	hb->cur += need;
	return ref;
}

static struct nbft_heap_obj hb_alloc_str(struct heap_builder *hb, const char *s)
{
	return hb_alloc_bytes(hb, s, strlen(s), true);
}

static uint32_t xorshift32(uint32_t *state)
{
	uint32_t x = *state ? *state : 0x9e3779b9u;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*state = x;
	return x;
}

static void fix_nbft_csum(uint8_t *buf, size_t len)
{
	if (len < sizeof(struct nbft_header))
		return;
	struct nbft_header *hdr = (struct nbft_header *)buf;
	memcpy(hdr->signature, "NBFT", 4);
	hdr->length = cpu_to_le32((uint32_t)len);
	hdr->major_revision = 1;
	hdr->minor_revision = 0;
	hdr->checksum = 0;
	uint8_t sum = 0;
	for (size_t i = 0; i < len; i++)
		sum = (uint8_t)(sum + buf[i]);
	hdr->checksum = (uint8_t)(0u - sum);
}

/* Synthesize a valid multi-descriptor NBFT table from a compact seed */
static size_t synthesize_nbft_ast(uint32_t *rng, uint8_t *out, size_t max_size)
{
	uint8_t n_hfi = (xorshift32(rng) % 3) + 1;
	uint8_t n_sec = xorshift32(rng) % 3;
	uint8_t n_disc = xorshift32(rng) % 3;
	uint8_t n_ssns = (xorshift32(rng) % 4) + 1;

	size_t off_hdr  = 0;
	size_t off_ctrl = off_hdr + sizeof(struct nbft_header);
	size_t off_host = off_ctrl + sizeof(struct nbft_control);
	size_t off_hfi  = off_host + sizeof(struct nbft_host);
	size_t off_sec  = off_hfi + (size_t)n_hfi * sizeof(struct nbft_hfi);
	size_t off_disc = off_sec + (size_t)n_sec * sizeof(struct nbft_security);
	size_t off_ssns = off_disc + (size_t)n_disc * sizeof(struct nbft_discovery);
	size_t off_heap = off_ssns + (size_t)n_ssns * sizeof(struct nbft_ssns);

	if (off_heap + 512 > max_size)
		return 0;

	memset(out, 0, max_size);
	struct heap_builder hb = {
		.buf = out,
		.cap = max_size,
		.base_off = off_heap,
		.cur = off_heap,
	};

	struct nbft_header *hdr = (struct nbft_header *)(out + off_hdr);
	memcpy(hdr->oem_id, "FUZZER", 6);
	memcpy(hdr->oem_table_id, "L2NBFT  ", 8);

	struct nbft_control *ctrl = (struct nbft_control *)(out + off_ctrl);
	ctrl->structure_id = NBFT_DESC_CONTROL;
	ctrl->major_revision = 1;
	ctrl->csl = cpu_to_le16(sizeof(*ctrl));
	ctrl->flags = NBFT_CONTROL_VALID;
	ctrl->hdesc.offset = cpu_to_le32((uint32_t)off_host);
	ctrl->hdesc.length = cpu_to_le16(sizeof(struct nbft_host));
	ctrl->hsv = 1;

	struct nbft_host *host = (struct nbft_host *)(out + off_host);
	host->structure_id = NBFT_DESC_HOST;
	host->flags = NBFT_HOST_VALID | NBFT_HOST_HOSTID_CONFIGURED |
		      NBFT_HOST_HOSTNQN_CONFIGURED |
		      ((xorshift32(rng) % 4) << 3);
	for (int i = 0; i < 16; i++)
		host->host_id[i] = (uint8_t)xorshift32(rng);
	host->host_nqn_obj = hb_alloc_str(
		&hb, "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555");

	/* HFIs + TCP Transport Info heap objects */
	ctrl->hfio = cpu_to_le32((uint32_t)off_hfi);
	ctrl->hfil = cpu_to_le16(sizeof(struct nbft_hfi));
	ctrl->hfiv = 1;
	ctrl->num_hfi = n_hfi;
	for (uint8_t i = 0; i < n_hfi; i++) {
		struct nbft_hfi *hfi = (struct nbft_hfi *)(out + off_hfi + i * sizeof(*hfi));
		hfi->structure_id = NBFT_DESC_HFI;
		hfi->index = i + 1;
		hfi->flags = NBFT_HFI_VALID;
		hfi->trtype = NBFT_TRTYPE_TCP;

		struct nbft_hfi_info_tcp tcp = {0};
		tcp.structure_id = NBFT_DESC_HFI_TRINFO;
		tcp.version = 1;
		tcp.trtype = NBFT_TRTYPE_TCP;
		tcp.trinfo_version = 1;
		tcp.hfi_index = cpu_to_le16(i + 1);
		tcp.flags = NBFT_HFI_INFO_TCP_VALID |
			    ((xorshift32(rng) & 1) ? NBFT_HFI_INFO_TCP_GLOBAL_ROUTE : 0) |
			    ((xorshift32(rng) & 1) ? NBFT_HFI_INFO_TCP_DHCP_OVERRIDE : 0);
		tcp.pci_sbdf = cpu_to_le32(xorshift32(rng) & 0xffffu);
		for (int m = 0; m < 6; m++)
			tcp.mac_addr[m] = (uint8_t)(m + 1 + i);
		if (xorshift32(rng) & 1) {
			/* IPv4-mapped IPv6 (::ffff:192.168.1.X) */
			tcp.ip_address[10] = 0xff;
			tcp.ip_address[11] = 0xff;
			tcp.ip_address[12] = 192;
			tcp.ip_address[13] = 168;
			tcp.ip_address[14] = 1;
			tcp.ip_address[15] = 10 + i;
			tcp.subnet_mask_prefix = 24;
		} else {
			/* Native IPv6 */
			tcp.ip_address[0] = 0xfd;
			tcp.ip_address[1] = 0x09;
			tcp.ip_address[15] = 1 + i;
			tcp.subnet_mask_prefix = 64;
		}
		if (xorshift32(rng) & 1)
			tcp.host_name_obj = hb_alloc_str(&hb, "fuzz-host.local");
		hfi->trinfo_obj = hb_alloc_bytes(&hb, &tcp, sizeof(tcp), false);
	}

	/* Security Descriptors */
	if (n_sec > 0) {
		ctrl->seco = cpu_to_le32((uint32_t)off_sec);
		ctrl->secl = cpu_to_le16(sizeof(struct nbft_security));
		ctrl->secv = 1;
		ctrl->num_sec = n_sec;
		for (uint8_t i = 0; i < n_sec; i++) {
			struct nbft_security *sec =
				(struct nbft_security *)(out + off_sec + i * sizeof(*sec));
			sec->structure_id = NBFT_DESC_SECURITY;
			sec->index = i + 1;
			sec->flags = cpu_to_le16(NBFT_SECURITY_VALID);
			sec->secret_type = NBFT_SECURITY_SECRET_REDFISH_HOST_IFACE_URI;
			sec->sec_keypath_obj = hb_alloc_str(&hb, "redfish://localhost/Keys/1");
		}
	}

	/* Discovery Descriptors */
	if (n_disc > 0) {
		ctrl->disco = cpu_to_le32((uint32_t)off_disc);
		ctrl->discl = cpu_to_le16(sizeof(struct nbft_discovery));
		ctrl->discv = 1;
		ctrl->num_disc = n_disc;
		for (uint8_t i = 0; i < n_disc; i++) {
			struct nbft_discovery *d =
				(struct nbft_discovery *)(out + off_disc + i * sizeof(*d));
			d->structure_id = NBFT_DESC_DISCOVERY;
			d->flags = 1;
			d->index = i + 1;
			d->hfi_index = (i % n_hfi) + 1;
			d->sec_index = n_sec ? ((i % n_sec) + 1) : 0;
			d->discovery_ctrl_addr_obj = hb_alloc_str(&hb, "nvme+tcp://192.168.1.1:8009/");
			d->discovery_ctrl_nqn_obj = hb_alloc_str(&hb, NVME_DISC_SUBSYS_NAME);
		}
	}

	/* Subsystem Namespace (SSNS) + Extended Info Descriptors */
	ctrl->ssnso = cpu_to_le32((uint32_t)off_ssns);
	ctrl->ssnsl = cpu_to_le16(sizeof(struct nbft_ssns));
	ctrl->ssnsv = 1;
	ctrl->num_ssns = n_ssns;
	for (uint8_t i = 0; i < n_ssns; i++) {
		struct nbft_ssns *ss = (struct nbft_ssns *)(out + off_ssns + i * sizeof(*ss));
		ss->structure_id = NBFT_DESC_SSNS;
		ss->index = cpu_to_le16(i + 1);
		uint16_t sflags = NBFT_SSNS_VALID | NBFT_SSNS_EXTENDED_INFO_IN_USE |
				  ((xorshift32(rng) & 1) ? NBFT_SSNS_DHCP_ROOT_PATH_OVERRIDE : 0) |
				  ((n_sec && (xorshift32(rng) & 1)) ? NBFT_SSNS_USE_SECURITY_FIELD : 0) |
				  ((n_disc && (xorshift32(rng) & 1)) ? NBFT_SSNS_DISCOVERED_NAMESPACE : 0);
		ss->flags = cpu_to_le16(sflags);
		ss->trtype = NBFT_TRTYPE_TCP;
		ss->trflags = cpu_to_le16(NBFT_SSNS_TRFLAG_VALID |
					  (xorshift32(rng) & (NBFT_SSNS_PDU_HEADER_DIGEST | NBFT_SSNS_DATA_DIGEST)));
		ss->primary_discovery_ctrl_index = n_disc ? ((i % n_disc) + 1) : 0;
		ss->subsys_traddr_obj = hb_alloc_str(&hb, "192.168.1.20");
		ss->subsys_trsvcid_obj = hb_alloc_str(&hb, "4420");
		ss->nsid = cpu_to_le32(i + 1);
		ss->nidt = (i % 3) + 1;
		for (int k = 0; k < 16; k++)
			ss->nid[k] = (uint8_t)(0x10 + k + i);
		ss->security_desc_index = n_sec ? ((i % n_sec) + 1) : 0;
		ss->primary_hfi_desc_index = (i % n_hfi) + 1;
		if (n_hfi > 1 && (xorshift32(rng) & 1)) {
			uint8_t sec_hfis[2] = { 1, 2 };
			ss->secondary_hfi_assoc_obj = hb_alloc_bytes(&hb, sec_hfis, n_hfi > 2 ? 2 : 1, false);
		}
		ss->subsys_ns_nqn_obj = hb_alloc_str(&hb, "nqn.2026-01.org.nvmexpress:subsys-fuzz");

		struct nbft_ssns_ext_info ext = {0};
		ext.structure_id = NBFT_DESC_SSNS_EXT_INFO;
		ext.version = 1;
		ext.ssns_index = cpu_to_le16(i + 1);
		ext.flags = cpu_to_le32(NBFT_SSNS_EXT_INFO_VALID | NBFT_SSNS_EXT_INFO_ADMIN_ASQSZ);
		ext.cntlid = cpu_to_le16(10 + i);
		ext.asqsz = cpu_to_le16(128);
		if (sflags & NBFT_SSNS_DHCP_ROOT_PATH_OVERRIDE)
			ext.dhcp_root_path_str_obj = hb_alloc_str(
				&hb, "nvme+tcp://192.168.1.20:4420/nqn.2026-01.org.nvmexpress:subsys-fuzz/1");
		ss->ssns_extended_info_desc_obj = hb_alloc_bytes(&hb, &ext, sizeof(ext), false);
	}

	hdr->heap_offset = cpu_to_le32((uint32_t)off_heap);
	hdr->heap_length = cpu_to_le32((uint32_t)(hb.cur - off_heap));
	fix_nbft_csum(out, hb.cur);
	return hb.cur;
}

size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size,
			       size_t MaxSize, unsigned int Seed)
{
	uint32_t rng = Seed ? Seed : 1u;

	/* 30% of the time: synthesize a fresh multi-descriptor AST, then optionally perturb it */
	if (Size < sizeof(struct nbft_header) || (xorshift32(&rng) % 10) < 3) {
		size_t gen = synthesize_nbft_ast(&rng, Data, MaxSize);
		if (gen > 0) {
			/* Half the time inject targeted descriptor/offset/index faults before checksum fix */
			if (xorshift32(&rng) & 1) {
				int n_flips = (xorshift32(&rng) % 4) + 1;
				for (int i = 0; i < n_flips; i++) {
					size_t idx = sizeof(struct nbft_header) +
						     (xorshift32(&rng) % (gen - sizeof(struct nbft_header)));
					Data[idx] ^= (uint8_t)(xorshift32(&rng) & 0xff);
				}
				fix_nbft_csum(Data, gen);
			}
			return gen;
		}
	}

	/* Otherwise apply libFuzzer's standard byte-level mutator and repair NBFT header + checksum */
	size_t new_sz = LLVMFuzzerMutate(Data, Size, MaxSize);
	if (new_sz >= sizeof(struct nbft_header) && (xorshift32(&rng) % 8) != 0)
		fix_nbft_csum(Data, new_sz);
	return new_sz;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > 64 * 1024)
		return 0;

	int fd = memfd_create("nbft_l2", MFD_CLOEXEC);
	if (fd < 0)
		return 0;
	if (write(fd, data, size) != (ssize_t)size) {
		close(fd);
		return 0;
	}

	char path[64];
	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);

	struct nbft_info *nbft = NULL;
	int ret = nvme_nbft_read(&nbft, path);
	if (ret == 0 && nbft) {
		/* Walk every decoded list and string under ASan */
		if (nbft->host.nqn)
			(void)strlen(nbft->host.nqn);
		for (struct nbft_info_hfi **h = nbft->hfi_list; h && *h; h++) {
			if ((*h)->tcp_info.host_name)
				(void)strlen((*h)->tcp_info.host_name);
		}
		for (struct nbft_info_discovery **d = nbft->discovery_list; d && *d; d++) {
			if ((*d)->uri) {
				struct nvme_fabrics_uri *u = nvme_parse_uri((*d)->uri);
				if (u)
					nvme_free_uri(u);
			}
			if ((*d)->nqn)
				(void)strlen((*d)->nqn);
		}
		for (struct nbft_info_subsystem_ns **s = nbft->subsystem_ns_list; s && *s; s++) {
			if ((*s)->subsys_nqn)
				(void)strlen((*s)->subsys_nqn);
			(void)strlen((*s)->traddr);
			(void)strlen((*s)->trsvcid);
			if ((*s)->dhcp_root_path_string) {
				struct nvme_fabrics_uri *u = nvme_parse_uri((*s)->dhcp_root_path_string);
				if (u)
					nvme_free_uri(u);
			}
		}
		nvme_nbft_free(nbft);
	} else {
		if (nbft)
			abort();
	}

	close(fd);
	return 0;
}
