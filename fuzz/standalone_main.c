// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Standalone corpus replay driver for architectures/toolchains without
 * libFuzzer runtime (e.g. s390x big-endian, armhf 32-bit, Valgrind, GDB).
 *
 * Accepts files or directories on argv and feeds every file into
 * LLVMFuzzerTestOneInput().
 */

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

__attribute__((weak))
size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize)
{
	(void)Data;
	(void)MaxSize;
	return Size;
}

__attribute__((weak))
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	return 0;
}

#ifndef __has_feature
#define __has_feature(x) 0
#endif

#if !__has_feature(address_sanitizer) && !defined(__SANITIZE_ADDRESS__)
/* Stub ASan poison query when running without ASan (e.g. Valgrind / cross-QEMU) */
void *__asan_region_is_poisoned(void *beg, size_t size)
{
	(void)beg;
	(void)size;
	return NULL;
}
#endif

static int run_file(const char *path)
{
	FILE *fp = fopen(path, "rb");
	if (!fp)
		return 0;
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return 0;
	}
	long sz = ftell(fp);
	if (sz < 0) {
		fclose(fp);
		return 0;
	}
	rewind(fp);
	uint8_t *buf = malloc(sz ? (size_t)sz : 1);
	if (!buf) {
		fclose(fp);
		return -1;
	}
	size_t n = sz > 0 ? fread(buf, 1, (size_t)sz, fp) : 0;
	fclose(fp);

	LLVMFuzzerTestOneInput(buf, n);
	free(buf);
	return 1;
}

int main(int argc, char **argv)
{
	LLVMFuzzerInitialize(&argc, &argv);
	size_t count = 0;

	for (int i = 1; i < argc; i++) {
		struct stat st = { 0 };
		if (stat(argv[i], &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			DIR *d = opendir(argv[i]);
			if (!d)
				continue;
			struct dirent *de;
			while ((de = readdir(d)) != NULL) {
				if (de->d_name[0] == '.')
					continue;
				char full[1024];
				snprintf(full, sizeof(full), "%s/%s", argv[i], de->d_name);
				if (run_file(full) > 0)
					count++;
			}
			closedir(d);
		} else {
			if (run_file(argv[i]) > 0)
				count++;
		}
	}

	printf("[standalone] replayed %zu inputs cleanly\n", count);
	return 0;
}
