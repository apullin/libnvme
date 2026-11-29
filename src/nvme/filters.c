// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libnvme.
 * Copyright (c) 2020 Western Digital Corporation or its affiliates.
 *
 * Authors: Keith Busch <keith.busch@wdc.com>
 * 	    Chaitanya Kulkarni <chaitanya.kulkarni@wdc.com>
 */
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>

#include "filters.h"
#include "private.h"

int nvme_namespace_filter(const struct dirent *d)
{
	char end;
	int i, n;

	if (d->d_name[0] == '.')
		return 0;

	if (strstr(d->d_name, "nvme"))
		if (sscanf(d->d_name, "nvme%dn%d%c", &i, &n, &end) == 2)
			return 1;

	return 0;
}

int nvme_paths_filter(const struct dirent *d)
{
	int i, c, n;
	char end;

	if (d->d_name[0] == '.')
		return 0;

	if (strstr(d->d_name, "nvme"))
		if (sscanf(d->d_name, "nvme%dc%dn%d%c", &i, &c, &n, &end) == 3)
			return 1;

	return 0;
}

int nvme_ctrls_filter(const struct dirent *d)
{
	char end;
	int i;

	if (d->d_name[0] == '.')
		return 0;

	if (strstr(d->d_name, "nvme"))
		if (sscanf(d->d_name, "nvme%d%c", &i, &end) == 1)
			return 1;

	return 0;
}

int nvme_subsys_filter(const struct dirent *d)
{
	char end;
	int i;

	if (d->d_name[0] == '.')
		return 0;

	if (strstr(d->d_name, "nvme-subsys"))
		if (sscanf(d->d_name, "nvme-subsys%d%c", &i, &end) == 1)
			return 1;

	return 0;
}

static int nvme_scandir(const char *dir, struct dirent ***ents,
			int (*filter)(const struct dirent *))
{
	if (!dir) {
		errno = EINVAL;
		return -1;
	}
	return scandir(dir, ents, filter, alphasort);
}

int nvme_scan_subsystems(struct dirent ***subsys)
{
	return nvme_scandir(nvme_subsys_sysfs_dir(), subsys,
			    nvme_subsys_filter);
}

int nvme_scan_subsystem_namespaces(nvme_subsystem_t s, struct dirent ***ns)
{
	return nvme_scandir(s ? nvme_subsystem_get_sysfs_dir(s) : NULL, ns,
			    nvme_namespace_filter);
}

int nvme_scan_ctrls(struct dirent ***ctrls)
{
	return nvme_scandir(nvme_ctrl_sysfs_dir(), ctrls, nvme_ctrls_filter);
}

int nvme_scan_ctrl_namespace_paths(nvme_ctrl_t c, struct dirent ***paths)
{
	return nvme_scandir(c ? nvme_ctrl_get_sysfs_dir(c) : NULL, paths,
			    nvme_paths_filter);
}

int nvme_scan_ctrl_namespaces(struct nvme_ctrl *c, struct dirent ***ns)
{
	return nvme_scandir(c ? nvme_ctrl_get_sysfs_dir(c) : NULL, ns,
			    nvme_namespace_filter);
}

int nvme_scan_ns_head_paths(nvme_ns_head_t head, struct dirent ***paths)
{
	return nvme_scandir(head ? nvme_ns_head_get_sysfs_dir(head) : NULL,
			    paths, nvme_paths_filter);
}
