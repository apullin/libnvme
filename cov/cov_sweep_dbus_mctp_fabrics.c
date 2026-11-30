// SPDX-License-Identifier: LGPL-2.1-or-later
// WRAP: -Wl,--wrap=dbus_bus_get,--wrap=dbus_connection_unref,--wrap=dbus_message_new_method_call,--wrap=dbus_connection_send_with_reply_and_block,--wrap=socket,--wrap=recvmsg,--wrap=ioctl,--wrap=io_uring_get_probe
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dbus/dbus.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#if HAVE_LINUX_MCTP_H
#include <linux/mctp.h>
#else
#include "nvme/mi-mctp-compat.h"
#endif
#ifndef AF_MCTP
#define AF_MCTP 45
#endif
#ifndef MCTP_TYPE_NVME
#define MCTP_TYPE_NVME 0x02
#endif

#include <ccan/endian/endian.h>
#include <libnvme.h>
#include <libnvme-mi.h>
#include "nvme/private.h"

extern DBusMessage *__real_dbus_message_new_method_call(const char *bus,
							const char *path,
							const char *iface,
							const char *method);
extern int __real_socket(int domain, int type, int proto);
extern ssize_t __real_recvmsg(int fd, struct msghdr *msg, int flags);
extern int __real_ioctl(int fd, unsigned long req, ...);

static int g_dbus_case;
static int g_sock_fail;
static int g_recv_err;

void *__wrap_io_uring_get_probe(void)
{
	return NULL;
}

DBusConnection *__wrap_dbus_bus_get(DBusBusType type, DBusError *error)
{
	(void)type;
	(void)error;
	return (DBusConnection *)0x1; /* non-NULL sentinel */
}

void __wrap_dbus_connection_unref(DBusConnection *conn)
{
	(void)conn;
}

DBusMessage *__wrap_dbus_message_new_method_call(const char *bus,
						 const char *path,
						 const char *iface,
						 const char *method)
{
	if (g_dbus_case == 99)
		return NULL;
	return __real_dbus_message_new_method_call(bus, path, iface, method);
}

static DBusMessage *build_dbus_reply(int mode)
{
	DBusMessage *reply = dbus_message_new(DBUS_MESSAGE_TYPE_METHOD_RETURN);
	DBusMessageIter root, objs, obj, intfs, intf, props, prop, var, arr;
	const char *opath = "/au/com/codeconstruct/mctp1/networks/1/endpoints/8";
	const char *iname = "xyz.openbmc_project.MCTP.Endpoint";

	dbus_message_iter_init_append(reply, &root);

	if (mode == 1) { /* bad path type: a{sa{sa{sv}}} instead of object path */
		const char *s = "not_obj_path";
		dbus_message_iter_open_container(&root, DBUS_TYPE_ARRAY, "{ss}", &objs);
		dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &obj);
		dbus_message_iter_append_basic(&obj, DBUS_TYPE_STRING, &s);
		dbus_message_iter_append_basic(&obj, DBUS_TYPE_STRING, &s);
		dbus_message_iter_close_container(&objs, &obj);
		dbus_message_iter_close_container(&root, &objs);
		return reply;
	}
	if (mode == 2) { /* bad intfs non-dict: a{os} */
		const char *s = "not_dict";
		dbus_message_iter_open_container(&root, DBUS_TYPE_ARRAY, "{os}", &objs);
		dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &obj);
		dbus_message_iter_append_basic(&obj, DBUS_TYPE_OBJECT_PATH, &opath);
		dbus_message_iter_append_basic(&obj, DBUS_TYPE_STRING, &s);
		dbus_message_iter_close_container(&objs, &obj);
		dbus_message_iter_close_container(&root, &objs);
		return reply;
	}
	if (mode == 3) { /* bad intf non-string: a{oa{ia{sv}}} */
		int32_t k = 7;
		dbus_message_iter_open_container(&root, DBUS_TYPE_ARRAY, "{oa{is}}", &objs);
		dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &obj);
		dbus_message_iter_append_basic(&obj, DBUS_TYPE_OBJECT_PATH, &opath);
		dbus_message_iter_open_container(&obj, DBUS_TYPE_ARRAY, "{is}", &intfs);
		dbus_message_iter_open_container(&intfs, DBUS_TYPE_DICT_ENTRY, NULL, &intf);
		dbus_message_iter_append_basic(&intf, DBUS_TYPE_INT32, &k);
		dbus_message_iter_append_basic(&intf, DBUS_TYPE_STRING, &iname);
		dbus_message_iter_close_container(&intfs, &intf);
		dbus_message_iter_close_container(&obj, &intfs);
		dbus_message_iter_close_container(&objs, &obj);
		dbus_message_iter_close_container(&root, &objs);
		return reply;
	}
	if (mode == 4) { /* bad props non-dict: a{oa{ss}} */
		dbus_message_iter_open_container(&root, DBUS_TYPE_ARRAY, "{oa{ss}}", &objs);
		dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &obj);
		dbus_message_iter_append_basic(&obj, DBUS_TYPE_OBJECT_PATH, &opath);
		dbus_message_iter_open_container(&obj, DBUS_TYPE_ARRAY, "{ss}", &intfs);
		dbus_message_iter_open_container(&intfs, DBUS_TYPE_DICT_ENTRY, NULL, &intf);
		dbus_message_iter_append_basic(&intf, DBUS_TYPE_STRING, &iname);
		dbus_message_iter_append_basic(&intf, DBUS_TYPE_STRING, &iname);
		dbus_message_iter_close_container(&intfs, &intf);
		dbus_message_iter_close_container(&obj, &intfs);
		dbus_message_iter_close_container(&objs, &obj);
		dbus_message_iter_close_container(&root, &objs);
		return reply;
	}
	if (mode == 5) { /* bad propname non-string: a{oa{sa{iv}}} */
		int32_t k = 1;
		dbus_message_iter_open_container(&root, DBUS_TYPE_ARRAY, "{oa{sa{is}}}", &objs);
		dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &obj);
		dbus_message_iter_append_basic(&obj, DBUS_TYPE_OBJECT_PATH, &opath);
		dbus_message_iter_open_container(&obj, DBUS_TYPE_ARRAY, "{sa{is}}", &intfs);
		dbus_message_iter_open_container(&intfs, DBUS_TYPE_DICT_ENTRY, NULL, &intf);
		dbus_message_iter_append_basic(&intf, DBUS_TYPE_STRING, &iname);
		dbus_message_iter_open_container(&intf, DBUS_TYPE_ARRAY, "{is}", &props);
		dbus_message_iter_open_container(&props, DBUS_TYPE_DICT_ENTRY, NULL, &prop);
		dbus_message_iter_append_basic(&prop, DBUS_TYPE_INT32, &k);
		dbus_message_iter_append_basic(&prop, DBUS_TYPE_STRING, &iname);
		dbus_message_iter_close_container(&props, &prop);
		dbus_message_iter_close_container(&intf, &props);
		dbus_message_iter_close_container(&intfs, &intf);
		dbus_message_iter_close_container(&obj, &intfs);
		dbus_message_iter_close_container(&objs, &obj);
		dbus_message_iter_close_container(&root, &objs);
		return reply;
	}
	if (mode == 6) { /* bad propval non-variant: a{oa{sa{ss}}} */
		const char *pn = "EID";
		dbus_message_iter_open_container(&root, DBUS_TYPE_ARRAY, "{oa{sa{ss}}}", &objs);
		dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &obj);
		dbus_message_iter_append_basic(&obj, DBUS_TYPE_OBJECT_PATH, &opath);
		dbus_message_iter_open_container(&obj, DBUS_TYPE_ARRAY, "{sa{ss}}", &intfs);
		dbus_message_iter_open_container(&intfs, DBUS_TYPE_DICT_ENTRY, NULL, &intf);
		dbus_message_iter_append_basic(&intf, DBUS_TYPE_STRING, &iname);
		dbus_message_iter_open_container(&intf, DBUS_TYPE_ARRAY, "{ss}", &props);
		dbus_message_iter_open_container(&props, DBUS_TYPE_DICT_ENTRY, NULL, &prop);
		dbus_message_iter_append_basic(&prop, DBUS_TYPE_STRING, &pn);
		dbus_message_iter_append_basic(&prop, DBUS_TYPE_STRING, &pn);
		dbus_message_iter_close_container(&props, &prop);
		dbus_message_iter_close_container(&intf, &props);
		dbus_message_iter_close_container(&intfs, &intf);
		dbus_message_iter_close_container(&obj, &intfs);
		dbus_message_iter_close_container(&objs, &obj);
		dbus_message_iter_close_container(&root, &objs);
		return reply;
	}

	/* Valid a{oa{sa{sv}}} with EID, uint32 NetworkId, SupportedMessageTypes */
	dbus_message_iter_open_container(&root, DBUS_TYPE_ARRAY, "{oa{sa{sv}}}", &objs);
	dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &obj);
	dbus_message_iter_append_basic(&obj, DBUS_TYPE_OBJECT_PATH, &opath);
	dbus_message_iter_open_container(&obj, DBUS_TYPE_ARRAY, "{sa{sv}}", &intfs);
	dbus_message_iter_open_container(&intfs, DBUS_TYPE_DICT_ENTRY, NULL, &intf);
	dbus_message_iter_append_basic(&intf, DBUS_TYPE_STRING, &iname);
	dbus_message_iter_open_container(&intf, DBUS_TYPE_ARRAY, "{sv}", &props);

	if (mode != 7) { /* include EID unless testing missing property */
		const char *k_eid = "EID";
		uint8_t eid = 8;
		dbus_message_iter_open_container(&props, DBUS_TYPE_DICT_ENTRY, NULL, &prop);
		dbus_message_iter_append_basic(&prop, DBUS_TYPE_STRING, &k_eid);
		dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "y", &var);
		dbus_message_iter_append_basic(&var, DBUS_TYPE_BYTE, &eid);
		dbus_message_iter_close_container(&prop, &var);
		dbus_message_iter_close_container(&props, &prop);
	}
	{
		const char *k_net = "NetworkId";
		uint32_t net = 1;
		dbus_message_iter_open_container(&props, DBUS_TYPE_DICT_ENTRY, NULL, &prop);
		dbus_message_iter_append_basic(&prop, DBUS_TYPE_STRING, &k_net);
		dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "u", &var);
		dbus_message_iter_append_basic(&var, DBUS_TYPE_UINT32, &net);
		dbus_message_iter_close_container(&prop, &var);
		dbus_message_iter_close_container(&props, &prop);
	}
	{
		const char *k_mt = "SupportedMessageTypes";
		uint8_t mt = MCTP_TYPE_NVME;
		dbus_message_iter_open_container(&props, DBUS_TYPE_DICT_ENTRY, NULL, &prop);
		dbus_message_iter_append_basic(&prop, DBUS_TYPE_STRING, &k_mt);
		dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "ay", &var);
		dbus_message_iter_open_container(&var, DBUS_TYPE_ARRAY, "y", &arr);
		dbus_message_iter_append_basic(&arr, DBUS_TYPE_BYTE, &mt);
		dbus_message_iter_close_container(&var, &arr);
		dbus_message_iter_close_container(&prop, &var);
		dbus_message_iter_close_container(&props, &prop);
	}

	dbus_message_iter_close_container(&intf, &props);
	dbus_message_iter_close_container(&intfs, &intf);
	dbus_message_iter_close_container(&obj, &intfs);
	dbus_message_iter_close_container(&objs, &obj);
	dbus_message_iter_close_container(&root, &objs);
	return reply;
}

DBusMessage *__wrap_dbus_connection_send_with_reply_and_block(
	DBusConnection *conn, DBusMessage *msg, int timeout, DBusError *err)
{
	(void)conn;
	(void)msg;
	(void)timeout;
	(void)err;
	return build_dbus_reply(g_dbus_case);
}

int __wrap_socket(int domain, int type, int proto)
{
	if (domain == AF_MCTP) {
		if (g_sock_fail) {
			errno = EAFNOSUPPORT;
			return -1;
		}
		return dup(STDERR_FILENO);
	}
	return __real_socket(domain, type, proto);
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
	if (g_recv_err == 1) {
		errno = ECONNRESET;
		return -1;
	}
	if (g_recv_err == 2) /* short len < hdr_len */
		return 2;
	return __real_recvmsg(fd, msg, flags);
}

static int g_disc_mode;
int __wrap_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	void *arg;

	va_start(ap, req);
	arg = va_arg(ap, void *);
	va_end(ap);

	if (g_disc_mode && (req == NVME_IOCTL_ADMIN_CMD || req == NVME_IOCTL_ADMIN64_CMD) && arg) {
		struct nvme_passthru_cmd64 *c64 = arg;
		struct nvme_passthru_cmd *c32 = arg;
		bool is64 = (req == NVME_IOCTL_ADMIN64_CMD);
		void *buf = (void *)(uintptr_t)(is64 ? c64->addr : c32->addr);
		__u32 len = is64 ? c64->data_len : c32->data_len;

		if (buf && len) {
			memset(buf, 0, len);
			if (len >= sizeof(struct nvmf_discovery_log)) {
				struct nvmf_discovery_log *dl = buf;
				dl->numrec = cpu_to_le64(1);
				if (len >= sizeof(*dl) + sizeof(struct nvmf_disc_log_entry)) {
					struct nvmf_disc_log_entry *e = &dl->entries[0];
					e->trtype = NVMF_TRTYPE_TCP;
					e->adrfam = NVMF_ADDR_FAMILY_IP4;
					e->subtype = NVME_NQN_NVME;
					strcpy(e->trsvcid, "4420");
					strcpy(e->traddr, "127.0.0.1");
					strcpy(e->subnqn, "nqn.2014-08.org.nvmexpress:uuid:33333333-2222-3333-4444-555555555555");
				}
			}
		}
		return 0;
	}
	return __real_ioctl(fd, req, arg);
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

static void sweep_dbus_and_mctp_transport(void)
{
	nvme_root_t mr;
	FILE *fp = fopen("/dev/null", "we");

	/* Exercise all D-Bus unmarshalling & error paths against real libnvme-mi */
	for (int c = 0; c <= 7; c++) {
		g_dbus_case = c;
		g_sock_fail = 0;
		mr = nvme_mi_scan_mctp();
		if (mr)
			nvme_mi_free_root(mr);
	}
	/* nvme_mi_mctp_add failure when socket fails */
	g_dbus_case = 0;
	g_sock_fail = 1;
	mr = nvme_mi_scan_mctp();
	if (mr)
		nvme_mi_free_root(mr);
	g_sock_fail = 0;

	/* dbus_message_new_method_call returning NULL */
	g_dbus_case = 99;
	mr = nvme_mi_scan_mctp();
	if (mr)
		nvme_mi_free_root(mr);
	g_dbus_case = 0;

	/* Wrong-transport guards & aem_read realloc/error paths on real MCTP transport */
	mr = nvme_mi_create_root(fp, LOG_DEBUG);
	if (mr) {
		nvme_mi_ep_t ep = nvme_mi_open_mctp(mr, 1, 8);
		if (ep && ep->transport) {
			const struct nvme_mi_transport *mtr = ep->transport;
			struct nvme_mi_transport fake_tr = *mtr;
			struct nvme_mi_msg_hdr h = { 0 };
			unsigned char big[8192] = { 0 };
			struct nvme_mi_req req = { .hdr = &h, .hdr_len = sizeof(h) };
			struct nvme_mi_resp resp = {
				.hdr = &h, .hdr_len = sizeof(h),
				.data = big, .data_len = sizeof(big),
			};
			char dbuf[64];

			/* Large resp_len > 4096 triggers resp_buf_aem realloc + recvmsg error */
			g_recv_err = 1;
			(void)mtr->aem_read(ep, &resp);
			g_recv_err = 2;
			(void)mtr->aem_read(ep, &resp);
			g_recv_err = 0;

			/* Short hdr_len guards */
			resp.hdr_len = 1;
			(void)mtr->aem_read(ep, &resp);
			(void)mtr->submit(ep, &req, &resp);
			resp.hdr_len = sizeof(h);

			/* Wrong transport pointer guards */
			ep->transport = &fake_tr;
			(void)mtr->aem_read(ep, &resp);
			(void)mtr->submit(ep, &req, &resp);
			mtr->close(ep);
			(void)mtr->desc_ep(ep, dbuf, sizeof(dbuf));
			(void)mtr->aem_purge(ep);
			ep->transport = mtr;
		}
		nvme_mi_free_root(mr);
	}
	if (fp)
		fclose(fp);
}

static void sweep_ibm_uuid_and_discovery(void)
{
	char tmp[] = "/tmp/nvme-cov-ibm-XXXXXX";
	char ibm_dir[512], ibm_file[512];
	FILE *fp = fopen("/dev/null", "we");

	if (!mkdtemp(tmp))
		return;
	setenv("LIBNVME_SYSFS_PATH", tmp, 1);

	/* Create /proc/device-tree/ibm,partition-uuid under LIBNVME_SYSFS_PATH */
	snprintf(ibm_dir, sizeof(ibm_dir), "%s/proc/device-tree", tmp);
	mkdir_p(ibm_dir);
	snprintf(ibm_file, sizeof(ibm_file), "%s/ibm,partition-uuid", ibm_dir);
	{
		const char *u = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n";
		int fd = open(ibm_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		if (fd >= 0) {
			(void)write(fd, u, strlen(u));
			close(fd);
		}
	}
	free(nvmf_hostid_generate());

	/* Exercise nvmf_get_discovery_wargs + nvmf_connect_disc_entry + nvmf_dim (IPv4 & IPv6) */
	{
		nvme_root_t r = nvme_create_root(fp, LOG_DEBUG);
		nvme_host_t h = nvme_default_host(r);
		nvme_subsystem_t ds = nvme_lookup_subsystem(h, "disc0", NVME_DISC_SUBSYS_NAME);
		nvme_ctrl_t c4 = nvme_create_ctrl(r, NVME_DISC_SUBSYS_NAME, "tcp",
						  "127.0.0.1", NULL, "4420", NULL);
		nvme_ctrl_t c6 = nvme_create_ctrl(r, NVME_DISC_SUBSYS_NAME, "tcp",
						  "::1", NULL, "4420", NULL);

		g_disc_mode = 1;
		if (c4 && ds) {
			struct nvmf_discovery_log *log = NULL;
			struct nvme_get_discovery_args dargs = {
				.c = c4, .args_size = sizeof(dargs), .max_retries = 2,
			};

			c4->s = ds;
			c4->fd = 0;
			(void)nvmf_register_ctrl(c4, NVMF_DIM_TAS_REGISTER, NULL);
			log = nvmf_get_discovery_wargs(&dargs);
			if (log && le64_to_cpu(log->numrec) > 0) {
				bool discover = false;
				nvme_ctrl_t nc = nvmf_connect_disc_entry(h, &log->entries[0],
									 NULL, &discover);
				if (nc)
					nvme_free_ctrl(nc);
			}
			free(log);
			c4->fd = -1;
			c4->s = NULL;
			nvme_free_ctrl(c4);
		}
		if (c6 && ds) {
			c6->s = ds;
			c6->fd = 0;
			(void)nvmf_register_ctrl(c6, NVMF_DIM_TAS_REGISTER, NULL);
			c6->fd = -1;
			c6->s = NULL;
			nvme_free_ctrl(c6);
		}
		g_disc_mode = 0;
		nvme_free_tree(r);
	}
	if (fp)
		fclose(fp);
}

int main(void)
{
	sweep_dbus_and_mctp_transport();
	sweep_ibm_uuid_and_discovery();
	return 0;
}
