// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Level-2 D-Bus + MCTP Endpoint Scanner Fuzzer (nvme_mi_scan_mctp).
 *
 * Interposes the 3 D-Bus bus-transport functions (dbus_bus_get,
 * dbus_connection_send_with_reply_and_block, dbus_connection_unref) while
 * using real libdbus-1 in-memory DBusMessage marshaling and wire-format
 * demarshaling (dbus_message_demarshal) to fuzz 100% of:
 *   - nvme_mi_scan_mctp()
 *   - handle_mctp_obj()
 *   - handle_mctp_endpoint()
 *   - read_variant_basic() / has_message_type() / dbus_object_is_dict()
 */

#include <dbus/dbus.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#if HAVE_LINUX_MCTP_H
#include <linux/mctp.h>
#else
#include "nvme/mi-mctp-compat.h"
#endif

#include "libnvme-mi.h"
#include "nvme/private.h"

struct bstream {
	const uint8_t *data;
	size_t size;
	size_t pos;
};

static struct bstream g_bs;

static uint8_t bs_u8(void)
{
	return (g_bs.pos < g_bs.size) ? g_bs.data[g_bs.pos++] : 0;
}

static uint32_t bs_u32(void)
{
	uint32_t v = 0;
	for (int i = 0; i < 4; i++)
		v |= ((uint32_t)bs_u8()) << (8 * i);
	return v;
}

/* Mock MCTP sockets so discovered endpoints open cleanly without AF_MCTP kernel module */
static int mock_msg_socket(void)
{
	return dup(STDERR_FILENO);
}

static int mock_aem_socket(__u8 eid, unsigned int network)
{
	(void)eid;
	(void)network;
	return dup(STDERR_FILENO);
}

static ssize_t mock_sendmsg(int sd, const struct msghdr *msg, int flags)
{
	(void)sd;
	(void)msg;
	(void)flags;
	errno = EIO;
	return -1;
}

static ssize_t mock_recvmsg(int sd, struct msghdr *msg, int flags)
{
	(void)sd;
	(void)msg;
	(void)flags;
	errno = EAGAIN;
	return -1;
}

static int mock_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	(void)fds;
	(void)nfds;
	(void)timeout;
	return 0;
}

static int mock_ioctl_tag(int sd, unsigned long req, struct mctp_ioc_tag_ctl *ctl)
{
	(void)sd;
	(void)req;
	(void)ctl;
	return -1;
}

/* Interposed D-Bus transport connection stubs */
DBusConnection *dbus_bus_get(DBusBusType type, DBusError *error)
{
	(void)type;
	if ((bs_u8() & 0x1f) == 0) {
		dbus_set_error_const(error, DBUS_ERROR_FAILED, "mock bus fail");
		return NULL;
	}
	return (DBusConnection *)(uintptr_t)0xdeadbeefu;
}

void dbus_connection_unref(DBusConnection *connection)
{
	(void)connection;
}

static void append_fuzzed_prop(DBusMessageIter *props)
{
	DBusMessageIter prop, var;
	static const char *const names[] = {
		"EID", "NetworkId", "SupportedMessageTypes", "UnknownProp", ""
	};
	const char *pname = names[bs_u8() % 5];

	if (!dbus_message_iter_open_container(props, DBUS_TYPE_DICT_ENTRY, NULL, &prop))
		return;
	dbus_message_iter_append_basic(&prop, DBUS_TYPE_STRING, &pname);

	uint8_t vkind = bs_u8() % 7;
	switch (vkind) {
	case 0: { /* BYTE (standard EID) */
		uint8_t b = bs_u8();
		if (dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "y", &var)) {
			dbus_message_iter_append_basic(&var, DBUS_TYPE_BYTE, &b);
			dbus_message_iter_close_container(&prop, &var);
		}
		break;
	}
	case 1: { /* UINT32 (NetworkId uint32) */
		dbus_uint32_t u = bs_u32();
		if (dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "u", &var)) {
			dbus_message_iter_append_basic(&var, DBUS_TYPE_UINT32, &u);
			dbus_message_iter_close_container(&prop, &var);
		}
		break;
	}
	case 2: { /* INT32 (NetworkId int32) */
		dbus_int32_t s = (dbus_int32_t)bs_u32();
		if (dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "i", &var)) {
			dbus_message_iter_append_basic(&var, DBUS_TYPE_INT32, &s);
			dbus_message_iter_close_container(&prop, &var);
		}
		break;
	}
	case 3: { /* ARRAY of BYTE (SupportedMessageTypes, incl. 0x04 = NVMe-MI) */
		if (dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "ay", &var)) {
			DBusMessageIter arr;
			if (dbus_message_iter_open_container(&var, DBUS_TYPE_ARRAY, "y", &arr)) {
				int n = bs_u8() % 6;
				for (int i = 0; i < n; i++) {
					uint8_t mt = (i == 0 && (bs_u8() & 1)) ? 4 : bs_u8();
					dbus_message_iter_append_basic(&arr, DBUS_TYPE_BYTE, &mt);
				}
				dbus_message_iter_close_container(&var, &arr);
			}
			dbus_message_iter_close_container(&prop, &var);
		}
		break;
	}
	case 4: { /* Wrong array element type: ARRAY of UINT32 */
		if (dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "au", &var)) {
			DBusMessageIter arr;
			if (dbus_message_iter_open_container(&var, DBUS_TYPE_ARRAY, "u", &arr)) {
				dbus_uint32_t v = bs_u32();
				dbus_message_iter_append_basic(&arr, DBUS_TYPE_UINT32, &v);
				dbus_message_iter_close_container(&var, &arr);
			}
			dbus_message_iter_close_container(&prop, &var);
		}
		break;
	}
	case 5: { /* Wrong basic type: STRING inside variant */
		const char *s = "unexpected";
		if (dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "s", &var)) {
			dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &s);
			dbus_message_iter_close_container(&prop, &var);
		}
		break;
	}
	default: { /* INT16 inside variant */
		dbus_int16_t s16 = (dbus_int16_t)bs_u8();
		if (dbus_message_iter_open_container(&prop, DBUS_TYPE_VARIANT, "n", &var)) {
			dbus_message_iter_append_basic(&var, DBUS_TYPE_INT16, &s16);
			dbus_message_iter_close_container(&prop, &var);
		}
		break;
	}
	}

	dbus_message_iter_close_container(props, &prop);
}

static DBusMessage *build_structured_reply(DBusMessage *req)
{
	if (dbus_message_get_serial(req) == 0)
		dbus_message_set_serial(req, 1);
	DBusMessage *reply = dbus_message_new_method_return(req);
	if (!reply)
		return NULL;

	uint8_t shape = bs_u8();
	if ((shape & 0x1f) == 0) {
		/* Empty reply body (no args) */
		return reply;
	}
	if ((shape & 0x1f) == 1) {
		/* Wrong top-level type (string instead of a{oa{sa{sv}}}) */
		const char *bad = "not-a-dict";
		dbus_message_append_args(reply, DBUS_TYPE_STRING, &bad, DBUS_TYPE_INVALID);
		return reply;
	}

	DBusMessageIter root_iter, objs;
	dbus_message_iter_init_append(reply, &root_iter);
	if (!dbus_message_iter_open_container(&root_iter, DBUS_TYPE_ARRAY,
					      "{oa{sa{sv}}}", &objs))
		return reply;

	int n_objs = bs_u8() % 5;
	for (int oi = 0; oi < n_objs; oi++) {
		DBusMessageIter obj_ent, intfs;
		char opath_buf[64];
		snprintf(opath_buf, sizeof(opath_buf),
			 "/xyz/openbmc_project/mctp/1/%d", oi + 1);
		const char *opath = opath_buf;

		if (!dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &obj_ent))
			break;
		dbus_message_iter_append_basic(&obj_ent, DBUS_TYPE_OBJECT_PATH, &opath);

		if (dbus_message_iter_open_container(&obj_ent, DBUS_TYPE_ARRAY, "{sa{sv}}", &intfs)) {
			int n_intfs = (bs_u8() % 3) + 1;
			for (int ii = 0; ii < n_intfs; ii++) {
				DBusMessageIter intf_ent, props;
				const char *iname = (bs_u8() & 3)
					? "xyz.openbmc_project.MCTP.Endpoint"
					: "org.freedesktop.DBus.Peer";
				if (!dbus_message_iter_open_container(&intfs, DBUS_TYPE_DICT_ENTRY, NULL, &intf_ent))
					break;
				dbus_message_iter_append_basic(&intf_ent, DBUS_TYPE_STRING, &iname);

				if (dbus_message_iter_open_container(&intf_ent, DBUS_TYPE_ARRAY, "{sv}", &props)) {
					int n_props = bs_u8() % 7;
					for (int pi = 0; pi < n_props; pi++)
						append_fuzzed_prop(&props);
					dbus_message_iter_close_container(&intf_ent, &props);
				}
				dbus_message_iter_close_container(&intfs, &intf_ent);
			}
			dbus_message_iter_close_container(&obj_ent, &intfs);
		}
		dbus_message_iter_close_container(&objs, &obj_ent);
	}

	dbus_message_iter_close_container(&root_iter, &objs);
	return reply;
}

DBusMessage *dbus_connection_send_with_reply_and_block(
	DBusConnection *connection, DBusMessage *message,
	int timeout_milliseconds, DBusError *error)
{
	(void)connection;
	(void)timeout_milliseconds;

	uint8_t mode = bs_u8();
	if ((mode & 0x1f) == 0) {
		dbus_set_error_const(error, DBUS_ERROR_TIMEOUT, "mock timeout");
		return NULL;
	}

	/* Mode A: Raw D-Bus wire-protocol demarshal */
	if ((mode & 3) == 1 && g_bs.pos < g_bs.size) {
		DBusError derr;
		dbus_error_init(&derr);
		DBusMessage *raw = dbus_message_demarshal(
			(const char *)(g_bs.data + g_bs.pos),
			(int)(g_bs.size - g_bs.pos), &derr);
		dbus_error_free(&derr);
		if (raw)
			return raw;
	}

	/* Mode B: Structure-aware GetManagedObjects reply */
	return build_structured_reply(message);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2 || size > 32 * 1024)
		return 0;

	static const struct __mi_mctp_socket_ops ops = {
		.msg_socket = mock_msg_socket,
		.aem_socket = mock_aem_socket,
		.sendmsg = mock_sendmsg,
		.recvmsg = mock_recvmsg,
		.poll = mock_poll,
		.ioctl_tag = mock_ioctl_tag,
	};
	__nvme_mi_mctp_set_ops(&ops);

	g_bs.data = data;
	g_bs.size = size;
	g_bs.pos = 0;

	nvme_root_t root = nvme_mi_scan_mctp();
	if (root) {
		nvme_mi_ep_t ep;
		nvme_mi_for_each_endpoint(root, ep) {
			char *desc = nvme_mi_endpoint_desc(ep);
			free(desc);
		}
		nvme_mi_free_root(root);
	}
	return 0;
}
