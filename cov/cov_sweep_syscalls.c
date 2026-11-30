// SPDX-License-Identifier: LGPL-2.1-or-later
// WRAP: -Wl,--wrap=open64,--wrap=open,--wrap=fstat64,--wrap=fstat,--wrap=socket,--wrap=connect,--wrap=bind,--wrap=ioctl,--wrap=poll,--wrap=read,--wrap=write,--wrap=sendmsg,--wrap=recvmsg
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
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

#include <libnvme.h>
#include <libnvme-mi.h>
#include "nvme/private.h"

extern int __real_open64(const char *path, int flags, ...);
extern int __real_open(const char *path, int flags, ...);
extern int __real_fstat64(int fd, struct stat *st);
extern int __real_fstat(int fd, struct stat *st);
extern int __real_socket(int domain, int type, int proto);
extern int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);
extern int __real_bind(int fd, const struct sockaddr *addr, socklen_t len);
extern int __real_ioctl(int fd, unsigned long req, ...);
extern int __real_poll(struct pollfd *fds, nfds_t nfds, int timeout);
extern ssize_t __real_read(int fd, void *buf, size_t count);
extern ssize_t __real_write(int fd, const void *buf, size_t count);
extern ssize_t __real_sendmsg(int fd, const struct msghdr *msg, int flags);
extern ssize_t __real_recvmsg(int fd, struct msghdr *msg, int flags);

enum mock_stage {
	STAGE_NONE = 0,
	STAGE_NVME_OPEN_OK_CHR,
	STAGE_NVME_OPEN_OK_BLK,
	STAGE_NVME_OPEN_FSTAT_FAIL,
	STAGE_NVME_OPEN_WRONG_MODE,
	STAGE_NVME_OPEN_ENOENT,
	STAGE_NVMF_OPEN_FAIL,
	STAGE_NVMF_READ_EINVAL,
	STAGE_NVMF_READ_EIO,
	STAGE_NVMF_WRITE_ERR,
	STAGE_NVMF_ADD_READ_ERR,
	STAGE_MCTP_SOCK_FAIL,
	STAGE_MCTP_AEM_SOCK_FAIL,
	STAGE_MCTP_AEM_CONN_FAIL,
	STAGE_MCTP_AEM_BIND_FAIL,
	STAGE_MCTP_OK,
	STAGE_MCTP_POLL_EINTR,
	STAGE_MCTP_AEM_RECV_ZERO,
	STAGE_MCTP_AEM_RECV_OVERFLOW,
	STAGE_MCTP_AEM_RECV_SHORT_ADDR,
	STAGE_MCTP_AEM_RECV_WRONG_EID,
	STAGE_URANDOM_OPEN_FAIL,
	STAGE_URANDOM_READ_ERR,
	STAGE_URANDOM_READ_SHORT,
};

static enum mock_stage g_stage;
static int g_mock_errno;
static int g_eintr_once;
static const int k_fake_nvmf_fd = 777;

static int handle_open(const char *path, int flags, mode_t mode, bool is64)
{
	if (path && !strncmp(path, "/dev/nvme-fabrics", 17)) {
		if (g_stage == STAGE_NVMF_OPEN_FAIL) {
			errno = ENOENT;
			return -1;
		}
		if (g_stage >= STAGE_NVMF_READ_EINVAL &&
		    g_stage <= STAGE_NVMF_ADD_READ_ERR)
			return dup(STDERR_FILENO);
	}
	if (path && !strncmp(path, "/dev/nvme", 9)) {
		if (g_stage == STAGE_NVME_OPEN_ENOENT) {
			errno = ENOENT;
			return -1;
		}
		if (g_stage >= STAGE_NVME_OPEN_OK_CHR &&
		    g_stage <= STAGE_NVME_OPEN_WRONG_MODE)
			return dup(STDERR_FILENO);
	}
	if (path && !strcmp(path, "/dev/urandom")) {
		if (g_stage == STAGE_URANDOM_OPEN_FAIL) {
			errno = EACCES;
			return -1;
		}
		if (g_stage == STAGE_URANDOM_READ_ERR ||
		    g_stage == STAGE_URANDOM_READ_SHORT)
			return dup(STDERR_FILENO);
	}
	return is64 ? __real_open64(path, flags, mode) : __real_open(path, flags, mode);
}

int __wrap_open64(const char *path, int flags, ...)
{
	mode_t mode = 0;

	if (flags & O_CREAT) {
		va_list ap;
		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, int);
		va_end(ap);
	}
	return handle_open(path, flags, mode, true);
}

int __wrap_open(const char *path, int flags, ...)
{
	mode_t mode = 0;

	if (flags & O_CREAT) {
		va_list ap;
		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, int);
		va_end(ap);
	}
	return handle_open(path, flags, mode, false);
}

static int handle_fstat(int fd, struct stat *st, bool is64)
{
	if (g_stage == STAGE_NVME_OPEN_FSTAT_FAIL) {
		errno = EIO;
		return -1;
	}
	if (g_stage == STAGE_NVME_OPEN_OK_CHR) {
		memset(st, 0, sizeof(*st));
		st->st_mode = S_IFCHR | 0600;
		return 0;
	}
	if (g_stage == STAGE_NVME_OPEN_OK_BLK) {
		memset(st, 0, sizeof(*st));
		st->st_mode = S_IFBLK | 0600;
		return 0;
	}
	if (g_stage == STAGE_NVME_OPEN_WRONG_MODE) {
		memset(st, 0, sizeof(*st));
		st->st_mode = S_IFREG | 0600;
		return 0;
	}
	return is64 ? __real_fstat64(fd, st) : __real_fstat(fd, st);
}

int __wrap_fstat64(int fd, struct stat *st) { return handle_fstat(fd, st, true); }
int __wrap_fstat(int fd, struct stat *st) { return handle_fstat(fd, st, false); }

ssize_t __wrap_read(int fd, void *buf, size_t count)
{
	if (g_stage == STAGE_NVMF_READ_EINVAL) {
		errno = EINVAL;
		return -1;
	}
	if (g_stage == STAGE_NVMF_READ_EIO || g_stage == STAGE_NVMF_ADD_READ_ERR) {
		errno = EIO;
		return -1;
	}
	if (g_stage == STAGE_NVMF_WRITE_ERR && count >= 64) {
		const char *opts = "transport=%s,traddr=%s,nqn=%s\n";
		size_t n = strlen(opts);
		memcpy(buf, opts, n);
		return (ssize_t)n;
	}
	if (g_stage == STAGE_URANDOM_READ_ERR) {
		errno = EIO;
		return -1;
	}
	if (g_stage == STAGE_URANDOM_READ_SHORT) {
		memset(buf, 0x42, 4);
		return 4;
	}
	return __real_read(fd, buf, count);
}

ssize_t __wrap_write(int fd, const void *buf, size_t count)
{
	(void)k_fake_nvmf_fd;
	if (g_stage == STAGE_NVMF_WRITE_ERR) {
		errno = g_mock_errno;
		return -1;
	}
	if (g_stage == STAGE_NVMF_ADD_READ_ERR)
		return (ssize_t)count;
	return __real_write(fd, buf, count);
}

int __wrap_socket(int domain, int type, int proto)
{
	if (domain == AF_MCTP) {
		if (g_stage == STAGE_MCTP_SOCK_FAIL) {
			errno = EAFNOSUPPORT;
			return -1;
		}
		if ((type & SOCK_NONBLOCK) && g_stage == STAGE_MCTP_AEM_SOCK_FAIL) {
			errno = EAFNOSUPPORT;
			return -1;
		}
		return dup(STDERR_FILENO);
	}
	return __real_socket(domain, type, proto);
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	if (addr && addr->sa_family == AF_MCTP) {
		if (g_stage == STAGE_MCTP_AEM_CONN_FAIL) {
			errno = ENETUNREACH;
			return -1;
		}
		return 0;
	}
	return __real_connect(fd, addr, len);
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	if (addr && addr->sa_family == AF_MCTP) {
		if (g_stage == STAGE_MCTP_AEM_BIND_FAIL) {
			errno = EADDRINUSE;
			return -1;
		}
		return 0;
	}
	return __real_bind(fd, addr, len);
}

int __wrap_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	void *arg;

	va_start(ap, req);
	arg = va_arg(ap, void *);
	va_end(ap);

	if (g_stage >= STAGE_MCTP_SOCK_FAIL && g_stage <= STAGE_MCTP_AEM_RECV_WRONG_EID)
		return 0;
	return __real_ioctl(fd, req, arg);
}

int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	if (g_stage == STAGE_MCTP_POLL_EINTR && g_eintr_once == 0) {
		g_eintr_once = 1;
		errno = EINTR;
		return -1;
	}
	if (g_stage >= STAGE_MCTP_OK && g_stage <= STAGE_MCTP_AEM_RECV_WRONG_EID) {
		if (nfds > 0)
			fds[0].revents = POLLIN;
		return 1;
	}
	return __real_poll(fds, nfds, timeout);
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	if (g_stage >= STAGE_MCTP_OK && g_stage <= STAGE_MCTP_AEM_RECV_WRONG_EID) {
		size_t tot = 0;
		for (size_t i = 0; i < msg->msg_iovlen; i++)
			tot += msg->msg_iov[i].iov_len;
		return (ssize_t)tot;
	}
	return __real_sendmsg(fd, msg, flags);
}

static int g_purge_cnt;
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
	if (g_stage >= STAGE_MCTP_OK && g_stage <= STAGE_MCTP_AEM_RECV_WRONG_EID) {
		if (flags & MSG_TRUNC) {
			if (g_purge_cnt++ == 0)
				return 8;
			g_purge_cnt = 0;
			errno = EAGAIN;
			return -1;
		}
		if (g_stage == STAGE_MCTP_AEM_RECV_ZERO)
			return 0;
		if (g_stage == STAGE_MCTP_AEM_RECV_OVERFLOW)
			return 65536;
		if (msg->msg_name && msg->msg_namelen >= sizeof(struct sockaddr_mctp)) {
			struct sockaddr_mctp *sa = msg->msg_name;
			memset(sa, 0, sizeof(*sa));
			sa->smctp_family = AF_MCTP;
			sa->smctp_network = 1;
			sa->smctp_addr.s_addr =
				(g_stage == STAGE_MCTP_AEM_RECV_WRONG_EID) ? 99 : 8;
			sa->smctp_type = MCTP_TYPE_NVME;
			if (g_stage == STAGE_MCTP_AEM_RECV_SHORT_ADDR)
				msg->msg_namelen = 2;
		}
		if (msg->msg_iovlen > 0 && msg->msg_iov[0].iov_len >= 8) {
			unsigned char *b = msg->msg_iov[0].iov_base;
			size_t n = msg->msg_iov[0].iov_len;
			memset(b, 0, n);
			b[0] = NVME_MI_MSGTYPE_NVME;
			b[1] = (NVME_MI_MT_MI << 3) | NVME_MI_ROR_RSP;
			return 8;
		}
		return 8;
	}
	return __real_recvmsg(fd, msg, flags);
}

static void sweep_nvme_open_and_attrs(void)
{
	int fd;
	char tmp[] = "/tmp/nvme-cov-attr-XXXXXX";

	(void)nvme_open(NULL);
	(void)nvme_open("bogus");

	g_stage = STAGE_NVME_OPEN_ENOENT;
	(void)nvme_open("nvme0");

	g_stage = STAGE_NVME_OPEN_FSTAT_FAIL;
	(void)nvme_open("nvme0");

	g_stage = STAGE_NVME_OPEN_WRONG_MODE;
	(void)nvme_open("nvme0");
	(void)nvme_open("nvme0n1");

	g_stage = STAGE_NVME_OPEN_OK_CHR;
	fd = nvme_open("nvme0");
	if (fd >= 0)
		close(fd);

	g_stage = STAGE_NVME_OPEN_OK_BLK;
	fd = nvme_open("nvme0n1");
	if (fd >= 0)
		close(fd);

	g_stage = STAGE_NONE;
	if (mkdtemp(tmp)) {
		char fpath[512];
		int afd;

		snprintf(fpath, sizeof(fpath), "%s/attr1", tmp);
		afd = __real_open64(fpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (afd >= 0)
			close(afd);
		(void)nvme_set_attr(tmp, "attr1", "val1");
		(void)nvme_set_attr(tmp, "nonexistent_dir/attr2", "val2");
		unlink(fpath);
		rmdir(tmp);
	}

	/* util.c nvme_uuid_random error branches */
	{
		unsigned char u[NVME_UUID_LEN];

		g_stage = STAGE_URANDOM_OPEN_FAIL;
		(void)nvme_uuid_random(u);
		g_stage = STAGE_URANDOM_READ_ERR;
		(void)nvme_uuid_random(u);
		g_stage = STAGE_URANDOM_READ_SHORT;
		(void)nvme_uuid_random(u);
		g_stage = STAGE_NONE;
	}
}

static void sweep_nvmf_dev_paths(void)
{
	static const int errs[] = {
		EALREADY, EINVAL, EADDRINUSE, ENODEV, EOPNOTSUPP,
		ECONNREFUSED, EADDRNOTAVAIL, ENOKEY, EIO
	};
	FILE *fp = fopen("/dev/null", "we");

	/* Open fail, read EINVAL fallback, read EIO fail */
	enum mock_stage stages[] = {
		STAGE_NVMF_OPEN_FAIL, STAGE_NVMF_READ_EINVAL, STAGE_NVMF_READ_EIO
	};
	for (size_t i = 0; i < sizeof(stages) / sizeof(stages[0]); i++) {
		nvme_root_t r = nvme_create_root(fp, LOG_DEBUG);
		nvme_host_t h = nvme_default_host(r);
		nvme_ctrl_t c = nvme_create_ctrl(r, "nqn.2014-08.org.nvmexpress.discovery",
						 "tcp", "127.0.0.1", NULL, "4420", NULL);
		g_stage = stages[i];
		(void)nvmf_add_ctrl(h, c, NULL);
		nvme_free_ctrl(c);
		nvme_free_tree(r);
	}

	/* Write errno switch in __nvmf_add_ctrl + read failure after write */
	for (size_t i = 0; i < sizeof(errs) / sizeof(errs[0]); i++) {
		nvme_root_t r;
		nvme_host_t h;
		nvme_ctrl_t c;

		g_stage = STAGE_NONE;
		r = nvme_create_root(fp, LOG_DEBUG);
		h = nvme_default_host(r);
		c = nvme_create_ctrl(r, "nqn.2014-08.org.nvmexpress.discovery",
				     "tcp", "127.0.0.1", NULL, "4420", NULL);
		g_stage = STAGE_NVMF_READ_EINVAL;
		(void)nvmf_add_ctrl(h, c, NULL);
		g_stage = STAGE_NVMF_WRITE_ERR;
		g_mock_errno = errs[i];
		(void)nvmf_add_ctrl(h, c, NULL);
		nvme_free_ctrl(c);
		nvme_free_tree(r);
	}
	{
		nvme_root_t r;
		nvme_host_t h;
		nvme_ctrl_t c;

		g_stage = STAGE_NONE;
		r = nvme_create_root(fp, LOG_DEBUG);
		h = nvme_default_host(r);
		c = nvme_create_ctrl(r, "nqn.2014-08.org.nvmexpress.discovery",
				     "tcp", "127.0.0.1", NULL, "4420", NULL);
		g_stage = STAGE_NVMF_READ_EINVAL;
		(void)nvmf_add_ctrl(h, c, NULL);
		g_stage = STAGE_NVMF_ADD_READ_ERR;
		(void)nvmf_add_ctrl(h, c, NULL);
		nvme_free_ctrl(c);
		nvme_free_tree(r);
	}
	g_stage = STAGE_NONE;
	if (fp)
		fclose(fp);
}

static enum nvme_mi_aem_handler_next_action dummy_aem_cb(nvme_mi_ep_t ep,
							 size_t num_events,
							 void *userdata)
{
	(void)ep;
	(void)num_events;
	(void)userdata;
	return NVME_MI_AEM_HNA_NONE;
}

static void sweep_mctp_default_ops(void)
{
	FILE *fp = fopen("/dev/null", "we");
	nvme_root_t r = nvme_mi_create_root(fp, LOG_DEBUG);
	nvme_mi_ep_t ep;
	struct nvme_mi_aem_config aem_cfg = {
		.aem_handler = dummy_aem_cb,
		.aemd = 1,
		.aerd = 1,
	};

	aem_cfg.enabled_map.enabled[0] = true;

	g_stage = STAGE_MCTP_SOCK_FAIL;
	(void)nvme_mi_open_mctp(r, 1, 8);

	g_stage = STAGE_MCTP_OK;
	ep = nvme_mi_open_mctp(r, 1, 8);
	if (ep) {
		struct nvme_mi_read_nvm_ss_info ss = { 0 };

		g_stage = STAGE_MCTP_POLL_EINTR;
		g_eintr_once = 0;
		(void)nvme_mi_mi_read_mi_data_subsys(ep, &ss);

		/* Exercise nvme_mi_aem_socket failure modes + success + aem_fd + aem_read edge cases */
		g_stage = STAGE_MCTP_AEM_SOCK_FAIL;
		(void)nvme_mi_aem_enable(ep, &aem_cfg, NULL);
		g_stage = STAGE_MCTP_AEM_CONN_FAIL;
		(void)nvme_mi_aem_enable(ep, &aem_cfg, NULL);
		g_stage = STAGE_MCTP_AEM_BIND_FAIL;
		(void)nvme_mi_aem_enable(ep, &aem_cfg, NULL);

		g_stage = STAGE_MCTP_OK;
		if (ep->transport && ep->transport->aem_fd) {
			const struct nvme_mi_transport *orig = ep->transport;
			struct nvme_mi_transport fake_tr = *orig;

			(void)orig->aem_fd(ep);
			ep->transport = &fake_tr;
			(void)orig->aem_fd(ep);
			if (ep->transport->aem_purge)
				(void)orig->aem_purge(ep);
			ep->transport = orig;
		}
		(void)nvme_mi_aem_get_fd(ep); /* sd_aem < 0 before enable */
		(void)nvme_mi_aem_enable(ep, &aem_cfg, NULL);
		(void)nvme_mi_aem_get_fd(ep); /* sd_aem >= 0 after enable */

		g_stage = STAGE_MCTP_AEM_RECV_ZERO;
		(void)nvme_mi_aem_process(ep, NULL);
		g_stage = STAGE_MCTP_AEM_RECV_OVERFLOW;
		(void)nvme_mi_aem_process(ep, NULL);
		g_stage = STAGE_MCTP_AEM_RECV_SHORT_ADDR;
		(void)nvme_mi_aem_process(ep, NULL);
		g_stage = STAGE_MCTP_AEM_RECV_WRONG_EID;
		(void)nvme_mi_aem_process(ep, NULL);

		g_stage = STAGE_MCTP_OK;
		nvme_mi_close(ep);
	}

	g_stage = STAGE_NONE;
	nvme_mi_free_root(r);
	if (fp)
		fclose(fp);
}

static void sweep_nbft_file_errors(void)
{
	struct nbft_info *nbft = NULL;

	(void)nvme_nbft_read(&nbft, "/tmp/definitely-does-not-exist-nbft-cov");
	(void)nvme_nbft_read(&nbft, "/dev/null");
	(void)nvme_nbft_read(&nbft, "/tmp");
	nvme_nbft_free(NULL);
}

int main(void)
{
	sweep_nvme_open_and_attrs();
	sweep_nvmf_dev_paths();
	sweep_mctp_default_ops();
	sweep_nbft_file_errors();
	return 0;
}
