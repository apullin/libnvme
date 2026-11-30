#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "libnvme.h"
#include "libnvme-mi.h"
#include "nvme/private.h"

extern const char *nvmf_dev;

int nvme_submit_passthru(int fd, unsigned long ioctl_cmd,
			 struct nvme_passthru_cmd *cmd, __u32 *result)
{
	(void)fd;
	(void)ioctl_cmd;
	if (cmd->addr && cmd->data_len)
		memset((void *)(uintptr_t)cmd->addr, 0, cmd->data_len);
	if (result)
		*result = 0;
	return 0;
}

static double now_sec(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void write_file(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		ssize_t r = write(fd, val, strlen(val));
		(void)r;
		close(fd);
	}
}

int main(void)
{
	/* 1. NVMe-MI CRC32C MIC throughput (4096B payload x 200,000 = 800 MiB) */
	unsigned char *buf = malloc(4096);
	for (int i = 0; i < 4096; i++)
		buf[i] = (unsigned char)(i * 31 + 7);
	volatile uint32_t sink = 0;
	const int crc_iters = 200000;
	double t0 = now_sec();
	uint32_t acc = 0xffffffffu;
	for (int i = 0; i < crc_iters; i++)
		acc = nvme_mi_crc32_update(acc, buf, 4096);
	double dt_crc = now_sec() - t0;
	sink ^= acc;
	double mib = ((double)crc_iters * 4096.0) / (1024.0 * 1024.0);
	printf("  [CRC32C 4KiB]      %8.1f MiB/s  (%6.1f ns / 4KiB, crc=0x%08x)\n",
	       mib / dt_crc, (dt_crc * 1e9) / crc_iters, acc);
	free(buf);

	/* 2. Synthetic 200-namespace sysfs topology scan (150 full scans = 30,000 ns) */
	char base[128];
	snprintf(base, sizeof(base), "/dev/shm/nvme-bench-%d", (int)getpid());
	char sdir[256], cdir[256];
	snprintf(sdir, sizeof(sdir), "%s/sys/class/nvme-subsystem/nvme-subsys0", base);
	snprintf(cdir, sizeof(cdir), "%s/sys/class/nvme/nvme0", base);
	char cmd[512];
	snprintf(cmd, sizeof(cmd), "mkdir -p '%s' '%s'", sdir, cdir);
	(void)system(cmd);
	char p[320];
	snprintf(p, sizeof(p), "%s/subsysnqn", sdir);
	write_file(p, "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\n");
	snprintf(p, sizeof(p), "%s/model", sdir); write_file(p, "BenchNVMe\n");
	snprintf(p, sizeof(p), "%s/serial", sdir); write_file(p, "SN12345\n");
	snprintf(p, sizeof(p), "%s/firmware_rev", sdir); write_file(p, "1.0\n");
	snprintf(p, sizeof(p), "%s/nvme0", sdir); (void)symlink(cdir, p);
	snprintf(p, sizeof(p), "%s/transport", cdir); write_file(p, "tcp\n");
	snprintf(p, sizeof(p), "%s/state", cdir); write_file(p, "live\n");
	snprintf(p, sizeof(p), "%s/address", cdir); write_file(p, "traddr=127.0.0.1,trsvcid=4420\n");
	snprintf(p, sizeof(p), "%s/subsysnqn", cdir);
	write_file(p, "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555\n");

	for (int n = 1; n <= 200; n++) {
		char ndir[280], qdir[300], f[340], val[32];
		snprintf(ndir, sizeof(ndir), "%s/nvme0n%d", cdir, n);
		snprintf(qdir, sizeof(qdir), "%s/queue", ndir);
		(void)mkdir(ndir, 0755);
		(void)mkdir(qdir, 0755);
		snprintf(val, sizeof(val), "%d\n", n);
		snprintf(f, sizeof(f), "%s/nsid", ndir); write_file(f, val);
		snprintf(f, sizeof(f), "%s/size", ndir); write_file(f, "1048576\n");
		snprintf(f, sizeof(f), "%s/logical_block_size", qdir); write_file(f, "512\n");
		snprintf(f, sizeof(f), "%s/eui", ndir); write_file(f, "0011223344556677\n");
		snprintf(f, sizeof(f), "%s/nguid", ndir); write_file(f, "00112233445566778899aabbccddeeff\n");
		snprintf(f, sizeof(f), "%s/wwid", ndir); write_file(f, "uuid.11111111-2222-3333-4444-555555555555\n");
		snprintf(f, sizeof(f), "%s/csi", ndir); write_file(f, "0\n");
		snprintf(f, sizeof(f), "%s/nuse", ndir); write_file(f, "4096\n");
		snprintf(f, sizeof(f), "%s/metadata_bytes", ndir); write_file(f, "0\n");
	}
	setenv("LIBNVME_SYSFS_PATH", base, 1);

	const int scan_iters = 150;
	t0 = now_sec();
	for (int i = 0; i < scan_iters; i++) {
		nvme_root_t r = nvme_create_root(NULL, -1);
		nvme_scan_topology(r, NULL, NULL);
		nvme_free_tree(r);
	}
	double dt_scan = now_sec() - t0;
	printf("  [200-NS Sysfs Scan] %7.1f scans/s (%6.2f ms / scan)\n",
	       scan_iters / dt_scan, (dt_scan * 1e3) / scan_iters);

	/* 3. Fabrics build_options + nvmf_add_ctrl option formatting (80,000 calls) */
	char nvmf_file[160];
	snprintf(nvmf_file, sizeof(nvmf_file), "%s/nvmf-dev", base);
	write_file(nvmf_file,
		   "instance=%d,cntlid=%d,transport=%s,traddr=%s,trsvcid=%s,nqn=%s,"
		   "queue_size=%d,nr_io_queues=%d,nr_write_queues=%d,nr_poll_queues=%d,"
		   "reconnect_delay=%d,ctrl_loss_tmo=%d,keep_alive_tmo=%d,tos=%d,"
		   "hostnqn=%s,hostid=%s,host_traddr=%s,host_iface=%s,"
		   "duplicate_connect,disable_sqflow,hdr_digest,data_digest\n");
	chmod(nvmf_file, 0444); /* O_RDONLY succeeds for supported_options, O_RDWR fails cleanly right after build_options! */
	nvmf_dev = nvmf_file;

	nvme_root_t r = nvme_create_root(NULL, -1);
	nvme_host_t h = nvme_lookup_host(
		r, "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
		"11111111-2222-3333-4444-555555555555");
	nvme_ctrl_t c = nvme_create_ctrl(
		r, "nqn.2014-08.org.nvmexpress:uuid:99999999-8888-7777-6666-555555555555",
		"tcp", "192.168.10.20", "192.168.10.1", "eth0", "4420");
	struct nvme_fabrics_config cfg;
	nvmf_default_config(&cfg);
	cfg.nr_io_queues = 16;
	cfg.nr_write_queues = 8;
	cfg.nr_poll_queues = 4;
	cfg.queue_size = 128;
	cfg.keep_alive_tmo = 30;
	cfg.reconnect_delay = 10;
	cfg.tos = 0;
	cfg.duplicate_connect = true;
	cfg.disable_sqflow = true;
	cfg.hdr_digest = true;
	cfg.data_digest = true;
	/* warm up r->options cache */
	(void)nvmf_add_ctrl(h, c, &cfg);

	const int opt_iters = 80000;
	t0 = now_sec();
	for (int i = 0; i < opt_iters; i++)
		(void)nvmf_add_ctrl(h, c, &cfg);
	double dt_opt = now_sec() - t0;
	printf("  [build_options]    %8.0f ops/s   (%6.1f ns / call)\n",
	       opt_iters / dt_opt, (dt_opt * 1e9) / opt_iters);

	nvme_free_ctrl(c);

	/* 4. 64-controller NVMe/TCP + 32-PCI-slot fleet topology scan */
	char fbase[128], fp1[384], fp2[384], fsl[384];
	snprintf(fbase, sizeof(fbase), "/dev/shm/nvme-fleet-%d", (int)getpid());
	snprintf(cmd, sizeof(cmd),
		 "mkdir -p '%s/sys/class/nvme' '%s/sys/class/nvme-subsystem' '%s/sys/block' '%s/sys/bus/pci/slots' '%s/sys/devices'",
		 fbase, fbase, fbase, fbase, fbase);
	(void)system(cmd);
	for (int s = 0; s < 32; s++) {
		char saddr[32];
		snprintf(fp1, sizeof(fp1), "%s/sys/bus/pci/slots/%d", fbase, s);
		(void)mkdir(fp1, 0755);
		snprintf(saddr, sizeof(saddr), "0000:%02x:00\n", s + 1);
		snprintf(fp2, sizeof(fp2), "%s/address", fp1);
		write_file(fp2, saddr);
	}
	for (int i = 0; i < 64; i++) {
		char nqn[128], caddr[128], fpath[420];
		snprintf(nqn, sizeof(nqn),
			 "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-%012d\n", i);
		snprintf(fp1, sizeof(fp1), "%s/sys/devices/nvme-subsys%d", fbase, i);
		(void)mkdir(fp1, 0755);
		snprintf(fpath, sizeof(fpath), "%s/subsysnqn", fp1); write_file(fpath, nqn);
		snprintf(fpath, sizeof(fpath), "%s/subsystype", fp1); write_file(fpath, "nvm\n");
		snprintf(fp2, sizeof(fp2), "%s/sys/devices/nvme%d", fbase, i);
		(void)mkdir(fp2, 0755);
		snprintf(fpath, sizeof(fpath), "%s/transport", fp2); write_file(fpath, "tcp\n");
		snprintf(fpath, sizeof(fpath), "%s/state", fp2); write_file(fpath, "live\n");
		snprintf(fpath, sizeof(fpath), "%s/subsysnqn", fp2); write_file(fpath, nqn);
		snprintf(caddr, sizeof(caddr), "traddr=10.0.%d.%d,trsvcid=4420,src_addr=10.0.0.1\n",
			 (i >> 8) & 0xff, (i & 0xff) + 1);
		snprintf(fpath, sizeof(fpath), "%s/address", fp2); write_file(fpath, caddr);
		snprintf(fsl, sizeof(fsl), "%s/nvme%d", fp1, i); (void)symlink(fp2, fsl);
		snprintf(fsl, sizeof(fsl), "%s/subsystem", fp2); (void)symlink(fp1, fsl);
		snprintf(fsl, sizeof(fsl), "%s/sys/class/nvme-subsystem/nvme-subsys%d", fbase, i); (void)symlink(fp1, fsl);
		snprintf(fsl, sizeof(fsl), "%s/sys/class/nvme/nvme%d", fbase, i); (void)symlink(fp2, fsl);
	}

	/* 5. nvme_ipaddrs_eq IPv4 + IPv6 comparison throughput */
	const int ip_iters = 100000;
	int eq_cnt = 0;
	t0 = now_sec();
	for (int i = 0; i < ip_iters; i++) {
		eq_cnt += nvme_ipaddrs_eq("10.0.1.25", "10.0.1.25");
		eq_cnt += nvme_ipaddrs_eq("2001:db8::1", "2001:0db8:0:0::1");
	}
	double dt_ip = now_sec() - t0;
	sink ^= (uint32_t)eq_cnt;
	printf("  [nvme_ipaddrs_eq]   %8.0f cmp/s   (%6.1f ns / cmp)\n",
	       (2.0 * ip_iters) / dt_ip, (dt_ip * 1e9) / (2.0 * ip_iters));

	/* 6. Single-PDU 512B SMART log setup/teardown on chrdev */
	int chrfd = open("/dev/null", O_RDONLY);
	struct nvme_smart_log smart;
	const int smart_iters = 5000;
	t0 = now_sec();
	for (int i = 0; i < smart_iters; i++)
		(void)nvme_get_log_smart(chrfd, NVME_NSID_ALL, false, &smart);
	double dt_smart = now_sec() - t0;
	printf("  [512B SMART Log]    %8.0f ops/s   (%6.2f us / op)\n",
	       smart_iters / dt_smart, (dt_smart * 1e6) / smart_iters);
	if (chrfd >= 0)
		close(chrfd);
	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", fbase);
	(void)system(cmd);
	nvme_free_tree(r);
	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", base);
	(void)system(cmd);
	(void)sink;
	return 0;
}
