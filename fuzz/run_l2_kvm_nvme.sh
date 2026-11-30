#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Boots an ephemeral KVM VM (virtio-9p rootfs) with dual-controller multipath
# QEMU NVMe 2.x (NVM + ZNS + 16B-Guard PI) AND Linux kernel nvmet-tcp loopback,
# then executes the ASan+UBSan-instrumented kvm_guest_l2_runner against real
# kernel /dev/nvme*, /dev/ng*, and /dev/nvme-fabrics!
set -euo pipefail

DURATION="${1:-0}"
KERNEL_IMAGE="${KERNEL_IMAGE:-/host-boot/Image}"
HOST_MODULES="${HOST_MODULES:-/host-modules}"
BUILDDIR="${BUILDDIR:-/tmp/libnvme-build-fuzz}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[+] Compiling ASan+UBSan kvm_guest_l2_runner..."
mkdir -p /opt/kvm-l2 /tmp/kvm-disks
cfg="$(find "${BUILDDIR}" -name config.h | head -n 1)"
clang -std=gnu99 -D_GNU_SOURCE \
    -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1 \
    -include "${cfg}" -I"$(dirname "${cfg}")" -I"${ROOT}/src" -I"${ROOT}/ccan" \
    "${ROOT}/fuzz/kvm_guest_l2_runner.c" \
    "${BUILDDIR}/src/libnvme.a" "${BUILDDIR}/ccan/libccan.a" \
    $(pkg-config --libs json-c openssl libkeyutils liburing) -lpthread -ldl \
    -o /opt/kvm-l2/kvm_guest_l2_runner

truncate -s 64M /tmp/kvm-disks/nvm.img
truncate -s 64M /tmp/kvm-disks/zns.img
truncate -s 64M /tmp/kvm-disks/pi.img
truncate -s 32M /tmp/kvm-disks/nvmet_ns.img

cat > /opt/kvm-l2/kvm_init.sh << 'INITEOF'
#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /tmp /run /sys/kernel/config
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /dev/shm
mount -t configfs configfs /sys/kernel/config 2>/dev/null || true
mkdir -p /tmp/modules
mount -t 9p -o trans=virtio,version=9p2000.L,ro hostmodules /tmp/modules
ln -sfn /tmp/modules /run/modules || true

ip link set lo up || true

# Load kernel modules via modprobe -d /tmp (where /tmp/lib/modules/$(uname -r) is mounted)
mkdir -p /tmp/modroot/lib
ln -sfn /tmp/modules /tmp/modroot/lib/modules
modprobe -d /tmp/modroot nvme-core multipath=Y || true
modprobe -d /tmp/modroot nvme || true

# Wait for PCIe NVMe devices to probe
for _ in $(seq 1 30); do
    [ -e /dev/nvme0 ] && break
    sleep 0.1
done
ls -la /dev/nvme* /dev/ng* || true

# Bring up live Linux kernel nvmet-tcp target + loopback file namespace on 127.0.0.1:4420
if modprobe -d /tmp/modroot nvmet && modprobe -d /tmp/modroot nvmet-tcp && modprobe -d /tmp/modroot nvme-tcp; then
    truncate -s 32M /tmp/nvmet-back.img
    SUB=/sys/kernel/config/nvmet/subsystems/nqn.2026-01.org.nvmexpress:kvm-tcp-subsys
    mkdir -p "${SUB}/namespaces/1"
    echo 1 > "${SUB}/attr_allow_any_host"
    echo -n /tmp/nvmet-back.img > "${SUB}/namespaces/1/device_path"
    echo 1 > "${SUB}/namespaces/1/enable"

    PORT=/sys/kernel/config/nvmet/ports/1
    mkdir -p "${PORT}"
    echo tcp > "${PORT}/addr_trtype"
    echo ipv4 > "${PORT}/addr_adrfam"
    echo 127.0.0.1 > "${PORT}/addr_traddr"
    echo 4420 > "${PORT}/addr_trsvcid"
    ln -s "${SUB}" "${PORT}/subsystems/nqn.2026-01.org.nvmexpress:kvm-tcp-subsys"
    touch /tmp/nvmet_tcp_ready
    echo "[KVM-INIT] nvmet-tcp listening on 127.0.0.1:4420!"
fi

ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:abort_on_error=1 \
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    /opt/kvm-l2/kvm_guest_l2_runner __DURATION__ && echo "=== KVM_GUEST_SUCCESS ===" || echo "=== KVM_GUEST_FAILED ==="

sync
echo o > /proc/sysrq-trigger
sleep 2
INITEOF
sed -i "s/__DURATION__/${DURATION}/g" /opt/kvm-l2/kvm_init.sh
chmod +x /opt/kvm-l2/kvm_init.sh

echo "[+] Booting KVM ARM64 Linux 6.8 VM with dual-controller NVMe 2.x (NVM + ZNS + PI) + nvmet-tcp..."
qemu-system-aarch64 \
    -M virt,gic-version=3 \
    -accel kvm \
    -cpu host \
    -smp 4 \
    -m 2048 \
    -nographic \
    -no-reboot \
    -kernel "${KERNEL_IMAGE}" \
    -fsdev local,id=fsroot,path=/,security_model=none,readonly=on,multidevs=remap \
    -device virtio-9p-pci,fsdev=fsroot,mount_tag=/dev/root \
    -fsdev local,id=fsmod,path="${HOST_MODULES}",security_model=none,readonly=on,multidevs=remap \
    -device virtio-9p-pci,fsdev=fsmod,mount_tag=hostmodules \
    -append "console=ttyAMA0 root=/dev/root rootfstype=9p rootflags=trans=virtio,version=9p2000.L ro quiet panic=-1 init=/opt/kvm-l2/kvm_init.sh" \
    -device nvme-subsys,id=subsys0,nqn=nqn.2019-08.org.qemu:nvme-l2-subsys \
    -device nvme,serial=L2SUBSYS0,id=nvme0,subsys=subsys0 \
    -device nvme,serial=L2SUBSYS0,id=nvme1,subsys=subsys0 \
    -drive file=/tmp/kvm-disks/nvm.img,if=none,format=raw,id=drv_nvm \
    -device nvme-ns,drive=drv_nvm,nsid=1,shared=on \
    -drive file=/tmp/kvm-disks/zns.img,if=none,format=raw,id=drv_zns \
    -device nvme-ns,drive=drv_zns,nsid=2,zoned=on,zoned.zone_size=4M,zoned.zone_capacity=4M,zoned.max_open=8,zoned.max_active=8 \
    -drive file=/tmp/kvm-disks/pi.img,if=none,format=raw,id=drv_pi \
    -device nvme-ns,drive=drv_pi,nsid=3,ms=8,pi=1,pil=1 \
    2>&1 | tee /tmp/kvm_run.log

grep -q "=== KVM_GUEST_SUCCESS ===" /tmp/kvm_run.log
