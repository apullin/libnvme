#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Rootless native toolchain bootstrapper for x86_64 and aarch64 Linux hosts.
# Installs Clang + libFuzzer + ASan/UBSan + all libnvme dependencies via
# conda-forge into /tmp/nvme-toolchain (or $TOOLCHAIN_DIR).
set -euo pipefail

TOOLCHAIN_DIR="${TOOLCHAIN_DIR:-/tmp/nvme-toolchain}"
ARCH="$(uname -m)"

case "${ARCH}" in
    x86_64|amd64)
        CONDA_SUBDIR="linux-64"
        ;;
    aarch64|arm64)
        CONDA_SUBDIR="linux-aarch64"
        ;;
    ppc64le)
        CONDA_SUBDIR="linux-ppc64le"
        ;;
    *)
        echo "Unsupported host architecture for conda-forge bootstrap: ${ARCH}" >&2
        echo "Use system packages or fuzz/Dockerfile.fuzz instead." >&2
        exit 1
        ;;
esac

mkdir -p "${TOOLCHAIN_DIR}"

if [ ! -x "${TOOLCHAIN_DIR}/bin/micromamba" ]; then
    echo "[+] Fetching micromamba for ${CONDA_SUBDIR}..."
    python3 - "${CONDA_SUBDIR}" "${TOOLCHAIN_DIR}" << 'PYEOF'
import io, sys, tarfile, urllib.request
subdir, dest = sys.argv[1], sys.argv[2]
url = f"https://micro.mamba.pm/api/micromamba/{subdir}/latest"
data = urllib.request.urlopen(url, timeout=60).read()
with tarfile.open(fileobj=io.BytesIO(data), mode="r:bz2") as tf:
    tf.extract("bin/micromamba", path=dest)
PYEOF
    chmod +x "${TOOLCHAIN_DIR}/bin/micromamba"
fi

echo "[+] Creating/updating fuzz toolchain in ${TOOLCHAIN_DIR}/env (${CONDA_SUBDIR})..."
MAMBA_ROOT_PREFIX="${TOOLCHAIN_DIR}/root" \
"${TOOLCHAIN_DIR}/bin/micromamba" create -y -p "${TOOLCHAIN_DIR}/env" -c conda-forge \
    clang clangxx compiler-rt lld llvm-tools \
    c-compiler cxx-compiler "sysroot_${CONDA_SUBDIR}" "kernel-headers_${CONDA_SUBDIR}" \
    meson ninja pkg-config \
    "json-c=0.18" openssl keyutils dbus liburing swig python diffutils

echo "[+] Ready! Build and run fuzzers with:"
echo "    MAMBA_ROOT_PREFIX=${TOOLCHAIN_DIR}/root ${TOOLCHAIN_DIR}/bin/micromamba run -p ${TOOLCHAIN_DIR}/env ./fuzz/build_fuzzers.sh"
echo "    MAMBA_ROOT_PREFIX=${TOOLCHAIN_DIR}/root ${TOOLCHAIN_DIR}/bin/micromamba run -p ${TOOLCHAIN_DIR}/env ./fuzz/run_campaign.sh 60"
