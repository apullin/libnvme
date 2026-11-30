#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILDDIR="${BUILDDIR:-/tmp/libnvme-build-fuzz}"
OUTDIR="${OUTDIR:-${ROOT}/fuzz/out}"

SAN_FLAGS="-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -g -O1"

rm -rf "${BUILDDIR}" "${OUTDIR}"
mkdir -p "${OUTDIR}"

CC="${CC:-clang}" CXX="${CXX:-clang++}" \
CFLAGS="${SAN_FLAGS}" \
LDFLAGS="-fsanitize=address,undefined" \
meson setup "${BUILDDIR}" "${ROOT}" \
    -Db_lundef=false \
    -Ddefault_library=both \
    -Dtests=true \
    -Dexamples=false \
    -Ddocs=false \
    -Dpython=disabled \
    -Djson-c=enabled \
    -Dopenssl=enabled \
    -Dkeyutils=enabled \
    -Dlibdbus=enabled \
    -Dliburing=enabled

meson compile -C "${BUILDDIR}"

COMMON_INCLUDES=(
    "-I${BUILDDIR}"
    "-I${BUILDDIR}/internal"
    "-I${ROOT}"
    "-I${ROOT}/ccan"
    "-I${ROOT}/src"
    "-include" "${BUILDDIR}/internal/config.h"
)

LIBS_NVME=(
    "${BUILDDIR}/src/libnvme.a"
    "${BUILDDIR}/ccan/libccan.a"
    $(pkg-config --libs json-c openssl libkeyutils liburing)
    -lpthread -ldl
)

LIBS_MI=(
    "${BUILDDIR}/src/libnvme-mi.a"
    "${BUILDDIR}/ccan/libccan.a"
    $(pkg-config --libs dbus-1)
    -lpthread -ldl
)

# Deduplicated MI archive without nvme_log.c.o for combined ioctl+mi fuzzing
cp "${BUILDDIR}/src/libnvme-mi.a" "${BUILDDIR}/src/libnvme-mi-nolog.a"
ar d "${BUILDDIR}/src/libnvme-mi-nolog.a" nvme_log.c.o

LIBS_BOTH=(
    "${BUILDDIR}/src/libnvme-mi-nolog.a"
    "${BUILDDIR}/src/libnvme.a"
    "${BUILDDIR}/ccan/libccan.a"
    $(pkg-config --libs json-c openssl libkeyutils dbus-1 liburing)
    -lpthread -ldl
)

for target in fuzz_nbft fuzz_l2_custom_mutator_nbft fuzz_uri_tls_json fuzz_ioctl_mock fuzz_ioctl_all_cmds fuzz_l2_uring_dmi_keys fuzz_tree_sysfs; do
    echo "[+] Building ${target}..."
    "${CC:-clang}" -std=gnu99 -D_GNU_SOURCE -Wno-deprecated-declarations \
        -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g -O1 \
        "${COMMON_INCLUDES[@]}" \
        $(pkg-config --cflags liburing) \
        "${ROOT}/fuzz/${target}.c" \
        "${LIBS_NVME[@]}" \
        -o "${OUTDIR}/${target}"
done

for target in fuzz_mi_mctp fuzz_l2_dbus_mctp; do
    echo "[+] Building ${target}..."
    "${CC:-clang}" -std=gnu99 -D_GNU_SOURCE \
        -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g -O1 \
        "${COMMON_INCLUDES[@]}" \
        $(pkg-config --cflags dbus-1) \
        "${ROOT}/fuzz/${target}.c" \
        "${LIBS_MI[@]}" \
        -o "${OUTDIR}/${target}"
done

for target in fuzz_diff_ioctl_mi fuzz_l2_cov_gap; do
    echo "[+] Building ${target}..."
    "${CC:-clang}" -std=gnu99 -D_GNU_SOURCE -Wno-deprecated-declarations \
        -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g -O1 \
        "${COMMON_INCLUDES[@]}" \
        "${ROOT}/fuzz/${target}.c" \
        "${LIBS_BOTH[@]}" \
        -o "${OUTDIR}/${target}"
done

echo "[+] Building fuzz_l2_whitefox..."
"${CC:-clang}" -std=gnu99 -D_GNU_SOURCE -Wno-deprecated-declarations \
    -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g -O1 \
    -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup,--wrap=strndup,--wrap=asprintf \
    "${COMMON_INCLUDES[@]}" \
    "${ROOT}/fuzz/fuzz_l2_whitefox.c" \
    "${LIBS_BOTH[@]}" \
    -o "${OUTDIR}/fuzz_l2_whitefox"

# Seed corpora from existing test data
mkdir -p "${OUTDIR}/corpus_nbft" "${OUTDIR}/corpus_uri_tls_json"
cp -f "${ROOT}"/test/nbft/tables/* "${OUTDIR}/corpus_nbft/" 2>/dev/null || true
cp -f "${ROOT}"/test/config/data/*.json "${OUTDIR}/corpus_uri_tls_json/" 2>/dev/null || true

echo "[+] Built all 12 fuzzers in ${OUTDIR}:"
ls -lh "${OUTDIR}"
